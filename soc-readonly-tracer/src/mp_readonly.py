"""
MaxPatrol SIEM - READ-ONLY client cho AI SOC.

Bảo vệ 2 lớp:
  1. Tài khoản SIEM dùng ở đây PHẢI là tài khoản chỉ có quyền xem (read-only role).
  2. Client này chỉ cho phép gọi các endpoint nằm trong ALLOWED_ENDPOINTS.
     Mọi request khác (đổi trạng thái, gán, đóng incident, sửa rule...) bị chặn ngay
     trong code, trước khi gửi đi.

Chỉ dùng thư viện chuẩn Python (không cần pip install).

CLI:
  python mp_readonly.py list   [--hours 24] [--limit 50]
  python mp_readonly.py get    <incident_id>
  python mp_readonly.py events <incident_id>
  python mp_readonly.py search "<PDQL filter>" [--hours 24] [--limit 100]
"""
from __future__ import annotations

import argparse
import json
import os
import re
import ssl
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

# ---------------------------------------------------------------------------
# Whitelist: (HTTP method, regex của path). Một số API "đọc" của MaxPatrol dùng
# POST (gửi bộ lọc trong body) nên whitelist theo endpoint, không theo method.
# KHÔNG thêm endpoint ghi/sửa vào đây.
# ---------------------------------------------------------------------------
ALLOWED_ENDPOINTS = [
    ("POST", r"^/api/v2/incidents/?$"),                                  # danh sách incident (filter)
    ("GET",  r"^/api/incidentsReadModel/incidents/[0-9a-fA-F-]{36}$"),   # chi tiết incident
    ("GET",  r"^/api/incidents/[0-9a-fA-F-]{36}/events$"),               # event của incident
    ("POST", r"^/api/events/v2/events$"),                                # tìm event bằng PDQL
]


class ReadOnlyViolation(Exception):
    pass


def load_env(path: Path) -> None:
    """Đọc file .env đơn giản (KEY=VALUE) vào os.environ."""
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


class MaxPatrolReadOnly:
    def __init__(self) -> None:
        root_env = Path(__file__).resolve().parent.parent / ".env"
        load_env(root_env if root_env.exists() else Path(__file__).with_name(".env"))
        self.host = os.environ["MP_HOST"].rstrip("/")            # vd: https://siem.company.local
        self.auth_port = os.environ.get("MP_AUTH_PORT", "3334")
        self.username = os.environ["MP_USERNAME"]
        self.password = os.environ["MP_PASSWORD"]
        self.client_secret = os.environ["MP_CLIENT_SECRET"]
        verify = os.environ.get("MP_VERIFY_SSL", "true").lower() == "true"
        self.ctx = ssl.create_default_context()
        if not verify:
            self.ctx.check_hostname = False
            self.ctx.verify_mode = ssl.CERT_NONE
        self._token: str | None = None
        self._token_exp = 0.0

    # ---------------- auth ----------------
    def _auth(self) -> str:
        if self._token and time.time() < self._token_exp - 30:
            return self._token
        parsed = urllib.parse.urlparse(self.host)
        url = f"{parsed.scheme}://{parsed.hostname}:{self.auth_port}/connect/token"
        data = urllib.parse.urlencode({
            "grant_type": "password",
            "client_id": os.environ.get("MP_CLIENT_ID", "mpx"),
            "client_secret": self.client_secret,
            "scope": "authorization offline_access mpx.api",
            "response_type": "code id_token token",
            "username": self.username,
            "password": self.password,
        }).encode()
        req = urllib.request.Request(url, data=data, method="POST",
                                     headers={"Content-Type": "application/x-www-form-urlencoded"})
        with urllib.request.urlopen(req, context=self.ctx, timeout=30) as r:
            body = json.loads(r.read())
        self._token = body["access_token"]
        self._token_exp = time.time() + int(body.get("expires_in", 3600))
        return self._token

    # ---------------- guarded request ----------------
    def _request(self, method: str, path: str, query: dict | None = None, body: dict | None = None):
        method = method.upper()
        if not any(method == m and re.match(p, path) for m, p in ALLOWED_ENDPOINTS):
            raise ReadOnlyViolation(f"BLOCKED (read-only): {method} {path}")
        url = self.host + path + ("?" + urllib.parse.urlencode(query) if query else "")
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method, headers={
            "Authorization": f"Bearer {self._auth()}",
            "Content-Type": "application/json",
        })
        with urllib.request.urlopen(req, context=self.ctx, timeout=60) as r:
            raw = r.read()
        return json.loads(raw) if raw else None

    # ---------------- read operations ----------------
    def list_incidents(self, hours: int = 24, limit: int = 50) -> list[dict]:
        now = int(time.time())
        body = {
            "offset": 0,
            "limit": limit,
            "groups": {"filterType": "no_filter"},
            "timeFrom": _iso(now - hours * 3600),
            "timeTo": _iso(now),
            "filterTimeType": "creation",
            "filter": {
                "select": ["key", "name", "category", "type", "status", "created", "assigned", "severity"],
                "where": "",
                "orderby": [{"field": "created", "sortOrder": "descending"}],
            },
            "queryIds": ["all_incidents"],
        }
        res = self._request("POST", "/api/v2/incidents/", body=body)
        return res.get("incidents", res) if isinstance(res, dict) else res

    def get_incident(self, incident_id: str) -> dict:
        return self._request("GET", f"/api/incidentsReadModel/incidents/{incident_id}")

    def incident_events(self, incident_id: str) -> list[dict]:
        return self._request("GET", f"/api/incidents/{incident_id}/events")

    def search_events(self, pdql: str, hours: int = 24, limit: int = 100) -> dict:
        now = int(time.time())
        body = {
            "filter": {
                "select": ["time", "event_src.host", "src.ip", "dst.ip", "subject.name",
                           "object.name", "action", "status", "msgid", "importance", "text"],
                "where": pdql,
                "orderBy": [{"field": "time", "sortOrder": "descending"}],
                "groupBy": [], "aggregateBy": [], "distributeBy": [], "top": None,
                "aliases": {"groupBy": {}, "select": {}},
            },
            "timeFrom": now - hours * 3600,
            "timeTo": now,
        }
        return self._request("POST", "/api/events/v2/events",
                             query={"limit": limit, "offset": 0}, body=body)


def _iso(ts: int) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(ts))


def main() -> None:
    ap = argparse.ArgumentParser(description="MaxPatrol SIEM read-only client")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("list");   p.add_argument("--hours", type=int, default=24); p.add_argument("--limit", type=int, default=50)
    p = sub.add_parser("get");    p.add_argument("incident_id")
    p = sub.add_parser("events"); p.add_argument("incident_id")
    p = sub.add_parser("search"); p.add_argument("pdql"); p.add_argument("--hours", type=int, default=24); p.add_argument("--limit", type=int, default=100)
    a = ap.parse_args()

    c = MaxPatrolReadOnly()
    if a.cmd == "list":
        out = c.list_incidents(a.hours, a.limit)
    elif a.cmd == "get":
        out = c.get_incident(a.incident_id)
    elif a.cmd == "events":
        out = c.incident_events(a.incident_id)
    else:
        out = c.search_events(a.pdql, a.hours, a.limit)
    sys.stdout.reconfigure(encoding="utf-8")
    print(json.dumps(out, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
