"""Whitelist-enforced, strictly READ-ONLY cross-source connectors (SOAR, EDR, PAM, VPN, GitLab, CMDB).

PUT/PATCH/DELETE and non-readonly POST requests are always rejected.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import ssl
import string
import urllib.parse
import urllib.request

from runtime_paths import backend_dir

FORBIDDEN_METHODS = {"PUT", "PATCH", "DELETE"}
SAFE_VALUE = re.compile(r"^[A-Za-z0-9_.:\-]{1,128}$")
DEFAULT_REGISTRY_NAME = "connectors.json"


class ReadOnlyViolation(Exception):
    pass


class CrossSourceClient:
    """Generic read-only REST connector driven by a whitelisted operation spec."""

    def __init__(self, source: str, base_url: str, auth_header: str, auth_value: str,
                 operations: dict[str, dict], verify_ssl: bool = True) -> None:
        self.source = source
        self.base = base_url.rstrip("/")
        self.auth_header = auth_header
        self.auth_value = auth_value
        self.ops = operations
        self.ctx = ssl.create_default_context()
        if not verify_ssl:
            self.ctx.check_hostname = False
            self.ctx.verify_mode = ssl.CERT_NONE
        self._validate()

    def _validate(self) -> None:
        for name, op in self.ops.items():
            method = op.get("method", "GET").upper()
            if method in FORBIDDEN_METHODS:
                raise ReadOnlyViolation(f"BLOCKED ({self.source}): method {method} forbidden in '{name}'")
            if method == "POST" and not op.get("readonly_search"):
                raise ReadOnlyViolation(f"BLOCKED ({self.source}): POST '{name}' missing readonly_search=true")
            if method not in {"GET", "POST"}:
                raise ReadOnlyViolation(f"BLOCKED ({self.source}): unsupported method {method}")

    def call(self, op_name: str, opener=urllib.request.urlopen, **params):
        if op_name not in self.ops:
            raise ReadOnlyViolation(f"BLOCKED ({self.source}): operation '{op_name}' not in whitelist")
        op = self.ops[op_name]
        method = op.get("method", "GET").upper()

        path_fields = [f for _, f, _, _ in string.Formatter().parse(op["path"]) if f]
        path_vals = {}
        for f in path_fields:
            val = str(params.pop(f, ""))
            if not SAFE_VALUE.match(val):
                raise ReadOnlyViolation(f"BLOCKED ({self.source}): unsafe path value for '{f}'")
            path_vals[f] = urllib.parse.quote(val, safe="")
        path = op["path"].format(**path_vals)

        allowed_q = set(op.get("query", []))
        extra = set(params) - allowed_q
        if extra:
            raise ReadOnlyViolation(f"BLOCKED ({self.source}): undeclared params {sorted(extra)}")

        url = self.base + path
        data = None
        if method == "GET":
            if params:
                url += "?" + urllib.parse.urlencode(params)
        else:
            body = dict(op.get("body_template", {}))
            body.update(params)
            data = json.dumps(body).encode("utf-8")

        req = urllib.request.Request(
            url,
            data=data,
            method=method,
            headers={self.auth_header: self.auth_value, "Accept": "application/json", "Content-Type": "application/json"},
        )
        with opener(req, context=self.ctx, timeout=15) as resp:
            raw = resp.read()
        return json.loads(raw) if raw else None


def load_connector_specs(root: Path | None = None) -> dict[str, dict]:
    base = root or backend_dir()
    cfg = base / "knowledge" / DEFAULT_REGISTRY_NAME
    if not cfg.is_file():
        return {}
    try:
        data = json.loads(cfg.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def build_client(source: str, specs: dict[str, dict] | None = None) -> CrossSourceClient | None:
    registry = specs if specs is not None else load_connector_specs()
    cfg = registry.get(source)
    if not isinstance(cfg, dict):
        return None
    prefix = source.upper()
    base_url = os.environ.get(f"{prefix}_BASE_URL", "").strip()
    auth_val = os.environ.get(f"{prefix}_AUTH_VALUE", "").strip()
    if not base_url or not auth_val:
        return None
    auth_hdr = os.environ.get(f"{prefix}_AUTH_HEADER", cfg.get("auth_header", "Authorization")).strip()
    verify = os.environ.get(f"{prefix}_VERIFY_SSL", "true").lower() == "true"
    return CrossSourceClient(source, base_url, auth_hdr, auth_val, cfg.get("operations", {}), verify_ssl=verify)


def query_soar_context(state: dict, root: Path | None = None) -> dict:
    """Query existing read-only SOAR client if configured via environment."""
    if not (os.environ.get("SOAR_BASE_URL") and os.environ.get("SOAR_AUTH_VALUE")):
        return {"status": "unconfigured"}
    try:
        from soar_readonly import SoarReadOnly
        client = SoarReadOnly()
        key = state.get("incident", {}).get("key") or state.get("target")
        cases = client.call("list_cases", status="open", limit=20)
        matched = []
        rows = cases if isinstance(cases, list) else (cases or {}).get("items", []) or (cases or {}).get("cases", [])
        for c in rows:
            if isinstance(c, dict) and key and key.lower() in json.dumps(c, ensure_ascii=False).lower():
                matched.append({"id": c.get("id"), "title": c.get("title") or c.get("name"), "status": c.get("status")})
        return {"status": "ok", "matched_cases": matched[:5]}
    except Exception as exc:
        return {"status": "error", "error": type(exc).__name__}


def correlate_gaps(state: dict, *, enabled: bool = False, mock: bool = False,
                   root: Path | None = None, clients: dict[str, CrossSourceClient] | None = None) -> dict:
    """Enrich remaining SIEM gaps from configured read-only external/internal sources."""
    if not enabled or mock:
        return {"enabled": False, "sources": {}}

    results: dict[str, dict] = {}
    anchors = state.get("anchors", [])
    hosts = sorted({a["host"] for a in anchors if a.get("host")})[:2]
    ips = sorted({a["src"] for a in anchors if a.get("src")})[:3]
    hashes = sorted({a["sha256"] for a in anchors if a.get("sha256")})[:3]

    soar_res = query_soar_context(state, root)
    if soar_res.get("status") != "unconfigured":
        results["soar"] = soar_res

    specs = load_connector_specs(root) if clients is None else {}
    for name in ("edr", "pam", "vpn", "cmdb", "gitlab"):
        client = (clients or {}).get(name) or build_client(name, specs)
        if not client:
            continue
        try:
            if name == "edr" and hosts and "host_info" in client.ops:
                results["edr"] = {"status": "ok", "host_info": client.call("host_info", host=hosts[0])}
            elif name == "edr" and hashes and "file_hash" in client.ops:
                results["edr"] = {"status": "ok", "file_hash": client.call("file_hash", sha256=hashes[0])}
            elif name == "pam" and ips and "session_by_ip" in client.ops:
                results["pam"] = {"status": "ok", "sessions": client.call("session_by_ip", ip=ips[0])}
            elif name == "vpn" and ips and "vpn_session" in client.ops:
                results["vpn"] = {"status": "ok", "sessions": client.call("vpn_session", ip=ips[0])}
            elif name == "cmdb" and hosts and "asset_owner" in client.ops:
                results["cmdb"] = {"status": "ok", "asset": client.call("asset_owner", host=hosts[0])}
            elif name == "gitlab" and hosts and "pipeline_by_host" in client.ops:
                results["gitlab"] = {"status": "ok", "pipelines": client.call("pipeline_by_host", host=hosts[0])}
        except Exception as exc:
            results[name] = {"status": "error", "error": type(exc).__name__}

    return {"enabled": True, "sources": results}
