"""
SOAR riêng (in-house) - READ-ONLY client cho AI SOC.

Vì SOAR là hệ thống tự xây, các endpoint được khai báo trong soar_endpoints.json.
Bảo vệ:
  - Chỉ gọi được các "operation" có tên trong soar_endpoints.json.
  - Mặc định chỉ cho phép GET. POST chỉ được phép khi operation đó ghi rõ
    "method": "POST" và "readonly_search": true (dùng cho API tìm kiếm).
  - PUT / PATCH / DELETE luôn bị chặn, kể cả khi khai báo trong file cấu hình.
  - Tham số path chỉ chấp nhận ký tự an toàn [A-Za-z0-9_.:-] (chặn ../ và chèn path).
  - Tài khoản/API key của SOAR PHẢI là loại chỉ có quyền đọc.

CLI:
  python soar_readonly.py ops                          # liệt kê các operation đã khai báo
  python soar_readonly.py call <operation> [key=value ...]
  ví dụ: python soar_readonly.py call list_cases status=open limit=50
         python soar_readonly.py call get_case case_id=12345
"""
from __future__ import annotations

import json
import os
import re
import ssl
import string
import sys
import urllib.parse
import urllib.request
from pathlib import Path

from mp_readonly import load_env

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
FORBIDDEN_METHODS = {"PUT", "PATCH", "DELETE"}
SAFE_VALUE = re.compile(r"^[A-Za-z0-9_.:\-]{1,128}$")


class ReadOnlyViolation(Exception):
    pass


class SoarReadOnly:
    def __init__(self) -> None:
        load_env(ROOT / ".env" if (ROOT / ".env").exists() else HERE / ".env")
        self.base = os.environ["SOAR_BASE_URL"].rstrip("/")
        self.auth_header = os.environ.get("SOAR_AUTH_HEADER", "Authorization")
        self.auth_value = os.environ["SOAR_AUTH_VALUE"]          # vd: "Bearer xxx" hoặc API key
        verify = os.environ.get("SOAR_VERIFY_SSL", "true").lower() == "true"
        self.ctx = ssl.create_default_context()
        if not verify:
            self.ctx.check_hostname = False
            self.ctx.verify_mode = ssl.CERT_NONE
        ep_path = ROOT / "config" / "soar_endpoints.json"
        if not ep_path.exists():
            ep_path = HERE / "soar_endpoints.json"
        cfg = json.loads(ep_path.read_text(encoding="utf-8"))
        self.ops: dict = cfg["operations"]
        self._validate_config()

    def _validate_config(self) -> None:
        for name, op in self.ops.items():
            m = op.get("method", "GET").upper()
            if m in FORBIDDEN_METHODS:
                raise ReadOnlyViolation(f"Config bị từ chối: operation '{name}' dùng {m}")
            if m == "POST" and not op.get("readonly_search"):
                raise ReadOnlyViolation(f"Config bị từ chối: POST '{name}' thiếu readonly_search=true")
            if m not in {"GET", "POST"}:
                raise ReadOnlyViolation(f"Config bị từ chối: method {m} không hỗ trợ")

    def call(self, op_name: str, **params):
        if op_name not in self.ops:
            raise ReadOnlyViolation(f"BLOCKED (read-only): operation '{op_name}' không có trong whitelist")
        op = self.ops[op_name]
        method = op.get("method", "GET").upper()

        # path params
        path_fields = [f for _, f, _, _ in string.Formatter().parse(op["path"]) if f]
        path_vals = {}
        for f in path_fields:
            v = str(params.pop(f, ""))
            if not SAFE_VALUE.match(v):
                raise ReadOnlyViolation(f"BLOCKED: giá trị không hợp lệ cho '{f}': {v!r}")
            path_vals[f] = urllib.parse.quote(v, safe="")
        path = op["path"].format(**path_vals)

        # chỉ nhận query param đã khai báo
        allowed_q = set(op.get("query", []))
        bad = set(params) - allowed_q
        if bad:
            raise ReadOnlyViolation(f"BLOCKED: tham số không được khai báo: {sorted(bad)}")

        url = self.base + path
        data = None
        if method == "GET":
            if params:
                url += "?" + urllib.parse.urlencode(params)
        else:  # POST search
            body = dict(op.get("body_template", {}))
            body.update(params)
            data = json.dumps(body).encode()

        req = urllib.request.Request(url, data=data, method=method, headers={
            self.auth_header: self.auth_value,
            "Content-Type": "application/json",
            "Accept": "application/json",
        })
        with urllib.request.urlopen(req, context=self.ctx, timeout=60) as r:
            raw = r.read()
        try:
            return json.loads(raw) if raw else None
        except json.JSONDecodeError:
            return raw.decode("utf-8", "replace")


def main() -> None:
    sys.stdout.reconfigure(encoding="utf-8")
    if len(sys.argv) < 2 or sys.argv[1] not in {"ops", "call"}:
        print(__doc__)
        sys.exit(1)
    c = SoarReadOnly()
    if sys.argv[1] == "ops":
        for n, op in c.ops.items():
            print(f"{n:20} {op.get('method', 'GET'):5} {op['path']}  query={op.get('query', [])}  - {op.get('description', '')}")
        return
    if len(sys.argv) < 3:
        sys.exit("Thiếu tên operation")
    params = dict(a.split("=", 1) for a in sys.argv[3:])
    print(json.dumps(c.call(sys.argv[2], **params), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
