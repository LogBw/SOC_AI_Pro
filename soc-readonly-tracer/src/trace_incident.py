"""
MaxPatrol 10 SIEM — Automated Read-Only Deep Incident Tracer & Multi-Case SOC Dashboard.

An toàn 2 lớp (kế thừa trực tiếp từ mp_readonly.py):
  1. Toàn bộ truy vấn SIEM đi qua whitelist ALLOWED_ENDPOINTS của mp_readonly.py.
  2. Tuyệt đối không sửa, gán, comment hay đóng incident trên SIEM.

Tính năng chính:
  - Trace 1 case, nhiều case cùng lúc, hoặc tự động trace N case mới nhất (--latest 3).
  - Hỗ trợ theo dõi liên tục (--watch 300: tự quét case mới mỗi 5 phút).
  - Khóa khung thời gian truy vết quanh đúng thời điểm sự cố (-30p đến +10p).
  - Kiểm tra đủ 5 điều kiện đóng case SOC:
      1. Nguồn đăng nhập & IP nguồn (SSH/RDP/Local/Cron)
      2. Leo thang đặc quyền (sudo/su/root/elevate)
      3. Hành vi lệnh / tiến trình cha-con & dấu hiệu mã độc/reverse shell
      4. Duy trì truy cập (Persistence: cron, user mới, SSH key, service)
      5. Lan rộng (Lateral Movement) & cảnh báo mức High đi kèm
  - Tự động xuất Note đóng Case chuẩn đủ trường (giờ VN UTC+7) + Mẫu báo KH + nút Copy 1-click.
  - Xuất báo cáo HTML SOC Dashboard đẹp mắt (đơn lẻ & bảng tổng hợp nhiều case).

Cách dùng:
  # Liệt kê 5 case mới nhất
  python ai-soc/trace_incident.py --list --lookback-hours 24 --limit 5

  # Trace 1 case và mở báo cáo HTML đẹp
  python ai-soc/trace_incident.py INC-147745 --open

  # Trace liên tục 3 (hoặc nhiều) mã INC cùng lúc -> ra 1 Dashboard tổng hợp
  python ai-soc/trace_incident.py INC-147745 INC-147740 INC-147738 --open

  # Tự động lấy và trace 3 case mới nhất đang ở trạng thái New
  python ai-soc/trace_incident.py --latest 3 --status New --open

  # Chạy giám sát liên tục: tự động trace các case New mới phát sinh mỗi 5 phút
  python ai-soc/trace_incident.py --latest 5 --status New --watch 300
"""
from __future__ import annotations

import argparse
import calendar
import ctypes
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from mp_readonly import ALLOWED_ENDPOINTS, MaxPatrolReadOnly, ReadOnlyViolation, _iso, load_env

UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
ASSET_HOST_IP_RE = re.compile(r"^([^\s()]+)\s*\(([^()]+)\)$")
DESC_USER_RE = re.compile(r"\buser\s+([A-Za-z0-9._\\$-]+)", re.IGNORECASE)
DESC_HOST_RE = re.compile(r"\bon host\s+([A-Za-z0-9._-]+)", re.IGNORECASE)
FROM_IP_RE = re.compile(r"\bfrom\s+(?:address\s+)?(\d{1,3}(?:\.\d{1,3}){3})\b", re.IGNORECASE)

IGNORED_IPS = {"127.0.0.1", "0.0.0.0", "::1", "255.255.255.255"}
IGNORED_USERS = {"", "-", "system", "nt authority\\system", "local service", "network service", "anonymous logon"}
GENERIC_LOCAL_USERS = {"root", "administrator", "admin", "sa"}

VN_TZ = timezone(timedelta(hours=7))

RICH_EVENT_SELECT = [
    "time",
    "event_src.host",
    "recv_ipv4",
    "src.ip",
    "src.host",
    "dst.ip",
    "dst.host",
    "dst.port",
    "dst.fqdn",
    "protocol",
    "logon_type",
    "subject",
    "subject.account.name",
    "subject.account.session_id",
    "subject.account.privileges",
    "subject.process.name",
    "subject.process.fullpath",
    "object.account.name",
    "object.name",
    "object.type",
    "object.path",
    "object.fullpath",
    "object.query",
    "object.hash",
    "object.process.id",
    "object.process.name",
    "object.process.fullpath",
    "object.process.cmdline",
    "object.process.cwd",
    "object.process.hash.sha256",
    "object.process.hash.md5",
    "object.process.parent.id",
    "object.process.parent.name",
    "object.process.parent.fullpath",
    "object.process.parent.cmdline",
    "datafield1",
    "datafield4",
    "datafield5",
    "datafield6",
    "datafield15",
    "datafield17",
    "object.state",
    "action",
    "status",
    "msgid",
    "importance",
    "reason",
    "text",
]

SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")
DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|io|vn|xyz|top|ru|cn|info|biz|cc|me|co|cloud|online|site|pw|tk|ml|ga|cf|su|pro|tech|dev|app)\b", re.I)

# Các mẫu tiến trình hợp lệ phổ biến trên môi trường doanh nghiệp (tránh báo động giả & lọc nhiễu)
BENIGN_CMD_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("SaltStack Agent (quản trị cấu hình)", re.compile(r"(salt project\\salt\\|salt-minion|ss\s+-ant\s+dst\s+:450[56])", re.I)),
    ("Palo Alto Cortex XDR / Traps Agent", re.compile(r"(/opt/traps/|cyvera|traps_core|cortex|palo alto networks\\traps)", re.I)),
    ("Veeam Backup / Oracle RMAN Plugin", re.compile(r"(veeamselftar|veeampluginfororacler?man|rmanpluginmanager|veeam_terminal_prompt|veeam_pwd_prompt)", re.I)),
    ("Zabbix / Sysstat Monitoring", re.compile(r"(/usr/sbin/fping|/usr/lib64/sa/sa[12dc]|zabbix_agent|netstat\s+-tulpn\s*\|\s*sed)", re.I)),
    ("GitLab / Git Scheduled Rake Task", re.compile(r"(/home/git/gitlab|bundle\s+exec\s+rake\s+gitlab)", re.I)),
    ("Kubernetes / Docker CNI (iptables / kube-proxy / calico / docker0)", re.compile(r"(iptables.*(KUBE-NWPLCY|KUBE-SERVICES|KUBE-FIREWALL|KUBE-POSTROUTING|CALI-|CILIUM_|docker0|DOCKER-)|kube-router|kube-proxy)", re.I)),
    ("Ubuntu / Linux Package Auto-Update (unattended-upgrade / dpkg / apt)", re.compile(r"(unattended-upgrade|/var/lib/dpkg/info/|/usr/bin/dpkg\b|/usr/bin/apt(-get)?\b)", re.I)),
    ("Microsoft Edge / Browser Auto-Updater", re.compile(r"(microsoft\\edge\\application\\.*\\installer\\setup\.exe|microsoftedgeupdate\.exe)", re.I)),
    ("Microsoft SharePoint Search (NodeRunner / csc.exe)", re.compile(r"(microsoft office servers\\.*\\noderunner\.exe)", re.I)),
    ("Windows System / WMI / AD nội bộ", re.compile(r"(wmiprvse\.exe\s+-secured|cmd\.exe\s+/c\s+\"?ver\"?$|^(c:)?\\(device\\harddiskvolume\d+\\)?windows\\system32\\(dns|lsass|svchost|conhost|wsqmcons)\.exe$|tiworker\.exe|conhost\.exe\s+0xffffffff)", re.I)),
    ("Linux systemd / crond hệ thống", re.compile(r"^(/usr/lib/systemd/systemd|/usr/sbin/crond?|/usr/sbin/sshd)$", re.I)),
]

# Ngăn nhận diện nhầm domain nội bộ/hệ thống/container runtime khi tra VirusTotal
IGNORED_DOMAINS_SUFFIX = (
    ".local", ".internal", ".corp", ".lan", ".svc", ".cluster.local",
    ".paloaltonetworks.com", ".microsoft.com", ".windowsupdate.com",
    ".k8s.io", ".containerd.io", ".docker.io", ".gcr.io",
)
IGNORED_EXACT_DOMAINS = {
    "k8s.io", "docker.io", "containerd.io", "quay.io", "registry.k8s.io",
    "github.com", "githubusercontent.com", "npmjs.org", "ubuntu.com", "debian.org",
}
_VT_CACHE: dict[str, tuple[float, str, str]] = {}
_VT_CACHE_TTL = 3600.0
PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _resolve_config_file(filename: str) -> Path:
    cfg = PROJECT_ROOT / "config" / filename
    return cfg if cfg.exists() else Path(__file__).with_name(filename)


def _resolve_env_file() -> Path:
    env = PROJECT_ROOT / ".env"
    return env if env.exists() else Path(__file__).with_name(".env")


def load_falco_k8s_rules() -> list[dict[str, Any]]:
    """Đọc danh sách 73 rule Falco Runtime & K8s Audit từ config/falco_k8s_rules.json."""
    p = _resolve_config_file("falco_k8s_rules.json")
    if not p.exists():
        return []
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        out: list[dict[str, Any]] = []
        for r in data.get("falco_rules") or []:
            r = dict(r); r["source"] = "Falco Runtime"; out.append(r)
        for r in data.get("k8s_audit_rules") or []:
            r = dict(r); r["source"] = "K8s Audit"; out.append(r)
        return out
    except Exception:
        return []


def load_ignored_incident_patterns() -> list[str]:
    """Đọc danh sách từ khóa tên rule/incident bỏ qua khi auto-trace (--latest / watch)."""
    wl_path = _resolve_config_file("ioc_whitelist.json")
    if not wl_path.exists():
        return ["xdr"]
    try:
        data = json.loads(wl_path.read_text(encoding="utf-8"))
        pats = [str(x).strip().lower() for x in (data.get("ignored_incident_patterns") or []) if str(x).strip()]
        return pats or ["xdr"]
    except Exception:
        return ["xdr"]


def load_known_ip_roles() -> dict[str, str]:
    """Đọc bảng phân loại vai trò IP hạ tầng từ config/ioc_whitelist.json (Backup / Monitor / Jump)."""
    wl_path = _resolve_config_file("ioc_whitelist.json")
    if not wl_path.exists():
        return {}
    label_map = {
        "backup_servers": "Backup Server",
        "monitoring_servers": "Zabbix/Monitor",
        "jump_servers": "Jump Server",
    }
    out: dict[str, str] = {}
    try:
        data = json.loads(wl_path.read_text(encoding="utf-8"))
        roles = data.get("known_roles") or {}
        for role_key, ips in roles.items():
            label = label_map.get(role_key, role_key)
            for ip in ips or []:
                s = str(ip).strip()
                if s:
                    out[s] = label
    except Exception:
        return {}
    return out


def load_ioc_whitelist() -> set[str]:
    """Đọc danh sách IP máy chủ hợp lệ từ config/ioc_whitelist.json."""
    wl_path = _resolve_config_file("ioc_whitelist.json")
    if not wl_path.exists():
        return set()
    try:
        data = json.loads(wl_path.read_text(encoding="utf-8"))
        return {str(ip).strip() for ip in (data.get("ignored_ips") or []) if str(ip).strip()}
    except Exception:
        return set()


def _is_public_ipv4(ip: str) -> bool:
    if ip in IGNORED_IPS:
        return False
    parts = ip.split(".")
    if len(parts) != 4:
        return False
    try:
        a, b, _, _ = (int(p) for p in parts)
    except ValueError:
        return False
    if a in (0, 10, 127) or a >= 224:
        return False
    if a == 172 and 16 <= b <= 31:
        return False
    if a == 192 and b == 168:
        return False
    if a == 169 and b == 254:
        return False
    if a == 100 and 64 <= b <= 127:
        return False
    return True

# (Tên dấu hiệu, MITRE, Mức độ, Điểm, Nhóm checklist, Regex)
BEHAVIOR_RULES: list[tuple[str, str, str, int, str, re.Pattern[str]]] = [
    (
        "Khai thác NemesIIS — ASP.NET/IIS Pre-Auth RCE (CVE-2026-142748)",
        "T1190 / CWE-94",
        "CRITICAL",
        55,
        "malicious",
        re.compile(r"(nemesiis|cve-2026-142748|/\.\.\.+/.{0,160}(?:/\([xs]\(|%e2%80%(?:8b|9c|9d|a8|a9)|[\u200b\u201c\u201d\u2028\u2029]|winsxs)|/\([xs]\([^)]*\)/.{0,160}(?:/\.\.\.+/|%e2%80%(?:8b|9c|9d|a8|a9)|[\u200b\u201c\u201d\u2028\u2029]|winsxs))", re.I),
    ),
    (
        "Container Escape / Kernel Module / Fileless (Falco Critical)",
        "T1611 / T1620 / T1547",
        "CRITICAL",
        50,
        "malicious",
        re.compile(r"(release_agent|memfd_create|\binsmod\b|\bmodprobe\b|\bdebugfs\b|/dev/shm/\S+|ptrace_traceme)", re.I),
    ),
    (
        "Xóa log / Hủy dữ liệu hàng loạt (Impact / Defense Evasion)",
        "T1070 / T1485",
        "HIGH",
        35,
        "malicious",
        re.compile(r"(\bshred\b|\bmkfs\b|truncate\s+-s\s*0\s+/var/log|(?:^|[;&|]\s*|:|\becho\s+(?:-n\s+)?(?:['\"]['\"])?|\bcat\s+/dev/null)\s*(?<!>)>\s*/var/log/|rm\s+-rf?\s+/var/log)", re.I),
    ),
    (
        "Tìm AWS / Cloud Credential hoặc SSH Key",
        "T1552",
        "HIGH",
        30,
        "malicious",
        re.compile(r"(\.aws/credentials|aws_secret_access_key|grep\s+.*(password|private\s*key|id_rsa)|find\s+.*(id_rsa|\.pem|credentials))", re.I),
    ),
    (
        "Reverse Shell / Payload Obfuscation",
        "T1059",
        "HIGH",
        35,
        "malicious",
        re.compile(r"(/dev/tcp|bash\s+-i|mkfifo|nc\s+-[el]|ncat\s+-e|encodedcommand|-enc\s|base64\s+-d|python3?\s+-c|perl\s+-e)", re.I),
    ),
    (
        "Tải payload từ ngoài / thực thi từ /tmp",
        "T1105",
        "HIGH",
        30,
        "malicious",
        re.compile(r"(curl\s+.*\|\s*(ba)?sh|wget\s+.*\|\s*(ba)?sh|chmod\s+\+x\s+/tmp/|/tmp/\S+\.(sh|py|elf|bin))", re.I),
    ),
    (
        "Đánh cắp thông tin xác thực (Credential Access)",
        "T1003",
        "CRITICAL",
        45,
        "malicious",
        re.compile(r"(/etc/shadow|mimikatz|lsass|procdump|sekurlsa|lazagne|/proc/.*/maps|id_rsa)", re.I),
    ),
    (
        "Thiết lập duy trì truy cập (Persistence)",
        "T1053 / T1098",
        "HIGH",
        30,
        "persistence",
        re.compile(r"(crontab\s+-[er]|/etc/cron\b|authorized_keys|useradd|adduser|usermod|systemctl\s+enable|schtasks|reg\s+add)", re.I),
    ),
    (
        "Leo thang đặc quyền (Privilege Escalation)",
        "T1548",
        "MEDIUM",
        15,
        "privilege",
        re.compile(r"((?<!\broot\s)\bas root\b|\bsudo\b|\bsu\s+-|\belevate\b)", re.I),
    ),
    (
        "Công cụ kiểm tra mạng / dò quét (Network / Recon)",
        "T1046 / T1016",
        "LOW",
        10,
        "recon",
        re.compile(r"(/telnet\b|\btelnet\b|\bnmap\b|\bmasscan\b|\bnetcat\b|\bnc\s+-zv|\bss\s+-|\bnetstat\b)", re.I),
    ),
    (
        "Thu thập thông tin hệ thống (Discovery)",
        "T1082 / T1033",
        "LOW",
        8,
        "recon",
        re.compile(r"(\bwhoami\b|\bid\b|\buname\s+-a|\bcat\s+/etc/passwd|\bip\s+addr|\bifconfig\b)", re.I),
    ),
]


def _pdql_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def _parse_iso_ts(value: Any) -> int | None:
    if not isinstance(value, str) or not value.strip():
        return None
    s = value.strip()
    s = re.sub(r"\.(\d{6})\d+Z$", r".\1+00:00", s)
    s = re.sub(r"Z$", "+00:00", s)
    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return int(dt.timestamp())
    except ValueError:
        try:
            tm = time.strptime(value[:19], "%Y-%m-%dT%H:%M:%S")
            return int(calendar.timegm(tm))
        except ValueError:
            return None


def _fmt_short_vn_time(iso_str: Any) -> str:
    """Định dạng thời gian gọn: HH:MM:SS D/M/YY (giờ VN UTC+7)."""
    ts = _parse_iso_ts(iso_str)
    if ts is None:
        return "chưa xác minh"
    dt_vn = datetime.fromtimestamp(ts, tz=VN_TZ)
    return f"{dt_vn.strftime('%H:%M:%S')} {dt_vn.day}/{dt_vn.month}/{dt_vn.strftime('%y')}"


def _fmt_vn_time(iso_str: Any) -> str:
    ts = _parse_iso_ts(iso_str)
    if ts is None:
        return "chưa xác minh"
    dt_vn = datetime.fromtimestamp(ts, tz=VN_TZ)
    dt_utc = datetime.fromtimestamp(ts, tz=timezone.utc)
    return f"{dt_vn.strftime('%Y-%m-%d %H:%M:%S')} (UTC+7) / {dt_utc.strftime('%H:%M:%S')} UTC"


def _get_nested(obj: dict[str, Any], dotted_key: str) -> Any:
    if dotted_key in obj:
        return obj[dotted_key]
    cur: Any = obj
    for part in dotted_key.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def _extract_events_list(raw: Any) -> list[dict[str, Any]]:
    if isinstance(raw, list):
        return [e for e in raw if isinstance(e, dict)]
    if isinstance(raw, dict):
        for key in ("events", "items", "data"):
            val = raw.get(key)
            if isinstance(val, list):
                return [e for e in val if isinstance(e, dict)]
    return []


class MaxPatrolCookieReadOnly:
    """Read-Only client dùng phiên Cookie qua cổng PAM (không cần MP_CLIENT_SECRET hay cổng 3334).

    Kế thừa đúng whitelist ALLOWED_ENDPOINTS từ mp_readonly.py — tuyệt đối chỉ đọc.
    """

    def __init__(self) -> None:
        load_env(_resolve_env_file())
        self.host = os.environ["MP_HOST"].rstrip("/")
        self.cookie = os.environ["MP_COOKIE"].strip()
        verify = os.environ.get("MP_VERIFY_SSL", "true").lower() == "true"
        self.ctx = ssl.create_default_context()
        if not verify:
            self.ctx.check_hostname = False
            self.ctx.verify_mode = ssl.CERT_NONE

    def _request(self, method: str, path: str, query: dict | None = None, body: dict | None = None):
        method = method.upper()
        if not any(method == m and re.match(p, path) for m, p in ALLOWED_ENDPOINTS):
            raise ReadOnlyViolation(f"BLOCKED (read-only): {method} {path}")
        url = self.host + path + ("?" + urllib.parse.urlencode(query) if query else "")
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {
            "Cookie": self.cookie,
            "Accept": "application/json, text/plain, */*",
            "Referer": self.host + "/",
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
        }
        if data is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        with urllib.request.urlopen(req, context=self.ctx, timeout=60) as r:
            raw = r.read()
        return json.loads(raw) if raw else None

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

    def find_incident_by_key(self, key: str, hours: int = 720) -> dict | None:
        now = int(time.time())
        body = {
            "offset": 0,
            "limit": 5,
            "groups": {"filterType": "no_filter"},
            "timeFrom": _iso(now - hours * 3600),
            "timeTo": _iso(now),
            "filterTimeType": "creation",
            "filter": {
                "select": ["key", "name", "category", "type", "status", "created", "assigned", "severity"],
                "where": f'key = "{_pdql_escape(key.strip().upper())}"',
                "orderby": [{"field": "created", "sortOrder": "descending"}],
            },
            "queryIds": ["all_incidents"],
        }
        res = self._request("POST", "/api/v2/incidents/", body=body)
        items = res.get("incidents", res) if isinstance(res, dict) else res
        if isinstance(items, list) and items:
            return items[0]
        return None

    def get_incident(self, incident_id: str) -> dict:
        return self._request("GET", f"/api/incidentsReadModel/incidents/{incident_id}")

    def incident_events(self, incident_id: str) -> list[dict]:
        return self._request("GET", f"/api/incidents/{incident_id}/events")

    def search_events_window(self, pdql: str, time_from: int, time_to: int, limit: int = 50) -> dict:
        body = {
            "filter": {
                "select": RICH_EVENT_SELECT,
                "where": pdql,
                "orderBy": [{"field": "time", "sortOrder": "ascending"}],
                "groupBy": [], "aggregateBy": [], "distributeBy": [], "top": None,
                "aliases": {"groupBy": {}, "select": {}},
            },
            "timeFrom": int(time_from),
            "timeTo": int(time_to),
        }
        return self._request("POST", "/api/events/v2/events", query={"limit": limit, "offset": 0}, body=body)

    def search_events(self, pdql: str, hours: int = 24, limit: int = 50) -> dict:
        now = int(time.time())
        return self.search_events_window(pdql, now - hours * 3600, now, limit=limit)


def create_mp_client() -> MaxPatrolReadOnly | MaxPatrolCookieReadOnly:
    if os.environ.get("MP_COOKIE", "").strip():
        return MaxPatrolCookieReadOnly()
    return MaxPatrolReadOnly()


def extract_context(incident: dict[str, Any], events_raw: Any) -> dict[str, Any]:
    """Trích xuất danh sách Host, IP, User, Group và thời điểm sự cố từ Incident & Raw Events."""
    hosts: list[str] = []
    ips: list[str] = []
    users: list[str] = []
    groups: list[str] = []

    def add_unique(target: list[str], val: Any, ignore: set[str] | None = None) -> None:
        if not isinstance(val, str):
            return
        v = val.strip().rstrip(".,;:")
        if not v:
            return
        if ignore and v.lower() in ignore:
            return
        if v not in target:
            target.append(v)

    def parse_asset_name(name: str) -> None:
        m = ASSET_HOST_IP_RE.match(name.strip())
        if m:
            add_unique(hosts, m.group(1))
            for ip in IPV4_RE.findall(m.group(2)):
                add_unique(ips, ip, IGNORED_IPS)
        else:
            found_ips = IPV4_RE.findall(name)
            for ip in found_ips:
                add_unique(ips, ip, IGNORED_IPS)
            if not found_ips:
                add_unique(hosts, name)

    for g in incident.get("groups") or []:
        if isinstance(g, dict) and isinstance(g.get("name"), str):
            add_unique(groups, g["name"])

    for section in ("targets", "attackers", "assets"):
        sec = incident.get(section)
        if isinstance(sec, dict):
            for g in sec.get("groups") or []:
                if isinstance(g, dict) and isinstance(g.get("name"), str):
                    add_unique(groups, g["name"])
            for asset in sec.get("assets") or []:
                if isinstance(asset, dict):
                    if isinstance(asset.get("name"), str):
                        parse_asset_name(asset["name"])
                    for k in ("host", "hostname", "fqdn"):
                        add_unique(hosts, asset.get(k))
                    for k in ("ip", "ipAddress", "address"):
                        add_unique(ips, asset.get(k), IGNORED_IPS)
            for addr in sec.get("addresses") or []:
                if isinstance(addr, str):
                    for ip in IPV4_RE.findall(addr):
                        add_unique(ips, ip, IGNORED_IPS)
                elif isinstance(addr, dict):
                    for k in ("ip", "address", "name"):
                        if isinstance(addr.get(k), str):
                            for ip in IPV4_RE.findall(addr[k]):
                                add_unique(ips, ip, IGNORED_IPS)
        elif isinstance(sec, list):
            for item in sec:
                if isinstance(item, dict):
                    if isinstance(item.get("name"), str):
                        parse_asset_name(item["name"])
                    for k in ("host", "hostname", "fqdn"):
                        add_unique(hosts, item.get(k))
                    for k in ("ip", "ipAddress", "address"):
                        add_unique(ips, item.get(k), IGNORED_IPS)

    for ev in _extract_events_list(events_raw):
        for k in ("event_src.host", "event_src.fqdn", "dst.host", "src.host"):
            add_unique(hosts, _get_nested(ev, k))
        for k in ("src.ip", "dst.ip", "event_src.ip"):
            add_unique(ips, _get_nested(ev, k), IGNORED_IPS)
        for k in ("subject.account.name", "subject.name", "object.account.name"):
            add_unique(users, _get_nested(ev, k), IGNORED_USERS)

        desc = ev.get("description") or ev.get("text")
        if isinstance(desc, str):
            for u in DESC_USER_RE.findall(desc):
                add_unique(users, u, IGNORED_USERS)
            for h in DESC_HOST_RE.findall(desc):
                add_unique(hosts, h)
            # Không lấy IP sau "from <ip>" làm IP của máy chủ đích (tránh nhầm Src IP thành Target IP)
            src_mentioned = set(FROM_IP_RE.findall(desc))
            for ip in IPV4_RE.findall(desc):
                if ip not in src_mentioned:
                    add_unique(ips, ip, IGNORED_IPS)

    event_ts = (
        _parse_iso_ts(incident.get("detected"))
        or _parse_iso_ts(incident.get("created"))
        or next((_parse_iso_ts(e.get("date") or e.get("time")) for e in _extract_events_list(events_raw) if _parse_iso_ts(e.get("date") or e.get("time"))), None)
        or int(time.time())
    )

    return {
        "hosts": hosts,
        "ips": ips,
        "users": users,
        "groups": groups,
        "event_ts": event_ts,
    }


def resolve_incident_id(
    client: Any,
    identifier: str,
    lookback_hours: int,
    cached_incidents: list[dict[str, Any]] | None = None,
) -> tuple[str, dict[str, Any] | None]:
    if UUID_RE.match(identifier):
        return identifier, None

    target = identifier.strip().upper()
    if cached_incidents is not None:
        for inc in cached_incidents:
            if str(inc.get("key", "")).strip().upper() == target and inc.get("id"):
                return str(inc["id"]), inc

    # Tra trực tiếp bằng filter key = "INC-xxxx" (tìm được cả case cách đây 30 ngày dù có hàng nghìn incident!)
    if hasattr(client, "find_incident_by_key"):
        try:
            found = client.find_incident_by_key(target, hours=max(lookback_hours, 720))
            if found and found.get("id"):
                return str(found["id"]), found
        except Exception:
            pass

    incidents = cached_incidents if cached_incidents is not None else (client.list_incidents(hours=lookback_hours, limit=200) or [])
    for inc in incidents:
        if str(inc.get("key", "")).strip().upper() == target:
            inc_id = inc.get("id")
            if inc_id:
                return str(inc_id), inc
    raise LookupError(
        f"Không tìm thấy incident '{identifier}' trong {lookback_hours}h gần nhất. "
        f"Thử tăng --lookback-hours (VD: 168) hoặc truyền trực tiếp UUID."
    )


def build_trace_queries(ctx: dict[str, Any]) -> list[tuple[str, str]]:
    """Tạo danh sách câu PDQL truy vết sâu hành vi theo User + Host + IP (tương thích Windows & Linux)."""
    queries: list[tuple[str, str]] = []
    hosts = ctx.get("hosts", [])[:2]
    ips = ctx.get("ips", [])[:3]
    users = ctx.get("users", [])[:2]

    for user in users:
        u = _pdql_escape(user)
        user_filter = f'(subject.account.name = "{u}" or subject.name = "{u}")'
        if hosts:
            h = _pdql_escape(hosts[0])
            queries.append((
                f"user_logons[{user}@{hosts[0]}]",
                f'event_src.host = "{h}" and {user_filter} and (action = "login" or msgid in ["4624", "1149"])',
            ))
            queries.append((
                f"user_commands[{user}@{hosts[0]}]",
                f'event_src.host = "{h}" and {user_filter} and ((object = "process" and action = "start") or msgid in ["1", "4688", "4104"])',
            ))
            queries.append((
                f"user_priv_files[{user}@{hosts[0]}]",
                f'event_src.host = "{h}" and {user_filter} and action in ["elevate", "create", "modify", "remove"]',
            ))
        if user.lower() not in GENERIC_LOCAL_USERS:
            queries.append((
                f"user_lateral[{user}]",
                f'{user_filter} and (action = "login" or importance in ["high", "medium"])',
            ))

    if not users:
        for host in hosts:
            h = _pdql_escape(host)
            queries.append((
                f"host_logons[{host}]",
                f'event_src.host = "{h}" and (action = "login" or msgid in ["4624", "1149"])',
            ))
            queries.append((
                f"host_processes[{host}]",
                f'event_src.host = "{h}" and ((object = "process" and action = "start") or msgid in ["1", "4688", "4104"])',
            ))
            queries.append((
                f"host_network[{host}]",
                f'event_src.host = "{h}" and dst.ip != null and dst.ip not in ["127.0.0.1", "::1"]',
            ))

    for host in hosts:
        h = _pdql_escape(host)
        queries.append((
            f"host_high_alerts[{host}]",
            f'event_src.host = "{h}" and importance = "high"',
        ))

    if not hosts and not users:
        for ip in ips:
            v = _pdql_escape(ip)
            queries.append((f"activity_ip[{ip}]", f'src.ip = "{v}" or dst.ip = "{v}"'))

    return queries


TEXT_USER_RE = re.compile(r"\b(?:The\s+)?user\s+([A-Za-z0-9._\\$-]+)", re.IGNORECASE)
IGNORED_ACTOR_USERS = {
    "", "-", "system", "root", "local", "nt", "authority", "anonymous",
    "local service", "network service", "anonymous logon", "nt authority\\system",
    "dwm-1", "dwm-2", "dwm-3", "umfd-0", "umfd-1", "umfd-2", "umfd-3",
    "network", "sshd", "fwupd-refresh", "mssqlserver",
}


def _extract_actor_from_event(ev: dict[str, str]) -> str:
    for field in ("user",):
        u = (ev.get(field) or "").strip()
        if u and u.lower() not in IGNORED_USERS:
            return u
    txt = ev.get("text") or ""
    m = TEXT_USER_RE.search(txt)
    if m:
        u = m.group(1).strip().rstrip(".,;:")
        if u.lower() not in IGNORED_USERS:
            return u
    return ""


WIN_LOGON_TYPES: dict[str, str] = {
    "2": "Type 2 (Interactive)",
    "3": "Type 3 (Network)",
    "4": "Type 4 (Batch)",
    "5": "Type 5 (Service)",
    "7": "Type 7 (Unlock)",
    "8": "Type 8 (NetClear)",
    "9": "Type 9 (NewCreds)",
    "10": "Type 10 (RDP)",
    "11": "Type 11 (Cached)",
}


def _classify_login_method(ev: dict[str, str]) -> tuple[str, bool]:
    """Trả về (nhãn phương thức kèm Windows Logon Type nếu có, is_interactive)."""
    act = (ev.get("action") or "").lower()
    txt_l = (ev.get("text") or "").lower()
    lt = str(ev.get("logon_type") or "").strip()

    if "ssh" in txt_l:
        return "SSH", True
    if lt in WIN_LOGON_TYPES:
        label = WIN_LOGON_TYPES[lt]
        is_inter = lt in ("2", "7", "10", "11")
        return label, is_inter
    if lt:
        return f"Type {lt}", lt in ("2", "7", "10", "11")
    msgid = str(ev.get("msgid") or "").strip()
    if msgid in ("4768", "4769", "4771") or "kerberos" in txt_l:
        return f"Kerberos ({msgid or 'AD'})", False
    if msgid == "4776":
        return "NTLM (4776)", False
    if "1149" in txt_l or msgid == "1149" or "remoteinteractive" in txt_l or "rdp" in txt_l:
        return "Type 10 (RDP)", True
    if "unlock" in txt_l:
        return "Type 7 (Unlock)", True
    if act == "elevate" or "sudo" in txt_l or "as root" in txt_l:
        return "SUDO/ELEVATE", True
    if "interactive" in txt_l:
        return "Type 2 (Interactive)", True
    if act == "login":
        return "Network Logon", False
    return (act or "Activity"), False


def analyze_connected_users(
    all_events: list[dict[str, str]],
    primary_hosts: set[str],
    event_ts: int | None = None,
    target_users: set[str] | None = None,
) -> list[dict[str, Any]]:
    """Tổng hợp User kết nối gần nhất quanh thời điểm sự cố — hiển thị rõ Windows Logon Type, bỏ nhiễu user cũ."""
    actors: dict[tuple[str, str, str], dict[str, Any]] = {}
    known_roles = load_known_ip_roles()
    tgt_u_lower = {u.lower() for u in (target_users or set()) if u and u.lower() not in GENERIC_LOCAL_USERS}

    for ev in all_events:
        src = ev.get("source", "")
        act = (ev.get("action") or "").lower()
        txt = ev.get("text") or ""
        txt_l = txt.lower()
        is_conn = (
            src in ("host_remote_users", "host_sudo_su", "user_logons", "host_logons", "src_ip_users")
            or act in ("login", "elevate")
            or any(k in txt_l for k in ("logged in", "via ssh", "logon type", "sudo", "password of the user"))
        )
        if not is_conn:
            continue

        user = _extract_actor_from_event(ev)
        src_ip = (ev.get("src_ip") or "").strip()
        host = (ev.get("host") or "").strip()

        if not user and not src_ip:
            continue
        if user.endswith("$") and "ssh" not in txt_l and "rdp" not in txt_l and "interactive" not in txt_l:
            continue
        if user.lower() in IGNORED_ACTOR_USERS and not src_ip:
            continue
        if user.lower() in ("local", "nt", "authority", "anonymous"):
            continue

        method, is_inter = _classify_login_method(ev)

        is_tgt = (host in primary_hosts) if primary_hosts else True
        # Bỏ các sự kiện local (sudo/elevate) trên host KHÁC không phải máy đích
        if (not src_ip or src_ip == "local") and not is_tgt:
            continue
        # Lọc nhiễu Network Logon (Type 3 / SMB / HTTP) cũ quá 2 giờ hoặc ở ngoài máy đích
        if not is_inter and method != "SUDO/ELEVATE":
            if not is_tgt:
                continue
            if event_ts is not None and ev.get("time"):
                ev_ts = _parse_iso_ts(ev["time"].replace(" ", "T") + "Z")
                if ev_ts is not None and abs(event_ts - ev_ts) > 7200:
                    continue

        st_raw = (ev.get("status") or "").lower()
        st_tag = "failure" if st_raw in ("failure", "fail", "denied") else "success"
        key = ((user or "(chưa rõ)").lower(), src_ip or "local", method)
        role_tag = known_roles.get(src_ip, "")
        if key not in actors:
            actors[key] = {
                "user": user or "(chưa rõ)",
                "src_ip": src_ip or "local",
                "src_role": role_tag,
                "hosts": [host] if host else [],
                "host": host or "-",
                "method": method,
                "is_interactive": is_inter or method == "SUDO/ELEVATE",
                "status": st_tag,
                "fail_count": 1 if st_tag == "failure" else 0,
                "first_time": ev.get("time") or "",
                "last_time": ev.get("time") or "",
                "count": 1,
                "is_target_host": is_tgt,
            }
        else:
            rec = actors[key]
            rec["count"] += 1
            if st_tag == "failure":
                rec["fail_count"] += 1
                if rec["fail_count"] == rec["count"]:
                    rec["status"] = "failure"
            else:
                rec["status"] = "success"
            if host and host not in rec["hosts"]:
                rec["hosts"].append(host)
            if is_tgt:
                rec["is_target_host"] = True
                if host:
                    rec["host"] = host
            if ev.get("time") and ev["time"] > rec["last_time"]:
                rec["last_time"] = ev["time"]

    for rec in actors.values():
        hs = rec["hosts"]
        if len(hs) > 1:
            rec["host"] = f"{rec['host']} (+{len(hs) - 1} host khác)"
        ev_ts = _parse_iso_ts(rec["last_time"].replace(" ", "T") + "Z") if rec.get("last_time") else None
        rec["_delta"] = abs(event_ts - ev_ts) if (event_ts is not None and ev_ts is not None) else 999999

    all_recs = list(actors.values())
    # Nếu incident đã nêu đích danh user (VD dc-phuongbv) và có log của user đó -> chỉ giữ đúng user của sự cố để không loạn!
    if tgt_u_lower:
        matched_tgt = [r for r in all_recs if r["user"].lower() in tgt_u_lower]
        if matched_tgt:
            all_recs = matched_tgt

    # Sắp xếp ưu tiên sự kiện GẦN THỜI ĐIỂM SỰ CỐ NHẤT (delta nhỏ nhất), chỉ giữ tối đa 3 dòng gọn sạch
    all_recs.sort(key=lambda r: (0 if r["is_target_host"] else 1, r["_delta"], 0 if r.get("is_interactive") else 1, -r["count"]))
    recent = [r for r in all_recs if r["_delta"] <= 3600]
    chosen = recent[:3] if recent else all_recs[:2]
    for r in chosen:
        r.pop("_delta", None)
    return chosen


def run_auto_trace(
    client: Any,
    ctx: dict[str, Any],
    before_mins: int,
    after_mins: int,
    limit: int,
    incident: dict[str, Any] | None = None,
    raw_events: Any = None,
) -> dict[str, Any]:
    ts = int(ctx.get("event_ts") or time.time())
    t_from = ts - before_mins * 60
    t_to = ts + after_mins * 60

    results: dict[str, Any] = {}

    # Vòng 0 (Read-Only): Kéo CHÍNH XÁC sự kiện gốc của Incident bằng danh sách UUID từ /api/incidents/{id}/events
    raw_list = _extract_events_list(raw_events)
    raw_uuids = [str(e["id"]).strip() for e in raw_list if isinstance(e, dict) and e.get("id")][:20]
    raw_ts_list = [t for t in (_parse_iso_ts(e.get("date") or e.get("time")) for e in raw_list) if t is not None]
    u_from = (min(raw_ts_list) - 300) if raw_ts_list else (ts - 1800)
    u_to = (max(raw_ts_list) + 300) if raw_ts_list else (ts + 1800)

    if raw_uuids:
        ids_q = ", ".join(f'"{_pdql_escape(u)}"' for u in raw_uuids)
        pdql_uuid = f"uuid in [{ids_q}]"
        qname = "incident_correlation[by_uuid]"
        try:
            res = client.search_events_window(pdql_uuid, u_from, u_to, limit=30) if hasattr(client, "search_events_window") else client.search_events(pdql_uuid, hours=24, limit=30)
            events = _extract_events_list(res)
            results[qname] = {"pdql": pdql_uuid, "time_from": _iso(u_from), "time_to": _iso(u_to), "count": len(events), "events": events}
        except Exception as exc:
            results[qname] = {"pdql": pdql_uuid, "time_from": _iso(u_from), "time_to": _iso(u_to), "error": str(exc), "events": []}

    # Fallback theo correlation_name nếu tra UUID không có kết quả
    if not any(qn.startswith("incident_correlation[") and info.get("events") for qn, info in results.items()):
        corr_name = str((incident or {}).get("name") or "").strip()
        if corr_name:
            hosts = ctx.get("hosts") or []
            h_cond = f' and event_src.host = "{_pdql_escape(hosts[0])}"' if hosts else ""
            pdql_corr = f'correlation_name = "{_pdql_escape(corr_name)}"{h_cond}'
            qname = f"incident_correlation[{corr_name}]"
            try:
                res = client.search_events_window(pdql_corr, ts - 300, ts + 300, limit=20) if hasattr(client, "search_events_window") else client.search_events(pdql_corr, hours=1, limit=20)
                events = _extract_events_list(res)
                results[qname] = {"pdql": pdql_corr, "time_from": _iso(ts - 300), "time_to": _iso(ts + 300), "count": len(events), "events": events}
            except Exception as exc:
                results[qname] = {"pdql": pdql_corr, "time_from": _iso(ts - 300), "time_to": _iso(ts + 300), "error": str(exc), "events": []}

    # Vòng 1 (Web/IIS/WAF/Scan): Nhận diện sự cố tấn công Web/Scan để kéo tần suất request, HTTP response code & kiểm tra w3wp child process
    corr_events_v0: list[dict[str, Any]] = []
    for qn, info in results.items():
        if qn.startswith("incident_correlation["):
            corr_events_v0.extend(info.get("events") or [])
    is_web_inc = _is_web_attack_incident(incident, corr_events_v0)
    is_ioc_inc = (not is_web_inc) and _is_ioc_incident(incident)

    if is_ioc_inc:
        ioc_domains: list[str] = []
        ioc_pub_ips: list[str] = []
        for ev in corr_events_v0:
            if not isinstance(ev, dict):
                continue
            for df in ("object.query", "dst.fqdn", "dst.host"):
                dom = str(ev.get(df) or "").strip().lower()
                if dom and "." in dom and not IPV4_RE.fullmatch(dom) and dom not in ioc_domains:
                    ioc_domains.append(dom)
            for ipf in ("src.ip", "dst.ip"):
                ip = str(ev.get(ipf) or "").strip()
                if ip and _is_public_ipv4(ip) and ip not in ioc_pub_ips:
                    ioc_pub_ips.append(ip)
        t_ioc_from = ts - 1800
        t_ioc_to = ts + 600
        conds: list[str] = []
        if ioc_domains:
            dom_q = ", ".join(f'"{_pdql_escape(d)}"' for d in ioc_domains[:6])
            conds.append(f"object.query in [{dom_q}]")
            conds.append(f"dst.fqdn in [{dom_q}]")
        if ioc_pub_ips:
            pip_q = ", ".join(f'"{_pdql_escape(ip)}"' for ip in ioc_pub_ips[:6])
            conds.append(f"src.ip in [{pip_q}]")
            conds.append(f"dst.ip in [{pip_q}]")
        if conds:
            pdql_ioc = " or ".join(conds)
            qname = f"ioc_traffic_stats[{','.join((ioc_domains + ioc_pub_ips)[:2])}]"
            try:
                res_ioc = client.search_events_window(pdql_ioc, t_ioc_from, t_ioc_to, limit=200) if hasattr(client, "search_events_window") else client.search_events(pdql_ioc, hours=1, limit=200)
                ioc_evs = _extract_events_list(res_ioc)
                results[qname] = {"pdql": pdql_ioc, "time_from": _iso(t_ioc_from), "time_to": _iso(t_ioc_to), "count": len(ioc_evs), "events": ioc_evs}
            except Exception as exc:
                results[qname] = {"pdql": pdql_ioc, "time_from": _iso(t_ioc_from), "time_to": _iso(t_ioc_to), "error": str(exc), "events": []}
        return results

    if is_web_inc:
        target_ips_v0 = set(ctx.get("ips") or [])
        attacker_ips: list[str] = []
        for ev in corr_events_v0:
            sip = str(ev.get("src.ip") or "").strip()
            if sip and sip not in IGNORED_IPS and sip not in target_ips_v0 and sip not in attacker_ips:
                attacker_ips.append(sip)
        web_hosts = [h for h in (ctx.get("hosts") or [])[:2] if h]
        t_web_from = ts - 1800
        t_web_to = ts + 600
        if attacker_ips:
            ips_q = ", ".join(f'"{_pdql_escape(ip)}"' for ip in attacker_ips[:5])
            h_cond = f'event_src.host in [{", ".join(chr(34) + _pdql_escape(h) + chr(34) for h in web_hosts)}] and ' if web_hosts else ""
            pdql_web = f'{h_cond}src.ip in [{ips_q}] and (datafield17 != null or datafield15 != null or object.path != null or object.query != null)'
            qname = f"web_attack_stats[{','.join(attacker_ips[:2])}]"
        elif web_hosts:
            h_in = ", ".join(f'"{_pdql_escape(h)}"' for h in web_hosts)
            pdql_web = f'event_src.host in [{h_in}] and (datafield17 != null or datafield15 != null)'
            qname = f"web_attack_stats[{web_hosts[0]}]"
        else:
            pdql_web = ""
            qname = ""
        if pdql_web:
            try:
                res_w = client.search_events_window(pdql_web, t_web_from, t_web_to, limit=200) if hasattr(client, "search_events_window") else client.search_events(pdql_web, hours=1, limit=200)
                w_evs = _extract_events_list(res_w)
                results[qname] = {"pdql": pdql_web, "time_from": _iso(t_web_from), "time_to": _iso(t_web_to), "count": len(w_evs), "events": w_evs}
            except Exception as exc:
                results[qname] = {"pdql": pdql_web, "time_from": _iso(t_web_from), "time_to": _iso(t_web_to), "error": str(exc), "events": []}

        # Kiểm tra xem tiến trình Web (w3wp.exe / httpd / nginx / java / node) có sinh shell con sau thời điểm tấn công không (Post-Exploit RCE Check)
        if web_hosts:
            h_in = ", ".join(f'"{_pdql_escape(h)}"' for h in web_hosts)
            pdql_wpe = (
                f'event_src.host in [{h_in}] and action = "start" and '
                f'object.process.parent.name in ["w3wp.exe", "httpd", "nginx", "apache2", "tomcat", "java", "node", "php-fpm", "iisexpress.exe"]'
            )
            try:
                res_wpe = client.search_events_window(pdql_wpe, ts - 60, ts + 600, limit=30) if hasattr(client, "search_events_window") else client.search_events(pdql_wpe, hours=1, limit=30)
                wpe_evs = _extract_events_list(res_wpe)
                results["web_post_exploit[web_server]"] = {"pdql": pdql_wpe, "time_from": _iso(ts - 60), "time_to": _iso(ts + 600), "count": len(wpe_evs), "events": wpe_evs}
            except Exception as exc:
                results["web_post_exploit[web_server]"] = {"pdql": pdql_wpe, "time_from": _iso(ts - 60), "time_to": _iso(ts + 600), "error": str(exc), "events": []}

        # Bổ sung IP máy chủ từ recv_ipv4 / dst.ip của sự kiện gốc nếu targets.assets chưa có
        tgt_ip_from_corr = next(
            (str(e.get("dst.ip") or e.get("recv_ipv4") or "").strip() for e in corr_events_v0 if str(e.get("dst.ip") or e.get("recv_ipv4") or "").strip() not in IGNORED_IPS),
            "",
        )
        if not ctx.get("ips") and tgt_ip_from_corr:
            ctx.setdefault("ips", []).append(tgt_ip_from_corr)
        return results

    for name, pdql in build_trace_queries(ctx):
        try:
            if hasattr(client, "search_events_window"):
                res = client.search_events_window(pdql, t_from, t_to, limit=limit)
            else:
                hours = max(1, int((time.time() - t_from) / 3600) + 1)
                res = client.search_events(pdql, hours=hours, limit=limit)
            events = _extract_events_list(res)
            results[name] = {
                "pdql": pdql,
                "time_from": _iso(t_from),
                "time_to": _iso(t_to),
                "count": len(events),
                "events": events,
            }
        except Exception as exc:
            results[name] = {
                "pdql": pdql,
                "time_from": _iso(t_from),
                "time_to": _iso(t_to),
                "error": str(exc),
                "events": [],
            }

    # Vòng 2 (Read-Only): Truy vết ngược 2 cấp tiến trình cha (Parent -> Grandparent PID), ưu tiên tuyệt đối từ sự kiện gốc của Incident!
    seen_pids: set[str] = set()

    def _collect_ppids(ev_list: list[dict[str, Any]], require_rule: bool) -> dict[str, list[str]]:
        by_host: dict[str, list[str]] = {}
        for ev in ev_list:
            if not isinstance(ev, dict):
                continue
            host = str(ev.get("event_src.host") or (ctx.get("hosts") or [""])[0])
            ppid = str(ev.get("object.process.parent.id") or "").strip()
            cmdline = str(ev.get("object.process.cmdline") or ev.get("text") or "")
            if not host or not ppid or ppid in ("0", "1", "4") or ppid in seen_pids:
                continue
            if require_rule and not any(pat.search(cmdline) for _, _, _, _, _, pat in BEHAVIOR_RULES):
                continue
            seen_pids.add(ppid)
            by_host.setdefault(host, []).append(ppid)
        return by_host

    corr_events = []
    for qn, info in results.items():
        if qn.startswith("incident_correlation["):
            corr_events.extend(info.get("events") or [])
    other_events = []
    for qn, info in results.items():
        if not qn.startswith("incident_correlation["):
            other_events.extend(info.get("events") or [])

    # Hop 1: Parent của sự kiện gốc (ưu tiên) + sự kiện khớp BEHAVIOR_RULES
    hop1_map = _collect_ppids(corr_events, require_rule=False)
    for h, pids in _collect_ppids(other_events, require_rule=True).items():
        for p in pids:
            if len(hop1_map.get(h, [])) < 8:
                hop1_map.setdefault(h, []).append(p)

    hop1_events: list[dict[str, Any]] = []
    for h, pids in hop1_map.items():
        pids_quoted = ", ".join(f'"{_pdql_escape(p)}"' for p in pids[:10])
        pdql = f'event_src.host = "{_pdql_escape(h)}" and (object.process.id in [{pids_quoted}] or subject.process.id in [{pids_quoted}])'
        qname = f"parent_process_trace[{h}]"
        try:
            # Thử tìm trong 1 giờ trước; nếu thiếu PPID (daemon chạy nhiều ngày như k3s/containerd/sshd) tự mở rộng lên 7 ngày!
            res = client.search_events_window(pdql, t_from - 1800, t_to, limit=25) if hasattr(client, "search_events_window") else client.search_events(pdql, hours=2, limit=25)
            events = _extract_events_list(res)
            found_pids = {str(e.get("object.process.id") or "") for e in events} | {str(e.get("subject.process.id") or "") for e in events}
            missing_pids = [p for p in pids[:5] if p not in found_pids]
            if missing_pids and hasattr(client, "search_events_window"):
                m_q = ", ".join(f'"{_pdql_escape(p)}"' for p in missing_pids)
                pdql_7d = f'event_src.host = "{_pdql_escape(h)}" and (object.process.id in [{m_q}] or subject.process.id in [{m_q}])'
                res_7d = client.search_events_window(pdql_7d, ts - 7 * 86400, t_to, limit=20)
                events.extend(_extract_events_list(res_7d))
            hop1_events.extend(events)
            results[qname] = {"pdql": pdql, "time_from": _iso(t_from - 1800), "time_to": _iso(t_to), "count": len(events), "events": events}
        except Exception as exc:
            results[qname] = {"pdql": pdql, "time_from": _iso(t_from - 1800), "time_to": _iso(t_to), "error": str(exc), "events": []}

    # Hop 2: Grandparent của các tiến trình cha vừa tìm được (cũng tự mở rộng lên 7 ngày nếu là daemon chạy lâu)
    hop2_map = _collect_ppids(hop1_events, require_rule=False)
    for h, pids in hop2_map.items():
        pids_quoted = ", ".join(f'"{_pdql_escape(p)}"' for p in pids[:8])
        pdql = f'event_src.host = "{_pdql_escape(h)}" and (object.process.id in [{pids_quoted}] or subject.process.id in [{pids_quoted}])'
        qname = f"grandparent_process_trace[{h}]"
        try:
            res = client.search_events_window(pdql, t_from - 3600, t_to, limit=20) if hasattr(client, "search_events_window") else client.search_events(pdql, hours=2, limit=20)
            events = _extract_events_list(res)
            found_pids = {str(e.get("object.process.id") or "") for e in events} | {str(e.get("subject.process.id") or "") for e in events}
            missing_pids = [p for p in pids[:4] if p not in found_pids]
            if missing_pids and hasattr(client, "search_events_window"):
                m_q = ", ".join(f'"{_pdql_escape(p)}"' for p in missing_pids)
                pdql_7d = f'event_src.host = "{_pdql_escape(h)}" and (object.process.id in [{m_q}] or subject.process.id in [{m_q}])'
                res_7d = client.search_events_window(pdql_7d, ts - 7 * 86400, t_to, limit=15)
                events.extend(_extract_events_list(res_7d))
            results[qname] = {"pdql": pdql, "time_from": _iso(t_from - 3600), "time_to": _iso(t_to), "count": len(events), "events": events}
        except Exception as exc:
            results[qname] = {"pdql": pdql, "time_from": _iso(t_from - 3600), "time_to": _iso(t_to), "error": str(exc), "events": []}

    # Vòng 3 (Read-Only): Truy vết ngược 4 giờ để tìm CHÍNH XÁC User nào đã SSH/RDP/sudo vào máy chủ mục tiêu
    t_attr_from = ts - 4 * 3600
    for host in (ctx.get("hosts") or [])[:2]:
        h = _pdql_escape(host)
        attr_queries = [
            (
                f"host_remote_users[{host}]",
                f'event_src.host = "{h}" and (action = "login" or msgid in ["4624", "1149", "4648"]) '
                f'and src.ip != null and src.ip not in ["127.0.0.1", "::1"]',
            ),
            (
                f"host_sudo_su[{host}]",
                f'event_src.host = "{h}" and (action = "elevate" or object.process.name in ["sudo", "su"] or msgid = "4672")',
            ),
        ]
        for qname, pdql in attr_queries:
            try:
                if hasattr(client, "search_events_window"):
                    res = client.search_events_window(pdql, t_attr_from, t_to, limit=40)
                else:
                    res = client.search_events(pdql, hours=4, limit=40)
                events = _extract_events_list(res)
                results[qname] = {
                    "pdql": pdql,
                    "time_from": _iso(t_attr_from),
                    "time_to": _iso(t_to),
                    "count": len(events),
                    "events": events,
                }
            except Exception as exc:
                results[qname] = {"pdql": pdql, "time_from": _iso(t_attr_from), "time_to": _iso(t_to), "error": str(exc), "events": []}

    # Vòng 4 (Read-Only): Nếu tìm thấy IP nguồn kết nối (không thuộc whitelist), truy vết ngược xem user nào dùng IP đó
    discovered_src_ips: list[str] = []
    for qname, info in results.items():
        if qname.startswith(("host_remote_users", "user_logons", "host_logons")):
            for ev in info.get("events") or []:
                ip = str(ev.get("src.ip") or "").strip()
                if ip and ip not in IGNORED_IPS and ip not in discovered_src_ips:
                    discovered_src_ips.append(ip)
                if len(discovered_src_ips) >= 2:
                    break
    for ip in discovered_src_ips:
        pdql = f'src.ip = "{_pdql_escape(ip)}" and (action = "login" or msgid in ["4624", "1149"])'
        qname = f"src_ip_users[{ip}]"
        try:
            if hasattr(client, "search_events_window"):
                res = client.search_events_window(pdql, t_attr_from, t_to, limit=40)
            else:
                res = client.search_events(pdql, hours=4, limit=40)
            events = _extract_events_list(res)
            results[qname] = {"pdql": pdql, "time_from": _iso(t_attr_from), "time_to": _iso(t_to), "count": len(events), "events": events}
        except Exception as exc:
            results[qname] = {"pdql": pdql, "time_from": _iso(t_attr_from), "time_to": _iso(t_to), "error": str(exc), "events": []}

    # Vòng 5 (Read-Only): Truy vết ngược Jump Host ĐA CHẶNG bằng recv_ipv4 (BỎ QUA IP của chính máy đích để không tự lặp!)
    t_jump_from = ts - 8 * 3600
    target_ips_set = set(ctx.get("ips") or [])
    target_hosts_set = {h.lower() for h in (ctx.get("hosts") or [])}
    traced_jump_ips: set[str] = set(target_ips_set)

    def _query_jump_by_recv_ip(ip: str, hop_label: str) -> list[dict[str, Any]]:
        if not ip or ip in IGNORED_IPS or ip in traced_jump_ips:
            return []
        traced_jump_ips.add(ip)
        pdql = (
            f'recv_ipv4 = "{_pdql_escape(ip)}" and (action = "login" or msgid in ["4624", "1149"]) '
            f'and subject.account.name != "system" and src.ip != null and src.ip not in ["127.0.0.1", "::1"]'
        )
        try:
            res = client.search_events_window(pdql, t_jump_from, t_to, limit=30) if hasattr(client, "search_events_window") else client.search_events(pdql, hours=8, limit=30)
            events = _extract_events_list(res)
        except Exception as exc:
            results[f"jump_host_users[{ip}|{ip}|{hop_label}]"] = {"pdql": pdql, "time_from": _iso(t_jump_from), "time_to": _iso(t_to), "error": str(exc), "events": []}
            return []

        if events:
            jhost = str(events[0].get("event_src.host") or ip)
            if jhost.lower() in target_hosts_set:
                return []
            results[f"jump_host_users[{jhost}|{ip}|{hop_label}]"] = {
                "pdql": pdql, "time_from": _iso(t_jump_from), "time_to": _iso(t_to), "count": len(events), "events": events
            }
        return events

    hop2_candidates: list[str] = []
    for ip in discovered_src_ips[:2]:
        h1_events = _query_jump_by_recv_ip(ip, "hop1")
        for ev in h1_events:
            next_ip = str(ev.get("src.ip") or "").strip()
            if next_ip and next_ip not in IGNORED_IPS and next_ip not in traced_jump_ips and next_ip not in hop2_candidates:
                hop2_candidates.append(next_ip)
                if len(hop2_candidates) >= 2:
                    break

    # Chặng 2: nếu Hop 1 lại đến từ 1 Jump/Terminal Server khác (VD 10.0.10.23), truy vết tiếp!
    for ip2 in hop2_candidates:
        _query_jump_by_recv_ip(ip2, "hop2")

    # Bổ sung IP máy chủ từ recv_ipv4 của sự kiện trên đúng máy đích nếu targets.assets không có IP
    tgt_ip_from_corr = next(
        (str(e.get("recv_ipv4")).strip() for e in corr_events if e.get("recv_ipv4") and str(e.get("recv_ipv4")).strip() not in IGNORED_IPS),
        "",
    )
    if not ctx.get("ips") and tgt_ip_from_corr:
        ctx.setdefault("ips", []).append(tgt_ip_from_corr)

    # Vòng 6 (Read-Only): Fallback đọc raw syslog `body` theo recv_ipv4 cho máy Linux chưa chuẩn hóa (VD: Veeam RMAN trên DB)
    inc_name_l = str((incident or {}).get("name") or "").lower()
    has_proc_cmds = any(
        (ev.get("object.process.cmdline") or "").strip()
        for qn, info in results.items()
        if qn.startswith(("user_commands", "host_processes"))
        for ev in (info.get("events") or [])
    )
    if (not has_proc_cmds or "ssh" in inc_name_l or "uc394" in inc_name_l) and ctx.get("ips") and hasattr(client, "_request"):
        tgt_ip = ctx["ips"][0]
        if tgt_ip not in IGNORED_IPS:
            pdql_raw = f'recv_ipv4 = "{_pdql_escape(tgt_ip)}"'
            body_req = {
                "filter": {
                    "select": ["time", "recv_ipv4", "event_src.host", "body", "text"],
                    "where": pdql_raw,
                    "orderBy": [{"field": "time", "sortOrder": "ascending"}],
                    "groupBy": [], "aggregateBy": [], "distributeBy": [], "top": None,
                    "aliases": {"groupBy": {}, "select": {}},
                },
                "timeFrom": int(ts - 5),
                "timeTo": int(ts + 30),
            }
            try:
                res_raw = client._request("POST", "/api/events/v2/events", query={"limit": 40, "offset": 0}, body=body_req)
                raw_sys_evs = _extract_events_list(res_raw)
                # Chỉ giữ các dòng raw syslog có giá trị điều tra (veeam, sudo COMMAND, sshd Accepted, cron, error)
                useful_raw = [
                    e for e in raw_sys_evs
                    if any(k in str(e.get("body") or "").lower() for k in ("veeam", "rmanplugin", "command=", "accepted ", "su[", "sudo[", "curl ", "wget ", "bash ", "python"))
                ]
                if useful_raw:
                    results[f"raw_syslog_body[{tgt_ip}]"] = {
                        "pdql": pdql_raw,
                        "time_from": _iso(ts - 5),
                        "time_to": _iso(ts + 30),
                        "count": len(useful_raw),
                        "events": useful_raw[:15],
                    }
            except Exception:
                pass

    # Vòng 7 (Read-Only): BẮT BUỘC kiểm tra HÀNH VI SAU ĐĂNG NHẬP (+10 phút sau sự cố) trên các host mục tiêu
    post_hosts = [h for h in (ctx.get("hosts") or [])[:4] if h]
    post_users = [u for u in (ctx.get("users") or [])[:2] if u]
    if post_hosts:
        h_in = ", ".join(f'"{_pdql_escape(h)}"' for h in post_hosts)
        if post_users:
            u_in = ", ".join(f'"{_pdql_escape(u)}"' for u in post_users)
            pdql_post = f'event_src.host in [{h_in}] and subject.account.name in [{u_in}] and action != "login" and action != "logout"'
        else:
            pdql_post = f'event_src.host in [{h_in}] and action in ["start", "execute", "create", "modify", "remove", "elevate"]'
        qname = "post_login_actions[targets]"
        try:
            res_post = client.search_events_window(pdql_post, ts, ts + 600, limit=25) if hasattr(client, "search_events_window") else client.search_events(pdql_post, hours=1, limit=25)
            post_evs = _extract_events_list(res_post)
            results[qname] = {"pdql": pdql_post, "time_from": _iso(ts), "time_to": _iso(ts + 600), "count": len(post_evs), "events": post_evs}
        except Exception as exc:
            results[qname] = {"pdql": pdql_post, "time_from": _iso(ts), "time_to": _iso(ts + 600), "error": str(exc), "events": []}

    return results


def _event_summary(ev: dict[str, Any]) -> dict[str, str]:
    t = str(ev.get("time") or ev.get("date") or "")[:19].replace("T", " ")
    host = str(ev.get("src.host") or ev.get("event_src.host") or "") if "paloaltonetworks" in str(ev.get("event_src.host") or "").lower() else str(ev.get("event_src.host") or "")
    user = str(ev.get("subject.account.name") or ev.get("object.account.name") or ev.get("subject.name") or "")
    src_ip = str(ev.get("src.ip") or "")
    dst_ip = str(ev.get("dst.ip") or "")
    dst_fqdn = str(ev.get("object.query") or ev.get("dst.fqdn") or ev.get("dst.host") or "")
    logon_type = str(ev.get("logon_type") or "")
    action = str(ev.get("action") or "")
    status = str(ev.get("status") or "")
    importance = str(ev.get("importance") or "")
    pid = str(ev.get("object.process.id") or ev.get("subject.process.id") or "")
    ppid = str(ev.get("object.process.parent.id") or "")
    proc_name = str(ev.get("object.process.name") or ev.get("object.process.fullpath") or ev.get("subject.process.fullpath") or ev.get("object.name") or "")
    cmdline = str(ev.get("object.process.cmdline") or ev.get("object.process.fullpath") or ev.get("subject.process.fullpath") or ev.get("object.name") or "")
    parent = str(ev.get("object.process.parent.cmdline") or ev.get("object.process.parent.fullpath") or ev.get("object.process.parent.name") or ev.get("subject.process.fullpath") or "")
    sha256 = str(ev.get("object.process.hash.sha256") or "")
    md5 = str(ev.get("object.process.hash.md5") or "")
    text = str(ev.get("body") or ev.get("text") or ev.get("description") or "")
    if not src_ip and text:
        m = FROM_IP_RE.search(text)
        if m and m.group(1) not in IGNORED_IPS:
            src_ip = m.group(1)
    return {
        "time": t,
        "host": host,
        "recv_ipv4": str(ev.get("recv_ipv4") or ""),
        "subject_type": str(ev.get("subject") or ""),
        "session_id": str(ev.get("subject.account.session_id") or ""),
        "cwd": str(ev.get("object.process.cwd") or ""),
        "user": user,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "dst_fqdn": dst_fqdn,
        "action": action,
        "status": status,
        "logon_type": logon_type,
        "msgid": str(ev.get("msgid") or ""),
        "importance": importance,
        "pid": pid,
        "ppid": ppid,
        "proc_name": proc_name,
        "cmdline": cmdline,
        "parent": parent,
        "sha256": sha256,
        "md5": md5,
        "http_method": str(ev.get("datafield15") or ""),
        "http_status": str(ev.get("datafield17") or ""),
        "object_path": str(ev.get("object.path") or ""),
        "object_query": str(ev.get("object.query") or ""),
        "object_state": str(ev.get("object.state") or ""),
        "dst_port": str(ev.get("dst.port") or ""),
        "text": text,
    }


WEB_ATTACK_KEYWORDS = (
    "iis", "waf", "web", "sql", "xss", "rce", "fuzz", "scan",
    "http", "aspnet", "cve_", "injection", "lfi", "rfi",
    "traversal", "owasp", "nemesiis", "dirbust", "webshell",
)


def _is_web_attack_incident(incident: dict[str, Any] | None, corr_events: list[dict[str, Any]]) -> bool:
    """Nhận diện sự cố tấn công / dò quét Web (IIS / WAF / Nginx / Apache / CVE RCE)."""
    inc_blob = f"{(incident or {}).get('name', '')} {(incident or {}).get('description', '')}".lower()
    if any(k in inc_blob for k in WEB_ATTACK_KEYWORDS):
        # Loại trừ trường hợp chỉ là Sus_Webshell trên Linux/process không phải HTTP log nếu không có HTTP fields
        if "webshell" in inc_blob and not any(
            ev.get("datafield15") or ev.get("datafield17") or str(ev.get("object.path") or "").startswith("/")
            for ev in corr_events if isinstance(ev, dict)
        ):
            return False
        return True
    for ev in corr_events:
        if not isinstance(ev, dict):
            continue
        method = str(ev.get("datafield15") or "").upper()
        code = str(ev.get("datafield17") or "").strip()
        if method in ("GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH") or (code.isdigit() and len(code) == 3):
            return True
    return False


NEMESIIS_INDICATORS: list[tuple[str, re.Pattern[str]]] = [
    ("Multi-dot traversal (/.../)", re.compile(r"/\.{3,}/")),
    ("Cookieless session smuggling (/(X()/ /(S())", re.compile(r"/\([XS]\(", re.I)),
    ("Unicode delimiter (%E2%80%9C/9D/A8/8B | U+2028/2029/200B)", re.compile(r"(?:%e2%80%(?:8b|9c|9d|a8|a9)|[\u200b\u201c\u201d\u2028\u2029])", re.I)),
    ("Framework / Dynamic compile target (WinSxS / #if)", re.compile(r"(?:winsxs|\b#if\b|temporary asp\.net files)", re.I)),
]
NEMESIIS_EXPLICIT_RE = re.compile(r"(nemesiis|cve[-_ ]?2026[-_ ]?142748)", re.I)


def _detect_nemesiis_indicators(raw_text: str) -> list[str]:
    """Trả về danh sách dấu hiệu NemesIIS (CVE-2026-142748) khớp trong URL/event thô."""
    if not raw_text:
        return []
    hits = [label for label, pat in NEMESIIS_INDICATORS if pat.search(raw_text)]
    if NEMESIIS_EXPLICIT_RE.search(raw_text):
        hits.append("Định danh trực tiếp NemesIIS / CVE-2026-142748")
    return hits


def analyze_web_attack(
    all_events: list[dict[str, str]],
    incident: dict[str, Any],
    ctx: dict[str, Any],
) -> dict[str, Any] | None:
    """Phân tích chuyên sâu sự cố Web Attack / Scan: tần suất, phân bố HTTP Response Code, thành công/thất bại & check w3wp child."""
    web_evs: list[dict[str, str]] = []
    seen_web: set[str] = set()
    post_exploit_procs: list[dict[str, str]] = []
    seen_pe: set[str] = set()
    target_ips = set(ctx.get("ips") or [])

    for ev in all_events:
        src = ev.get("source", "")
        if src == "web_post_exploit":
            cmd = (ev.get("cmdline") or ev.get("proc_name") or ev.get("text") or "").strip()
            if cmd:
                sig = f"{ev.get('time')}|{ev.get('parent')}|{cmd[:100]}"
                if sig not in seen_pe:
                    seen_pe.add(sig)
                    post_exploit_procs.append({
                        "time": _fmt_short_vn_time(ev.get("time")) if ev.get("time") else "-",
                        "host": ev.get("host") or "-",
                        "user": ev.get("user") or "-",
                        "parent": ev.get("parent") or "-",
                        "cmd": cmd[:180],
                    })
            continue

        if src not in ("web_attack_stats", "incident_correlation"):
            continue
        method = (ev.get("http_method") or "").strip().upper()
        code = (ev.get("http_status") or "").strip()
        path = (ev.get("object_path") or "").strip()
        query = (ev.get("object_query") or "").strip()
        if not (method or code or path.startswith("/")):
            continue
        sig = f"{ev.get('time')}|{ev.get('src_ip')}|{method}|{code}|{path[:100]}|{query[:80]}"
        if sig in seen_web:
            continue
        seen_web.add(sig)
        web_evs.append(ev)

    if not web_evs:
        return None

    attacker_counts: dict[str, int] = {}
    status_counts: dict[str, int] = {}
    method_counts: dict[str, int] = {}
    ts_list: list[int] = []
    sample_reqs: list[dict[str, str]] = []
    seen_sample_urls: set[str] = set()
    nemesiis_req_count = 0
    nemesiis_indicators_found: list[str] = []

    inc_meta_blob = f"{(incident or {}).get('name', '')} {(incident or {}).get('description', '')}"
    for ind in _detect_nemesiis_indicators(inc_meta_blob):
        if ind not in nemesiis_indicators_found:
            nemesiis_indicators_found.append(ind)

    for ev in web_evs:
        sip = (ev.get("src_ip") or "").strip()
        if sip and sip not in IGNORED_IPS and sip not in target_ips:
            attacker_counts[sip] = attacker_counts.get(sip, 0) + 1
        code = (ev.get("http_status") or "").strip() or (ev.get("object_state") or "").strip() or (ev.get("status") or "unknown").strip()
        status_counts[code] = status_counts.get(code, 0) + 1
        m = (ev.get("http_method") or "").strip().upper()
        if m:
            method_counts[m] = method_counts.get(m, 0) + 1
        t_raw = ev.get("time") or ""
        t_sec = _parse_iso_ts(t_raw.replace(" ", "T") + "Z") if t_raw else None
        if t_sec is not None:
            ts_list.append(t_sec)

        path = (ev.get("object_path") or "").strip()
        query = (ev.get("object_query") or "").strip()
        url_full = f"{path}?{query}" if (path and query) else (path or query or ev.get("text") or "")

        # Kiểm tra dấu hiệu NemesIIS TRƯỚC khi xóa ký tự Unicode \u2028/\u2029
        ev_nem_hits = _detect_nemesiis_indicators(f"{url_full} {ev.get('text') or ''}")
        is_nem_req = len(ev_nem_hits) >= 2 or any("Định danh trực tiếp" in h for h in ev_nem_hits)
        if is_nem_req:
            nemesiis_req_count += 1
            for ind in ev_nem_hits:
                if ind not in nemesiis_indicators_found:
                    nemesiis_indicators_found.append(ind)

        # Làm sạch ký tự xuống dòng Unicode (\u2028) & ký tự lỗi hiển thị để hiển thị đẹp trên PowerShell
        url_clean = re.sub(r"[\r\n\u2028\u2029\ufffd]+", " ", url_full).strip()
        url_clean = re.sub(r"\s{2,}", " ", url_clean)
        url_key = f"{m}|{code}|{url_clean[:100]}"
        if url_clean and url_key not in seen_sample_urls:
            seen_sample_urls.add(url_key)
            sample_reqs.append({
                "time_vn": _fmt_short_vn_time(t_raw) if t_raw else "-",
                "src_ip": sip or "-",
                "method": m or "HTTP",
                "code": code,
                "url": url_clean[:220],
            })

    total = len(web_evs)
    success_2xx = sum(cnt for c, cnt in status_counts.items() if c.isdigit() and 200 <= int(c) < 300)
    redirect_3xx = sum(cnt for c, cnt in status_counts.items() if c.isdigit() and 300 <= int(c) < 400)
    blocked_4xx = sum(cnt for c, cnt in status_counts.items() if c.isdigit() and 400 <= int(c) < 500)
    error_5xx = sum(cnt for c, cnt in status_counts.items() if c.isdigit() and 500 <= int(c) < 600)

    if ts_list:
        t_min, t_max = min(ts_list), max(ts_list)
        span_sec = max(0, t_max - t_min)
        first_vn = _fmt_short_vn_time(_iso(t_min))
        last_vn = _fmt_short_vn_time(_iso(t_max))
        if span_sec >= 60:
            mins = span_sec / 60.0
            rate = total / mins
            freq_str = f"{total} request trong {mins:.1f} phút (~{rate:.1f} req/phút) [{first_vn} ➔ {last_vn}]"
        elif span_sec > 0:
            freq_str = f"{total} request trong {span_sec} giây [{first_vn} ➔ {last_vn}]"
        else:
            freq_str = f"{total} request (lúc {first_vn})"
    else:
        first_vn = last_vn = "-"
        freq_str = f"{total} request (trong khung trace -30p/+10p)"

    sorted_attackers = sorted(attacker_counts.items(), key=lambda x: -x[1])
    sorted_codes = sorted(status_counts.items(), key=lambda x: (-x[1], x[0]))
    codes_summary = ", ".join(f"{c}: {n}" for c, n in sorted_codes)

    # Ưu tiên mẫu request trả về 2xx và các request chứa payload khai thác lên đầu
    payload_kw = ("..", "nemesiis", "default.aspx", "#if", "select ", "union ", "script", "eval(", "exec", "cmd=", "passwd", "wp-admin", ".env", "jndi:")
    sample_reqs.sort(
        key=lambda r: (
            0 if (r["code"].isdigit() and 200 <= int(r["code"]) < 300) else 1,
            0 if any(k in r["url"].lower() for k in payload_kw) else 1,
            r["time_vn"],
        )
    )

    shell_kw = (
        "cmd.exe", "powershell", "pwsh", "whoami", "ipconfig", "net.exe", "net1.exe",
        "nltest", "systeminfo", "certutil", "bitsadmin", "curl", "wget",
        "/bin/sh", "/bin/bash", "mshta", "rundll32",
    )
    compiler_kw = ("csc.exe", "vbc.exe")
    suspicious_pe = [p for p in post_exploit_procs if any(k in p["cmd"].lower() for k in shell_kw)]
    compiler_pe = [p for p in post_exploit_procs if any(k in p["cmd"].lower() for k in compiler_kw)]
    exploited = bool(suspicious_pe)
    has_200 = success_2xx > 0
    nemesiis_detected = nemesiis_req_count > 0 or len(nemesiis_indicators_found) >= 2 or any("Định danh trực tiếp" in h for h in nemesiis_indicators_found)

    if nemesiis_detected and exploited:
        outcome_status = "NEMESIIS_EXPLOITED"
        outcome_text = (
            f"KHẨN CẤP [CVE-2026-142748 / NemesIIS] — KHAI THÁC RCE THÀNH CÔNG "
            f"({suspicious_pe[0]['parent']} ➔ {suspicious_pe[0]['cmd'][:90]})"
        )
    elif exploited:
        outcome_status = "EXPLOITED"
        outcome_text = f"NGUY HIỂM — PHÁT HIỆN TIẾN TRÌNH CON TỪ WEB SERVER ({suspicious_pe[0]['parent']} ➔ {suspicious_pe[0]['cmd'][:90]})"
    elif nemesiis_detected and (has_200 or error_5xx > 0 or compiler_pe):
        outcome_status = "NEMESIIS_SUSPECTED_RCE"
        comp_note = f"; ghi nhận {len(compiler_pe)} tiến trình biên dịch động csc/vbc từ w3wp" if compiler_pe else ""
        outcome_text = (
            f"CẢNH BÁO KHẨN [CVE-2026-142748 / NemesIIS] — Phát hiện {nemesiis_req_count or total} request mang payload NemesIIS "
            f"với phản hồi {codes_summary}{comp_note}. LƯU Ý: NemesIIS có thể thực thi mã NGAY CẢ KHI IIS TRẢ HTTP 500!"
        )
    elif nemesiis_detected:
        outcome_status = "NEMESIIS_ATTEMPT"
        ip_rec = ", ".join(ip for ip, _ in sorted_attackers[:3]) or "IP nguồn"
        outcome_text = (
            f"PHÁT HIỆN DÒ QUÉT / KHAI THÁC [CVE-2026-142748 / NemesIIS] — Toàn bộ trả về {codes_summary}, "
            f"chưa thấy tiến trình con từ w3wp. Cần kiểm tra bản vá .NET 12/2026 & Block IP {ip_rec}."
        )
    elif has_200:
        outcome_status = "HAS_200"
        outcome_text = f"CẦN KIỂM TRA KHẨN — Ghi nhận {success_2xx}/{total} request trả về HTTP 2xx (200); chưa thấy tiến trình con từ w3wp/web"
    else:
        outcome_status = "FAILED"
        ip_rec = ", ".join(ip for ip, _ in sorted_attackers[:3]) or "IP nguồn"
        outcome_text = f"KHÔNG THÀNH CÔNG / BỊ CHẶN — Toàn bộ {total} request trả về mã lỗi ({codes_summary}), 0 request HTTP 200, không sinh tiến trình con từ w3wp/web. Khuyến nghị Block IP {ip_rec}."

    return {
        "total_requests": total,
        "attacker_ips": sorted_attackers[:6],
        "status_counts": sorted_codes,
        "codes_summary": codes_summary,
        "methods": sorted(method_counts.items(), key=lambda x: -x[1]),
        "success_2xx": success_2xx,
        "redirect_3xx": redirect_3xx,
        "blocked_4xx": blocked_4xx,
        "error_5xx": error_5xx,
        "freq_str": freq_str,
        "first_vn": first_vn,
        "last_vn": last_vn,
        "sample_requests": sample_reqs[:5],
        "post_exploit_procs": post_exploit_procs[:5],
        "exploited": exploited,
        "has_200": has_200,
        "nemesiis_detected": nemesiis_detected,
        "nemesiis_req_count": nemesiis_req_count,
        "nemesiis_indicators": nemesiis_indicators_found,
        "compiler_procs": compiler_pe[:3],
        "outcome_status": outcome_status,
        "outcome_text": outcome_text,
    }


IOC_ALERT_KEYWORDS = ("ioc", "blacklist", "threat intel", "from_ti", "ti_knowledge", "malicious_ip", "malicious_domain")


def _is_ioc_incident(incident: dict[str, Any] | None) -> bool:
    """Nhận diện sự cố IOC / Blacklist / Threat Intel (DNS / Firewall Inbound-Outbound)."""
    inc_blob = f"{(incident or {}).get('name', '')} {(incident or {}).get('description', '')}".lower()
    return any(k in inc_blob for k in IOC_ALERT_KEYWORDS)


def analyze_ioc_traffic(
    all_events: list[dict[str, str]],
    incident: dict[str, Any],
    ctx: dict[str, Any],
    whitelisted_ips: set[str],
) -> dict[str, Any] | None:
    """Phân tích chuyên sâu sự cố IOC / Blacklist: phân loại rõ INBOUND vs OUTBOUND, tần suất, hành động FW/DNS & máy nội bộ liên quan."""
    if not _is_ioc_incident(incident):
        return None

    ioc_evs: list[dict[str, str]] = []
    seen_sig: set[str] = set()
    for ev in all_events:
        if ev.get("source") not in ("ioc_traffic_stats", "incident_correlation"):
            continue
        dom = (ev.get("object_query") or ev.get("dst_fqdn") or "").strip().lower()
        sip = (ev.get("src_ip") or "").strip()
        dip = (ev.get("dst_ip") or "").strip()
        if not (dom or sip or dip):
            continue
        sig = f"{ev.get('time')}|{sip}|{dip}|{dom}|{ev.get('msgid')}|{ev.get('action')}|{ev.get('status')}"
        if sig in seen_sig:
            continue
        seen_sig.add(sig)
        ioc_evs.append(ev)

    if not ioc_evs:
        return None

    flows: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    dir_counts: dict[str, int] = {"OUTBOUND": 0, "INBOUND": 0, "INTERNAL": 0}
    ts_list: list[int] = []
    ioc_values: set[str] = set()
    non_wl_internal: set[str] = set()
    wl_internal: set[str] = set()
    has_allowed_outbound = False
    has_allowed_inbound = False
    all_blocked = True

    for ev in ioc_evs:
        sip = (ev.get("src_ip") or "").strip()
        dip = (ev.get("dst_ip") or "").strip()
        dport = (ev.get("dst_port") or "").strip()
        dom = (ev.get("object_query") or ev.get("dst_fqdn") or "").strip().lower()
        if dom and IPV4_RE.fullmatch(dom):
            dom = ""
        msgid = (ev.get("msgid") or "").lower()
        act = (ev.get("action") or "").lower()
        st = (ev.get("status") or "").lower()
        host = (ev.get("host") or "").strip()

        is_dns = bool(dom) or "dns" in msgid
        sip_pub = bool(sip) and _is_public_ipv4(sip)
        dip_pub = bool(dip) and _is_public_ipv4(dip)

        if sip_pub and not dip_pub:
            direction = "INBOUND"
            proto = "Network"
            ioc_val = sip
            internal_ip = dip or host or "-"
        elif (not sip_pub and sip) and (dip_pub or dom):
            direction = "OUTBOUND"
            proto = "DNS" if is_dns else "Network"
            ioc_val = dom or (f"{dip}:{dport}" if dport else dip)
            internal_ip = sip
        elif dom:
            direction = "OUTBOUND"
            proto = "DNS"
            ioc_val = dom
            internal_ip = sip or host or "-"
        else:
            direction = "INTERNAL"
            proto = "Network"
            ioc_val = dip or sip or "-"
            internal_ip = sip or host or "-"

        if ioc_val and ioc_val != "-":
            ioc_values.add(ioc_val)
        if internal_ip and IPV4_RE.fullmatch(internal_ip) and not _is_public_ipv4(internal_ip):
            if internal_ip in whitelisted_ips:
                wl_internal.add(internal_ip)
            else:
                non_wl_internal.add(internal_ip)

        blocked = any(k in f"{act} {st}" for k in ("drop", "deny", "block", "reject", "failure", "refused", "nxdomain"))
        state_lbl = "BLOCK/DENY" if blocked else ("ALLOW/NOERROR" if is_dns else "ALLOW/SUCCESS")
        if not blocked:
            all_blocked = False
            if direction == "OUTBOUND":
                has_allowed_outbound = True
            elif direction == "INBOUND":
                has_allowed_inbound = True

        dir_counts[direction] = dir_counts.get(direction, 0) + 1
        t_raw = ev.get("time") or ""
        t_sec = _parse_iso_ts(t_raw.replace(" ", "T") + "Z") if t_raw else None
        if t_sec is not None:
            ts_list.append(t_sec)

        fkey = (direction, proto, internal_ip, ioc_val)
        if fkey not in flows:
            flows[fkey] = {
                "direction": direction,
                "proto": proto,
                "internal_ip": internal_ip,
                "is_wl": internal_ip in whitelisted_ips,
                "ioc": ioc_val,
                "state": state_lbl,
                "host": host or "-",
                "count": 1,
                "last_vn": _fmt_short_vn_time(t_raw) if t_raw else "-",
            }
        else:
            flows[fkey]["count"] += 1
            if not blocked:
                flows[fkey]["state"] = state_lbl

    total = len(ioc_evs)
    if ts_list:
        t_min, t_max = min(ts_list), max(ts_list)
        span = max(0, t_max - t_min)
        first_vn, last_vn = _fmt_short_vn_time(_iso(t_min)), _fmt_short_vn_time(_iso(t_max))
        if span >= 60:
            freq_str = f"{total} sự kiện trong {span / 60.0:.1f} phút (~{total / (span / 60.0):.1f}/phút) [{first_vn} ➔ {last_vn}]"
        elif span > 0:
            freq_str = f"{total} sự kiện trong {span} giây [{first_vn} ➔ {last_vn}]"
        else:
            freq_str = f"{total} sự kiện (lúc {first_vn})"
    else:
        freq_str = f"{total} sự kiện"

    flow_list = sorted(flows.values(), key=lambda x: (0 if x["direction"] == "OUTBOUND" else 1, 0 if not x["is_wl"] else 1, -x["count"]))
    dom_str = ", ".join(sorted(ioc_values)[:4])

    if dir_counts["OUTBOUND"] > 0 and dir_counts["INBOUND"] == 0:
        primary_dir = "OUTBOUND (Nội bộ ➔ Ngoài)"
    elif dir_counts["INBOUND"] > 0 and dir_counts["OUTBOUND"] == 0:
        primary_dir = "INBOUND (Ngoài ➔ Nội bộ)"
    elif dir_counts["OUTBOUND"] > 0 and dir_counts["INBOUND"] > 0:
        primary_dir = f"HỖN HỢP (OUTBOUND: {dir_counts['OUTBOUND']} | INBOUND: {dir_counts['INBOUND']})"
    else:
        primary_dir = "INTERNAL / CHƯA RÕ HƯỚNG"

    if dir_counts["OUTBOUND"] > 0 and has_allowed_outbound:
        if non_wl_internal:
            sev_lvl = "HIGH"
            score = 70
            verdict = f"CẢNH BÁO OUTBOUND IOC ({dom_str}) — Máy nội bộ {', '.join(sorted(non_wl_internal)[:3])} kết nối/truy vấn ra ngoài thành công!"
            advice = "Kiểm tra ngay máy nội bộ nguồn (truy ngược client nếu qua DNS/Proxy) và Block IOC trên Firewall/DNS."
        else:
            sev_lvl = "MEDIUM"
            score = 45
            verdict = f"OUTBOUND IOC ({dom_str}) qua máy chủ/DNS/Proxy đã whitelist ({', '.join(sorted(wl_internal)[:3])}) — Cần truy ngược client gốc & Block IOC"
            advice = "IP ghi nhận là DNS/Proxy trung gian trong whitelist KH — cần xem log DNS/Proxy để tìm máy trạm gốc và chặn domain/IP IOC."
    elif dir_counts["INBOUND"] > 0 and has_allowed_inbound:
        sev_lvl = "HIGH"
        score = 65
        verdict = f"CẢNH BÁO INBOUND IOC ({dom_str}) — Kết nối từ IP độc hại vào nội bộ ĐƯỢC CHO PHÉP!"
        advice = "Kiểm tra máy đích nội bộ có phản hồi/dấu hiệu xâm nhập không và Block ngay IP nguồn trên Firewall."
    elif dir_counts["INBOUND"] > 0 and all_blocked:
        sev_lvl = "LOW"
        score = 20
        verdict = f"INBOUND IOC ĐÃ BỊ CHẶN ({dom_str}) — Firewall/WAF đã Drop/Block toàn bộ kết nối từ ngoài vào"
        advice = "Kết nối Inbound đã bị chặn hoàn toàn; tiếp tục giám sát hoặc thêm IP vào danh sách chặn dài hạn."
    else:
        sev_lvl = "MEDIUM"
        score = 35
        verdict = f"IOC BLACKLIST ({primary_dir}: {dom_str}) — Cần kiểm tra trạng thái chặn trên Firewall/DNS"
        advice = "Đối chiếu lại kết nối trên Firewall/DNS và xác nhận đã chặn IOC."

    return {
        "primary_dir": primary_dir,
        "dir_counts": dir_counts,
        "total_events": total,
        "freq_str": freq_str,
        "ioc_values": sorted(ioc_values)[:8],
        "flows": flow_list[:8],
        "non_wl_internal": sorted(non_wl_internal),
        "wl_internal": sorted(wl_internal),
        "severity": sev_lvl,
        "score": score,
        "verdict": verdict,
        "advice": advice,
    }


def analyze_process_chains(all_events: list[dict[str, str]]) -> list[dict[str, str]]:
    """Phân tích chuỗi lệnh CMD & tiến trình cha (Parent -> Child) và đánh giá mức độ nguy hiểm thực sự."""
    by_pid: dict[str, dict[str, str]] = {}
    for ev in all_events:
        if ev.get("pid") and (ev.get("cmdline") or ev.get("proc_name")):
            # Ưu tiên giữ lệnh thực sự (tránh bị systemd-executor đè lên daemon thật như k3s)
            cur = by_pid.get(ev["pid"])
            if cur is None or "systemd-executor" in (cur.get("cmdline") or ""):
                by_pid[ev["pid"]] = ev

    chains: list[dict[str, str]] = []
    seen: set[str] = set()

    # Duyệt sự kiện gốc của Incident (incident_correlation) TRƯỚC để không bị log nền trùng lệnh nuốt mất is_trigger
    ordered_events = sorted(all_events, key=lambda e: (0 if e.get("source") == "incident_correlation" else 1, e.get("time", "")))

    for ev in ordered_events:
        cmd = (ev.get("cmdline") or "").strip()
        if not cmd and ev.get("source") == "incident":
            cmd = (ev.get("text") or "").strip()
        if not cmd:
            continue

        parent_str = (ev.get("parent") or "").strip()
        ppid = ev.get("ppid", "")
        grandparent = ""
        if ppid and ppid in by_pid:
            p_ev = by_pid[ppid]
            if not parent_str:
                parent_str = p_ev.get("cmdline") or p_ev.get("proc_name") or ""
            gppid = p_ev.get("ppid", "")
            if p_ev.get("parent"):
                grandparent = p_ev["parent"]
            elif gppid and gppid in by_pid:
                gp_ev = by_pid[gppid]
                grandparent = gp_ev.get("cmdline") or gp_ev.get("proc_name") or ""

        is_trigger = ev.get("source") == "incident_correlation"
        norm_cmd = " ".join(cmd.split())
        sig = f"{ev.get('host')}|{parent_str[:60]}|{norm_cmd[:110]}"
        if sig in seen:
            continue
        seen.add(sig)

        # Kiểm tra xem có phải tiến trình hợp lệ đã biết không (kiểm tra cả cmd, parent lẫn grandparent)
        benign_reason = ""
        for label, pat in BENIGN_CMD_PATTERNS:
            if (
                pat.search(cmd)
                or (parent_str and pat.search(parent_str))
                or (grandparent and pat.search(grandparent))
            ):
                benign_reason = label
                break

        matched_rules: list[tuple[str, str, str]] = []
        blob = f"{cmd} {parent_str} {ev.get('text', '')}"
        for title, mitre, sev, _, _, pat in BEHAVIOR_RULES:
            if pat.search(blob):
                matched_rules.append((title, mitre, sev))

        # Nếu là bản thân file hệ thống hợp lệ (VD bare lsass.exe/svchost.exe không kèm tool dump) hoặc parent là SharePoint/K8s/dpkg hợp lệ -> AN TOÀN
        is_exact_benign_sys = any(pat.search(cmd.strip()) for _, pat in BENIGN_CMD_PATTERNS)
        if is_exact_benign_sys or (benign_reason and not any(s in ("HIGH", "CRITICAL") for _, _, s in matched_rules)):
            danger = "AN TOÀN (Hợp lệ)"
            reason = f"Tiến trình quản trị/hệ thống hợp lệ: {benign_reason}"
        elif any(s == "CRITICAL" for _, _, s in matched_rules):
            danger = "NGUY HIỂM (CRITICAL)"
            reason = "; ".join(f"{t} ({m})" for t, m, _ in matched_rules)
        elif any(s == "HIGH" for _, _, s in matched_rules):
            danger = "NGUY HIỂM (HIGH)"
            reason = "; ".join(f"{t} ({m})" for t, m, _ in matched_rules)
        elif matched_rules:
            danger = "CẦN XEM XÉT (MEDIUM/LOW)"
            reason = "; ".join(f"{t} ({m})" for t, m, _ in matched_rules)
        elif is_trigger:
            danger = "LỆNH GỐC CẢNH BÁO"
            reason = "Lệnh trực tiếp kích hoạt Incident trên SIEM (chưa thấy dấu hiệu payload độc hại)."
        else:
            continue

        chain_display = ""
        if grandparent:
            chain_display += f"{grandparent[:90]} ➔ "
        chain_display += f"{parent_str[:110] or '(chưa ghi nhận parent)'}"

        chains.append({
            "time": ev.get("time", ""),
            "host": ev.get("host", ""),
            "user": ev.get("user", ""),
            "pid": ev.get("pid", ""),
            "ppid": ppid,
            "is_trigger": "1" if is_trigger else "0",
            "parent_chain": chain_display,
            "cmd": cmd[:260],
            "danger": danger,
            "reason": reason,
        })

    # Ưu tiên LỆNH GỐC CẢNH BÁO (correlation event) & NGUY HIỂM lên đầu bảng
    rank = {"NGUY HIỂM (CRITICAL)": 0, "NGUY HIỂM (HIGH)": 1, "LỆNH GỐC CẢNH BÁO": 2, "CẦN XEM XÉT (MEDIUM/LOW)": 3, "AN TOÀN (Hợp lệ)": 4}
    chains.sort(key=lambda x: (0 if x.get("is_trigger") == "1" else 1, rank.get(x["danger"], 9), x["time"]))
    return chains[:25]


def extract_external_iocs(
    incident: dict[str, Any],
    raw_events: Any,
    all_events: list[dict[str, str]],
    whitelisted_ips: set[str] | None = None,
) -> list[dict[str, str]]:
    """Trích xuất IP Public, Domain bên ngoài và File Hash (SHA256/MD5) cần kiểm tra VirusTotal."""
    wl = whitelisted_ips or set()
    iocs: list[dict[str, str]] = []
    seen: set[str] = set()

    def add_ioc(kind: str, val: str) -> None:
        v = val.strip().lower()
        if kind == "ip" and v in wl:
            return
        key = f"{kind}:{v}"
        if not v or key in seen:
            return
        seen.add(key)
        gui_map = {
            "ip": f"https://www.virustotal.com/gui/ip-address/{v}",
            "domain": f"https://www.virustotal.com/gui/domain/{v}",
            "hash": f"https://www.virustotal.com/gui/file/{v}",
        }
        iocs.append({"type": kind, "value": v, "vt_url": gui_map[kind], "vt_status": "Chưa tra API (bấm link để kiểm tra)"})

    blobs = [json.dumps(incident, ensure_ascii=False), json.dumps(raw_events, ensure_ascii=False)]
    for ev in all_events:
        if ev.get("sha256"):
            add_ioc("hash", ev["sha256"])
        if ev.get("md5"):
            add_ioc("hash", ev["md5"])
        if ev.get("src_ip") and _is_public_ipv4(ev["src_ip"]):
            add_ioc("ip", ev["src_ip"])
        if ev.get("dst_ip") and _is_public_ipv4(ev["dst_ip"]):
            add_ioc("ip", ev["dst_ip"])
        if ev.get("dst_fqdn"):
            d = ev["dst_fqdn"].lower()
            if d not in IGNORED_EXACT_DOMAINS and not d.endswith(IGNORED_DOMAINS_SUFFIX):
                add_ioc("domain", d)
        blobs.append(f"{ev.get('cmdline', '')} {ev.get('text', '')}")

    full_text = "\n".join(blobs)
    for ip in IPV4_RE.findall(full_text):
        if _is_public_ipv4(ip):
            add_ioc("ip", ip)
    for h in SHA256_RE.findall(full_text):
        # Tránh nhầm container ID trong /run/containerd/.../<64hex>
        if f"/{h}" not in full_text:
            add_ioc("hash", h)
    for d in DOMAIN_RE.findall(full_text):
        dl = d.lower()
        if dl not in IGNORED_EXACT_DOMAINS and not dl.endswith(IGNORED_DOMAINS_SUFFIX) and not any(k in dl for k in ("paloaltonetworks", "corp.local")):
            add_ioc("domain", dl)

    return iocs[:10]


def enrich_iocs_with_virustotal(iocs: list[dict[str, str]], enable_vt: bool) -> list[dict[str, str]]:
    """Tra cứu VirusTotal v3 (CHỈ ĐỌC) cho các IOC công khai khi có VT_API_KEY."""
    api_key = os.environ.get("VT_API_KEY", "").strip()
    if not iocs or not api_key:
        if iocs and enable_vt and not api_key:
            for item in iocs:
                item["vt_status"] = "Chưa cấu hình VT_API_KEY trong ai-soc/.env (bấm link để xem thủ công)"
        return iocs

    ep_map = {"ip": "ip_addresses", "domain": "domains", "hash": "files"}
    # Giới hạn tối đa 4 lượt gọi API thực/case để tránh vượt rate-limit bản miễn phí (4 req/phút), kèm cache 1h
    api_calls = 0
    now = time.time()
    for item in iocs:
        cache_key = f"{item['type']}:{item['value']}"
        cached = _VT_CACHE.get(cache_key)
        if cached and (now - cached[0]) < _VT_CACHE_TTL:
            item["vt_status"] = cached[1]
            if cached[2]:
                item["vt_malicious"] = cached[2]
            continue
        if api_calls >= 4:
            continue
        api_calls += 1
        url = f"https://www.virustotal.com/api/v3/{ep_map[item['type']]}/{urllib.parse.quote(item['value'])}"
        req = urllib.request.Request(url, method="GET", headers={"x-apikey": api_key, "Accept": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                body = json.loads(resp.read().decode("utf-8"))
            stats = body.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            mal = int(stats.get("malicious", 0))
            susp = int(stats.get("suspicious", 0))
            total = sum(int(v) for v in stats.values()) if isinstance(stats, dict) else 0
            verdict = "ĐỘC HẠI" if mal > 0 else ("NGHI NGỜ" if susp > 0 else "SẠCH")
            status_str = f"{verdict} ({mal} malicious / {susp} suspicious / {total} engines)"
            item["vt_status"] = status_str
            item["vt_malicious"] = str(mal)
            _VT_CACHE[cache_key] = (now, status_str, str(mal))
        except urllib.error.HTTPError as exc:
            status_str = "Không có trên VT (404)" if exc.code == 404 else f"Lỗi VT HTTP {exc.code}"
            item["vt_status"] = status_str
            if exc.code == 404:
                _VT_CACHE[cache_key] = (now, status_str, "0")
        except Exception as exc:
            item["vt_status"] = f"Lỗi kết nối VT: {exc}"
    return iocs


def analyze_jump_attribution(trace_data: dict[str, Any], ctx: dict[str, Any]) -> list[dict[str, str]]:
    """Tổng hợp chuỗi định danh thực sự qua Jump/Terminal Server (Origin IP -> User thật -> Jump Host -> Shared Account -> Target)."""
    attributions: list[dict[str, str]] = []
    seen: set[str] = set()
    target_hosts = ", ".join(ctx.get("hosts", [])[:2]) or "target"
    shared_users = ", ".join(ctx.get("users", [])[:2]) or "service/shared account"

    for qname, info in trace_data.items():
        if not qname.startswith("jump_host_users["):
            continue
        inner = qname[len("jump_host_users["):-1]
        parts = inner.split("|")
        jhost = parts[0] if len(parts) >= 1 else inner
        jip = parts[1] if len(parts) >= 2 else ""
        hop_tag = parts[2] if len(parts) >= 3 else "hop1"
        for ev in info.get("events") or []:
            if not isinstance(ev, dict):
                continue
            s = _event_summary(ev)
            user = _extract_actor_from_event(s)
            origin_ip = s.get("src_ip", "")
            if not user or user.endswith("$") or user.lower() in IGNORED_ACTOR_USERS:
                continue
            txt_l = (s.get("text") or "").lower()
            lt = str(s.get("logon_type") or "").strip()
            if lt == "10" or "remoteinteractive" in txt_l:
                ltype = "RDP (Type 10)"
            elif lt == "7" or "unlock" in txt_l:
                ltype = "Unlock (Type 7)"
            elif lt == "2":
                ltype = "Interactive (Type 2)"
            elif "ssh" in txt_l:
                ltype = "SSH"
            else:
                # Chỉ giữ phiên tương tác thật (RDP Type 10 / Unlock Type 7 / Interactive Type 2 / SSH) trên Jump Host
                continue
            sig = f"{user.lower()}|{origin_ip}|{jhost}"
            if sig in seen:
                continue
            seen.add(sig)
            step_str = (
                f"{origin_ip or '?'} ➔ ({ltype}: {user}) {jhost} ({jip}) ➔ ({shared_users}) {target_hosts}"
                if hop_tag == "hop1"
                else f"{origin_ip or '?'} ➔ ({ltype}: {user}) {jhost} ({jip}) ➔ Jump tiếp theo"
            )
            attributions.append({
                "real_user": user,
                "origin_ip": origin_ip or "chưa rõ",
                "jump_host": jhost,
                "jump_ip": jip,
                "hop": hop_tag,
                "logon_type": ltype,
                "time_vn": _fmt_short_vn_time(ev.get("time")),
                "chain": step_str,
            })
    # Ưu tiên hop2 (nguồn gốc đầu tiên) và RDP / Unlock / SSH lên trước
    attributions.sort(key=lambda x: (0 if x.get("hop") == "hop2" else 1, 0 if x["logon_type"] in ("RDP", "Unlock", "SSH") else 1, x["time_vn"]))
    return attributions[:8]


def evaluate_incident(
    inc_key: str,
    incident: dict[str, Any],
    raw_events: Any,
    ctx: dict[str, Any],
    trace_data: dict[str, Any],
    enable_vt: bool = False,
) -> dict[str, Any]:
    """Bộ phân tích hành vi, chuỗi tiến trình Parent->Child, IOC VirusTotal & kiểm tra 5 điều kiện đóng case SOC."""
    all_events: list[dict[str, str]] = []
    seen_sigs: set[str] = set()

    for ev in _extract_events_list(raw_events):
        s = _event_summary(ev)
        sig = f"{s['time']}|{s['text']}|{s['cmdline']}"
        if sig not in seen_sigs:
            seen_sigs.add(sig)
            s["source"] = "incident"
            all_events.append(s)

    for qname, info in trace_data.items():
        for ev in info.get("events") or []:
            if not isinstance(ev, dict):
                continue
            s = _event_summary(ev)
            sig = f"{s['time']}|{s['host']}|{s['user']}|{s['cmdline']}|{s['text']}"
            if sig not in seen_sigs:
                seen_sigs.add(sig)
                s["source"] = qname.split("[")[0]
                all_events.append(s)

    all_events.sort(key=lambda x: x["time"])

    login_src_ips: list[str] = []
    other_hosts: list[str] = []
    commands_run: list[str] = []
    parent_procs: list[str] = []
    high_alert_count = 0
    has_cron_or_systemd = False
    failed_only_incident = True
    primary_hosts = set(ctx.get("hosts", []))
    primary_hosts_l = {h.lower() for h in primary_hosts}

    for ev in _extract_events_list(raw_events):
        txt = str(ev.get("description") or ev.get("text") or "").lower()
        if txt and "failed to start" not in txt and "failure" not in txt and "no such file" not in txt:
            if "detects suspicious" not in txt and "adversaries may" not in txt:
                failed_only_incident = False

    for qname, info in trace_data.items():
        if qname.startswith("host_high_alerts"):
            high_alert_count += int(info.get("count", 0))

    findings: dict[str, dict[str, Any]] = {}
    matched_groups: set[str] = set()
    risk_score = 0

    for item in all_events:
        if item["src_ip"] and item["src_ip"] not in IGNORED_IPS and item["src_ip"] not in login_src_ips:
            if item["action"] == "login" or "ssh" in item["text"].lower() or "logon" in item["text"].lower():
                login_src_ips.append(item["src_ip"])
        if (
            item["host"]
            and item["host"].lower() not in primary_hosts_l
            and item.get("source") not in ("jump_host_users", "src_ip_users")
            and item["host"] not in other_hosts
        ):
            other_hosts.append(item["host"])
        if item["parent"] and item["parent"] not in parent_procs:
            parent_procs.append(item["parent"])

        cmd_display = item["cmdline"] or item["text"]
        if any(k in cmd_display.lower() for k in ("crond", "systemd", "/opt/traps/", "/sa/sa1")):
            has_cron_or_systemd = True

        if item["action"] == "start" or item["source"] in ("user_commands", "host_processes", "incident"):
            if cmd_display and cmd_display not in commands_run:
                commands_run.append(cmd_display)

        blob = f"{item['cmdline']} {item['parent']} {item['text']}"
        is_benign_agent = any(pat.search(item["cmdline"]) for _, pat in BENIGN_CMD_PATTERNS)
        for title, mitre, sev, pts, grp, pattern in BEHAVIOR_RULES:
            if pattern.search(blob):
                if is_benign_agent and grp in ("malicious", "recon"):
                    continue
                matched_groups.add(grp)
                if title not in findings:
                    findings[title] = {"mitre": mitre, "severity": sev, "points": pts, "group": grp, "samples": []}
                    risk_score += pts
                sample = f"[{item['time']}] {cmd_display[:160]}"
                if sample not in findings[title]["samples"] and len(findings[title]["samples"]) < 3:
                    findings[title]["samples"].append(sample)

    whitelisted_ips = load_ioc_whitelist()
    inc_ips = set(ctx.get("ips", []))
    matched_wl_ips = sorted(inc_ips & whitelisted_ips)
    non_wl_ips = sorted(inc_ips - whitelisted_ips)
    is_ioc_alert = any(
        k in f"{incident.get('name', '')} {incident.get('description', '')}".lower()
        for k in ("ioc", "blacklist", "threat intel", "from_ti")
    )

    # Đối chiếu tự động với bộ 73 rule Falco Runtime & K8s Audit của KH
    falco_k8s_hits: list[dict[str, Any]] = []
    inc_blob = f"{incident.get('name', '')} {incident.get('description', '')} " + " ".join(
        str(e.get("description") or e.get("text") or "") for e in _extract_events_list(raw_events)
    )
    inc_blob_l = inc_blob.lower()
    for rule in load_falco_k8s_rules():
        rname = str(rule.get("name", "")).strip()
        if rname and rname.lower() in inc_blob_l:
            falco_k8s_hits.append(rule)
            rscore = int(rule.get("score", 0))
            prio = str(rule.get("priority", "Notice"))
            sev = "CRITICAL" if prio == "Critical" or rscore >= 45 else ("HIGH" if prio in ("Error", "Warning") and rscore >= 30 else "MEDIUM" if rscore >= 15 else "LOW")
            title = f"[{rule['source']}] {rname}"
            if title not in findings:
                findings[title] = {
                    "mitre": rule.get("mitre", "K8s/Falco"),
                    "severity": sev,
                    "points": rscore,
                    "group": "malicious" if rscore >= 35 else "recon",
                    "samples": [f"Priority: {prio} | {rule.get('category', '')} — {rule.get('desc', '')}"],
                }
                risk_score += rscore
                if rscore >= 35:
                    matched_groups.add("malicious")

    connected_users = analyze_connected_users(
        all_events, primary_hosts, event_ts=ctx.get("event_ts"), target_users=set(ctx.get("users") or [])
    )
    known_roles = load_known_ip_roles()
    jump_attributions = analyze_jump_attribution(trace_data, ctx)
    web_analysis = analyze_web_attack(all_events, incident, ctx)
    ioc_analysis = analyze_ioc_traffic(all_events, incident, ctx, whitelisted_ips)
    for cu in connected_users:
        if cu["src_ip"] not in ("local", "-") and cu["src_ip"] not in IGNORED_IPS and cu["src_ip"] not in login_src_ips:
            login_src_ips.append(cu["src_ip"])

    process_chains = analyze_process_chains(all_events)
    external_iocs = enrich_iocs_with_virustotal(
        extract_external_iocs(incident, raw_events, all_events, whitelisted_ips),
        enable_vt,
    )
    vt_malicious_hits = [i for i in external_iocs if int(i.get("vt_malicious", "0") or 0) > 0]
    if vt_malicious_hits:
        risk_score += 40
        matched_groups.add("malicious")
        findings["IOC độc hại xác nhận qua VirusTotal"] = {
            "mitre": "T1071 / TI",
            "severity": "CRITICAL",
            "points": 40,
            "group": "malicious",
            "samples": [f"{i['type'].upper()} {i['value']} -> {i['vt_status']}" for i in vt_malicious_hits],
        }

    if other_hosts:
        risk_score += 20
        matched_groups.add("lateral")
        findings["Hoạt động trên nhiều máy chủ (Cần kiểm tra Lateral Movement)"] = {
            "mitre": "T1021",
            "severity": "MEDIUM",
            "points": 20,
            "group": "lateral",
            "samples": [f"Host khác ngoài target: {', '.join(other_hosts[:5])}"],
        }

    # Bổ sung IP máy chủ từ recv_ipv4 của correlation event nếu targets.assets không có IP
    if not ctx.get("ips"):
        for item in all_events:
            if item.get("source") == "incident_correlation" and item.get("recv_ipv4") and item["recv_ipv4"] not in IGNORED_IPS:
                ctx.setdefault("ips", []).append(item["recv_ipv4"])
                break

    trigger_chains = [ch for ch in process_chains if ch.get("is_trigger") == "1"]
    all_triggers_benign = bool(trigger_chains) and all("AN TOÀN" in ch["danger"] for ch in trigger_chains)
    corr_unset_session = any(
        item.get("source") == "incident_correlation" and item.get("session_id") == "4294967295"
        for item in all_events
    )

    has_high_finding = any(f["severity"] in ("HIGH", "CRITICAL") for f in findings.values())
    if failed_only_incident and not has_high_finding:
        risk_score = max(10, risk_score - 10)

    # Kiểm tra raw syslog body có dấu hiệu Veeam Backup / Backup Server hợp lệ không
    raw_body_veeam = any(
        "veeam" in (ev.get("text") or "").lower() or "rmanplugin" in (ev.get("text") or "").lower()
        for ev in all_events
        if ev.get("source") == "raw_syslog_body"
    )
    backup_src_ips = [ip for ip in (set(ctx.get("ips") or []) | set(login_src_ips)) if known_roles.get(ip) == "Backup Server"]

    is_zabbix_probing = (
        "probing_auth" in str(incident.get("name", "")).lower()
        and any(u.lower() == "zabbix" for u in (ctx.get("users") or []))
        and any(known_roles.get(ip) == "Zabbix/Monitor" for ip in (set(ctx.get("ips") or []) | set(login_src_ips)))
    )

    if ioc_analysis:
        risk_score = ioc_analysis["score"]
        verdict = ioc_analysis["verdict"]
        impact = ioc_analysis["severity"]
    elif web_analysis:
        if web_analysis.get("nemesiis_detected"):
            matched_groups.add("malicious")
            findings["Khai thác / Dò quét NemesIIS — ASP.NET/IIS Pre-Auth RCE (CVE-2026-142748)"] = {
                "mitre": "T1190 / CWE-94",
                "severity": "CRITICAL",
                "points": 55,
                "group": "malicious",
                "samples": [
                    f"Dấu hiệu khớp: {', '.join(web_analysis.get('nemesiis_indicators') or [])}",
                    f"Phản hồi IIS/WAF: {web_analysis['codes_summary']} ({web_analysis['total_requests']} req)",
                ],
            }
        if web_analysis.get("nemesiis_detected") and web_analysis["exploited"]:
            risk_score = 100
            verdict = "TRUE POSITIVE — KHAI THÁC NEMESIIS (CVE-2026-142748) THÀNH CÔNG (w3wp.exe sinh tiến trình con!)"
            impact = "CRITICAL"
        elif web_analysis["exploited"]:
            risk_score = 95
            verdict = "TRUE POSITIVE — KHAI THÁC WEB/RCE THÀNH CÔNG (w3wp/web sinh tiến trình con!)"
            impact = "CRITICAL"
        elif web_analysis.get("nemesiis_detected") and (web_analysis["has_200"] or web_analysis.get("error_5xx", 0) > 0 or web_analysis.get("compiler_procs")):
            risk_score = 85
            verdict = f"CẢNH BÁO KHẨN NEMESIIS (CVE-2026-142748) — Có phản hồi {web_analysis['codes_summary']} (NemesIIS có thể RCE ngay cả khi trả HTTP 500!)"
            impact = "CRITICAL"
        elif web_analysis.get("nemesiis_detected"):
            risk_score = max(risk_score, 65)
            att_ips_str = ", ".join(ip for ip, _ in web_analysis["attacker_ips"][:2]) or "IP nguồn"
            verdict = f"PHÁT HIỆN DÒ QUÉT / KHAI THÁC NEMESIIS (CVE-2026-142748) ({web_analysis['codes_summary']} — Kiểm tra bản vá .NET 12/2026 & Block IP {att_ips_str})"
            impact = "HIGH"
        elif web_analysis["has_200"]:
            risk_score = max(risk_score, 65)
            verdict = f"CẦN KIỂM TRA KHẨN — TẤN CÔNG/SCAN WEB CÓ PHẢN HỒI HTTP 200 ({web_analysis['success_2xx']}/{web_analysis['total_requests']} req)"
            impact = "HIGH"
        else:
            risk_score = 35
            att_ips_str = ", ".join(ip for ip, _ in web_analysis["attacker_ips"][:2]) or "IP nguồn"
            verdict = f"TẤN CÔNG / DÒ QUÉT WEB THẤT BẠI (Toàn bộ trả về {web_analysis['codes_summary']} — Khuyến nghị Block IP {att_ips_str})"
            impact = "MEDIUM"
    elif is_zabbix_probing and not vt_malicious_hits and not has_high_finding:
        risk_score = 0
        verdict = "FALSE POSITIVE (Hoạt động giám sát định kỳ từ Zabbix Server)"
        impact = "LOW"
    elif (raw_body_veeam or ("uc394" in str(incident.get("name", "")).lower() and backup_src_ips)) and not vt_malicious_hits and not has_high_finding:
        risk_score = 0
        b_info = f"máy chủ Backup {', '.join(backup_src_ips)}" if backup_src_ips else "Veeam Backup"
        v_note = " — xác nhận raw syslog Veeam/RMANPluginManager" if raw_body_veeam else ""
        verdict = f"FALSE POSITIVE (Nghiệp vụ sao lưu hợp lệ từ {b_info}{v_note})"
        impact = "LOW"
    elif all_triggers_benign and not vt_malicious_hits and not has_high_finding:
        risk_score = 0
        sys_note = " (system daemon, session_id=unset, không có phiên SSH)" if corr_unset_session else ""
        verdict = f"FALSE POSITIVE ({trigger_chains[0]['reason']}{sys_note})"
        impact = "LOW"
    elif is_ioc_alert and matched_wl_ips and not vt_malicious_hits and not has_high_finding:
        risk_score = min(risk_score, 10)
        if not non_wl_ips:
            verdict = f"FALSE POSITIVE (Toàn bộ IP thuộc máy chủ hợp lệ của KH: {', '.join(matched_wl_ips)})"
        else:
            verdict = (
                f"NGHIÊNG VỀ FALSE POSITIVE (Đã loại trừ IP máy chủ KH: {', '.join(matched_wl_ips)}; "
                f"còn lại cần đối chiếu: {', '.join(non_wl_ips)})"
            )
        impact = "LOW"
    elif risk_score >= 60 or any(f["severity"] == "CRITICAL" for f in findings.values()):
        verdict = "TRUE POSITIVE (Nghi ngờ xâm nhập / cần xử lý khẩn)"
        impact = "CRITICAL" if risk_score >= 80 else "HIGH"
    elif risk_score >= 30 or has_high_finding:
        verdict = "CẦN XÁC MINH KHẨN VỚI KHÁCH HÀNG / VẬN HÀNH"
        impact = "MEDIUM"
    else:
        verdict = "NGHIÊNG VỀ FALSE POSITIVE / HOẠT ĐỘNG QUẢN TRỊ (Cần xác nhận nhanh)"
        impact = "LOW"

    # 5 điều kiện kiểm tra tiêu chuẩn để đủ cơ sở note đóng/chuyển case
    real_conn_summary = [
        f"{cu['user']} ({cu['method']} từ {cu['src_ip']} -> {cu['host']}, {cu['count']} lần)"
        for cu in connected_users[:4]
    ]
    if real_conn_summary:
        c1 = {"label": "1. Nguồn đăng nhập & User kết nối (4h)", "status": "WARN", "detail": "; ".join(real_conn_summary)}
    elif login_src_ips:
        c1 = {"label": "1. Nguồn đăng nhập & User kết nối (4h)", "status": "WARN", "detail": f"Ghi nhận đăng nhập từ IP: {', '.join(login_src_ips)}"}
    elif has_cron_or_systemd:
        c1 = {"label": "1. Nguồn đăng nhập & User kết nối (4h)", "status": "OK", "detail": "Không có phiên SSH/RDP từ xa trong 4h gần nhất; chỉ ghi nhận tác vụ nền cục bộ (crond/systemd/agent)."}
    else:
        c1 = {"label": "1. Nguồn đăng nhập & User kết nối (4h)", "status": "OK", "detail": "Không ghi nhận user kết nối từ xa trong 4h gần nhất."}

    if "privilege" in matched_groups:
        c2 = {"label": "2. Leo thang đặc quyền (PrivEsc)", "status": "WARN", "detail": "Có thực thi dưới quyền root/sudo — cần đối chiếu đúng tài khoản quản trị."}
    else:
        c2 = {"label": "2. Leo thang đặc quyền (PrivEsc)", "status": "OK", "detail": "Không phát hiện hành vi leo thang đặc quyền trái phép."}

    if "malicious" in matched_groups:
        c3 = {"label": "3. Mã độc / Reverse Shell / Credential", "status": "ALERT", "detail": "PHÁT HIỆN chuỗi lệnh nguy hiểm (reverse shell / tải payload / đọc credential)."}
    else:
        c3 = {"label": "3. Mã độc / Reverse Shell / Credential", "status": "OK", "detail": "Không phát hiện reverse shell, tải mã độc từ ngoài hay đánh cắp mật khẩu."}

    if "persistence" in matched_groups:
        c4 = {"label": "4. Duy trì truy cập (Persistence)", "status": "ALERT", "detail": "PHÁT HIỆN dấu hiệu sửa cron / SSH key / tài khoản / service."}
    else:
        c4 = {"label": "4. Duy trì truy cập (Persistence)", "status": "OK", "detail": "Không ghi nhận tạo user mới, chèn cron/SSH key hay cài service ẩn."}

    if other_hosts or high_alert_count > 0:
        parts = []
        if other_hosts:
            parts.append(f"hoạt động trên host khác: {', '.join(other_hosts[:4])}")
        if high_alert_count > 0:
            parts.append(f"{high_alert_count} cảnh báo mức High khác trên cùng host")
        c5 = {"label": "5. Lan rộng (Lateral) & Cảnh báo High", "status": "WARN", "detail": "; ".join(parts)}
    else:
        c5 = {"label": "5. Lan rộng (Lateral) & Cảnh báo High", "status": "OK", "detail": "Không phát hiện lan rộng sang host khác và không có cảnh báo High đi kèm."}

    checklist = [c1, c2, c3, c4, c5]
    if is_ioc_alert and matched_wl_ips:
        wl_note = f"IP máy chủ hợp lệ của KH (bỏ qua theo ioc_whitelist.json): {', '.join(matched_wl_ips)}"
        if non_wl_ips:
            wl_note += f" | IP khác chưa nằm trong whitelist: {', '.join(non_wl_ips)}"
        checklist.append({"label": "6. Whitelist máy chủ KH (IOC)", "status": "OK" if not non_wl_ips else "WARN", "detail": wl_note})
    if falco_k8s_hits:
        top_r = falco_k8s_hits[0]
        r_st = "ALERT" if int(top_r.get("score", 0)) >= 35 else ("WARN" if int(top_r.get("score", 0)) >= 15 else "OK")
        checklist.append({
            "label": f"Falco / K8s Audit Rule ({top_r['source']})",
            "status": r_st,
            "detail": f"{top_r['name']} [{top_r['priority']} | {top_r.get('mitre', '')}]: {top_r.get('desc', '')}",
        })
    if web_analysis and web_analysis.get("nemesiis_detected"):
        checklist.append({
            "label": "CVE-2026-142748 (NemesIIS Pre-Auth RCE)",
            "status": "ALERT",
            "detail": (
                f"Khớp dấu hiệu: {', '.join(web_analysis.get('nemesiis_indicators') or [])} | "
                f"Khuyến nghị: kiểm tra bản vá .NET Framework 12/2026 + reboot, săn w3wp.exe & rotate ASP.NET machineKey nếu nghi lộ."
            ),
        })

    hosts_str = ", ".join(ctx.get("hosts", [])) or "chưa xác minh"
    ips_str = ", ".join(ctx.get("ips", [])) or "chưa xác minh"
    groups_str = ", ".join(ctx.get("groups", [])) or "N/A"
    # Bổ sung user thật vừa tìm được từ truy vết 4h & Jump Host vào thông tin hiển thị & Note đóng case
    real_jump_users = []
    for ja in jump_attributions:
        if ja["real_user"] not in real_jump_users:
            real_jump_users.append(ja["real_user"])
    real_users_found = [cu["user"] for cu in connected_users if cu["user"] not in ("(chưa rõ user)", "root") and not cu["user"].endswith("$")]
    combined_users = list(ctx.get("users", []))
    for u in real_jump_users + real_users_found:
        if u not in combined_users:
            combined_users.append(u)
    if real_jump_users and ctx.get("users"):
        users_str = f"{', '.join(real_jump_users[:3])} (qua tài khoản {', '.join(ctx.get('users', [])[:2])})"
    else:
        users_str = ", ".join(combined_users[:5]) or "chưa xác minh"
    src_str = ", ".join(login_src_ips[:5]) or ("cục bộ (crond/systemd)" if has_cron_or_systemd else "chưa ghi nhận trong 4h gần nhất")
    detected_vn = _fmt_vn_time(incident.get("detected") or incident.get("created"))
    raw_desc = next(
        (
            str(e.get("description") or e.get("text")).strip()
            for e in _extract_events_list(raw_events)
            if str(e.get("description") or e.get("text") or "").strip().lower() not in ("", "on host")
            and not any(p in str(e.get("description") or "").lower() for p in ("detects suspicious", "adversaries may"))
        ),
        str(incident.get("description") or "").strip() or (trigger_chains[0]["cmd"] if trigger_chains else ""),
    )
    if ioc_analysis and ioc_analysis.get("ioc_values"):
        raw_desc = f"{ioc_analysis['primary_dir']} | IOC: {', '.join(ioc_analysis['ioc_values'][:4])}"
    elif web_analysis and web_analysis.get("sample_requests"):
        s0 = web_analysis["sample_requests"][0]
        raw_desc = f"{s0['method']} [{s0['code']}] từ {s0['src_ip']} -> {s0['url'][:160]}"
    parent_str = ", ".join(parent_procs[:3]) if parent_procs else "chưa ghi nhận"
    checklist_line = " | ".join(f"{c['label'].split('. ', 1)[-1]}: [{c['status']}]" for c in checklist)

    resolve_comment = (
        f"[SOC TRIAGE - {inc_key}] {incident.get('name', '')}\n"
        f"- Thời gian phát hiện: {detected_vn}\n"
        f"- Tài sản mục tiêu: {hosts_str} ({ips_str}) | Nhóm: {groups_str}\n"
        f"- Tài khoản / Nguồn: {users_str} | IP nguồn: {src_str}\n"
        f"- Hành vi kích hoạt: {raw_desc}\n"
        f"- Tiến trình cha liên quan: {parent_str}\n"
        f"- Kết quả kiểm tra 5 điều kiện trace: {checklist_line}\n"
        f"- Kết luận: {verdict} (Mức tác hại: {impact}, điểm rủi ro: {min(100, risk_score)}/100)."
    )

    detected_short = _fmt_short_vn_time(incident.get("detected") or incident.get("created"))
    host_ip_display = f"{hosts_str} ({ips_str})" if ips_str != "chưa xác minh" else hosts_str

    # Tạo câu mô tả nguy cơ sát theo Falco/K8s rule hoặc dấu hiệu hành vi phát hiện
    if falco_k8s_hits:
        risk_desc = falco_k8s_hits[0].get("desc", "")
    elif findings:
        risk_desc = "; ".join(f"{t} ({f['mitre']})" for t, f in list(findings.items())[:2]) + ". Nếu không phải hoạt động hợp lệ, kẻ tấn công có thể lợi dụng để thu thập thông tin, leo thang đặc quyền hoặc xâm nhập sâu hơn vào hệ thống."
    else:
        risk_desc = incident.get("description") or "Hành vi bất thường cần xác minh để loại trừ nguy cơ chiếm quyền tài khoản hoặc thực thi trái phép trên máy chủ."

    behavior_lines = [f"- {raw_desc}"]
    if jump_attributions:
        behavior_lines.append(f"- Chuỗi truy vết định danh thực tế: {jump_attributions[0]['chain']} (lúc {jump_attributions[0]['time_vn']}).")
    elif login_src_ips:
        behavior_lines.append(f"- Ghi nhận kết nối/đăng nhập từ src ip {', '.join(login_src_ips[:3])} đến máy {host_ip_display} (user: {users_str}).")
    dangerous_cmds = [ch for ch in process_chains if "NGUY HIỂM" in ch["danger"]]
    if dangerous_cmds:
        behavior_lines.append(f"- Lệnh đáng chú ý: {dangerous_cmds[0]['cmd'][:180]} (Parent: {dangerous_cmds[0]['parent_chain'][:100]}).")

    customer_notice = (
        f"Kính gửi Security Operations / IT Team nhờ anh/chị xác nhận\n"
        f"1. Offense ID: {inc_key}\n"
        f"2. Thời gian: {detected_short}\n"
        f"3. Mức độ cảnh báo: {incident.get('severity', impact)}\n"
        f"4. Máy chủ ảnh hưởng: {host_ip_display}\n"
        f"5. User thực hiện: {users_str}\n"
        f"6. Hành vi:\n"
        + "\n".join(behavior_lines)
        + "\n"
        f"7. Nguy cơ của hành vi cảnh báo: {risk_desc}\n"
        f"8. Thông tin cần xác minh: Bên anh kiểm tra xác minh hành vi trên có thuộc nghiệp vụ bên mình không ạ\n"
        f"9. Rule/Logsource Detect: {incident.get('name', 'N/A')}"
    )

    # Tổng hợp kết quả kiểm tra hành vi SAU đăng nhập (Post-Login Verification)
    post_actions: list[dict[str, str]] = []
    seen_post: set[str] = set()
    for ev in all_events:
        if ev.get("source") != "post_login_actions":
            continue
        desc = (ev.get("cmdline") or ev.get("text") or "").strip()
        if not desc:
            continue
        sig = f"{ev.get('host')}|{ev.get('action')}|{desc[:100]}"
        if sig in seen_post:
            continue
        seen_post.add(sig)
        post_actions.append({
            "time": _fmt_short_vn_time(ev.get("time")) if ev.get("time") else "-",
            "host": ev.get("host") or "-",
            "user": ev.get("user") or "-",
            "action": f"{ev.get('action') or '-'}/{ev.get('status') or '-'}",
            "detail": desc[:160],
        })

    return {
        "verdict": verdict,
        "impact": impact,
        "risk_score": min(100, risk_score),
        "failed_only_incident": failed_only_incident,
        "login_src_ips": login_src_ips,
        "other_hosts": other_hosts,
        "raw_trigger": raw_desc,
        "parent_procs": parent_procs[:5],
        "connected_users": connected_users,
        "jump_attributions": jump_attributions,
        "web_analysis": web_analysis,
        "ioc_analysis": ioc_analysis,
        "post_login_actions": post_actions[:8],
        "process_chains": process_chains,
        "external_iocs": external_iocs,
        "commands_run": commands_run[:20],
        "checklist": checklist,
        "findings": findings,
        "timeline": all_events[:35],
        "resolve_comment": resolve_comment,
        "customer_notice": customer_notice,
    }


class DataMasker:
    """Ẩn danh Hostname, IP nội bộ và Username trước khi gửi Cloud LLM, sau đó giải mã lại."""

    def __init__(self, ctx: dict[str, Any]) -> None:
        self.forward: dict[str, str] = {}
        self.reverse: dict[str, str] = {}

        for idx, host in enumerate(ctx.get("hosts", []), 1):
            self._register(host, f"HOST_{idx}")
        for idx, user in enumerate(ctx.get("users", []), 1):
            self._register(user, f"USER_{idx}")
        for idx, ip in enumerate(ctx.get("ips", []), 1):
            self._register(ip, f"IP_{idx}")
        self._ip_counter = len(ctx.get("ips", []))

    def _register(self, raw: str, token: str) -> None:
        if raw and raw not in self.forward:
            self.forward[raw] = token
            self.reverse[token] = raw

    def mask(self, text: str) -> str:
        out = text
        for raw in sorted(self.forward.keys(), key=len, reverse=True):
            out = re.sub(rf"(?<![A-Za-z0-9_]){re.escape(raw)}(?![A-Za-z0-9_])", self.forward[raw], out)

        def _repl_ip(match: re.Match[str]) -> str:
            ip = match.group(0)
            if ip in IGNORED_IPS:
                return ip
            if ip not in self.forward:
                self._ip_counter += 1
                self._register(ip, f"IP_{self._ip_counter}")
            return self.forward[ip]

        return IPV4_RE.sub(_repl_ip, out)

    def unmask(self, text: str) -> str:
        out = text
        for token in sorted(self.reverse.keys(), key=len, reverse=True):
            out = out.replace(token, self.reverse[token])
        return out


def build_ai_prompt(incident_json: str, events_json: str, eval_json: str, trace_json: str) -> str:
    return (
        "Bạn là chuyên viên SOC Tier 2. Dựa trên dữ liệu Incident, kết quả trace PDQL theo khung thời gian sự cố "
        "và bản kiểm tra 5 điều kiện từ MaxPatrol 10 SIEM bên dưới, hãy phân tích chuyên sâu, không bịa dữ liệu "
        "(thiếu thông tin thì ghi rõ 'chưa xác minh') và trả về báo cáo gồm đúng 4 phần:\n\n"
        "1. **Tóm tắt diễn biến, Timeline & bằng chứng chính** (Host, User, Src IP, Chuỗi lệnh/tiến trình cha-con, Thời gian UTC+7).\n"
        "2. **Đánh giá phân loại & 5 điều kiện kiểm tra**: [False Positive / True Positive / Cần xác minh thêm], mức độ tác hại, MITRE ATT&CK.\n"
        "3. **Mẫu ghi chú đóng Case (Resolve Comment)** đầy đủ điều kiện để copy thẳng vào ticket.\n"
        "4. **Mẫu thông báo gửi khách hàng**.\n\n"
        f"--- INCIDENT DATA ---\n{incident_json[:4000]}\n\n"
        f"--- INCIDENT RAW EVENTS ---\n{events_json[:3000]}\n\n"
        f"--- AUTO EVALUATION & 5-POINT CHECKLIST ---\n{eval_json[:4500]}\n\n"
        f"--- TRACE LOGS ---\n{trace_json[:10000]}\n"
    )


def analyze_with_gemini(prompt: str, model: str) -> str:
    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not api_key:
        raise RuntimeError("Thiếu biến môi trường GEMINI_API_KEY (thêm vào ai-soc/.env hoặc export trước khi chạy).")

    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={api_key}"
    payload = {"contents": [{"parts": [{"text": prompt}]}]}
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        method="POST",
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=90) as resp:
            body = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"Gemini API lỗi HTTP {exc.code}: {detail[:500]}") from exc

    candidates = body.get("candidates") or []
    if not candidates:
        raise RuntimeError(f"Gemini không trả về kết quả: {json.dumps(body, ensure_ascii=False)[:400]}")
    parts = candidates[0].get("content", {}).get("parts", [])
    return "".join(p.get("text", "") for p in parts).strip()


def analyze_with_ollama(prompt: str, model: str) -> str:
    base_url = os.environ.get("OLLAMA_URL", "http://localhost:11434").rstrip("/")
    url = f"{base_url}/api/generate"
    payload = {"model": model, "prompt": prompt, "stream": False}
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        method="POST",
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=180) as resp:
            body = json.loads(resp.read().decode("utf-8"))
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Không kết nối được Ollama tại {base_url}: {exc}") from exc
    return str(body.get("response", "")).strip()


def render_markdown_report(
    inc_key: str,
    incident: dict[str, Any],
    ctx: dict[str, Any],
    trace_data: dict[str, Any],
    evaluation: dict[str, Any],
    ai_report: str | None,
    ai_mode: str,
    masked: bool,
) -> str:
    lines = [
        f"# Báo cáo Deep Auto-Trace & Đánh giá — {inc_key}",
        f"- **Thời điểm chạy**: {time.strftime('%Y-%m-%d %H:%M:%S')}",
        f"- **Tên Incident**: {incident.get('name', 'N/A')} | **Rule**: {incident.get('description', 'N/A')}",
        f"- **Severity SIEM**: {incident.get('severity', 'N/A')} | **Trạng thái**: {incident.get('status', 'N/A')} | **Phát hiện**: {_fmt_vn_time(incident.get('detected') or incident.get('created'))}",
        f"- **Chế độ AI**: `{ai_mode}` | **Ẩn danh (Mask)**: `{masked}`",
        "",
        "## 1. Kiểm tra 5 điều kiện đóng Case SOC",
        "| Điều kiện | Trạng thái | Chi tiết bằng chứng |",
        "|---|---|---|",
    ]
    for c in evaluation.get("checklist") or []:
        lines.append(f"| {c['label']} | **{c['status']}** | {c['detail']} |")

    lines.extend([
        "",
        "## 2. Mẫu Note đóng Case (đủ trường, sẵn sàng copy vào ticket)",
        "```text",
        evaluation["resolve_comment"],
        "```",
        "",
        "## 3. Mẫu thông báo gửi Khách hàng / Vận hành",
        "```text",
        evaluation["customer_notice"],
        "```",
    ])

    if evaluation.get("process_chains"):
        lines.extend([
            "",
            "## 4. Chuỗi lệnh CMD & Tiến trình cha (Parent -> Child) & Đánh giá nguy hiểm",
            "| Đánh giá | User | Chuỗi tiến trình cha (Parent) | Lệnh thực thi (CMD) | Lý do |",
            "|---|---|---|---|---|",
        ])
        for ch in evaluation["process_chains"][:20]:
            lines.append(
                f"| **{ch['danger']}** | {ch['user'] or '-'} | `{ch['parent_chain'].replace('|', '\\|')[:100]}` | "
                f"`{ch['cmd'].replace('|', '\\|')[:120]}` | {ch['reason']} |"
            )

    if evaluation.get("external_iocs"):
        lines.extend([
            "",
            "## 5. Kiểm tra IOC bên ngoài (VirusTotal)",
            "| Loại | Giá trị IOC | Kết quả VirusTotal | Link tra cứu |",
            "|---|---|---|---|",
        ])
        for ioc in evaluation["external_iocs"]:
            lines.append(f"| `{ioc['type'].upper()}` | `{ioc['value']}` | {ioc['vt_status']} | {ioc['vt_url']} |")

    lines.extend(["", "## 6. Dòng thời gian hành vi (Behavioral Timeline)"])
    timeline = evaluation.get("timeline") or []
    if timeline:
        lines.append("| Thời gian (UTC) | Nguồn | User | Src IP | Hành động / Trạng thái | Chi tiết lệnh / Sự kiện |")
        lines.append("|---|---|---|---|---|---|")
        for ev in timeline[:25]:
            detail = (ev["cmdline"] or ev["text"]).replace("|", "\\|").replace("\n", " ")[:140]
            act = f"{ev['action']}/{ev['status']}" if ev["action"] else ev["status"]
            lines.append(f"| {ev['time']} | `{ev['source']}` | {ev['user'] or '-'} | {ev['src_ip'] or '-'} | {act or '-'} | {detail} |")
    else:
        lines.append("- Không có sự kiện bổ sung trong khung thời gian trace.")

    if ai_report:
        lines.extend(["", "## 5. Phân tích chuyên sâu từ AI LLM", ai_report])

    return "\n".join(lines) + "\n"


def _enable_win_ansi() -> None:
    """Bật hỗ trợ màu ANSI trên Windows PowerShell 5.1."""
    if os.name != "nt":
        return
    try:
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            kernel32.SetConsoleMode(handle, mode.value | 0x0004)  # ENABLE_VIRTUAL_TERMINAL_PROCESSING
    except Exception:
        pass


C_RESET = "\033[0m"
C_BOLD = "\033[1m"
C_DIM = "\033[2m"
C_RED = "\033[91m"
C_GREEN = "\033[92m"
C_YELLOW = "\033[93m"
C_BLUE = "\033[94m"
C_MAGENTA = "\033[95m"
C_CYAN = "\033[96m"
C_WHITE = "\033[97m"


def _color_impact(impact: str) -> str:
    imp = impact.upper()
    if imp == "CRITICAL":
        return f"{C_BOLD}{C_RED}{imp}{C_RESET}"
    if imp == "HIGH":
        return f"{C_BOLD}{C_RED}{imp}{C_RESET}"
    if imp == "MEDIUM":
        return f"{C_BOLD}{C_YELLOW}{imp}{C_RESET}"
    return f"{C_BOLD}{C_GREEN}{imp}{C_RESET}"


def _color_status(st: str) -> str:
    u = st.upper()
    if u == "OK" or "AN TOÀN" in u or "SẠCH" in u:
        return f"{C_GREEN}[{u}]{C_RESET}"
    if u in ("ALERT", "CRITICAL") or "NGUY HIỂM" in u or "ĐỘC HẠI" in u:
        return f"{C_BOLD}{C_RED}[{u}]{C_RESET}"
    return f"{C_YELLOW}[{u}]{C_RESET}"


def _risk_bar(score: int) -> str:
    filled = max(0, min(10, round(score / 10)))
    color = C_RED if score >= 60 else (C_YELLOW if score >= 30 else C_GREEN)
    return f"{color}[{'#' * filled}{'-' * (10 - filled)}] {score}/100{C_RESET}"


def print_console_report(
    inc_key: str,
    incident: dict[str, Any],
    ctx: dict[str, Any],
    trace_data: dict[str, Any],
    evaluation: dict[str, Any],
    ai_report: str | None,
    md_path: Path,
    json_path: Path,
    show_templates: bool = False,
) -> None:
    """In báo cáo SOC ngắn gọn, sắc nét, không nhiễu trên PowerShell."""
    w = 78
    line_eq = f"{C_CYAN}{'═' * w}{C_RESET}"
    line_da = f"{C_DIM}{'─' * w}{C_RESET}"
    detected_vn = _fmt_short_vn_time(incident.get("detected") or incident.get("created"))
    hosts_str = ", ".join(ctx.get("hosts", [])[:4]) or "Chưa xác minh"
    ips_str = ", ".join(ctx.get("ips", [])[:4]) or "Chưa xác minh"
    raw_trigger = str(evaluation.get("raw_trigger") or incident.get("description") or "").strip()

    print()
    print(line_eq)
    print(f"  {C_BOLD}{C_CYAN}{inc_key}{C_RESET}  │  {C_BOLD}{C_WHITE}{incident.get('name', 'N/A')}{C_RESET}  │  {C_YELLOW}{detected_vn} (UTC+7){C_RESET}")
    print(line_eq)
    print(f"  {'Host / IP':<11}: {C_WHITE}{hosts_str}{C_RESET} ({ips_str})  │  SIEM: {incident.get('severity', 'N/A')} ({incident.get('status', 'N/A')})")
    if raw_trigger:
        print(f"  {'Cảnh báo':<11}: {C_WHITE}{raw_trigger[:220]}{C_RESET}")
    print(f"  {'Đánh giá':<11}: {_color_impact(evaluation['impact'])} {_risk_bar(int(evaluation['risk_score']))} — {C_BOLD}{evaluation['verdict']}{C_RESET}")

    ioc_info = evaluation.get("ioc_analysis")
    if ioc_info:
        print(line_da)
        print(f"  {C_BOLD}{C_CYAN}PHÂN TÍCH IOC / BLACKLIST (INBOUND vs OUTBOUND){C_RESET}")
        d_col = C_RED if "OUTBOUND" in ioc_info["primary_dir"] else C_YELLOW
        print(f"   • {'Hướng kết nối':<15}: {C_BOLD}{d_col}{ioc_info['primary_dir']}{C_RESET}")
        print(f"   • {'Tần suất':<15}: {C_WHITE}{ioc_info['freq_str']}{C_RESET}")
        print(f"   • {'IOC phát hiện':<15}: {C_RED}{', '.join(ioc_info['ioc_values'])}{C_RESET}")
        print(f"   • {'Chi tiết luồng':<15}:")
        for idx, fl in enumerate(ioc_info.get("flows") or [], 1):
            dir_tag = f"{C_RED}[OUTBOUND/{fl['proto']}]{C_RESET}" if fl["direction"] == "OUTBOUND" else (f"{C_YELLOW}[INBOUND]{C_RESET}" if fl["direction"] == "INBOUND" else f"{C_DIM}[INTERNAL]{C_RESET}")
            wl_tag = f" {C_GREEN}[Whitelist KH]{C_RESET}" if fl["is_wl"] else ""
            st_col = C_GREEN if "BLOCK" in fl["state"] else C_RED
            arrow = f"{fl['internal_ip']}{wl_tag} ➔ {C_RED}{fl['ioc']}{C_RESET}" if fl["direction"] == "OUTBOUND" else f"{C_RED}{fl['ioc']}{C_RESET} ➔ {fl['internal_ip']}{wl_tag}"
            print(f"     {idx}. {dir_tag} {arrow} │ {st_col}{fl['state']}{C_RESET} ({fl['count']}x, {fl['last_vn']})")
        print(f"   • {'Khuyến nghị':<15}: {C_CYAN}{ioc_info['advice']}{C_RESET}")

    web_info = evaluation.get("web_analysis")
    if web_info:
        print(line_da)
        print(f"  {C_BOLD}{C_CYAN}PHÂN TÍCH WEB ATTACK / SCAN (TẦN SUẤT & RESPONSE CODE){C_RESET}")
        att_str = ", ".join(f"{C_RED}{ip}{C_RESET} ({cnt} req)" for ip, cnt in (web_info.get("attacker_ips") or [])) or "Chưa rõ"
        print(f"   • {'IP tấn công':<15}: {att_str}")
        print(f"   • {'Tần suất scan':<15}: {C_WHITE}{web_info['freq_str']}{C_RESET}")
        code_parts = []
        for c, n in web_info.get("status_counts") or []:
            if c.isdigit() and 200 <= int(c) < 300:
                code_parts.append(f"{C_BOLD}{C_RED}{c}: {n}{C_RESET}")
            elif c.isdigit() and 400 <= int(c) < 500:
                code_parts.append(f"{C_GREEN}{c}: {n}{C_RESET}")
            else:
                code_parts.append(f"{C_YELLOW}{c}: {n}{C_RESET}")
        print(f"   • {'Response Code':<15}: {'  │  '.join(code_parts) if code_parts else 'Chưa ghi nhận'}")
        if web_info.get("nemesiis_detected"):
            inds = ", ".join(web_info.get("nemesiis_indicators") or [])
            print(f"   • {'CVE-2026-142748':<15}: {C_BOLD}{C_RED}[NEMESIIS DETECTED]{C_RESET} {C_YELLOW}{inds}{C_RESET}")
            print(f"   • {'Hành động khẩn':<15}: {C_RED}Kiểm tra bản vá .NET Framework 12/2026 (+ reboot), săn w3wp.exe & rotate machineKey!{C_RESET}")
        out_col = C_RED if (web_info["exploited"] or web_info.get("nemesiis_detected")) else (C_YELLOW if web_info["has_200"] else C_GREEN)
        print(f"   • {'Kết quả':<15}: {out_col}{web_info['outcome_text']}{C_RESET}")
        pe_procs = web_info.get("post_exploit_procs") or []
        if pe_procs:
            print(f"   • {'Tiến trình Web':<15}: {C_RED}PHÁT HIỆN {len(pe_procs)} tiến trình con từ Web Server:{C_RESET}")
            for pe in pe_procs[:3]:
                print(f"     - [{pe['time']}] {pe['parent']} ➔ {C_RED}{pe['cmd']}{C_RESET}")
        else:
            print(f"   • {'Check Post-RCE':<15}: {C_GREEN}Không ghi nhận tiến trình con (cmd/powershell/sh) nào sinh ra từ w3wp/web (+10p).{C_RESET}")
        samples = web_info.get("sample_requests") or []
        if samples:
            print(f"   • {'Mẫu Request':<15}:")
            for idx, sr in enumerate(samples[:5], 1):
                c_col = C_RED if (sr["code"].isdigit() and 200 <= int(sr["code"]) < 300) else C_YELLOW
                print(f"     {idx}. [{sr['time_vn']}] {C_CYAN}{sr['method']:<4}{C_RESET} [{c_col}{sr['code']}{C_RESET}] {sr['url'][:165]}")

    # User kết nối & định danh Jump Host (bỏ qua nhiễu Network Logon cho case Web Attack/Scan & IOC Blacklist)
    jump_attr = evaluation.get("jump_attributions") or []
    conn_users = evaluation.get("connected_users") or []
    if (not web_info and not ioc_info) or jump_attr:
        print(line_da)
        print(f"  {C_BOLD}{C_CYAN}USER KẾT NỐI / ĐỊNH DANH (TRUY VẾT ĐA CHẶNG){C_RESET}")
        if jump_attr:
            for ja in jump_attr[:4]:
                print(f"   • {C_BOLD}{C_GREEN}[USER THẬT]{C_RESET} {C_BOLD}{C_WHITE}{ja['real_user']}{C_RESET} ({ja['logon_type']} lúc {ja['time_vn']})")
                print(f"     {C_CYAN}{ja['chain']}{C_RESET}")
        if conn_users:
            for idx, cu in enumerate(conn_users[:6], 1):
                m_col = C_YELLOW if cu.get("is_interactive") else C_DIM
                t_vn = _fmt_short_vn_time(cu["last_time"]) if cu.get("last_time") else "-"
                role_sfx = f" {C_GREEN}[{cu['src_role']}]{C_RESET}" if cu.get("src_role") else ""
                fail_n = int(cu.get("fail_count") or 0)
                st_sfx = f" {C_RED}[FAIL {fail_n}x]{C_RESET}" if fail_n > 0 else ""
                print(
                    f"   {idx}. {C_BOLD}{C_WHITE}{cu['user']:<16}{C_RESET} │ Src: {C_CYAN}{cu['src_ip']:<15}{C_RESET}{role_sfx} │ "
                    f"{m_col}{cu['method']:<20}{C_RESET}{st_sfx} │ {cu['host']} ({cu['count']}x, {t_vn})"
                )
        elif not jump_attr:
            print(f"   {C_DIM}(Không ghi nhận user đăng nhập từ xa trong 4h gần nhất){C_RESET}")

    # Hành vi SAU đăng nhập (Post-Login Verification +10 phút sau sự cố; bỏ qua cho Web Attack & IOC Blacklist)
    post_acts = evaluation.get("post_login_actions") or []
    if not web_info and not ioc_info:
        print(line_da)
        print(f"  {C_BOLD}{C_CYAN}HÀNH VI SAU ĐĂNG NHẬP / SAU SỰ CỐ (+10 PHÚT){C_RESET}")
        if post_acts:
            for idx, pa in enumerate(post_acts[:5], 1):
                print(f"   {idx}. [{pa['time']}] {C_WHITE}{pa['host']}{C_RESET} ({pa['user']}) │ {C_YELLOW}{pa['action']}{C_RESET}")
                print(f"      {C_DIM}{pa['detail']}{C_RESET}")
        else:
            print(f"   {C_GREEN}Không ghi nhận lệnh shell, sửa cấu hình, tạo user hay hành vi bất thường nào sau thời điểm sự cố (+10p).{C_RESET}")

    # Hiện LỆNH GỐC của Incident (từ UUID chính xác) + chỉ các lệnh NGUY HIỂM (HIGH/CRITICAL) khác — bỏ hết nhiễu nền!
    chains = [
        ch for ch in (evaluation.get("process_chains") or [])
        if ch.get("is_trigger") == "1" or "NGUY HIỂM" in ch["danger"]
    ]
    if chains:
        print(line_da)
        print(f"  {C_BOLD}{C_CYAN}LỆNH CMD & TIẾN TRÌNH CHA ĐÁNG CHÚ Ý{C_RESET}")
        for idx, ch in enumerate(chains[:6], 1):
            dg_col = _color_status(ch["danger"])
            t_vn = _fmt_short_vn_time(ch["time"]) if ch.get("time") else "-"
            print(f"   {idx}. {dg_col}  User: {C_WHITE}{ch.get('user') or '-'}{C_RESET}  │  Lúc: {C_DIM}{t_vn}{C_RESET}")
            if ch.get("parent_chain") and ch["parent_chain"] != "(chưa ghi nhận parent)":
                print(f"      {C_DIM}Parent:{C_RESET} {ch['parent_chain'][:110]}")
            print(f"      {C_CYAN}CMD   :{C_RESET} {ch['cmd'][:240]}")
            print(f"      {C_DIM}Lý do :{C_RESET} {ch['reason']}")

    # Chỉ in VirusTotal, Checklist & Mẫu Note/Báo KH khi người dùng truyền --note
    if show_templates:
        iocs = evaluation.get("external_iocs") or []
        if iocs:
            print(line_da)
            print(f"  {C_BOLD}{C_CYAN}IOC BÊN NGOÀI (VIRUSTOTAL){C_RESET}")
            for ioc in iocs[:5]:
                st_col = _color_status(ioc["vt_status"])
                print(f"   • [{ioc['type'].upper():<6}] {C_WHITE}{ioc['value']}{C_RESET}  {st_col}")
                print(f"             {C_DIM}{ioc['vt_url']}{C_RESET}")

        print(line_da)
        print(f"  {C_BOLD}{C_CYAN}KIỂM TRA ĐỦ ĐIỀU KIỆN ĐÓNG CASE{C_RESET}")
        for c in evaluation.get("checklist") or []:
            st_pad = f"{c['status']:<5}"
            print(f"   {_color_status(st_pad)} {c['label']}: {C_DIM}{c['detail']}{C_RESET}")

        print(line_da)
        print(f"  {C_BOLD}{C_GREEN}NOTE ĐÓNG CASE{C_RESET}")
        for ln in evaluation["resolve_comment"].splitlines():
            print(f"   {ln}")

        print(line_da)
        print(f"  {C_BOLD}{C_YELLOW}MẪU THÔNG BÁO GỬI IT / SECURITY TEAM{C_RESET}")
        for ln in evaluation["customer_notice"].splitlines():
            print(f"   {ln}")

    if ai_report:
        print(line_da)
        print(f"  {C_BOLD}{C_MAGENTA}PHÂN TÍCH AI LLM{C_RESET}")
        for ln in ai_report.splitlines():
            print(f"   {ln}")

    print(line_eq)


def print_batch_summary(results: list[dict[str, Any]]) -> None:
    """In bảng tổng hợp gọn đẹp trên PowerShell sau khi trace xong nhiều case."""
    w = 78
    print()
    print(f"{C_BOLD}{C_CYAN}{'═' * w}{C_RESET}")
    print(f"  {C_BOLD}{C_WHITE}TỔNG HỢP KẾT QUẢ TRACE ({len(results)} CASES){C_RESET}")
    print(f"{C_DIM}{'─' * w}{C_RESET}")
    for r in results:
        if r.get("error"):
            print(f"  {C_RED}[LỖI ]{C_RESET} {r['target']:<12} │ {r['error']}")
            continue
        ev = r["evaluation"]
        inc = r["incident"]
        hosts = ", ".join(r["context"].get("hosts", [])[:2]) or "N/A"
        print(
            f"  {_color_impact(ev['impact']):<18} {ev['risk_score']:>3}/100 │ "
            f"{C_CYAN}{r['incident_key']:<11}{C_RESET} │ {str(inc.get('name', ''))[:26]:<26} │ {hosts[:22]}"
        )
    print(f"{C_BOLD}{C_CYAN}{'═' * w}{C_RESET}")


def _mock_data(scenario: str = "linux") -> tuple[str, dict[str, Any], list[dict[str, Any]], dict[str, Any]]:
    if scenario == "nemesiis":
        inc_key = "INC-202601"
        incident = {
            "id": "00000000-0000-0000-0000-000000000002",
            "key": inc_key,
            "name": "IIS_ASPNET_NemesIIS_Exploit_Attempt",
            "description": "Detects suspected CVE-2026-142748 (NemesIIS) pre-auth RCE against IIS/ASP.NET.",
            "severity": "Critical",
            "status": "New",
            "detected": "2026-12-16T08:15:20.0000000Z",
            "targets": {"groups": [{"name": "DMZ_Web_IIS"}], "assets": [{"name": "web-iis-01 (10.0.20.30)"}]},
        }
        raw_events = [
            {
                "date": "2026-12-16T08:15:20.0000000Z",
                "description": "Suspicious IIS request matching NemesIIS multi-dot & cookieless session smuggling pattern from 198.51.100.77",
            }
        ]
        trace_data = {
            "incident_correlation[by_uuid]": {
                "pdql": 'uuid in ["mock-uuid-nemesiis"]',
                "time_from": "2026-12-16T07:45:20.000Z",
                "time_to": "2026-12-16T08:25:20.000Z",
                "count": 2,
                "events": [
                    {
                        "time": "2026-12-16T08:15:20Z",
                        "event_src.host": "web-iis-01",
                        "src.ip": "198.51.100.77",
                        "dst.ip": "10.0.20.30",
                        "datafield15": "GET",
                        "datafield17": "500",
                        "object.path": "/(X(A))/.../Windows/WinSxS/default.aspx",
                        "object.query": "x=%E2%80%A8#if",
                        "text": "IIS HTTP 500 on crafted ASP.NET dynamic compilation path",
                    },
                    {
                        "time": "2026-12-16T08:15:22Z",
                        "event_src.host": "web-iis-01",
                        "src.ip": "198.51.100.77",
                        "dst.ip": "10.0.20.30",
                        "datafield15": "GET",
                        "datafield17": "200",
                        "object.path": "/(X(A))/.../Windows/WinSxS/default.aspx",
                        "object.query": "cmd=whoami",
                        "text": "IIS HTTP 200 after NemesIIS payload",
                    },
                ],
            },
            "web_post_exploit[web_server]": {
                "pdql": 'event_src.host = "web-iis-01" and object.process.parent.name = "w3wp.exe"',
                "time_from": "2026-12-16T08:14:20.000Z",
                "time_to": "2026-12-16T08:25:20.000Z",
                "count": 1,
                "events": [
                    {
                        "time": "2026-12-16T08:15:24Z",
                        "event_src.host": "web-iis-01",
                        "subject.account.name": "iis apppool\\defaultapppool",
                        "object.process.parent.name": "w3wp.exe",
                        "object.process.name": "powershell.exe",
                        "object.process.cmdline": "powershell.exe -NoP -NonI -enc SQBFAFgA",
                        "action": "start",
                        "status": "success",
                        "text": "w3wp.exe spawned powershell.exe with encoded command",
                    }
                ],
            },
        }
        return inc_key, incident, raw_events, trace_data

    if scenario == "falco":
        inc_key = "INC-202602"
        incident = {
            "id": "00000000-0000-0000-0000-000000000003",
            "key": inc_key,
            "name": "Falco_K8s_Runtime_Critical",
            "description": "Detect release_agent File Container Escapes on cluster node k8s-worker-02",
            "severity": "Critical",
            "status": "New",
            "detected": "2026-12-16T09:10:00.0000000Z",
            "targets": {"groups": [{"name": "K8s_Production"}], "assets": [{"name": "k8s-worker-02 (10.0.30.12)"}]},
        }
        raw_events = [
            {
                "date": "2026-12-16T09:10:00.0000000Z",
                "description": "Detect release_agent File Container Escapes: /bin/sh -c echo /tmp/escape.sh > /tmp/cgrp/release_agent",
            }
        ]
        trace_data = {
            "incident_correlation[by_uuid]": {
                "pdql": 'uuid in ["mock-uuid-falco"]',
                "time_from": "2026-12-16T08:40:00.000Z",
                "time_to": "2026-12-16T09:20:00.000Z",
                "count": 1,
                "events": [
                    {
                        "time": "2026-12-16T09:10:00Z",
                        "event_src.host": "k8s-worker-02",
                        "subject.account.name": "root",
                        "object.process.id": "24810",
                        "object.process.parent.id": "24799",
                        "object.process.parent.name": "runc",
                        "object.process.cmdline": "/bin/sh -c echo /tmp/escape.sh > /tmp/cgrp/release_agent",
                        "action": "start",
                        "status": "success",
                        "text": "Falco Critical: Detect release_agent File Container Escapes",
                    }
                ],
            }
        }
        return inc_key, incident, raw_events, trace_data

    inc_key = "INC-100042"
    incident = {
        "id": "00000000-0000-0000-0000-000000000001",
        "key": inc_key,
        "name": "UC176_Sus_Shell",
        "description": "Detects suspicious shell commands used in various exploit codes.",
        "severity": "High",
        "status": "New",
        "detected": "2026-12-12T04:55:50.2660000Z",
        "targets": {"groups": [{"name": "Linux_Production"}], "assets": [{"name": "app-web-01 (10.0.20.15)"}]},
    }
    raw_events = [
        {
            "date": "2026-12-12T04:55:50.2660000Z",
            "description": 'The user ops_admin as root failed to start the process "/usr/sbin/telnet" on host app-web-01. Reason: No such file or directory',
        }
    ]
    ctx = extract_context(incident, raw_events)
    trace_data = {
        "user_logons[ops_admin@app-web-01]": {
            "pdql": build_trace_queries(ctx)[0][1],
            "time_from": "2026-12-12T04:25:50.000Z",
            "time_to": "2026-12-12T05:05:50.000Z",
            "count": 1,
            "events": [
                {
                    "time": "2026-12-12T04:52:10Z",
                    "event_src.host": "app-web-01",
                    "src.ip": "10.0.10.23",
                    "subject.account.name": "ops_admin",
                    "action": "login",
                    "status": "success",
                    "text": "The user ops_admin logged in to the system via SSH on host app-web-01",
                }
            ],
        },
        "jump_host_users[jump-term-01|10.0.10.23|hop1]": {
            "pdql": 'recv_ipv4 = "10.0.10.23" and msgid in ["4624", "1149"]',
            "time_from": "2026-12-11T20:55:50.000Z",
            "time_to": "2026-12-12T05:05:50.000Z",
            "count": 1,
            "events": [
                {
                    "time": "2026-12-12T04:45:00Z",
                    "event_src.host": "jump-term-01",
                    "recv_ipv4": "10.0.10.23",
                    "src.ip": "10.0.5.42",
                    "subject.account.name": "alice.nguyen",
                    "logon_type": "10",
                    "msgid": "4624",
                    "action": "login",
                    "status": "success",
                    "text": "RemoteInteractive RDP logon on jump-term-01",
                }
            ],
        },
        "user_commands[ops_admin@app-web-01]": {
            "pdql": build_trace_queries(ctx)[1][1],
            "time_from": "2026-12-12T04:25:50.000Z",
            "time_to": "2026-12-12T05:05:50.000Z",
            "count": 1,
            "events": [
                {
                    "time": "2026-12-12T04:55:50Z",
                    "event_src.host": "app-web-01",
                    "subject.account.name": "ops_admin",
                    "object.process.cmdline": "/usr/sbin/telnet 10.0.20.20 443",
                    "action": "start",
                    "status": "failure",
                    "text": 'The user ops_admin as root failed to start "/usr/sbin/telnet"',
                }
            ],
        },
    }
    return inc_key, incident, raw_events, trace_data


def trace_single_incident(
    client: Any,
    target: str,
    args: argparse.Namespace,
    out_dir: Path,
    cached_incidents: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    if args.mock:
        inc_key, incident, raw_events, trace_data = _mock_data(getattr(args, "mock_scenario", "linux"))
        ctx = extract_context(incident, raw_events)
    else:
        inc_id, summary = resolve_incident_id(client, target, args.lookback_hours, cached_incidents)
        incident = client.get_incident(inc_id)
        inc_key = str(incident.get("key") or (summary.get("key") if summary else target))
        raw_events = client.incident_events(inc_id)
        ctx = extract_context(incident, raw_events)
        trace_data = run_auto_trace(client, ctx, args.before_mins, args.after_mins, args.limit, incident=incident, raw_events=raw_events)

    evaluation = evaluate_incident(inc_key, incident, raw_events, ctx, trace_data, enable_vt=args.vt)

    ai_report: str | None = None
    if args.ai != "none":
        inc_str = json.dumps(incident, ensure_ascii=False)
        ev_str = json.dumps(raw_events, ensure_ascii=False)
        eval_str = json.dumps(evaluation, ensure_ascii=False)
        tr_str = json.dumps(trace_data, ensure_ascii=False)

        masker = DataMasker(ctx) if args.mask else None
        if masker:
            inc_str = masker.mask(inc_str)
            ev_str = masker.mask(ev_str)
            eval_str = masker.mask(eval_str)
            tr_str = masker.mask(tr_str)

        prompt = build_ai_prompt(inc_str, ev_str, eval_str, tr_str)
        if args.ai == "gemini":
            model = args.model or os.environ.get("GEMINI_MODEL", "gemini-2.5-flash")
            ai_report = analyze_with_gemini(prompt, model)
        elif args.ai == "ollama":
            model = args.model or os.environ.get("OLLAMA_MODEL", "qwen2.5:14b")
            ai_report = analyze_with_ollama(prompt, model)

        if masker and ai_report:
            ai_report = masker.unmask(ai_report)

    stamp = time.strftime("%Y%m%d-%H%M%S")
    safe_key = re.sub(r"[^A-Za-z0-9_-]+", "_", inc_key)

    bundle = {
        "incident_key": inc_key,
        "incident": incident,
        "context": ctx,
        "raw_events": raw_events,
        "trace": trace_data,
        "evaluation": evaluation,
        "ai_mode": args.ai,
        "masked": args.mask,
        "ai_report": ai_report,
    }
    json_path = out_dir / f"trace-{safe_key}-{stamp}.json"
    md_path = out_dir / f"trace-{safe_key}-{stamp}.md"

    json_path.write_text(json.dumps(bundle, ensure_ascii=False, indent=2), encoding="utf-8")
    md_path.write_text(render_markdown_report(inc_key, incident, ctx, trace_data, evaluation, ai_report, args.ai, args.mask), encoding="utf-8")

    print_console_report(inc_key, incident, ctx, trace_data, evaluation, ai_report, md_path, json_path, show_templates=args.note)

    bundle["md_path"] = str(md_path)
    bundle["json_path"] = str(json_path)
    return bundle


def run_batch(args: argparse.Namespace, seen_keys: set[str]) -> list[dict[str, Any]]:
    out_dir = PROJECT_ROOT / "reports"
    out_dir.mkdir(exist_ok=True)

    client = None if args.mock else create_mp_client()
    cached_incidents: list[dict[str, Any]] | None = None
    targets: list[str] = list(args.incidents or [])

    if args.mock and not targets:
        targets = ["MOCK"]
    elif args.latest and args.latest > 0:
        cached_incidents = client.list_incidents(hours=args.lookback_hours, limit=200) or []
        filtered = cached_incidents
        if args.status:
            want = args.status.strip().lower()
            filtered = [i for i in filtered if str(i.get("status", "")).strip().lower() == want]
        skip_pats = load_ignored_incident_patterns()
        for inc in filtered:
            inc_name_l = str(inc.get("name", "")).lower()
            if any(p in inc_name_l for p in skip_pats):
                continue
            key = str(inc.get("key") or inc.get("id") or "")
            if key and key not in seen_keys and key not in targets:
                targets.append(key)
            if len(targets) >= args.latest:
                break
    elif targets and not args.mock:
        if any(not UUID_RE.match(t) for t in targets):
            cached_incidents = client.list_incidents(hours=args.lookback_hours, limit=200) or []

    if not targets:
        print(f"{C_DIM}[{time.strftime('%H:%M:%S')}] Không có incident mới nào cần trace.{C_RESET}")
        return []

    results: list[dict[str, Any]] = []
    for idx, t in enumerate(targets, 1):
        print(f"\n{C_CYAN}>>> [{idx}/{len(targets)}] Đang trace {t} ...{C_RESET}")
        try:
            res = trace_single_incident(client, t, args, out_dir, cached_incidents)
            seen_keys.add(res["incident_key"])
            seen_keys.add(t)
            results.append(res)
        except Exception as exc:
            print(f"{C_RED}[ERROR] Lỗi khi trace {t}: {exc}{C_RESET}")
            results.append({"target": t, "error": str(exc)})

    if len(results) >= 2:
        print_batch_summary(results)
    return results


def _reload_env(path: Path) -> None:
    """Đọc lại .env mỗi chu kỳ watch để cập nhật MP_COOKIE mới mà không cần tắt script."""
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ[k.strip()] = v.strip().strip('"').strip("'")


def _load_seen_keys(state_path: Path) -> set[str]:
    if not state_path.exists():
        return set()
    try:
        data = json.loads(state_path.read_text(encoding="utf-8"))
        return set(data) if isinstance(data, list) else set()
    except Exception:
        return set()


def _save_seen_keys(state_path: Path, keys: set[str]) -> None:
    try:
        state_path.parent.mkdir(exist_ok=True)
        # Giữ tối đa 500 mã gần nhất
        state_path.write_text(json.dumps(sorted(keys)[-500:], ensure_ascii=False, indent=2), encoding="utf-8")
    except Exception:
        pass


def main() -> None:
    sys.stdout.reconfigure(encoding="utf-8")
    _enable_win_ansi()
    load_env(_resolve_env_file())

    ap = argparse.ArgumentParser(description="MaxPatrol 10 Read-Only Deep Incident Tracer (PowerShell Console)")
    ap.add_argument("incidents", nargs="*", help="1 hoặc nhiều mã incident (VD: INC-147745 INC-147740 INC-147738)")
    ap.add_argument("--latest", type=int, default=0, help="Tự động lấy và trace N incident mới nhất (VD: --latest 3)")
    ap.add_argument("--status", default=None, help="Lọc trạng thái khi dùng --latest (VD: New, InProgress)")
    ap.add_argument("--watch", type=int, default=0, help="Chế độ giám sát liên tục: tự quét lại sau mỗi N giây (VD: --watch 60)")
    ap.add_argument("--lookback-hours", type=int, default=72, help="Số giờ tìm mã INC (mặc định: 72)")
    ap.add_argument("--before-mins", type=int, default=30, help="Truy vết trước thời điểm sự cố bao nhiêu phút (mặc định: 30)")
    ap.add_argument("--after-mins", type=int, default=10, help="Truy vết sau thời điểm sự cố bao nhiêu phút (mặc định: 10)")
    ap.add_argument("--limit", type=int, default=50, help="Số event tối đa mỗi câu PDQL (mặc định: 50)")
    ap.add_argument("--ai", choices=["none", "gemini", "ollama"], default="none", help="Backend AI bổ sung (mặc định: none)")
    ap.add_argument("--model", default=None, help="Tên model AI (mặc định: gemini-2.5-flash hoặc OLLAMA_MODEL)")
    ap.add_argument("--mask", action="store_true", help="Ẩn danh Host/IP/User trước khi gửi Cloud LLM rồi giải mã ngược lại")
    ap.add_argument("--vt", action="store_true", help="Tự động tra cứu VirusTotal cho IP Public / Domain / Hash (cần VT_API_KEY trong .env)")
    ap.add_argument("--note", action="store_true", help="Hiển thị thêm mẫu Note đóng Case & mẫu thông báo IT/Security (mặc định ẩn cho gọn)")
    ap.add_argument("--list", action="store_true", help="Chỉ liệt kê danh sách Incident gần nhất")
    ap.add_argument("--mock", action="store_true", help="Chạy thử với dữ liệu giả lập (không kết nối SIEM)")
    ap.add_argument("--mock-scenario", choices=["linux", "nemesiis", "falco"], default="linux", help="Chọn kịch bản dữ liệu giả lập cho --mock (mặc định: linux)")
    args = ap.parse_args()

    if args.list:
        client = create_mp_client()
        incidents = client.list_incidents(hours=args.lookback_hours, limit=args.limit) or []
        print(json.dumps(incidents, ensure_ascii=False, indent=2))
        return

    if not args.mock and not args.incidents and not args.latest:
        ap.error("Cần truyền mã incident (VD: INC-147745 INC-147740), hoặc --latest 3, hoặc --list / --mock.")

    state_path = PROJECT_ROOT / "reports" / ".traced_incidents.json"
    env_path = _resolve_env_file()

    if args.watch and args.watch > 0:
        if not args.latest:
            args.latest = 5
        seen_keys = _load_seen_keys(state_path)
        print(f"{C_BOLD}{C_CYAN}{'═' * 78}{C_RESET}")
        print(f"  {C_BOLD}CHẾ ĐỘ GIÁM SÁT TỰ ĐỘNG (READ-ONLY) — Quét mỗi {args.watch} giây{C_RESET}")
        print(f"  {C_DIM}Tự động trace & in báo cáo màu trên PowerShell | Nhấn Ctrl+C để dừng{C_RESET}")
        print(f"{C_BOLD}{C_CYAN}{'═' * 78}{C_RESET}")
        try:
            while True:
                _reload_env(env_path)
                try:
                    run_batch(args, seen_keys)
                    _save_seen_keys(state_path, seen_keys)
                except urllib.error.HTTPError as exc:
                    if exc.code in (401, 403):
                        print(f"{C_RED}[{time.strftime('%H:%M:%S')}] [COOKIE HẾT HẠN - HTTP {exc.code}] Gõ 'socenv' dán MP_COOKIE mới rồi Ctrl+S — script tự chạy tiếp!{C_RESET}")
                    else:
                        print(f"{C_RED}[{time.strftime('%H:%M:%S')}] [LỖI SIEM] HTTP {exc.code}: {exc}{C_RESET}")
                except json.JSONDecodeError:
                    print(f"{C_RED}[{time.strftime('%H:%M:%S')}] [COOKIE HẾT HẠN] SIEM trả về trang đăng nhập — gõ 'socenv' dán MP_COOKIE mới rồi Ctrl+S!{C_RESET}")
                except Exception as exc:
                    print(f"{C_RED}[{time.strftime('%H:%M:%S')}] [LỖI] {exc}{C_RESET}")
                time.sleep(args.watch)
        except KeyboardInterrupt:
            print("\nĐã dừng chế độ giám sát.")
    else:
        seen_keys = set()
        run_batch(args, seen_keys)


if __name__ == "__main__":
    main()
