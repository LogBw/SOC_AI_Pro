"""Read-only deep payload forensics and OPSEC-safe Threat Intelligence enrichment.

Never sends private IPs, internal hostnames, credentials, or raw logs externally.
"""
from __future__ import annotations

import base64
from ipaddress import ip_address
import json
import os
from pathlib import Path
import re
import ssl
import time
import urllib.parse
import urllib.request

from runtime_paths import backend_dir
from trace_fast import safe

_VT_CACHE: dict[str, tuple[float, dict]] = {}
_VT_TTL = 3600

INTERNAL_TLDS = (".local", ".internal", ".corp", ".lan", ".home", ".localhost", ".invalid", ".arpa")

PS_ENC_RE = re.compile(
    r"(?i)\b(?:powershell(?:\.exe)?|pwsh(?:\.exe)?)\b[^\r\n]*?\s-(?:e|en|enc|encodedcommand)\s+([A-Za-z0-9+/=]{16,})"
)
B64_PIPE_RE = re.compile(
    r"(?i)\b(?:echo|printf)\s+['\"]?([A-Za-z0-9+/=]{16,})['\"]?\s*\|\s*(?:base64\s+-d|openssl\s+enc\s+-base64\s+-d)"
)
URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.I)
IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b")
DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,15})\b", re.I)
SHA256_RE = re.compile(r"\b[a-f0-9]{64}\b", re.I)
SHA1_RE = re.compile(r"\b[a-f0-9]{40}\b", re.I)
MD5_RE = re.compile(r"\b[a-f0-9]{32}\b", re.I)

BEHAVIOR_RULES: tuple[tuple[str, str, str, re.Pattern[str]], ...] = (
    ("T1059.001", "high", "PowerShell encoded/obfuscated execution",
     re.compile(r"(?i)\b(?:powershell|pwsh)\b[^\r\n]*-(?:e|en|enc|encodedcommand)\b|\b(?:iex|invoke-expression|frombase64string)\b")),
    ("T1105", "high", "Remote payload download / ingress tool transfer",
     re.compile(r"(?i)\b(?:downloadstring|downloadfile|invoke-webrequest|iwr|certutil[^\r\n]*-urlcache|bitsadmin[^\r\n]*/transfer)\b|(?:curl|wget)[^\r\n]*\|\s*(?:ba)?sh\b")),
    ("T1059.004", "high", "Interactive / reverse shell primitive",
     re.compile(r"(?i)/dev/tcp/[0-9.]+/\d+|\bnc(?:at)?\b[^\r\n]*\s-e\s|\bsocat\b[^\r\n]*exec:|python[23]?\s+-c[^\r\n]*(?:socket|pty\.spawn)")),
    ("T1003", "critical", "Credential dumping / sensitive store access",
     re.compile(r"(?i)\b(?:mimikatz|sekurlsa|lsadump|procdump(?:64)?|comsvcs\.dll[^\r\n]*minidump)\b|/etc/shadow\b")),
    ("T1053", "medium", "Scheduled task / cron persistence",
     re.compile(r"(?i)\bschtasks(?:\.exe)?\b[^\r\n]*/create\b|\bcrontab\b|\b/etc/cron(?:\.d|\.daily|\.hourly)?/")),
    ("T1543", "medium", "Service / systemd persistence",
     re.compile(r"(?i)\bsc(?:\.exe)?\b[^\r\n]*(?:create|config)\b|\bsystemctl\s+enable\b")),
    ("T1562", "high", "Security control / backup tampering",
     re.compile(r"(?i)\b(?:vssadmin[^\r\n]*delete\s+shadows|set-mppreference[^\r\n]*-disablerealtimemonitoring|ufw\s+disable|iptables\s+-f|setenforce\s+0)\b")),
    ("T1611", "critical", "Container escape / memory-backed execution",
     re.compile(r"(?i)\b(?:memfd_create|nsenter)\b|/var/run/docker\.sock|/proc/[0-9*]+/root")),
    ("T1070", "medium", "Indicator / log clearing",
     re.compile(r"(?i)\b(?:wevtutil\s+cl|clear-eventlog|history\s+-c|rm\s+-rf\s+/var/log)\b")),
)


def load_whitelist(root: Path | None = None) -> set[str]:
    base = root or backend_dir()
    p = base / "ioc_whitelist.json"
    if not p.is_file():
        return set()
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(data, list):
            return {str(x).strip().lower() for x in data if x}
        if isinstance(data, dict):
            vals = data.get("ips") or data.get("whitelist") or data.get("items") or []
            return {str(x).strip().lower() for x in vals if x}
    except (OSError, json.JSONDecodeError, TypeError):
        return set()
    return set()


def load_local_ti(root: Path | None = None) -> dict[str, dict]:
    base = root or backend_dir()
    p = base / "knowledge" / "local_ti.json"
    if not p.is_file():
        return {}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return {str(k).strip().lower(): v for k, v in data.items() if isinstance(v, dict)}
    except (OSError, json.JSONDecodeError, TypeError):
        return {}
    return {}


def is_public_ip(val: str) -> bool:
    try:
        addr = ip_address(val.strip())
    except ValueError:
        return False
    return bool(addr.is_global)


NON_DOMAIN_TLDS = {
    "exe", "dll", "ps1", "sh", "py", "log", "txt", "json", "xml", "xlsx", "zip", "gz", "conf",
    "webclient", "request", "urlopen", "system", "spawn", "service", "socket", "local", "internal",
    "corp", "lan", "home", "localhost", "invalid", "arpa", "identifier",
}


def is_public_domain(val: str) -> bool:
    d = val.strip().lower().rstrip(".")
    if not d or len(d) > 253 or d.endswith(INTERNAL_TLDS):
        return False
    tld = d.rsplit(".", 1)[-1]
    if tld in NON_DOMAIN_TLDS:
        return False
    return bool(DOMAIN_RE.fullmatch(d))


def _decode_b64(token: str, utf16: bool = False) -> str | None:
    padded = token.strip() + "=" * ((4 - len(token.strip()) % 4) % 4)
    try:
        raw = base64.b64decode(padded, validate=True)
    except Exception:
        return None
    if not raw or len(raw) > 8192:
        return None
    encodings = ("utf-16le", "utf-8") if utf16 else ("utf-8", "utf-16le")
    for enc in encodings:
        try:
            text = raw.decode(enc)
        except UnicodeDecodeError:
            continue
        printable = sum(ch.isprintable() or ch in "\r\n\t" for ch in text)
        if text and printable / len(text) >= 0.85:
            return safe(text)[:1000]
    return None


def decode_payloads(text: str) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    if not text:
        return out
    for m in PS_ENC_RE.finditer(text):
        dec = _decode_b64(m.group(1), utf16=True)
        if dec:
            out.append({"encoding": "powershell_base64", "decoded": dec})
    for m in B64_PIPE_RE.finditer(text):
        dec = _decode_b64(m.group(1), utf16=False)
        if dec:
            out.append({"encoding": "shell_base64", "decoded": dec})
    return out[:6]


def extract_iocs(texts: list[str], whitelist: set[str] | None = None) -> list[dict[str, str]]:
    wl = whitelist if whitelist is not None else load_whitelist()
    seen: set[tuple[str, str]] = set()
    items: list[dict[str, str]] = []

    def add(kind: str, val: str) -> None:
        v = val.strip().lower()
        if not v or v in wl or (kind, v) in seen:
            return
        seen.add((kind, v))
        items.append({"type": kind, "value": v})

    for t in texts:
        if not t:
            continue
        for u in URL_RE.findall(t):
            host = urllib.parse.urlsplit(u).hostname or ""
            if is_public_ip(host):
                add("ip", host)
            elif is_public_domain(host):
                add("domain", host)
        for ip in IPV4_RE.findall(t):
            if is_public_ip(ip):
                add("ip", ip)
        for dom in DOMAIN_RE.findall(t):
            if is_public_domain(dom):
                add("domain", dom)
        for h in SHA256_RE.findall(t):
            add("hash", h)
        for h in SHA1_RE.findall(t):
            add("hash", h)
        for h in MD5_RE.findall(t):
            add("hash", h)
    return items[:20]


def analyze_state(state: dict, whitelist: set[str] | None = None) -> dict:
    """Run offline payload decoding, MITRE behavioral matching, and IOC extraction."""
    wl = whitelist if whitelist is not None else load_whitelist()
    texts: list[str] = []
    for a in state.get("anchors", []):
        for k in ("cmd", "parent", "query", "object", "path", "sha256", "src", "dst"):
            if a.get(k):
                texts.append(str(a[k]))
    for f in state.get("files", []):
        for k in ("origin", "sha256", "path"):
            if f.get(k):
                texts.append(str(f[k]))
    for block in state.get("context", {}).values():
        if isinstance(block, list):
            for r in block[:20]:
                if isinstance(r, dict):
                    for k in ("cmd", "parent", "query", "object", "path"):
                        if r.get(k):
                            texts.append(str(r[k]))

    decoded: list[dict[str, str]] = []
    for t in texts:
        decoded.extend(decode_payloads(t))
    all_texts = texts + [d["decoded"] for d in decoded]

    techniques: list[dict[str, str]] = []
    seen_tech: set[str] = set()
    for tid, sev, desc, rx in BEHAVIOR_RULES:
        if tid in seen_tech:
            continue
        for t in all_texts:
            if rx.search(t):
                seen_tech.add(tid)
                techniques.append({"technique": tid, "severity": sev, "description": desc})
                break

    iocs = extract_iocs(all_texts, whitelist=wl)
    return {
        "decoded_payloads": decoded[:6],
        "mitre_techniques": techniques,
        "public_iocs": iocs,
    }


def _vt_lookup(ioc: dict[str, str], api_key: str) -> dict:
    cache_key = f"{ioc['type']}:{ioc['value']}"
    now = time.time()
    cached = _VT_CACHE.get(cache_key)
    if cached and (now - cached[0]) < _VT_TTL:
        return cached[1]
    ep_map = {"ip": "ip_addresses", "domain": "domains", "hash": "files"}
    ep = ep_map.get(ioc["type"])
    if not ep:
        return {"source": "virustotal", "status": "unsupported"}
    url = f"https://www.virustotal.com/api/v3/{ep}/{urllib.parse.quote(ioc['value'], safe='')}"
    req = urllib.request.Request(url, method="GET", headers={"x-apikey": api_key, "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, context=ssl.create_default_context(), timeout=15) as resp:
            body = json.loads(resp.read().decode("utf-8"))
        stats = body.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        mal = int(stats.get("malicious", 0))
        susp = int(stats.get("suspicious", 0))
        res = {"source": "virustotal", "status": "ok", "malicious": mal, "suspicious": susp,
               "verdict": "malicious" if mal >= 3 else ("suspicious" if mal + susp > 0 else "clean")}
        _VT_CACHE[cache_key] = (now, res)
        return res
    except Exception as exc:
        return {"source": "virustotal", "status": "error", "error": type(exc).__name__}


def _misp_lookup(ioc: dict[str, str], misp_url: str, misp_key: str) -> dict:
    url = misp_url.rstrip("/") + "/attributes/restSearch"
    payload = json.dumps({"value": ioc["value"], "limit": 10, "enforceWarninglist": True}).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        method="POST",
        headers={"Authorization": misp_key, "Accept": "application/json", "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, context=ssl.create_default_context(), timeout=15) as resp:
            body = json.loads(resp.read().decode("utf-8"))
        attrs = body.get("response", {}).get("Attribute", [])
        return {
            "source": "misp",
            "status": "ok",
            "hits": len(attrs),
            "verdict": "malicious" if attrs else "not_found",
            "categories": sorted({str(a.get("category", "")) for a in attrs if a.get("category")})[:5],
        }
    except Exception as exc:
        return {"source": "misp", "status": "error", "error": type(exc).__name__}


def enrich_iocs(
    iocs: list[dict[str, str]],
    *,
    enable_vt: bool = False,
    enable_misp: bool = False,
    mock: bool = False,
    root: Path | None = None,
    vt_fn=_vt_lookup,
    misp_fn=_misp_lookup,
) -> list[dict]:
    """Enrich public IOCs via local TI, optional MISP, and optional VT (strictly read-only)."""
    if not iocs:
        return []
    local_ti = load_local_ti(root)
    vt_key = os.environ.get("VT_API_KEY", "").strip()
    misp_url = os.environ.get("MISP_URL", "").strip()
    misp_key = os.environ.get("MISP_KEY", "").strip()

    enriched: list[dict] = []
    vt_calls = 0
    for item in iocs[:10]:
        val = item["value"].lower()
        kind = item["type"]
        if kind == "ip" and not is_public_ip(val):
            continue
        if kind == "domain" and not is_public_domain(val):
            continue
        entry: dict = {"type": kind, "value": val, "findings": []}
        if val in local_ti:
            hit = local_ti[val]
            entry["findings"].append({"source": "local_ti", "verdict": hit.get("verdict", "suspicious"), "note": safe(hit.get("note", ""))})
        if not mock:
            if enable_misp and misp_url and misp_key:
                entry["findings"].append(misp_fn(item, misp_url, misp_key))
            if enable_vt and vt_key and vt_calls < 4:
                vt_calls += 1
                entry["findings"].append(vt_fn(item, vt_key))
        enriched.append(entry)
    return enriched
