"""
Mini-SOAR Automation Engine (Zero Dependencies — Python stdlib).

Implements the exact same SOAR playbook as workflows/siem_ioc_enrichment_telegram.json:
  SIEM Webhook Payload -> Extract Public IOCs (IP/Domain/SHA256)
    -> Enrich via VirusTotal v3 + AbuseIPDB v2 (or --mock offline mode)
    -> Calculate Composite Risk Score -> Route to Telegram if >= threshold.

Usage:
  # Offline demo (no Docker / API keys required)
  python src/mini_soar_runner.py --payload samples/siem_alert_payload.json --mock

  # Run as local HTTP Webhook listener (POST http://127.0.0.1:8088/webhook/siem-alert)
  python src/mini_soar_runner.py --serve --port 8088 --mock
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|io|xyz|top|ru|cn|info|biz|cc|me|co|cloud|online|site|pw|su|pro)\b", re.I)
IGNORED_DOMAINS = ("microsoft.com", "windowsupdate.com", "corp.local", "example.local")

MOCK_TI_DB: dict[str, dict[str, Any]] = {
    "198.51.100.77": {"vt_malicious": 14, "vt_suspicious": 3, "vt_total": 92, "abuse_score": 96, "country": "NL", "isp": "Bulletproof Hosting Ltd"},
    "203.0.113.10": {"vt_malicious": 0, "vt_suspicious": 0, "vt_total": 92, "abuse_score": 0, "country": "US", "isp": "Cloudflare / Benign CDN"},
    "evil-c2-stage.xyz": {"vt_malicious": 11, "vt_suspicious": 2, "vt_total": 90},
    "44d88612fea8a8f36de82e1278abb02f44d88612fea8a8f36de82e1278abb02f": {"vt_malicious": 58, "vt_suspicious": 0, "vt_total": 72},
}


def is_public_ipv4(ip: str) -> bool:
    try:
        addr = ipaddress.IPv4Address(ip)
        # Treat RFC 5737 TEST-NET ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) as public for lab demos
        test_nets = (
            ipaddress.IPv4Network("192.0.2.0/24"),
            ipaddress.IPv4Network("198.51.100.0/24"),
            ipaddress.IPv4Network("203.0.113.0/24"),
        )
        if any(addr in net for net in test_nets):
            return True
        return addr.is_global
    except ValueError:
        return False


def extract_iocs(payload: dict[str, Any]) -> dict[str, list[str]]:
    raw = json.dumps(payload, ensure_ascii=False)
    ips = sorted({ip for ip in IPV4_RE.findall(raw) if is_public_ipv4(ip)})
    hashes = sorted({h.lower() for h in SHA256_RE.findall(raw)})
    domains = sorted({
        d.lower() for d in DOMAIN_RE.findall(raw)
        if not any(d.lower().endswith(sfx) for sfx in IGNORED_DOMAINS)
    })
    return {"ips": ips, "domains": domains, "hashes": hashes}


def query_virustotal(ioc_type: str, value: str, mock: bool = False) -> dict[str, Any]:
    if mock:
        hit = MOCK_TI_DB.get(value, {"vt_malicious": 0, "vt_suspicious": 0, "vt_total": 90})
        return {"malicious": hit.get("vt_malicious", 0), "suspicious": hit.get("vt_suspicious", 0), "total": hit.get("vt_total", 90), "source": "mock"}
    api_key = os.environ.get("VT_API_KEY", "").strip()
    if not api_key:
        return {"malicious": 0, "suspicious": 0, "total": 0, "error": "VT_API_KEY not set"}
    ep = {"ip": "ip_addresses", "domain": "domains", "hash": "files"}[ioc_type]
    req = urllib.request.Request(
        f"https://www.virustotal.com/api/v3/{ep}/{urllib.parse.quote(value)}",
        headers={"x-apikey": api_key, "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            stats = json.loads(resp.read()).get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        return {
            "malicious": int(stats.get("malicious", 0)),
            "suspicious": int(stats.get("suspicious", 0)),
            "total": sum(int(v) for v in stats.values()),
            "source": "live",
        }
    except Exception as exc:
        return {"malicious": 0, "suspicious": 0, "total": 0, "error": str(exc)}


def query_abuseipdb(ip: str, mock: bool = False) -> dict[str, Any]:
    if mock:
        hit = MOCK_TI_DB.get(ip, {"abuse_score": 0, "country": "N/A", "isp": "Unknown"})
        return {"abuse_score": hit.get("abuse_score", 0), "country": hit.get("country", "N/A"), "isp": hit.get("isp", "Unknown"), "source": "mock"}
    api_key = os.environ.get("ABUSEIPDB_API_KEY", "").strip()
    if not api_key:
        return {"abuse_score": 0, "country": "N/A", "isp": "N/A", "error": "ABUSEIPDB_API_KEY not set"}
    url = f"https://api.abuseipdb.com/api/v2/check?{urllib.parse.urlencode({'ipAddress': ip, 'maxAgeInDays': 90})}"
    req = urllib.request.Request(url, headers={"Key": api_key, "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            data = json.loads(resp.read()).get("data", {})
        return {
            "abuse_score": int(data.get("abuseConfidenceScore", 0)),
            "country": str(data.get("countryCode") or "N/A"),
            "isp": str(data.get("isp") or "N/A"),
            "source": "live",
        }
    except Exception as exc:
        return {"abuse_score": 0, "country": "N/A", "isp": "N/A", "error": str(exc)}


def send_telegram(message: str, mock: bool = False) -> dict[str, Any]:
    if mock:
        return {"delivered": True, "mode": "mock_console"}
    token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
    chat_id = os.environ.get("TELEGRAM_CHAT_ID", "").strip()
    if not token or not chat_id:
        return {"delivered": False, "error": "TELEGRAM_BOT_TOKEN or TELEGRAM_CHAT_ID not set"}
    data = urllib.parse.urlencode({"chat_id": chat_id, "text": message}).encode("utf-8")
    req = urllib.request.Request(f"https://api.telegram.org/bot{token}/sendMessage", data=data, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return {"delivered": resp.status == 200, "status": resp.status}
    except Exception as exc:
        return {"delivered": False, "error": str(exc)}


def process_siem_alert(payload: dict[str, Any], threshold: int = 50, mock: bool = False) -> dict[str, Any]:
    iocs = extract_iocs(payload)
    enrichments: list[dict[str, Any]] = []
    max_risk = 0

    for ip in iocs["ips"][:5]:
        vt = query_virustotal("ip", ip, mock=mock)
        ab = query_abuseipdb(ip, mock=mock)
        score = min(100, vt["malicious"] * 12 + round(ab["abuse_score"] * 0.6))
        max_risk = max(max_risk, score)
        enrichments.append({"type": "ip", "value": ip, "vt": vt, "abuseipdb": ab, "risk_score": score})

    for dom in iocs["domains"][:5]:
        vt = query_virustotal("domain", dom, mock=mock)
        score = min(100, vt["malicious"] * 12 + vt["suspicious"] * 5)
        max_risk = max(max_risk, score)
        enrichments.append({"type": "domain", "value": dom, "vt": vt, "risk_score": score})

    for h in iocs["hashes"][:5]:
        vt = query_virustotal("hash", h, mock=mock)
        score = min(100, vt["malicious"] * 10)
        max_risk = max(max_risk, score)
        enrichments.append({"type": "hash", "value": h, "vt": vt, "risk_score": score})

    if max_risk >= 75:
        verdict = "CRITICAL — BLOCK IOC & ISOLATE/TRIAGE HOST IMMEDIATELY"
    elif max_risk >= threshold:
        verdict = "HIGH — VERIFY & BLOCK ON PERIMETER FW/WAF"
    else:
        verdict = "LOW — BELOW THRESHOLD (LOGGED ONLY, NO TELEGRAM ESCALATION)"

    should_notify = max_risk >= threshold
    lines = [
        f"[SOC MINI-SOAR ALERT] {payload.get('incident_id', 'INC-N/A')}",
        f"Rule     : {payload.get('rule_name', 'N/A')} ({payload.get('severity', 'N/A')})",
        f"Host     : {payload.get('host', 'N/A')}",
        f"Risk     : {max_risk}/100 -> {verdict}",
        "IOCs Enriched:",
    ]
    for e in enrichments:
        vt_str = f"VT {e['vt']['malicious']}/{e['vt']['total']} mal"
        ab_str = f" | AbuseIPDB {e['abuseipdb']['abuse_score']}% ({e['abuseipdb']['country']})" if "abuseipdb" in e else ""
        lines.append(f"  - [{e['type'].upper()}] {e['value']} -> {vt_str}{ab_str} (score={e['risk_score']})")
    if not enrichments:
        lines.append("  - No external public IOCs found")
    lines.append("Recommended Action: Block malicious IOCs on FW/WAF and verify host process/login telemetry.")
    tg_message = "\n".join(lines)

    tg_result = send_telegram(tg_message, mock=mock) if should_notify else {"delivered": False, "reason": "below_threshold"}
    return {
        "incident_id": payload.get("incident_id", "INC-N/A"),
        "iocs": iocs,
        "enrichments": enrichments,
        "risk_score": max_risk,
        "threshold": threshold,
        "verdict": verdict,
        "notified": should_notify,
        "telegram_result": tg_result,
        "telegram_message": tg_message,
    }


def run_webhook_server(host: str, port: int, threshold: int, mock: bool) -> None:
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            try:
                payload = json.loads(raw.decode("utf-8"))
            except json.JSONDecodeError:
                self.send_response(400)
                self.end_headers()
                self.wfile.write(b'{"error":"invalid json"}')
                return
            result = process_siem_alert(payload, threshold=threshold, mock=mock)
            print("\n" + result["telegram_message"] + "\n")
            body = json.dumps(result, ensure_ascii=False, indent=2).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)

    print(f"Mini-SOAR Webhook listening on http://{host}:{port}/webhook/siem-alert (mock={mock}, threshold={threshold})")
    HTTPServer((host, port), Handler).serve_forever()


def main() -> None:
    sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser(description="Mini-SOAR Automation Runner (SIEM Webhook -> VT/AbuseIPDB -> Telegram)")
    ap.add_argument("--payload", help="Path to SIEM JSON alert payload file")
    ap.add_argument("--serve", action="store_true", help="Start local HTTP webhook server")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8088)
    ap.add_argument("--threshold", type=int, default=int(os.environ.get("RISK_THRESHOLD", "50")))
    ap.add_argument("--mock", action="store_true", help="Run offline with simulated Threat Intel responses")
    args = ap.parse_args()

    if args.serve:
        run_webhook_server(args.host, args.port, args.threshold, args.mock)
        return

    if not args.payload:
        ap.error("Provide --payload <file.json> or --serve")

    payload = json.loads(Path(args.payload).read_text(encoding="utf-8"))
    result = process_siem_alert(payload, threshold=args.threshold, mock=args.mock)
    print(result["telegram_message"])
    print(f"\n[Routing] Notified={result['notified']} | Status={result['telegram_result']}")


if __name__ == "__main__":
    main()
