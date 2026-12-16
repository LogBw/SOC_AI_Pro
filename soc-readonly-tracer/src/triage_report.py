"""
Chạy định kỳ: lấy incident mới từ MaxPatrol SIEM (read-only), chấm điểm sơ bộ
mức độ tác hại bằng heuristic, xuất báo cáo Markdown + JSON vào thư mục reports/.

Báo cáo này là bước lọc nhanh. Phân tích sâu do AI SOC (skill soc-triage)
thực hiện. Script KHÔNG thay đổi gì trên SIEM/SOAR.

  python triage_report.py --hours 1
"""
from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

from mp_readonly import MaxPatrolReadOnly

# Từ khóa -> điểm cộng (tên/category incident). Tùy chỉnh theo môi trường của bạn.
KEYWORDS = {
    "ransom": 40, "encrypt": 25, "mimikatz": 40, "lsass": 35, "credential": 25,
    "dcsync": 40, "golden": 40, "kerberoast": 30, "lateral": 30, "psexec": 25,
    "exfil": 35, "c2": 35, "beacon": 30, "cobalt": 40, "webshell": 40,
    "privilege": 25, "admin": 15, "brute": 15, "scan": 5, "malware": 30,
    "phishing": 20, "persistence": 25, "defense evasion": 25, "log clear": 30,
}
SEVERITY_BASE = {"high": 40, "medium": 25, "low": 10, "critical": 55}
CRITICAL_ASSET_HINTS = ["dc", "domain", "ad-", "sql", "db", "backup", "esxi", "vcenter", "core", "bank", "erp"]


def score(inc: dict) -> tuple[int, str, list[str]]:
    reasons = []
    s = SEVERITY_BASE.get(str(inc.get("severity", "")).lower(), 15)
    reasons.append(f"severity SIEM={inc.get('severity', 'n/a')} (+{s})")
    text = json.dumps(inc, ensure_ascii=False).lower()
    for kw, pts in KEYWORDS.items():
        if kw in text:
            s += pts
            reasons.append(f"từ khóa '{kw}' (+{pts})")
    if any(h in text for h in CRITICAL_ASSET_HINTS):
        s += 15
        reasons.append("liên quan tài sản quan trọng (+15)")
    s = min(s, 100)
    level = "CRITICAL" if s >= 80 else "HIGH" if s >= 60 else "MEDIUM" if s >= 35 else "LOW"
    return s, level, reasons


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--hours", type=int, default=1)
    ap.add_argument("--limit", type=int, default=100)
    a = ap.parse_args()

    c = MaxPatrolReadOnly()
    incidents = c.list_incidents(a.hours, a.limit) or []
    rows = []
    for inc in incidents:
        s, lvl, why = score(inc)
        rows.append({"score": s, "level": lvl, "reasons": why, "incident": inc})
    rows.sort(key=lambda r: r["score"], reverse=True)

    out = Path(__file__).resolve().parent.parent / "reports"
    out.mkdir(exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    (out / f"triage-{stamp}.json").write_text(json.dumps(rows, ensure_ascii=False, indent=2), encoding="utf-8")

    md = [f"# Báo cáo triage sơ bộ – {time.strftime('%Y-%m-%d %H:%M')}",
          f"Khoảng thời gian: {a.hours}h gần nhất – {len(rows)} incident\n",
          "| Mức | Điểm | Key | Tên | Trạng thái | Lý do |", "|---|---|---|---|---|---|"]
    for r in rows:
        i = r["incident"]
        md.append(f"| {r['level']} | {r['score']} | {i.get('key', '')} | {i.get('name', '')} | "
                  f"{i.get('status', '')} | {'; '.join(r['reasons'])} |")
    md.append("\n> Điểm heuristic chỉ để ưu tiên. Hãy dùng AI SOC (skill soc-triage) để phân tích sâu các case HIGH/CRITICAL.")
    path = out / f"triage-{stamp}.md"
    path.write_text("\n".join(md), encoding="utf-8")
    print(f"Đã ghi {path}")


if __name__ == "__main__":
    main()
