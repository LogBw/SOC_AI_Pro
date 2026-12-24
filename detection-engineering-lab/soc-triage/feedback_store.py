"""Explicit analyst-confirmed feedback. Offline SQLite; never writes to SIEM."""
import argparse
import re
import sqlite3
from pathlib import Path

DB=Path(__file__).with_name("knowledge")/"feedback.sqlite3"
PATTERNS={"oracle_identity","apparmor_status","trivy_link","rpm_cert","fping_single","exchange_health","loopback_health","traps_forensics","oracle_ahf","node_build","apt_random_delay","uyuni_script","sigterm"}
VERDICTS={"TP","FP","BP"}
TOKEN=re.compile(r"[A-Za-z0-9_:.\-]{1,160}")


def validate(incident,rule,host,pattern,verdict,reference):
    if not re.fullmatch(r"INC-[0-9]+",incident,re.I):
        raise ValueError("Mã INC không hợp lệ")
    if not all(TOKEN.fullmatch(x) for x in (rule,host,reference)):
        raise ValueError("Chỉ nhập ID/rule/hostname/reference; không nhập credential hoặc raw log")
    if pattern not in PATTERNS or verdict not in VERDICTS:
        raise ValueError("Pattern hoặc verdict không hợp lệ")


def record(incident,rule,host,pattern,verdict,reference,db=DB):
    validate(incident,rule,host,pattern,verdict,reference)
    db=Path(db)
    db.parent.mkdir(parents=True,exist_ok=True)
    with sqlite3.connect(db,timeout=2) as c:
        c.execute("""CREATE TABLE IF NOT EXISTS feedback (
            incident TEXT NOT NULL, rule TEXT NOT NULL, host TEXT NOT NULL,
            pattern TEXT NOT NULL, verdict TEXT NOT NULL, reference TEXT NOT NULL,
            confirmed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY(incident,rule,host,pattern))""")
        # Corrections replace the previous verdict for this exact incident/pattern.
        c.execute("""INSERT INTO feedback(incident,rule,host,pattern,verdict,reference) VALUES(?,?,?,?,?,?)
            ON CONFLICT(incident,rule,host,pattern) DO UPDATE SET verdict=excluded.verdict,
            reference=excluded.reference,confirmed_at=CURRENT_TIMESTAMP""",
            (incident.upper(),rule.lower(),host.lower(),pattern,verdict,reference))


def history(rule,host,pattern,exclude_incident="",db=DB):
    db=Path(db)
    if not db.is_file(): return {}
    try:
        with sqlite3.connect(db.resolve().as_uri()+"?mode=ro",uri=True,timeout=0.2) as c:
            return dict(c.execute("""SELECT verdict,COUNT(*) FROM feedback
                  WHERE rule=? AND host=? AND pattern=? AND incident<>? GROUP BY verdict""",
                  (rule.lower(),host.lower(),pattern,exclude_incident.upper())))
    except sqlite3.Error:
        return {}


def main():
    ap=argparse.ArgumentParser(description="Lưu kết quả analyst đã xác minh (chỉ local)")
    ap.add_argument("incident")
    ap.add_argument("--rule",required=True)
    ap.add_argument("--host",required=True)
    ap.add_argument("--pattern",choices=sorted(PATTERNS),required=True)
    ap.add_argument("--verdict",choices=sorted(VERDICTS),required=True)
    ap.add_argument("--reference",required=True,help="ID ticket/bằng chứng xác nhận, không raw log")
    ap.add_argument("--confirm",action="store_true",help="Analyst xác nhận nhãn và bằng chứng")
    a=ap.parse_args()
    if not a.confirm: ap.error("Cần --confirm sau khi analyst đã kiểm chứng")
    try:
        record(a.incident,a.rule,a.host,a.pattern,a.verdict,a.reference)
    except (ValueError,sqlite3.Error,OSError) as exc:
        ap.error(type(exc).__name__)
    print("Đã lưu nhãn do analyst xác nhận vào knowledge/feedback.sqlite3; không đóng case SIEM.")


if __name__=="__main__": main()
