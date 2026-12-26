"""Explicit analyst-confirmed feedback. Offline SQLite; never writes to SIEM."""

from contextlib import closing
import re
import sqlite3
from pathlib import Path

from runtime_paths import backend_dir
DB=backend_dir()/"knowledge"/"feedback.sqlite3"
PATTERNS={"sftp_directory","oracle_identity","apparmor_status","trivy_link","rpm_cert","fping_single","exchange_health","loopback_health","traps_forensics","oracle_ahf","node_build","apt_random_delay","uyuni_script","sigterm"}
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
    if Path(db).resolve()==DB.resolve(): raise ValueError('Dùng feedback trong INC có tenant và environment')
    validate(incident,rule,host,pattern,verdict,reference)
    db=Path(db)
    db.parent.mkdir(parents=True,exist_ok=True)
    with closing(sqlite3.connect(db,timeout=2)) as c:
        with c:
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
        with closing(sqlite3.connect(db.resolve().as_uri()+"?mode=ro",uri=True,timeout=0.2)) as c:
            return dict(c.execute("""SELECT verdict,COUNT(*) FROM feedback
                  WHERE rule=? AND host=? AND pattern=? AND incident<>? GROUP BY verdict""",
                  (rule.lower(),host.lower(),pattern,exclude_incident.upper())))
    except sqlite3.Error:
        return {}



if __name__ == "__main__": raise SystemExit("Dùng inc_console.py --tenant ID --environment ID và lệnh feedback.")
