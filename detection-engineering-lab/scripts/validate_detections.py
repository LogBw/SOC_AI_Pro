"""
Detection-as-Code Validation Harness (Zero Dependencies).

1. Validates all Sigma YAML files in rules/sigma/ have required metadata fields.
2. Evaluates each detection rule (including FP tuning filters) against labeled
   True Positive (attack) and False Positive (benign enterprise noise) events
   in telemetry/attack_and_benign_events.jsonl.
3. Prints a scorecard and exits non-zero if any TP is missed or any FP fires.

Usage:
  python scripts/validate_detections.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
SIGMA_DIR = ROOT / "rules" / "sigma"
TELEMETRY_FILE = ROOT / "telemetry" / "attack_and_benign_events.jsonl"


def _ci(val: Any) -> str:
    return str(val or "").lower()


def eval_t1059_001(ev: dict[str, Any]) -> bool:
    img = _ci(ev.get("Image"))
    cmd = _ci(ev.get("CommandLine"))
    parent = _ci(ev.get("ParentImage"))
    user = _ci(ev.get("User"))
    is_ps = img.endswith(("\\powershell.exe", "\\pwsh.exe"))
    has_enc = any(k in cmd for k in (" -enc ", " -e ", " -encodedcommand ", " -ec "))
    has_evasion = any(k in cmd for k in ("-nop", "-noni", "-w hidden", "-windowstyle hidden", "bypass", "frombase64string", "iex"))
    is_legit = parent.endswith(("\\ccmexec.exe", "\\monitoringhost.exe")) and user.startswith("nt authority\\system")
    return is_ps and has_enc and has_evasion and not is_legit


def eval_t1003_001(ev: dict[str, Any]) -> bool:
    target = _ci(ev.get("TargetImage"))
    src = _ci(ev.get("SourceImage"))
    access = _ci(ev.get("GrantedAccess"))
    is_lsass = target.endswith("\\lsass.exe")
    bad_mask = any(m in access for m in ("0x1010", "0x1410", "0x1438", "0x143a", "0x1fffff"))
    is_av = src.endswith(("\\msmpeng.exe", "\\cyserver.exe", "\\csrss.exe", "\\wininit.exe", "\\services.exe", "\\svchost.exe", "\\taskmgr.exe"))
    return is_lsass and bad_mask and not is_av


def eval_t1053_005(ev: dict[str, Any]) -> bool:
    img = _ci(ev.get("Image"))
    cmd = _ci(ev.get("CommandLine"))
    is_create = img.endswith("\\schtasks.exe") and "/create" in cmd
    susp = any(k in cmd for k in ("powershell", "pwsh", "cmd.exe /c", "mshta", "wscript", "cscript", "c:\\users\\public\\", "\\appdata\\local\\temp\\", "c:\\programdata\\"))
    legit = any(k in cmd for k in ("microsoftedgeupdate", "googleupdatetaskmachine", "onedrive standalone update"))
    return is_create and susp and not legit


def eval_t1558_003(ev: dict[str, Any]) -> bool:
    eid = str(ev.get("EventID") or "")
    enc = _ci(ev.get("TicketEncryptionType"))
    status = _ci(ev.get("Status"))
    svc = _ci(ev.get("ServiceName"))
    usr = _ci(ev.get("TargetUserName"))
    return eid == "4769" and enc == "0x17" and status == "0x0" and not svc.endswith("$") and svc != "krbtgt" and not usr.endswith("$")


def eval_t1110_001(ev: dict[str, Any]) -> bool:
    eid = str(ev.get("EventID") or "")
    ltype = str(ev.get("LogonType") or "")
    sub = _ci(ev.get("SubStatus"))
    ip = str(ev.get("IpAddress") or "").strip()
    return eid == "4625" and ltype in ("3", "10") and sub in ("0xc000006a", "0xc000006d") and ip not in ("10.0.50.20", "127.0.0.1")


def eval_t1190_nemesiis(ev: dict[str, Any]) -> bool:
    stem = _ci(ev.get("cs-uri-stem"))
    query = _ci(ev.get("cs-uri-query"))
    multidot = "/.../" in stem
    cookieless = "/(x(" in stem or "/(s(" in stem
    uni_or_ws = any(k in query for k in ("%e2%80%a8", "%e2%80%9c", "%e2%80%9d", "%e2%80%8b", "#if")) or "winsxs" in stem
    return (multidot and cookieless) or (multidot and uni_or_ws)


RULE_EVALUATORS = {
    "t1059_001_powershell_encoded": eval_t1059_001,
    "t1003_001_lsass_dump": eval_t1003_001,
    "t1053_005_schtask_persistence": eval_t1053_005,
    "t1558_003_kerberoasting_4769": eval_t1558_003,
    "t1110_001_brute_force_4625": eval_t1110_001,
    "t1190_nemesiis_cve_2026_142748": eval_t1190_nemesiis,
}


def validate_sigma_metadata() -> bool:
    required_keys = ("title:", "id:", "logsource:", "detection:", "condition:", "level:", "tags:")
    ok = True
    sigma_files = sorted(SIGMA_DIR.glob("*.yml"))
    print(f"[1/2] Validating {len(sigma_files)} Sigma YAML rules...")
    for p in sigma_files:
        text = p.read_text(encoding="utf-8")
        missing = [k for k in required_keys if k not in text]
        if missing:
            print(f"  [FAIL] {p.name}: missing {missing}")
            ok = False
        else:
            print(f"  [OK  ] {p.name}")
    return ok


def validate_telemetry() -> bool:
    print(f"\n[2/2] Replaying labeled TP/FP telemetry ({TELEMETRY_FILE.name})...")
    tp = tn = fp = fn = 0
    for line in TELEMETRY_FILE.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        rule_id = row["rule_id"]
        expected = bool(row["expected_alert"])
        actual = RULE_EVALUATORS[rule_id](row["event"])
        if expected and actual:
            tp += 1; tag = "TP OK"
        elif not expected and not actual:
            tn += 1; tag = "TN OK (FP tuned)"
        elif not expected and actual:
            fp += 1; tag = "FALSE POSITIVE!"
        else:
            fn += 1; tag = "MISSED ATTACK!"
        print(f"  [{tag:<16}] {row['case_id']:<14} | {rule_id:<32} | {row['note']}")

    precision = (tp / (tp + fp) * 100.0) if (tp + fp) else 0.0
    recall = (tp / (tp + fn) * 100.0) if (tp + fn) else 0.0
    print(f"\nSummary: TP={tp}, TN={tn}, FP={fp}, FN={fn} | Precision={precision:.1f}%, Recall={recall:.1f}%")
    return fp == 0 and fn == 0


def main() -> None:
    ok_meta = validate_sigma_metadata()
    ok_eval = validate_telemetry()
    if not (ok_meta and ok_eval):
        sys.exit(1)
    print("\nALL DETECTION RULES & TUNING CHECKS PASSED!")


if __name__ == "__main__":
    main()
