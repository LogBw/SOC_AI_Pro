"""Unified Tier 3 read-only triage runner (SIEM + Payload Forensics + optional TI/Cross-Source + Response Plan)."""
from __future__ import annotations

import argparse
import json
import sys

from connectors_ro import correlate_gaps
from forensics_ti import analyze_state, enrich_iocs
from inc_console import parse
from response_plan import build_response_plan
from trace_fast import run_case


def enrich_case(state: dict, *, enable_ti: bool = False, enable_vt: bool = False,
                enable_misp: bool = False, enable_cross: bool = False,
                include_plan: bool = True) -> dict:
    """Attach Tier 3 forensics, read-only TI, cross-source context, and manual response plan."""
    mock = bool(state.get("mock"))
    forensics = analyze_state(state)
    ti_results = enrich_iocs(
        forensics["public_iocs"],
        enable_vt=enable_vt or enable_ti,
        enable_misp=enable_misp or enable_ti,
        mock=mock,
    )
    cross = correlate_gaps(state, enabled=enable_cross, mock=mock)
    out = {
        "forensics": forensics,
        "ti_enrichment": ti_results,
        "cross_source": cross,
    }
    if include_plan:
        out["response_plan"] = build_response_plan(state, forensics, ti_results, cross)
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description="AI-SOC Tier 3 Read-Only Triage")
    ap.add_argument("incident", nargs="+")
    ap.add_argument("--mock", action="store_true")
    ap.add_argument("--ti", action="store_true", help="Enable read-only VT/MISP lookup for public IOCs")
    ap.add_argument("--cross-source", action="store_true", help="Enable configured read-only SOAR/EDR/PAM/VPN/CMDB/GitLab connectors")
    ap.add_argument("--no-plan", action="store_true")
    args = ap.parse_args()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    try:
        keys = parse(" ".join(args.incident))
    except ValueError as exc:
        ap.error(str(exc))

    from codex_trace import report
    from connection import batch, describe
    for s in batch(keys, lambda k: run_case(k, timeout=50, mock=args.mock)):
        if s.get("stage") == "skipped":
            data = s
        elif s.get("diagnostic") and not s.get("anchors"):
            data = {"target": s["target"], "collection": s["stage"], "diagnostic": describe(s), "retries": s.get("retries", [])}
        else:
            data = report(s)
            data["tier3"] = enrich_case(
                s,
                enable_ti=args.ti,
                enable_cross=args.cross_source,
                include_plan=not args.no_plan,
            )
        print(json.dumps(data, ensure_ascii=False), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
