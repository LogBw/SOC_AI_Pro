"""Bounded case brief for a local Codex workspace. One SIEM run, no model API."""
import argparse,json,sys
from trace_fast import run_case
from inc_console import parse
from investigation import confidence,file_summary,timeline,history
from operator_trace import who
from auto_trace import lines
from soc_console_tools import draft

def report(s):
    from connection import describe
    return {"target":s.get("target"),"diagnostic":describe(s),"retries":s.get("retries",[]),"incident":s.get("incident"),"mock":s.get("mock"),"collection":s.get("stage"),
            "seconds":s.get("seconds"),"platforms":s.get("platforms"),"proposal":s.get("triage"),
            "confidence":confidence(s),"file_summary":file_summary(s),"identity":who(s)[:700],
            "chain":lines(s)[:5],"observations":s.get("observations",[])[:4],
            "timeline":timeline(s)[:2600],"history":history(s)[:800],
            "queries":[[q["name"],q["status"],q.get("count"),q.get("http"),q.get("possibly_truncated",False)] for q in s.get("queries",[])],
            "gaps":s.get("outstanding",[]),"warnings":s.get("warnings",[])[:5]}
if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("incident",nargs="+")
    p.add_argument("--mock",action="store_true")
    p.add_argument("--ticket",action="store_true")
    p.add_argument("--tier3",action="store_true",help="Include Tier 3 forensics and manual response plan")
    p.add_argument("--ti",action="store_true",help="Enable read-only VT/MISP enrichment (requires --tier3)")
    p.add_argument("--cross-source",action="store_true",help="Enable read-only cross-source enrichment (requires --tier3)")
    args=p.parse_args()
    from connection import batch,describe
    try:keys=parse(" ".join(args.incident))
    except ValueError as e:p.error(str(e))
    if hasattr(sys.stdout,"reconfigure"):sys.stdout.reconfigure(encoding="utf-8",errors="replace")
    for s in batch(keys,lambda k:run_case(k,timeout=50,mock=args.mock)):
        if s.get("stage")=="skipped":data=s
        elif s.get("diagnostic") and not s.get("anchors"):
            data=dict(target=s["target"],collection=s["stage"],diagnostic=describe(s),retries=s.get("retries",[]))
        else:
            data=report(s)
            if args.ticket and s.get("anchors"):data["draft"]=draft(s,"ticket")
            if args.tier3:
                from tier3_triage import enrich_case
                data["tier3"]=enrich_case(s,enable_ti=args.ti,enable_cross=args.cross_source)
        print(json.dumps(data,ensure_ascii=False),flush=True)
