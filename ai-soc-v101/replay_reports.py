"""Offline aggregate benchmark. No network, no credentials, no raw output."""
import json,time,math
from collections import Counter
from pathlib import Path
from trace_fast import extract,rows,category
from soc_patterns import pattern
from soc_console_tools import draft

def bench(folder):
    counts=Counter()
    cases=set()
    ms=[]
    for path in sorted(Path(folder).glob("trace-*.json")):
        counts["files"]+=1
        start=time.perf_counter()
        try:
            doc=json.loads(path.read_text(encoding="utf-8-sig"))
            inc=doc["incident"]
            key=doc.get("incident_key") or inc.get("key")
            if not key: raise ValueError()
            ev=rows(doc.get("raw_events"))
            for name,block in (doc.get("trace") or {}).items():
                if name=="incident_correlation[by_uuid]": ev+=rows(block)
            samples=[extract(e) for e in ev]
            anchors=[a for a in samples if any(a.get(k) for k in ("cmd","query","pid","src","user"))]
            s=dict(incident=inc,anchors=anchors[:5],target=key,stage="partial",category=category(inc.get("name") or ""))
            for k in ("note","ticket"): draft(s,k)
            has_pattern=any(pattern(a) for a in anchors)
            counts["reports_with_fields"]+=bool(anchors)
            counts["reports_with_cmd"]+=any(a.get("cmd") for a in anchors)
            counts["reports_with_parent_cmd"]+=any(a.get("parent") for a in anchors)
            counts["reports_with_pattern"]+=has_pattern
            cases.add(key)
            ms.append((time.perf_counter()-start)*1000)
        except (OSError,ValueError,KeyError,TypeError,AttributeError,IndexError,OverflowError):
            counts["errors"]+=1
    ms.sort()
    counts.update(dict(unique_incidents=len(cases),processed=len(ms)))
    return dict(counts,p95_ms=round(ms[math.ceil(len(ms)*.95)-1],2) if ms else None)

if __name__=="__main__":
    print(json.dumps(bench(Path(__file__).with_name("reports")),indent=2))
