"""Scoped event enrichment without retaining bodies, URLs or headers."""
import re
from urllib.parse import urlsplit
from fast_evidence import stamp
from login_evidence import account,compatible


def metadata(row,out):
    from trace_fast import field,safe
    path=out.get("path","")
    if not out.get("object") and ":zone.identifier" in path.lower():
        out["object"]=path
    if out.get("msgid") in ("4624","4625") and out.get("target_user"):
        out["user"]=out["target_user"]
        if row.get("TargetLogonId"):out["session"]=safe(row["TargetLogonId"])
        if row.get("IpAddress") not in ("-",None,""):out["src"]=safe(row["IpAddress"])
    if "zone.identifier" not in (out.get("object","")+path).lower() and out.get("msgid")!="15":return
    raw=str(field(row,"text") or "")[:12000]
    m=re.search(r"(?i)\bHostUrl\s*=\s*(https?://[^\s<>\x22]+)",raw)
    if m:
        try:
            host=urlsplit(m[1]).hostname
            if host and re.fullmatch(r"[a-zA-Z0-9._:-]+",host):out["origin"]=host
        except ValueError:pass
    z=re.search(r"(?i)\bZoneId\s*=\s*([0-4])\b",raw)
    if z:out["zone"]=z[1]


def groups_for(rows):
    groups={}
    for a in rows:
        if a.get("host") and (account(a) or a.get("pid") or a.get("session") or a.get("source_pid") or a.get("target_pid")):
            groups.setdefault(a["host"],[]).append(a)
    return groups


def follow(inv,anchors,center):
    from trace_fast import MAX_QUERIES,lit,pid
    s=inv.state
    if s.get("category")!="FILE":return
    for f in s.get("files",[]):
        procs=f["opens"]+f["children"]
        ids=sorted({pid(r.get("pid")) for r in procs if pid(r.get("pid"))})
        if not ids:continue
        if len(s["queries"])>=MAX_QUERIES:
            s["sample_limited"]=True
            break
        q=f'event_src.host = {lit(f["host"])} and msgid = "3" and object.process.id in ['+', '.join(map(lit,ids))+']'
        start=int(min(stamp(r["time"]) for r in procs))
        events=inv.query("file_net:"+f["host"],q,start,start+600,60)
        matched=[]
        for e in events:
            t=stamp(e.get("time"))
            if not e.get("dst") or t is None or e.get("host")!=f["host"] or e.get("msgid")!="3":continue
            if any(e.get("pid")==r.get("pid") and stamp(r["time"])<=t<=stamp(r["time"])+600 and
                   (not account(e) or compatible(e,r)) for r in procs):matched.append(e)
        f["network"]=matched[:5]
        s["context"]["file_net:"+f["host"]]=matched[:5]


def summarize(s):
    out=[]
    ctx=s.get("context",{})
    kind=s.get("category")
    if kind=="FILE":
        for f in s.get("files",[]):
            for e in f.get("network",[]):
                out.append("Kết nối ứng viên theo PID Office/con: "+e["dst"]+":"+e.get("port","?"))
            if not f.get("origin"):out.append("Chưa thấy HostUrl trong log tệp.")
    if kind in ("IOC","WEB/SCAN"):
        rows=s.get("anchors",[])
        pairs={(a.get("src"),a.get("dst")) for a in rows if a.get("src") and a.get("dst")}
        sources={a.get("src") for a in rows if a.get("src")}
        for e in ctx.get("traffic",[]):
            if (e.get("src"),e.get("dst")) in pairs and e.get("fw_action"):
                out.append(f"FW {e['src']} → {e['dst']} | {e['fw_action']} (ngữ cảnh)")
        for e in ctx.get("upstream_candidates",[]):
            if e.get("dst") in sources and e.get("src"):
                out.append(f"Đầu vào ứng viên {e['src']} → {e['dst']} | FW {e.get('fw_action','?')}")
    if kind=="AUTH":
        for a in s.get("anchors",[]):
            src=a.get("src")
            if not src or not account(a):continue
            ev=[r for r in ctx.get("auth:"+a.get("host",""),[]) if compatible(a,r) and r.get("src")==src]
            if not ev:continue
            failed=[stamp(r["time"]) for r in ev if r.get("status") in ("failure","failed") or r.get("msgid")=="4625"]
            from login_evidence import successful
            later=any(successful(r) and stamp(r["time"])>max(failed) for r in ev) if failed else False
            out.append(f"{account(a)} từ {src} | {len(failed)} lỗi trong mẫu | thành công sau lỗi: "+("có" if later else "chưa thấy"))
    return list(dict.fromkeys(out))
