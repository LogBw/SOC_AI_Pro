"""Follow missing evidence within the current incident and time budget."""
import re
from fast_evidence import stamp,process_start,parent_candidates
from evidence_map import service
from login_evidence import account,compatible,session


def room(inv):
    from trace_fast import MAX_QUERIES
    return len(inv.state["queries"])<MAX_QUERIES and not any(q.get("http") in (401,403,429,502,503,504) for q in inv.state["queries"])


def unique(items):
    return list(dict.fromkeys(items))


def host_search(inv,host,tag,where,start,end,limit=80):
    from trace_fast import lit
    if not room(inv) or not where:return []
    q=f'event_src.host = {lit(host)} and ({where})'
    rows=inv.query(tag+":"+host,q,int(start),int(end)+1,limit)
    return [r for r in rows if r.get("host","").casefold()==host.casefold() and
            stamp(r.get("time")) is not None and start<=stamp(r["time"])<=end]


def fill(inv,host,group,evidence,center):
    from trace_fast import pid,lit
    from auto_trace import lineage
    s=inv.state
    if s["category"]=="FILE":return
    linked=[x for x in s.get("links",[]) if x.get("host")==host]
    pairs=list(zip(group,linked))
    missing=[]
    for a,l in pairs:
        if pid(a.get("pid")) and ((not a.get("cmd") and not l.get("cmd_candidate")) or (not a.get("ppid") and not l.get("recovered_ppid") and not a.get("parent"))):missing.append(a["pid"])
        if pid(a.get("ppid")) and not (a.get("parent") or l.get("parent_candidates")):missing.append(a["ppid"])
        for k in ("source_pid","target_pid"):
            if pid(a.get(k)):missing.append(a[k])
        # A matching start can carry PPID and parent CMD missing from the alert.
        if not a.get("ppid") and l.get("recovered_ppid") and not l.get("recovered_parent"):
            missing.append(l["recovered_ppid"])
    missing=unique([x for x in missing if x!="0"])[:16]
    if missing and room(inv):
        ids=', '.join(map(lit,missing))
        where=f'object.process.id in [{ids}] and (action = "start" or msgid = "1" or msgid = "4688")'
        from investigation import platform
        if all(platform(a)=="Linux" for a in group):
            where=f'object.process.id in [{ids}] and (action = "start" or msgid = "execve")'
        extra=host_search(inv,host,"lineage",where,center-14400,center+2)
        extra=[e for e in extra if e.get("pid") in missing and process_start(e)]
        s["context"]["lineage:"+host]=extra[:8]
        seen=set()
        evidence=[e for e in evidence+extra if (k:=tuple(e.get(n) for n in ("host","time","pid","ppid","cmd","action","guid","dst"))) not in seen and not seen.add(k)]
        for a,l in pairs:
            if a.get("pid"):lineage(inv,a,l,evidence)
            pp=a.get("ppid") or l.get("recovered_ppid")
            if pp and not l.get("parent_candidates"):
                matches=parent_candidates(dict(a,ppid=pp),evidence)
                if a.get("parent_guid"):matches=[r for r in matches if r.get("guid")==a["parent_guid"]]
                if len(matches)==1:
                    l["parent_candidates"]=matches
                    l["parent_candidate"]=matches[0]["cmd"]
    # Correlate independent source and target PIDs, never treating the actor as the target.
    for a,l in pairs:
        if not stamp(a.get("time")):continue
        for role in ("source","target"):
            key=a.get(role+"_pid")
            if not pid(key):continue
            guid=a.get(role+"_guid")
            options=unique(e["cmd"] for e in evidence if e.get("pid")==key and e.get("cmd") and
                process_start(e) and stamp(e.get("time")) is not None and stamp(e["time"])<=stamp(a["time"])+1
                and (not guid or e.get("guid")==guid))
            if len(options)==1:l[role+"_candidate"]=options[0]
    inv.checkpoint("bổ sung tiến trình")


def pivot(inv,anchors,center):
    from trace_fast import pid,lit
    s=inv.state
    notes=s["pivots"]=[]
    if s["category"] in ("FILE","AUTH","WEB/SCAN","IOC"):return
    if not anchors:return
    a=next((x for x in anchors if x.get("host") and x.get("time")),None)
    if not a:return
    host=a["host"]
    t=stamp(a["time"]) or center
    base=[r for r in anchors if r.get("host")==host]
    ids=unique([v for r in base for k in ("source_pid","target_pid","pid") if (v:=pid(r.get(k))) and v!="0"])[:12]
    from investigation import platform
    if ids and room(inv) and platform(a)!="Linux":
        values=', '.join(map(lit,ids))
        cond=f'(object.process.id in [{values}] or subject.process.id in [{values}]) and msgid in ["8","10","25","3"]'
        records=host_search(inv,host,"process_links",cond,t-90,t+300)
        if s["queries"][-1].get("http") in (400,422) and room(inv):
            records=host_search(inv,host,"process_links_retry",'msgid in ["8","10","25","3"]',t-30,t+60)
        linked=[r for r in records if r.get("msgid") in ("3","8","10","25") and
                any(r.get(k) in ids for k in ("source_pid","target_pid","pid"))]
        s["context"]["process_links:"+host]=linked[:10]
        for r in linked[:6]:
            if r.get("msgid")=="3" and r.get("dst"):
                notes.append("Cùng PID, kết nối ứng viên: "+r["dst"]+":"+r.get("port","?"))
            elif r.get("msgid") in ("8","10","25"):
                notes.append("Cùng PID, cần xác minh: "+relation(r))
    # New evidence routes are selected from available fields, not the rule name.
    if room(inv) and not service(a):
        keys=[]
        if session(a):keys.append('subject.account.session_id = '+lit(a["session"]))
        if account(a):keys.append('subject.account.name = '+lit(account(a)))
        if not keys and a.get("object"):keys.append("object.name = "+lit(a["object"]))
        if not keys and a.get("sha256") and re.fullmatch(r'[a-fA-F0-9]{64}',a["sha256"]):keys.append("object.hash = "+lit(a["sha256"]))
        if not keys and ids:keys.append("object.process.id in ["+", ".join(map(lit,ids))+"]")
        if keys:
            found=host_search(inv,host,"nearby"," and ".join(keys),t-90,t+90)
            related=[]
            for r in found:
                if account(a) and not compatible(a,r):continue
                if session(a) and session(a)!=session(r):continue
                if not account(a) and not session(a) and not any(a.get(k) and a.get(k)==r.get(k) for k in ("object","sha256","pid")):continue
                if r.get("cmd") and r.get("cmd")!=a.get("cmd"):
                    related.append(r)
            related.sort(key=lambda r:abs(stamp(r["time"])-t))
            s["context"]["nearby:"+host]=related[:5]
            for r in related[:2]:
                notes.append("CMD gần thời điểm, chưa chứng minh cùng chuỗi: "+r["cmd"][:130])
    inv.checkpoint("đối chiếu ngữ cảnh")


def relation(a):
    left=(a.get("source_image") or "?")+" ["+a.get("source_pid","?")+"]"
    right=(a.get("target_image") or "?")+" ["+a.get("target_pid","?")+"]"
    return "ID "+a.get("msgid","?")+" | "+left+" → "+right


def findings(s):
    notes=[]
    for a in s.get("anchors",[]):
        if a.get("target_pid") or a.get("target_image"):notes.append("Log gốc: "+relation(a))
        if service(a):notes.append("SYSTEM/phiên dịch vụ. Chưa xác định người thao tác.")
        if a.get("source_cmd"):notes.append("CMD nguồn: "+a["source_cmd"][:140])
        if a.get("thread_module") or a.get("thread_function"):
            notes.append("Module / hàm: "+a.get("thread_module","?")+" / "+a.get("thread_function","?"))
    for l in s.get("links",[]):
        if l.get("recovered_parent"):notes.append("Parent từ log khởi chạy ứng viên: "+l["recovered_parent"][:150])
        for role in ("source","target"):
            if l.get(role+"_candidate"):notes.append("CMD ứng viên "+role+": "+l[role+"_candidate"][:130])
        for e in l.get("grandparent_candidates",[])[:1]:notes.append("Ông nội ứng viên: "+e.get("cmd","?")[:130])
        for e in l.get("parent_candidates",[])[:1]:
            if e.get("parent"):notes.append("Ông nội ứng viên: "+e["parent"][:130])
    return unique(notes+s.get("pivots",[]))


def assessment(s):
    a=s.get("anchors") or []
    if not a or s.get("category")!="PROCESS/AUTH":return None
    pairs=any(r.get("target_pid") or r.get("target_image") for r in a)
    if pairs or re.search("inject",s.get("incident",{}).get("name",""),re.I):
        if any(r.get("source_pid") and r.get("target_pid") for r in a):
            return "ƯU TIÊN ĐIỀU TRA","Đã có cặp nguồn/đích. Xác minh GUID, quyền truy cập và tính hợp lệ của tiến trình nguồn."
        return "ƯU TIÊN ĐIỀU TRA","Chưa đủ cặp tiến trình nguồn/đích. CMD cùng PID không chứng minh injection."
    if any(re.search(r'(?:^|[ /])base64\s+(?:--decode|-d)\b',r.get("cmd","")) for r in a):
        return "CHƯA ĐỦ BẰNG CHỨNG","Ghi nhận giải mã Base64. Chưa xác nhận dữ liệu đầu vào hoặc thực thi đầu ra."
    return None


def gaps(s):
    from login_evidence import account
    rows=s.get("anchors",[])
    links=s.get("links",[])
    missing=[]
    if not rows:return ["log gốc"]
    if s.get("category")=="FILE":
        return s.get("review",{}).get("gaps",[])
    for r in rows:
        if r.get("pid") or r.get("cmd"):
            if not r.get("cmd"):missing.append("CMD gốc")
            if not (r.get("parent_name") or r.get("parent")):missing.append("parent gốc")
        if r.get("target_pid") and not r.get("source_pid"):missing.append("PID nguồn")
        if r.get("source_pid") and not r.get("target_pid") and r.get("msgid") in ("8","10"):missing.append("PID đích")
        if r.get("host") and account(r) and not service(r) and s.get("category")=="PROCESS/AUTH" and not any(
                l.get("host")==r["host"] and l.get("account")==account(r) and l.get("session_candidates")
                for l in links):missing.append("phiên khớp")
    if s.get("unverified_uuid_rows"):missing.append("UUID chưa khớp")
    return unique(missing)


def field_report(s):
    from trace_fast import safe
    rows=["Trường quan sát được (log gốc và bổ sung): "+", ".join(s.get("schema",[]))]
    for i,r in enumerate(s.get("anchors",[]),1):
        rows.append(f"Mẫu gốc {i} | "+" | ".join(k+"="+safe(v)[:200] for k,v in r.items()))
    for q in s.get("queries",[]):
        rows.append(f"{q['name']} | {q['status']} | {q.get('count')} dòng"+
                    (" | HTTP "+str(q['http']) if q.get("http") else "")+
                    (" | chạm giới hạn" if q.get("possibly_truncated") else ""))
    return "\n".join(rows)
