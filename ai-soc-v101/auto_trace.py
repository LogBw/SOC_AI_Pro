"""Bounded, incident-driven, read-only evidence lookups. No network client here."""
import re
from fast_evidence import stamp, parent_candidates, process_start
from decision_engine import RISK_CMD

ZONE = re.compile(r":zone\.identifier(?::\$data)?$",re.I)
OFFICE = re.compile(r"(?i)(?:^|[\\/\s\"])(excel|winword|powerpnt)\.exe\b")
BROWSER = re.compile(r"(?i)(?:^|[\\/\s\"])(chrome|msedge|firefox)\.exe\b")


def process_rows(inv, host, pids, start, end):
    from trace_fast import lit, MAX_QUERIES
    values=", ".join(map(lit,pids))
    prefix=f"event_src.host = {lit(host)} and "
    condition=f"(object.process.id in [{values}] or object.process.parent.id in [{values}])"
    queries=inv.state["queries"]
    before=len(queries)
    rows=inv.query("process:"+host,prefix+condition,start,end)
    if len(queries)>before and queries[-1].get("http") in (400,422) and len(queries)<MAX_QUERIES:
        original=queries[-1]
        simpler=" or ".join("object.process.id = "+lit(p) for p in pids)
        rows=inv.query("pid_only:"+host,prefix+"("+simpler+")",start,end)
        if queries[-1].get("status")=="ok":
            original["fallback"]="pid_only"
            inv.state["warnings"].append("Đã tra lại PID. Chưa bao phủ toàn bộ tiến trình con.")
    return [r for r in rows if r.get("host")==host and
            (r.get("pid") in pids or r.get("ppid") in pids)]


def lineage(inv, a, item, rows):
    t=stamp(a.get("time"))
    if t is None:
        return
    def same(r):
        return all(not a.get(k) or not r.get(k) or a[k]==r[k] for k in ("ppid","session","user"))
    starts=[r for r in rows if process_start(r) and r.get("pid")==a.get("pid")
            and r.get("cmd") and same(r) and stamp(r.get("time")) is not None
            and abs(stamp(r["time"])-t)<=2]
    if len(starts)==1:
        if not a.get("ppid") and starts[0].get("ppid"):item["recovered_ppid"]=starts[0]["ppid"]
        if not a.get("parent") and starts[0].get("parent"):item["recovered_parent"]=starts[0]["parent"]
    if len({r["cmd"] for r in starts})==1 and not a.get("cmd"):
        item["cmd_candidate"]=starts[0]["cmd"]
    parents=parent_candidates(a,rows)
    if a.get("parent_guid"):parents=[r for r in parents if r.get("guid")==a["parent_guid"]]
    item["parent_candidates"]=parents[:2]
    if len(parents)==1:
        item["parent_candidate"]=parents[0]["cmd"]
    children=[r for r in rows if r.get("ppid")==a.get("pid") and process_start(r)
              and stamp(r.get("time")) is not None and t<=stamp(r["time"])<=t+600]
    item["child_candidates"]=children[:4]
    item["network_candidates"]=[r for r in rows if r.get("pid")==a.get("pid") and r.get("dst")
                                and stamp(r.get("time")) is not None and t<=stamp(r["time"])<=t+600][:3]


def streams(inv,anchors):
    from trace_fast import lit, MAX_QUERIES
    files=[a for a in anchors if a.get("host") and ZONE.search(a.get("object",""))]
    if not files: return
    if len(files)>3: inv.state["sample_limited"]=True
    result=inv.state["files"]=[]
    for a in files[:3]:
        name=ZONE.sub("",a["object"]).replace("\\","/").split("/")[-1]
        t=stamp(a.get("time"))
        host=a["host"]
        if not name or t is None: continue
        entry={"file":name,"host":host,"creator":a.get("subject_process") or a.get("process"),
               "sha256":a.get("sha256"),"opens":[],"children":[]}
        entry.update(user=a.get("user"),asset_ip=a.get("asset_ip"),path=a.get("path"),origin=a.get("origin"),zone=a.get("zone"))
        result.append(entry)
        if len(inv.state["queries"])>=MAX_QUERIES:
            inv.state["sample_limited"]=True
            break
        prefix=f"event_src.host = {lit(host)} and "
        cond='(msgid = "15" or msgid = "1" or action = "start")'
        events=inv.query("file_context:"+host,prefix+cond,int(t)-5,int(t)+601,120)
        if inv.state["queries"][-1].get("http") in (400,422) and len(inv.state["queries"])<MAX_QUERIES:
            events=inv.query("file_retry:"+host,prefix+'(msgid = "15" or msgid = "1")',int(t)-5,int(t)+601,120)
        events=[r for r in events if r.get("host")==host and stamp(r.get("time")) is not None and t-5<=stamp(r["time"])<=t+600]
        def exact(r):
            return ZONE.sub("",r.get("object","")).replace("\\","/").split("/")[-1].casefold()==name.casefold()
        for r in events:
            if not exact(r) or abs(stamp(r["time"])-t)>2 or r.get("msgid")!="15": continue
            if a.get("user") and r.get("user")!=a["user"]: continue
            entry["creator_candidate"]=r.get("subject_process") or r.get("process")
            for k in ("origin","zone","path","sha256"):
                if r.get(k) and not entry.get(k):entry[k]=r[k]
        for r in events:
            cmd=r.get("cmd","")
            if not (t<=stamp(r["time"])<=t+600 and process_start(r) and OFFICE.search(cmd)
                    and re.search(r'(?i)(?:^|[\s"/\\])'+re.escape(name)+r'(?=$|[\s"])',cmd) and r.get("pid")): continue
            if a.get("user") and r.get("user")!=a["user"]: continue
            entry["opens"].append(r)
            entry["children"].extend(c for c in events if c.get("ppid")==r["pid"] and process_start(c)
                                     and stamp(r["time"])<=stamp(c["time"])<=t+600)
        entry["opens"]=entry["opens"][:3]
        entry["children"]=entry["children"][:5]
        inv.checkpoint("file context")


def result(s):
    rows=s.get("anchors",[])
    review=s.get("review",{})
    high=str(s.get("incident",{}).get("severity","")).lower() in ("high","critical")
    unresolved="ƯU TIÊN ĐIỀU TRA" if high else "CHƯA ĐỦ BẰNG CHỨNG"
    if s.get("stage")=="blocked": return "BỊ CHẶN","Kiểm tra quyền đọc hoặc phiên đăng nhập."
    if not rows: return unresolved,"Không lấy được log gốc. Xem mã lỗi ở d."
    if any(RISK_CMD.search(a.get("cmd","")) for a in rows) or "Mẫu CMD gốc cần kiểm tra hành vi rủi ro." in review.get("signals",[]):
        return "NGHI TP","CMD gốc khớp dấu hiệu rủi ro. Xác minh mục đích và tác động."
    links=s.get("links",[])
    for link in links:
        if any(RISK_CMD.search(c.get("cmd","")) for c in link.get("child_candidates",[])):
            return "NGHI TP","Có tiến trình con nghi vấn theo PPID và thời gian. Xác minh chuỗi bằng EDR."
    if s.get("file_events"):
        from investigation import file_verdict
        return file_verdict(s)
    files=s.get("files",[])
    for f in files:
        if any(re.search(r'(?i)\b(powershell|pwsh|cmd|mshta|wscript)(?:\.exe)?\b',c.get("process") or c.get("cmd","")) for c in f["children"]):
            return "NGHI TP","Ứng viên Office mở tệp và sinh trình thông dịch. Xác minh ProcessGuid và nội dung lệnh."
    complete=(s.get("stage")=="complete" and not s.get("sample_limited") and not s.get("unverified_uuid_rows")
              and not review.get("signals") and not high and len(rows)==1 and not s.get("hidden_anchors"))
    if files:
        f=files[0]
        if complete and re.search(r"(?i)\.(xlsx|pdf|docx|png|jpg)$",f["file"]) and BROWSER.search(f.get("creator") or "") and not f["opens"]:
            return "NGHI BP","Trình duyệt tạo Zone.Identifier. Chưa đánh giá an toàn tệp. Kiểm tra URL và hash."
        return unresolved,"Zone.Identifier là dấu nguồn tệp. Kiểm tra nguồn tải, hash và hành vi sau mở."
    if s.get("category")=="FILE":return unresolved,"Thiếu sự kiện ADS chi tiết. Kiểm tra nguồn và tiến trình tạo tệp."
    from adaptive import assessment
    specific=assessment(s)
    if specific:return specific
    if review.get("signals"): return unresolved,review["signals"][0]
    from workflow import assessment as work
    action=work(s) if s.get("category")=="PROCESS/AUTH" else None
    if action:return action[0] or unresolved,action[1]
    if s.get("category") in ("WEB/SCAN","AUTH","IOC"):
        return unresolved, review.get("next_step","Đối chiếu log gốc.")

    if complete:
        for match in s.get("assessment",{}).get("matches",[]):
            history=match.get("analyst_history",{})
            if (set(history)=={"FP"} and history["FP"]>=2 and
                all(rows[0].get(k) for k in ("parent","cmd","user","host","pid"))):
                return "NGHI FP","Có ít nhất 2 FP cùng rule/host/mẫu. Kiểm tra điều kiện rule với log hiện tại."
    if any(re.fullmatch(r"(?:/usr/bin/|/bin/)?whoami",a.get("cmd","")) for a in rows):
        a=next(a for a in rows if a.get("cmd","").endswith("whoami"))
        if complete and re.search(r"/opt/oracle\.ahf/tfa/bin/discoverOraStack\.pl(?:\s|$)",a.get("parent","")):
            return "NGHI BP","whoami do Oracle AHF gọi theo log gốc. Đối chiếu lịch discovery."
        if any("discoverorastack.pl" in l.get("parent_candidate","").lower() for l in links):
            return unresolved,"Parent ứng viên là Oracle AHF. Đối chiếu phiên và lịch discovery."
        return unresolved,"whoami chưa chứng minh dò tài khoản trái phép. Xác minh parent, session và chuỗi lệnh."
    if complete and review.get("review_queue")=="VERIFY_OPERATION":
        return "NGHI BP","Mẫu vận hành đã biết. Cần khớp phiếu hoặc lịch chạy."
    if "sus_shell" in s.get("incident",{}).get("name","").lower():
        return unresolved,"Đối chiếu CMD shell, parent, tiến trình con và kết nối. Quyền root chưa đủ xác định TP."
    from adaptive import gaps
    pending=gaps(s)
    n=sum(q.get("status")=="ok" for q in s.get("queries",[]))
    reason="Chưa xác nhận "+", ".join(pending[:3]) if pending else "Mẫu hiện có chưa phân biệt được hoạt động hợp lệ và bất thường"
    return unresolved,f"{n} truy vấn bổ sung thành công. {reason}."


def lines(s):
    from trace_fast import safe
    output=[]
    for a in s.get("links",[]):
        parent=a.get("parent_candidate")
        cmd=a.get("cmd_candidate")
        if parent: output.append("Parent có thể liên quan: "+safe(parent)[:150])
        if cmd: output.append("CMD cùng PID gần thời điểm: "+safe(cmd)[:150])
        for child in a.get("child_candidates",[])[:2]:
            output.append("Con theo PPID: "+safe(child.get("cmd") or child.get("process") or child.get("pid","?"))[:130])
        for conn in a.get("network_candidates",[])[:2]:
            output.append("Kết nối cùng PID: "+safe(conn["dst"])+":"+safe(conn.get("port","?")))
    for f in s.get("files",[]):
        output.append(f"{f['file']} | Tạo: {f.get('creator') or f.get('creator_candidate') or '?'} | Mẫu mở Office: {len(f['opens'])} | Con: {len(f['children'])}")
        if f.get("origin"): output.append("Miền HostUrl: "+f["origin"])
        if f.get("zone"): output.append("ZoneId: "+f["zone"])
        if f.get("path"): output.append("Đường dẫn: "+f["path"])
        if f.get("sha256"): output.append("SHA256 ghi nhận: "+f["sha256"])
        for c in f["children"][:2]: output.append("Con Office có thể liên quan: "+safe(c.get("cmd") or c.get("process","?"))[:150])
    return list(dict.fromkeys(output))
