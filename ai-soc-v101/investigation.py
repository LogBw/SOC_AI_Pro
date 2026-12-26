"""Local evidence aggregation. All remote reads go through the bounded MP client."""
import re,json,os,time
from ipaddress import ip_address
from fast_evidence import stamp
from login_evidence import account,session,compatible,successful

def normalize(row,out):
    from trace_fast import safe
    # Only retain typed audit properties, never the original message.
    raw=" ".join(str(row.get(k,""))[:16384] for k in ("body","text","message"))
    if "type=SYSCALL" in raw or "type=PATH" in raw:
        out.setdefault("subsys","auditd")
        for name,key in (("pid","pid"),("ppid","ppid"),("session","ses"),("uid","uid"),("auid","auid")):
            m=re.search(r'\b'+key+r'=(\d+)\b',raw)
            if m:out.setdefault(name,m[1])
        for name,key in (("process","exe"),("process","comm")):
            m=re.search(r'\b'+key+r'="([\w./-]+)"',raw)
            if m:out.setdefault(name,safe(m[1]))
        m=re.search(r'type=PATH[^\n]*?\bname="(/[\w./-]+)"',raw)
        if m and raw.count("type=PATH")==1:out.setdefault("path",safe(m[1]))
    flags=" ".join([raw]+[str(row.get(k,""))[:512] for k in ("object.property","flags","object.value","datafield4","datafield5","datafield6","datafield15")])
    if re.search(r'\bO_DIRECTORY\b',flags):out["directory"]="yes"
    if re.search(r'\bO_RDONLY\b',flags):out["readonly"]="yes"
    if row.get("datafield1") in ("sftp-server","sshd","scp"):out.setdefault("process",row["datafield1"])
    if out.get("msgid","").upper() in ("USER_LOGIN","USER_START"):
        out.setdefault("action","login")
    if out.get("msgid","").lower() in ("open","openat","openat2"):
        out.setdefault("syscall",out["msgid"].lower())
    if out.get("subsys","").lower()=="auditd" and not out.get("pid") and out.get("source_pid"):
        out["pid"]=out["source_pid"]

def platform(r):
    info=" ".join(r.get(k,"") for k in ("subsys","vendor","provider","process","subject_process","path","cmd","product")).lower()
    if re.search(r'auditd|sftp-server|\bsshd\b|/(?:etc|usr|home|var|opt|bin|builds)/|\blinux\b',info) or r.get("syscall"):return "Linux"
    if re.search(r'windows|sysmon|[a-z]:\\|\.exe\b',info) or r.get("msgid") in ("4624","4625","4688"):return "Windows"
    if re.search(r'cloudtrail|azureactivity|google cloud|aws cloud',info):return "Cloud"
    if r.get("src") and r.get("dst"):return "Network"
    return "Unknown"

def file_event(r):
    return platform(r)=="Linux" and r.get("path","").startswith("/") and (
        r.get("syscall") or r.get("directory") or "sftp-server" in (r.get("process","")+r.get("subject_process","")) or r.get("action") in ("read","open","download"))

def usable(inv):
    from adaptive import room
    return room(inv) and time.monotonic()-inv.started<51

def scope_files(inv,anchors,center):
    from trace_fast import lit
    s=inv.state
    files=[r for r in anchors if file_event(r)]
    if not files:return
    s["file_events"]=files[:40]
    if len(files)>40:s["sample_limited"]=True
    a=files[0]
    if not a.get("host") or not account(a) or not usable(inv):return
    group=[r for r in files if r.get("host")==a["host"] and compatible(a,r)]
    t=[int(stamp(r.get("time")) or center) for r in group]
    prefix='event_src.host = '+lit(a["host"])+' and subject.account.name = '+lit(account(a))
    sess=list(dict.fromkeys(r["session"] for r in group if session(r)))
    where=prefix
    if sess:
        where+=' and subject.account.session_id in ['+', '.join(map(lit,sess[:16]))+']'
    if len(sess)>16 or len(group)<len(files):s["sample_limited"]=True
    start,end=min(t)-120,max(t)+601
    rows=inv.query("audit_files",where,start,end,120)
    if not rows and sess and usable(inv):
        rows=inv.query("audit_retry",prefix,min(t)-30,max(t)+121,100)
    matched=[]
    for r in rows:
        rt=stamp(r.get("time"))
        if rt is None or not start<=rt<end or r.get("host")!=a["host"] or not compatible(a,r):continue
        if session(r) not in sess or not session(r):continue
        if r.get("path") or r.get("cmd"):matched.append(r)
    s["context"]["audit_files"]=matched[:40]
    if len(matched)>40:s["sample_limited"]=True
    inv.checkpoint("đối chiếu file cùng phiên")

def linked(s):
    return [r for l in s.get("links",[]) for r in l.get("session_candidates",[]) if successful(r)]

def sources(s):
    out=set()
    for r in linked(s)+s.get("anchors",[]):
        try:ip=ip_address(r.get("src",""))
        except ValueError:continue
        if not (ip.is_loopback or ip.is_multicast or ip.is_unspecified):out.add(str(ip))
    return sorted(out)

def enrich(inv,anchors,center):
    from trace_fast import lit
    from runtime_paths import backend_dir
    s=inv.state
    ips=sources(s)
    s["assets"]={k:v for k,v in inv.roles.items() if k in ips+[a.get("asset_ip") for a in anchors]
                 and isinstance(v,str) and re.fullmatch(r'[\w .()/-]{1,90}',v)}
    try:
        path=backend_dir()/"knowledge"/"assets.json"
        if path.is_file() and path.stat().st_size<2000000 and not s.get("mock"):
            assets=json.loads(path.read_text(encoding="utf-8-sig"))
            keys=ips+[a.get(k) for a in anchors for k in ("host","asset_ip")]
            if isinstance(assets,dict):
                s["assets"].update({k:assets[k] for k in keys if k and isinstance(assets.get(k),str) and re.fullmatch(r'[\w .()/-]{1,90}',assets[k])})
    except (OSError,ValueError):s["warnings"].append("Không đọc được bảng tài sản.")
    if not getattr(inv,"extended",False) or not anchors:return
    a=next(iter(s.get("file_events",[])),anchors[0])
    if ips and usable(inv):
        q='src.ip in ['+', '.join(map(lit,ips[:4]))+'] and action = "login" and status = "success"'
        rows=inv.query("source_scope",q,center-86400,center+1,100)
        matches=[r for r in rows if r.get("src") in ips[:4] and r.get("host") and successful(r)
             and center-86400<=(stamp(r.get("time")) or 0)<=center+1]
        s["scope"]=sorted(set((r["src"],r["host"],account(r)) for r in matches))[:25]
        inv.checkpoint("phạm vi nguồn")
    if not usable(inv):return
    terms=[]
    if a.get("host"):terms.append("event_src.host = "+lit(a["host"]))
    if a.get("subject_user"):terms.append("subject.account.name = "+lit(a["subject_user"]))
    for key,col in [("path","object.fullpath"),("process","object.process.name"),("object","object.name"),("src","src.ip"),("domain_name","dst.fqdn")]:
        if a.get(key):
            terms.append(col+" = "+lit(a[key]))
            break
    else:
        if a.get("cmd") and re.fullmatch(r'[\w./-]{1,100}',a["cmd"].split()[0] if a["cmd"].split() else ""):
            key="cmd"
            terms.append("object.process.name = "+lit(a[key].split()[0].split("/")[-1]))
        else:return
    if len(terms)<2:return
    days=30 if os.environ.get("SOC_HISTORY_DAYS")=="30" else 7
    end=int(min([center]+[stamp(x.get("time")) or center for x in anchors]))-600
    start=end-days*86400
    rows=inv.query("baseline"," and ".join(terms),start,end,80)
    def same(r):
        if not start<=(stamp(r.get("time")) or 0)<end:return False
        if a.get("host") and a["host"]!=r.get("host"):return False
        if account(a) and not compatible(a,r):return False
        if key=="cmd":return r.get("cmd","").split()[:1]==a["cmd"].split()[:1]
        return a[key]==r.get(key)
    matches=[r for r in rows if same(r)]
    if s["queries"][-1]["status"]=="ok":
        s["baseline"]=dict(days=days,count=len(matches),field=key,rows=matches[:6],limited=len(rows)>=80)
    inv.checkpoint("lịch sử")

def history(s):
    lines=[]
    if s.get("assets"):lines.append("Tài sản | "+", ".join(k+" = "+v for k,v in s["assets"].items()))
    if "scope" in s:
        lines.append("Đăng nhập thành công trong mẫu 24h | "+str(len(s["scope"]))+" tổ hợp nguồn, host, tài khoản")
        lines.extend(" | ".join(row) for row in s["scope"])
    b=s.get("baseline")
    if b:
        lines.append(f"Lịch sử {b['days']} ngày theo {b['field']} | {b['count']} dòng khớp trong mẫu"+(" (chạm giới hạn)" if b["limited"] else ""))
        lines.extend(timeline({"anchors":b["rows"]}).splitlines() if b["rows"] else [])
    for m in s.get("assessment",{}).get("matches",[]):
        if m.get("analyst_history"):lines.append("Nhãn analyst cùng mẫu | "+str(m["analyst_history"]))
    if not b:lines.append("Chưa có mẫu lịch sử SIEM. Xem d để kiểm tra phạm vi.")
    return "\n".join(lines)

def timeline(s):
    from trace_fast import vn
    out={}
    groups=[("gốc",s.get("file_events") or s.get("anchors",[])),("login khớp",linked(s))]
    groups.extend(("ngữ cảnh",rs) for k,rs in s.get("context",{}).items() if isinstance(rs,list) and not k.startswith(("login:","login_retry:")))
    for label,rows in groups:
        for r in rows:
            if not isinstance(r,dict):continue
            t=stamp(r.get("time"))
            if t is None:continue
            info=" | ".join(k+"="+str(r[k])[:100] for k in ("host","subject_user","user","session","pid","src","dst","msgid","action","status","path","object","cmd") if r.get(k) and not (k=="user" and r.get("subject_user")==r[k]))
            out.setdefault((t,info),label)
    return "\n".join(vn(k[0])+" | "+out[k]+" | "+k[1] for k in sorted(out)[:80]) or "Thiếu sự kiện có thời gian."

def file_summary(s):
    files=s.get("file_events",[])
    if not files:return ""
    a=files[0]
    sessions=sorted(set(session(r) for r in files if session(r) and r.get("host")==a.get("host") and compatible(a,r)))
    hits={session(r) for r in linked(s) if session(r) and r.get("host")==a.get("host") and compatible(a,r)}
    text=(a.get("process") or a.get("subject_process") or "Tiến trình")+" | "
    text+=("Ghi nhận yêu cầu mở thư mục " if a.get("directory") else "Ghi nhận truy cập cần kiểm tra tại ")+a["path"][:180]
    text+=f". Mẫu có {len(sessions)} ID phiên, {len(hits.intersection(sessions))} khớp login của tài khoản trên máy này."
    ids=sorted(hits.intersection(sessions))
    if ids:text+=" ID khớp "+", ".join(ids[:10])+("…" if len(ids)>10 else "")+"."
    return text

def file_verdict(s):
    rows=s.get("file_events",[])+s.get("context",{}).get("audit_files",[])
    targets=[r for r in rows if not r.get("directory") and re.search(r'(?i)(?:\.key|\.p12|\.pfx|\.pem|/id_rsa|/id_ed25519)$',r.get("path",""))]
    if targets:
        return "ƯU TIÊN ĐIỀU TRA","Có đường dẫn tệp nhạy cảm trong mẫu. Chưa xác nhận nội dung hoặc tải xuống."
    if any(r.get("directory") for r in rows):
        return "CHƯA ĐỦ BẰNG CHỨNG","Mở thư mục chưa chứng minh đọc khóa riêng hay tải tệp. Chưa xác minh người thao tác."
    return "CHƯA ĐỦ BẰNG CHỨNG","Chưa xác nhận nội dung đọc, truyền tệp hoặc mục đích truy cập."

def confidence(s):
    if s.get("stage")!="complete" or s.get("unverified_uuid_rows") or s.get("sample_limited") or not s.get("anchors"):return "thấp"
    if s.get("file_events") or s.get("hidden_anchors") or s.get("outstanding"):return "thấp"
    if (s.get("triage") or [""])[0] in ("NGHI TP","NGHI FP","NGHI BP"):return "trung bình"
    return "thấp"
