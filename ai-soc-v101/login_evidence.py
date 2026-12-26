"""Host-scoped logons. A nearby session never authenticates a human operator."""
import re
from fast_evidence import stamp

LABELS={"2":"tại máy","3":"mạng","4":"batch","5":"dịch vụ","7":"mở khóa",
        "9":"NewCredentials","10":"RDP","11":"cached","12":"remote cached","13":"cached unlock"}


def account(a):
    if a.get("msgid") in ("4624","4625"):
        return a.get("target_user") or a.get("object_user") or a.get("subject_user") or a.get("user","")
    return a.get("subject_user") or a.get("user") or a.get("object_user","")


def session(a):
    from evidence_map import service
    if service(a):return ""
    v=str(a.get("session") or "").strip().lower()
    if v in ("","-","0","-1","unset","unknown","4294967295","18446744073709551615"):return ""
    if re.fullmatch(r"0x[0-9a-f]+",v):
        v=str(int(v,16))
    if v in ("0","4294967295","18446744073709551615"):return ""
    return v


def principal(row):
    name=account(row).casefold()
    domain=row.get("domain","").casefold()
    if "\\" in name: domain,name=name.rsplit("\\",1)
    elif "@" in name: name,domain=name.split("@",1)
    return name,domain


def compatible(a,r):
    u,d=principal(a)
    other,realm=principal(r)
    if not u or u!=other or (d and realm and d!=realm):return False
    if a.get("sid") and r.get("sid") and a["sid"]!=r["sid"]:return False
    return True


def successful(r):
    if r.get("msgid")=="4625" or r.get("status") in ("failure","failed","denied","ongoing"):return False
    return r.get("msgid")=="4624" or (r.get("action")=="login" and r.get("status")=="success")


def lookup(inv,host,group,center,auth=False):
    from trace_fast import lit,MAX_QUERIES
    users=list(dict.fromkeys(x for a in group for x in (account(a),principal(a)[0]) if x))
    keys=list(dict.fromkeys(a["session"] for a in group if session(a)))
    begin=int(min([center]+[stamp(a.get("time")) or center for a in group]))
    prefix=f'event_src.host = {lit(host)} and '
    stem='(action = "login" or msgid = "4624"'+(' or msgid = "4625"' if auth else '')+')'
    if not auth: stem+=' and (status = "success" or msgid = "4624")'
    from investigation import platform
    linux=all(platform(a)=="Linux" for a in group)
    if linux:
        stem='(action = "login" or msgid in ["USER_LOGIN","USER_START"])'
        if not auth:stem+=' and status = "success"'
    restrictions=[]
    if len(users)>12 or len(keys)>12:inv.state["sample_limited"]=True
    if users:
        v=', '.join(map(lit,users[:12]))
        restrictions += [f'subject.account.name in [{v}]',f'object.account.name in [{v}]']
    if keys:
        restrictions.append('subject.account.session_id in ['+', '.join(map(lit,keys[:12]))+']')
    scope=' and ('+' or '.join(restrictions)+')' if restrictions else ''
    name=("auth:" if auth else "login:")+host
    end=int(center)+(601 if auth else 1)
    rows=inv.query(name,prefix+stem+scope,begin-86400,end,120)
    def scoped(records):
        return [r for r in records if r.get("host","").casefold()==host.casefold()
                and stamp(r.get("time")) is not None and begin-86400<=stamp(r["time"])<end
                and (not users or any(compatible(a,r) for a in group))]
    rows=scoped(rows)
    if keys and inv.extended and rows and not any(session(r) in keys for r in rows) and len(inv.state["queries"])<MAX_QUERIES-1:
        narrow="subject.account.session_id in ["+", ".join(map(lit,keys[:12]))+"]"
        rows=scoped(inv.query("exact_session:"+host,prefix+stem+" and "+narrow,begin-86400,end,100))+rows
    q=inv.state["queries"]
    if (users and not rows and len(q)<MAX_QUERIES-1 and q and
            (q[-1].get("http") in (400,422) or q[-1].get("status")=="ok") and
            (inv.state.get("category")=="FILE" or auth or q[-1].get("http"))):
        simpler='action = "login"' if auth else '(action = "login" or msgid = "4624")'
        if linux:simpler='action = "login"'
        rows=scoped(inv.query("login_retry:"+host,prefix+simpler,begin-14400,end,160))
    rows.sort(key=lambda r:stamp(r["time"]),reverse=True)
    inv.state["context"][name]=rows[:12]
    return [r for r in rows if successful(r)]


def correlate(a,rows,item):
    t=stamp(a.get("time"))
    item["session_candidates"]=[]
    item["nearby"]=[]
    if t is None or not account(a):return
    matches=[]
    for r in rows:
        if not compatible(a,r) or not t-86400<=stamp(r["time"])<=t or not successful(r):continue
        if session(a) and session(r):
            if session(a)!=session(r):continue
            matches.append(r)
        else:
            item["nearby"].append(r)
    item["session_candidates"]=matches[:5]
    item["ambiguous"]=len({r.get("src","") for r in matches})>1
    # Keep interactive logins visible even on hosts with frequent network logons.
    item["nearby"].sort(key=lambda r:(r.get("logon_type") not in ("2","7","10","11","12","13"),-stamp(r["time"])))
    item["nearby"]=item["nearby"][:3]


def login_lines(s,name="",limit=6):
    from trace_fast import vn,safe
    output=[]
    seen=set()
    for item in s.get("links",[]):
        user=item.get("account","")
        if name and name.casefold()!=user.casefold():continue
        for key,label in (("session_candidates","khớp session"),("nearby","cùng user/host, chưa khớp session")):
            if key=="nearby" and item.get("session_candidates"):continue
            for r in item.get(key,[]):
                from evidence_map import service
                if service(r):
                    line=safe("Dịch vụ | "+account(r)+"@"+item["host"]+" | Type "+r.get("logon_type","?")+" | không xác định người thao tác")
                    if line not in seen: output.append(line)
                    seen.add(line)
                    continue
                typ=r.get("logon_type","")
                src=r.get("src") or "thiếu IP nguồn"
                fields=[vn(r["time"])+" UTC+7",account(r)+"@"+item["host"],src]
                if r.get("msgid"):fields.append("ID "+r["msgid"])
                if typ:fields.append("Type "+typ+" "+LABELS.get(typ,""))
                if session(r):fields.append("session "+session(r))
                line=safe(" | ".join(fields+[label]))
                if line not in seen:
                    output.append(line)
                    seen.add(line)
    if output:
        return output[:limit]+([f"+{len(output)-limit} phiên khác, xem login."] if len(output)>limit else [])
    qs=[q for q in s.get("queries",[]) if q["name"].startswith(("login:","login_retry:","auth:"))]
    if any(q.get("status")=="error" for q in qs):return ["Truy vấn login lỗi. Xem d để biết mã HTTP."]
    if any(q.get("status")=="running" for q in qs):return ["Truy vấn login chưa hoàn tất."]
    if name and not any(name.casefold()==x.get("account","").casefold() for x in s.get("links",[])):
        return ["Không có tài khoản này trong mẫu đã tra."]
    if not qs:return ["Chưa truy vấn được login. Thiếu host/user, hết thời gian hoặc hết lượt."]
    if any(q.get("possibly_truncated") for q in qs):return ["Mẫu login bị giới hạn, chưa tìm thấy phiên khớp."]
    return ["Chưa tìm thấy login thành công phù hợp trong mẫu 24 giờ trước sự kiện."]
