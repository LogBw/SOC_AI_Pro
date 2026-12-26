"""Local drafts, explicit feedback and session metrics. No network calls."""
import re
import math
import sqlite3
from collections import Counter
from fast_evidence import known_pattern
from soc_patterns import guidance
from feedback_store import record, DB
from trace_fast import safe, vn, UNKNOWN

HELP="""fields [INC] xem trường, nguồn và truy vấn | login [INC] | chain [INC] | src [INC] | who [user] | ai login vào sre | raw [INC] xem chi tiết đầy đủ
154200 hoặc INC-154200 | nhiều mã cách nhau bằng dấu cách
d [INC]   chi tiết           cmd [INC]    giải thích mẫu lệnh
timeline [INC]  dòng thời gian UTC+7    history [INC] lịch sử và tài sản
note [INC]  nháp nội bộ     ticket [INC] nháp 9 mục
forensics [INC] giải mã payload & MITRE | plan [INC] kế hoạch ứng phó (chỉ đề xuất)
knowledge [INC hoặc từ khóa] | gaps [INC] | similar [INC] | evaluate
feedback BP/FP/TP [INC] hoặc bp / fp / tp [INC] | learn chủ_đề [INC] | cần --tenant và --environment
stats   thống kê phiên | clear   bỏ 20 kết quả gần nhất | q   thoát
Bỏ mã để dùng kết quả mới nhất. Không gửi ticket hay sửa SIEM."""

def clean(x):
    return re.sub(r'[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]', ' ',safe(x or UNKNOWN))

def sample(s):
    return max(s.get("anchors",[]),key=lambda a:sum(bool(a.get(k)) for k in
               ("cmd","parent","user","host","src","dst","query")),default={})

def explain(a):
    from brief import describe
    detail=describe(a.get("cmd") or "")
    if detail: return detail[1]
    advice=guidance(a)
    if advice: return advice[0]
    pattern=known_pattern(a)
    if pattern: return pattern[1]
    if not a.get("cmd"): return "Chưa có CMD gốc."
    from workflow import directory
    if directory(a):return "Yêu cầu tạo thư mục nếu chưa tồn tại."
    return "Ghi nhận lệnh chạy, chưa xác nhận tác động."

def draft(s,kind):
    from auto_trace import lines,result
    from login_evidence import login_lines
    body=_draft(s,kind)
    details=[]
    if s.get("links") or s.get("category") in ("FILE","AUTH","PROCESS/AUTH"):
        details+=["Login: "+v for v in login_lines(s,limit=2)]
    if s.get("file_events"):
        details=["Login: "+v for v in login_lines(s,limit=5) if not v.startswith("+")]
        from investigation import sources
        if sources(s):details.insert(0,"IP nguồn trong mẫu: "+", ".join(sources(s)[:4]))
    observations=s.get("observations",[])
    if kind=="ticket":
        observations=[v for v in observations if not v.startswith(("CMD","Parent","Ông nội"))]
    from workflow import context
    anchors=s.get("anchors",[])
    build=context(s,anchors[0]) if len(anchors)==1 else None
    if build and build[1] and kind=="note":
        parent=next((l.get("parent_candidate") for l in s.get("links",[]) if l.get("parent_candidate")),None)
        details+=[v for v in observations if not (parent and v.endswith(parent[:130]))][:3]
        verdict,reason=result(s)
        if reason.startswith("Đường dẫn kho Maven"):reason="Chưa xác minh job và người hoặc lịch kích hoạt pipeline."
        return "\n".join([body]+details+[verdict+" → "+reason])
    details+=observations[:3]
    if kind=="note":
        return body+"\n"+"\n".join(lines(s)[:5]+details+[" → ".join(result(s))])
    if details:
        body=body.replace("\n7. ","\n- "+"\n- ".join(details)+"\n7. ",1)
    return body

def _draft(s,kind):
    from brief import curl_draft
    result=curl_draft(s,kind)
    if result: return result
    inc=s.get("incident",{})
    a=next((a for a in s.get("anchors",[]) if ":zone.identifier" in a.get("object","").lower()),sample(s))
    key=clean(inc.get("key") or s.get("target"))
    rule=clean(inc.get("name"))
    host=clean(a.get("host"))
    if a.get("asset_ip"): host+=" ("+clean(a["asset_ip"])+")"
    user=clean(a.get("user"))
    if a.get("subject_user") and a.get("object_user") and a["subject_user"]!=a["object_user"]:
        user=f"Subject {clean(a['subject_user'])}, Object {clean(a['object_user'])}"
    when=vn(a.get("time") or inc.get("detected") or inc.get("created"))
    when=when+" (UTC+7)" if when!=UNKNOWN else UNKNOWN
    prefix="[MOCK — DỮ LIỆU GIẢ LẬP, KHÔNG GỬI]\n" if s.get("mock") else ""
    labels={"src":"IP nguồn","dst":"IP đích","port":"Cổng đích","object":"Đối tượng",
            "action":"Action","status":"Status","cmd":"CMD","parent":"Parent CMD"}
    items=[]
    for k,label in labels.items():
        if a.get(k):
            v=clean(a[k])
            if kind=="ticket" and k in ("cmd","parent"):
                continue
            items.append(label+" "+v[:250]+("…" if len(v)>250 else ""))
    from workflow import context,limits
    work=context(s,a)
    if work:
        items=[v for v in items if not v.startswith("CMD ")]
        items.append(work[0])
    elif s.get("category")!="FILE" and (a.get("cmd") or guidance(a)): items.append(explain(a))
    if not items: items=["Chưa có hành vi chi tiết từ log gốc."]
    facts=" | ".join(items)
    if kind=="ticket":
        from auto_trace import lines
        if s.get("files"):
            facts="Ghi nhận tạo Zone.Identifier. Chưa xác nhận tệp độc hại."
            for f in s["files"][:3]:
                facts+="\n- "+clean(f.get("host"))+" | "+clean(f.get("file"))+" | tạo bởi "+clean(f.get("creator"))
                if f.get("origin"):facts+=" | miền tải "+clean(f["origin"])
                if f.get("sha256"):facts+=" | SHA256 "+clean(f["sha256"])
                if f.get("opens"):facts+=" | Có log Office mở tệp cùng tên, cần đối chiếu đường dẫn."
                if f.get("children"):facts+=" | Có tiến trình con ứng viên."
        elif work: facts=work[0]
        elif a.get("cmd") in ("whoami","/usr/bin/whoami","/bin/whoami"):
            facts="Ghi nhận whoami để kiểm tra tài khoản thực thi."
        elif "sus_shell" in rule.lower():
            facts="Ghi nhận cảnh báo shell, PID "+clean(a.get("pid"))+", PPID "+clean(a.get("ppid"))+". "+("Có lệnh gốc, cần đối chiếu nội dung." if a.get("cmd") else "Thiếu câu lệnh gốc.")
        elif a.get("cmd") and not guidance(a):
            import os
            exe=a.get("process") or a.get("cmd","").split(" ")[0]
            exe=exe.replace(chr(92),"/").split("/")[-1]
            if re.fullmatch(r"[A-Za-z0-9_.-]{1,64}",exe):
                facts="Ghi nhận tiến trình "+clean(exe)+" | PID "+clean(a.get("pid"))+" | PPID "+clean(a.get("ppid"))+"."
        if a.get("parent_name"): facts+=" Tiến trình cha: "+clean(a["parent_name"])

    if s.get("file_events"):
        from investigation import file_summary
        facts=file_summary(s)
    gaps=[]
    if s.get("stage")!="complete": gaps.append("Trace chưa hoàn tất")
    if s.get("file_events"):
        if s.get("sample_limited"):gaps.append("Chỉ phân tích mẫu sự kiện")
    elif len(s.get("anchors",[]))>1 or s.get("sample_limited"): gaps.append("Chỉ mô tả một mẫu log")
    if s.get("unverified_uuid_rows"): gaps.append("Có dòng chưa đối chiếu UUID")
    if s.get("category") in ("IOC","WEB/SCAN"): gaps.append("Chưa xác minh nguồn ban đầu hoặc tác động")
    if limits(s):gaps.append("Giới hạn truy vấn: "+limits(s))
    caveat=". ".join(gaps)+". " if gaps else ""
    if kind=="note":
        return (prefix+f"[NHÁP NỘI BỘ] {key} | {rule} | {when}\nSOC ghi nhận trên {host}, tài khoản {user}.\n"
                +facts+("\n"+caveat.strip() if caveat else ""))
    risk,ask={
       "FILE":("Tệp tải xuống có thể chứa nội dung độc hại. Dấu nguồn tải chưa chứng minh thực thi.",
               "xác minh phiên đăng nhập, nguồn tải, mục đích sử dụng và kết quả kiểm tra tệp"),
       "IOC":("Cần xác định thiết bị thực sự liên quan đến IOC và trạng thái kết nối.",
              "kiểm tra log DNS/Proxy và kết quả kết nối trên firewall"),
       "WEB/SCAN":("Có dấu hiệu cần kiểm tra về lưu lượng ứng dụng. Chưa xác định khai thác thành công.",
                   "đối chiếu log WAF, NAT, ứng dụng và lịch kiểm thử được phê duyệt"),
       "AUTH":("Cần loại trừ truy cập trái phép.","xác minh người đăng nhập, IP nguồn và phiên truy cập")
    }.get(s.get("category"),("Cần xác minh quyền thực thi và phạm vi tác động của tác vụ.",
                              "xác nhận tác vụ, người thực hiện và lịch vận hành tương ứng"))
    if s.get("file_events"):
        from investigation import file_verdict
        risk=file_verdict(s)[1]
        ask="xác minh máy nguồn, người khởi tạo phiên và đối chiếu nhật ký truyền tệp"
    if work and work[1]:
        risk="Hoạt động phù hợp bước chuẩn bị build. Chưa xác nhận job được phép chạy với quyền của tài khoản ghi nhận."
        ask="đối chiếu lịch sử pipeline, mã job, người hoặc lịch kích hoạt và quyền thực thi"
    advice=guidance(a)
    if advice and (s.get("category") not in ("IOC","WEB/SCAN","AUTH") or a.get("query","").startswith("GET /rest/sumup/")):
        _,risk,ask=advice
    return prefix+"[NHÁP — chưa gửi] Kính gửi đội Security, SOC nhờ Anh/Chị xác minh cảnh báo.\n"+"\n".join(
        f"{i}. {line}" for i,line in enumerate([
        "Offense ID: "+key,"Thời gian: "+when,"Mức độ cảnh báo: "+clean(inc.get("severity")),
        "Máy chủ ghi log: "+host+" (máy bị ảnh hưởng cần đối chiếu)",
        "Tài khoản ghi nhận: "+user,"Hành vi: "+facts,
        "Nguy cơ: "+caveat+risk,"Thông tin cần xác minh: Nhờ Anh/Chị "+ask+".",
        "Rule/Logsource Detect: "+rule],1))

class Stats:
    def __init__(self):
        self.times=[]
        self.stages=Counter()
        self.queues=Counter()
        self.queries=0
    def add(self,s):
        self.times.append(float(s.get("seconds",0)))
        self.queries+=len(s.get("queries",[]))
        self.stages[s.get("stage","partial")]+=1
        self.queues[s.get("review",{}).get("review_queue","?")]+=1
    def report(self):
        times=sorted(self.times)
        if not times: return "Chưa có lượt trace trong phiên."
        pct=lambda p:times[math.ceil(len(times)*p)-1]
        return (f"{len(times)} lượt | P50 {pct(.5):.2f}s | P95 {pct(.95):.2f}s | Max {times[-1]:.2f}s"
                +f" | {self.queries} query bổ sung | 0 AI calls\n"
                +" | ".join(f"{k}={v}" for k,v in (self.stages+self.queues).items()))

def feedback(s,verdict,ask=input,db=DB):
    if s.get("mock") is not False: return "MOCK hoặc chưa xác minh nguồn. Không lưu nhãn."
    if s.get("stage")!="complete" or s.get("sample_limited") or s.get("unverified_uuid_rows"):
        return "Trace thiếu dữ liệu. Không lưu nhãn theo mẫu."
    inc=s.get("incident",{})
    key=inc.get("key","").upper()
    if not key or key!=s.get("target","").upper(): return "Mã incident chưa khớp. Không lưu."
    rows=s.get("anchors",[])
    patterns=[known_pattern(a) for a in rows]
    if not rows or not all(patterns) or s.get("category") in ("IOC","WEB/SCAN","AUTH"):
        return "Chưa có mẫu tiến trình đủ rõ để lưu nhãn. Không ghi dữ liệu."
    pairs={(a.get("host"),p[0]) for a,p in zip(rows,patterns)}
    if len(pairs)!=1 or len(rows)>=5: return "Nhiều mẫu hoặc host. Cần kiểm tra từng mẫu trước khi ghi."
    host,pattern=pairs.pop()
    if not host or not inc.get("name"): return "Thiếu host hoặc rule. Không ghi dữ liệu."
    ref=ask(f"{key} | {host} | {pattern} | {verdict} — mã ticket/bằng chứng (Enter hủy): ").strip()
    if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,80}",ref) or re.search(r'(?i)glpat-|glcbt-|token|secret|password',ref):
        return "Không lưu. Chỉ nhập mã tham chiếu hợp lệ."
    if ask(f"Ghi/cập nhật nhãn {verdict} cho {key} tại máy này? Gõ YES: ").strip().upper()!="YES":
        return "Đã hủy."
    try: record(key,inc["name"],host,pattern,verdict,ref,db)
    except (ValueError,sqlite3.Error,OSError): return "Không ghi được nhãn. Kiểm tra dữ liệu và quyền ghi local."
    return f"Đã lưu {verdict} cho {key} trong SQLite local. Không thay đổi SIEM."

def handle(line,cache,stats,parse,mock,ask=input):
    op,*args=line.split()
    op=op.lower()
    if op in ("help","?"): return HELP
    if op=="stats": return ("[MOCK] " if mock else "")+stats.report()
    if op not in ("cmd","ticket","note","forensics","plan","bp","fp","tp"): return None
    if len(args)>1: return "Mỗi lệnh chỉ nhận một INC."
    ids=parse(args[0]) if args else []
    if len(ids)>1: return "Mỗi lệnh chỉ nhận một INC."
    state=next((s for s in reversed(cache) if not ids or s.get("target")==ids[0]),None)
    if not state: return "Không có kết quả trong 20 lượt gần nhất."
    if op in ("ticket","note"): return draft(state,op)
    if op=="forensics":
        from forensics_ti import analyze_state
        f=analyze_state(state)
        lines_out=[f"{state['target']} | Forensics | decoded={len(f['decoded_payloads'])} | MITRE={len(f['mitre_techniques'])} | public_IOC={len(f['public_iocs'])}"]
        for d in f["decoded_payloads"]:
            lines_out.append(f"  [{d['encoding']}] {d['decoded']}")
        for t in f["mitre_techniques"]:
            lines_out.append(f"  [{t['severity'].upper()}] {t['technique']} — {t['description']}")
        for ioc in f["public_iocs"]:
            lines_out.append(f"  IOC {ioc['type']}: {ioc['value']}")
        return "\n".join(lines_out)
    if op=="plan":
        from forensics_ti import analyze_state
        from response_plan import build_response_plan
        f=analyze_state(state)
        p=build_response_plan(state,f)
        lines_out=[f"{state['target']} | Response Plan ({p['execution']}) | urgency={p['urgency']}"]
        for act in p["actions"]:
            lines_out.append(f"  - {act['step']} ({', '.join(act['targets'])}): {act['reason']}")
            for cmd_hint in act["suggested_commands"]:
                lines_out.append(f"      {cmd_hint}")
        return "\n".join(lines_out)
    if op=="cmd":
        a=sample(state)
        return ("[MOCK] " if mock else "")+state["target"]+" | "+clean(a.get("cmd"))+"\n"+explain(a)
    if mock: return "MOCK — không lưu nhãn vào dữ liệu thật."
    return f"Dùng feedback {op.upper()} {state['target']} với tenant và environment."
