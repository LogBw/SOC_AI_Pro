"""Local drafts, explicit feedback and session metrics. No network calls."""
import re
import math
import sqlite3
from collections import Counter
from fast_evidence import known_pattern
from soc_patterns import guidance
from feedback_store import record, DB
from trace_fast import safe, vn, UNKNOWN

HELP="""1 hoặc INC-1 | nhiều mã cách nhau bằng dấu cách
d [INC]   chi tiết           cmd [INC]    giải thích mẫu lệnh
note [INC]  nháp nội bộ     ticket [INC] nháp 9 mục
bp / fp / tp [INC]   ghi nhãn sau khi nhập mã bằng chứng và xác nhận
stats   thống kê phiên | clear   bỏ 20 kết quả gần nhất | q   thoát
Bỏ mã để dùng kết quả mới nhất. Không gửi ticket hay sửa SIEM."""

def clean(x):
    return re.sub(r'[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]', ' ',safe(x or UNKNOWN))

def sample(s):
    return max(s.get("anchors",[]),key=lambda a:sum(bool(a.get(k)) for k in
               ("cmd","parent","user","host","src","dst","query")),default={})

def explain(a):
    advice=guidance(a)
    if advice: return advice[0]
    pattern=known_pattern(a)
    if pattern: return pattern[1]
    if not a.get("cmd"): return "Chưa có CMD gốc."
    return "Chưa có mẫu phù hợp. Cần đối chiếu CMD và tiến trình cha."

def draft(s,kind):
    inc=s.get("incident",{})
    a=sample(s)
    key=clean(inc.get("key") or s.get("target"))
    rule=clean(inc.get("name"))
    host=clean(a.get("host"))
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
    if a.get("cmd") or guidance(a): items.append(explain(a))
    if not items: items=["Chưa có hành vi chi tiết từ log gốc."]
    facts=" | ".join(items)
    gaps=[]
    if s.get("stage")!="complete": gaps.append("Trace chưa hoàn tất")
    if len(s.get("anchors",[]))>1 or s.get("sample_limited"): gaps.append("Chỉ mô tả một mẫu log")
    if s.get("unverified_uuid_rows"): gaps.append("Có dòng chưa đối chiếu UUID")
    if s.get("category") in ("IOC","WEB/SCAN"): gaps.append("Chưa xác minh nguồn ban đầu hoặc tác động")
    caveat=". ".join(gaps)+". " if gaps else ""
    if kind=="note":
        return (prefix+f"[NHÁP NỘI BỘ] {key} | {rule} | {when}\nSOC ghi nhận trên {host}, tài khoản {user}.\n"
                +facts+"\n"+caveat+"CẦN XÁC MINH. "+clean(s.get("review",{}).get("next_step") or "Đối chiếu bằng chứng gốc."))
    risk,ask={
       "IOC":("Cần xác định thiết bị thực sự liên quan đến IOC và trạng thái kết nối.",
              "kiểm tra log DNS/Proxy và kết quả kết nối trên firewall"),
       "WEB/SCAN":("Có dấu hiệu cần kiểm tra về lưu lượng ứng dụng. Chưa xác định khai thác thành công.",
                   "đối chiếu log WAF, NAT, ứng dụng và lịch kiểm thử được phê duyệt"),
       "AUTH":("Cần loại trừ truy cập trái phép.","xác minh người đăng nhập, IP nguồn và phiên truy cập")
    }.get(s.get("category"),("Cần xác minh quyền thực thi và phạm vi tác động của tác vụ.",
                              "xác nhận tác vụ, người thực hiện và lịch vận hành tương ứng"))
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
    if op not in ("cmd","ticket","note","bp","fp","tp"): return None
    if len(args)>1: return "Mỗi lệnh chỉ nhận một INC."
    ids=parse(args[0]) if args else []
    if len(ids)>1: return "Mỗi lệnh chỉ nhận một INC."
    state=next((s for s in reversed(cache) if not ids or s.get("target")==ids[0]),None)
    if not state: return "Không có kết quả trong 20 lượt gần nhất."
    if op in ("ticket","note"): return draft(state,op)
    if op=="cmd":
        a=sample(state)
        return ("[MOCK] " if mock else "")+state["target"]+" | "+clean(a.get("cmd"))+"\n"+explain(a)
    if mock: return "MOCK — không lưu nhãn vào dữ liệu thật."
    return feedback(state,op.upper(),ask)
