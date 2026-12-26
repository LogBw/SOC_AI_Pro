"""Describe observed actions separately from the incident verdict."""
import re

def directory(a):
    m=re.fullmatch(r'(?:/usr/bin/|/bin/)?mkdir\s+-p\s+(?:--\s+)?(/[\w./-]{1,300})',a.get("cmd",""))
    if not m or ".." in m[1].split("/"):return ""
    return m[1].rstrip("/")

def context(s,a):
    path=directory(a)
    if not path:return None
    links=[x for x in s.get("links",[]) if a.get("host") and a.get("pid") and a.get("ppid") and
           all(x.get(k)==a.get(k) for k in ("host","pid","ppid","time"))]
    candidates=links[0].get("parent_candidates",[]) if len(links)==1 else []
    parent=a.get("parent","")
    if not parent and len(candidates)==1:parent=candidates[0].get("cmd","")
    maven=bool(re.fullmatch(r"/builds/(?:[\w.-]+/)+\.m2/repository",path))
    entry=bool(re.match(r"^(?:(?:/bin/)?(?:sh|bash)(?: -[a-zA-Z]+)* )?/usr/local/bin/mvn-entrypoint\.sh(?: |$)",parent))
    detail="Lệnh mkdir -p yêu cầu tạo thư mục "+path+"."
    if maven:detail+=" Đường dẫn phù hợp kho phụ thuộc Maven trong thư mục build."
    if entry:detail+=(" Log gốc ghi nhận tiến trình cha" if a.get("parent") else " Tiến trình cha ứng viên")+" là mvn-entrypoint.sh."
    return detail,maven and entry

def assessment(s):
    rows=s.get("anchors",[])
    if not rows:return
    c=context(s,rows[0])
    if not c:return
    if c[1]:
        reason="Đường dẫn kho Maven và mvn-entrypoint.sh phù hợp bước chuẩn bị build. Chưa xác minh job và người kích hoạt."
        tentative=(len(rows)==1 and not s.get("hidden_anchors") and not s.get("sample_limited") and
          not s.get("unverified_uuid_rows") and s.get("stage")=="complete" and
          not s.get("review",{}).get("signals") and str(s.get("incident",{}).get("severity")).lower()=="low"
          and not any(l.get("child_candidates") for l in s.get("links",[])))
        if tentative:return "NGHI BP",reason
        return None,reason
    return None,"mkdir -p có thể chạy cả khi thư mục đã tồn tại. Chưa chứng minh mục đích che giấu."

def limits(s):
    reasons=[]
    for q in s.get("queries",[]):
        if q.get("possibly_truncated"): reasons.append(q["name"]+" chạm giới hạn dòng")
        if q.get("status")=="error":reasons.append(q["name"]+" lỗi "+str(q.get("http") or q.get("error","")))
    if s.get("sample_limited"):reasons.append("phạm vi lấy mẫu bị giới hạn")
    if s.get("unverified_uuid_rows"):reasons.append("chưa đối chiếu đủ UUID")
    if s.get("stage")=="timeout/partial":reasons.append("hết thời gian")
    return ", ".join(dict.fromkeys(reasons))
