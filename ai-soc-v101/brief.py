"""Compact evidence summaries. Never include request bodies or auth headers."""
import re
from functools import lru_cache


@lru_cache(maxsize=128)
def describe(cmd):
    if not re.match(r'^(?:/\S*/)?curl\s',cmd):
        return None
    api=re.search(r'https?://(?:127\.0\.0\.1|localhost):9180/apisix/admin/(routes|services|upstreams|plugin_configs)(?:/([\w.-]+))?(?=\s|$)',cmd)
    method=re.search(r'(?:^|\s)(?:-X\s*|--request[ =])([A-Za-z]+)\b',cmd)
    verb=method[1].upper() if method else ""
    if api:
        target=api[1]+("/"+api[2] if api[2] else "")
        if verb in ("PATCH","PUT","DELETE","POST"):
            status=re.search(r"""--data(?:-binary)?\s+['"]?\{\s*["']?status["']?\s*:\s*([01])\s*\}""",cmd)
            suffix=f" với status={status[1]}" if status else ""
            return (4,f"curl yêu cầu {verb} {target}{suffix} qua APISIX Admin API cục bộ. Chưa xác nhận thay đổi đã áp dụng.",
                    "Thay đổi ngoài kế hoạch có thể làm gián đoạn dịch vụ hoặc thay đổi kiểm soát truy cập.",
                    "xác nhận người thao tác, phiếu thay đổi và đối chiếu phản hồi API với cấu hình trước/sau")
        return (2,"curl gọi APISIX Admin API cục bộ tới "+target+".",
                "Cần xác minh quyền truy cập cấu hình gateway.","đối chiếu phiên quản trị và mục đích truy vấn")
    health=re.fullmatch(r"""(?:/usr/bin/)?curl -s -o /tmp/tmp\.[A-Za-z0-9]+ -w ['"]?%\{http_code\}['"]? --connect-timeout (\d+) --max-time (\d+) (https?://[\w.-]+(?::\d+)?/actuator/health)""",cmd)
    if health:
        return (3,f"curl kiểm tra sức khỏe dịch vụ qua GET {health[3]}, lưu phản hồi vào tệp tạm và in mã HTTP. Giới hạn kết nối {health[1]} giây, tổng {health[2]} giây.",
                "Chưa có mã HTTP hoặc nội dung phản hồi để đánh giá kết quả.",
                "xác nhận tác vụ giám sát, tiến trình cha và lịch chạy")
    return (2,"Ghi nhận chạy curl. Chưa xác định kết quả HTTP.",
            "Chưa rõ dữ liệu trao đổi và ảnh hưởng.","đối chiếu tiến trình cha, đích truy cập và mã phản hồi")


def priority(a):
    result=describe(a.get("cmd") or "")
    return result[0] if result else int(bool(a.get("cmd")))


def summaries(s):
    from trace_fast import safe,vn
    result={}
    for a in s.get("curl_samples") or s.get("anchors",[]):
        d=describe(a.get("cmd") or "")
        if not d:
            continue
        host=a.get("host") or "?"
        ip=a.get("asset_ip")
        user=a.get("subject_user") or a.get("user") or "?"
        obj=a.get("object_user")
        if obj and obj!=user:
            user+=" (tài khoản tiến trình: "+obj+")"
        key=(host,ip,user,d[1])
        result.setdefault(key,(safe(host+(f" ({ip})" if ip else "")),safe(user),d,vn(a.get("time"))))
    return sorted(result.values(),key=lambda x:-x[2][0])


def curl_draft(s,kind):
    from trace_fast import safe, vn
    from operator_trace import who
    rows=summaries(s)
    if not rows:
        return None
    inc=s.get("incident",{})
    key=safe(inc.get("key") or s.get("target","?"))
    when=vn(inc.get("detected") or inc.get("created") or s.get("anchors",[{}])[0].get("time"))
    prefix="[MOCK — KHÔNG GỬI]\n" if s.get("mock") else ""
    if s.get("stage")!="complete" or s.get("sample_limited"):
        prefix+="[Nội bộ: Trace chưa hoàn tất, chỉ gồm mẫu đã thu thập.]\n"
    hosts=", ".join(dict.fromkeys(r[0] for r in rows))
    users="; ".join(dict.fromkeys(r[1] for r in rows))
    facts="\n".join(f"- {t} | {host} | {user} | {d[1]}" for host,user,d,t in rows[:8])
    if len(rows)>8:
        facts+=f"\n- Còn {len(rows)-8} nhóm thao tác khác trong mẫu."
    if kind=="note":
        return prefix+f"[NHÁP NỘI BỘ] {key} | {when} UTC+7\n"+facts+"\n"+who(s)
    risk,ask=rows[0][2][2:]
    origins=[]
    for link in s.get("links",[]):
        if not any(a.get("host")==link.get("host") and a.get("session")==link.get("session")
                   and a.get("pid")==link.get("pid") and a.get("time")==link.get("time")
                   and (a.get("subject_user") or a.get("user"))==link.get("account")
                   for a in s.get("curl_samples",[])):
            continue
        for login in link.get("session_candidates",[]):
            if not login.get("src"):continue
            origins.append(safe(f"{login['src']} → {link['account']}@{link['host']}"))
    if origins:
        facts+="\n- Phiên đăng nhập có thể liên quan: "+"; ".join(dict.fromkeys(origins))+"."
    return prefix+f"""[NHÁP — chưa gửi] Kính gửi đội Security, SOC nhờ Anh/Chị xác minh cảnh báo.
1. Offense ID: {key}
2. Thời gian cảnh báo: {when} (UTC+7)
3. Mức độ cảnh báo: {safe(inc.get('severity','?'))}
4. Máy ghi nhận curl: {hosts}
5. Tài khoản ghi nhận: {users}. Chưa xác minh người thao tác.
6. Hành vi ghi nhận trong mẫu:
{facts}
7. Nguy cơ: {risk}
8. Thông tin cần xác minh: Nhờ Anh/Chị {ask}.
9. Rule/Logsource Detect: {safe(inc.get('name','?'))}"""


def brief(s):
    from trace_fast import safe
    from operator_trace import who
    inc=s.get("incident",{})
    print(f"{s.get('target','?')} | {inc.get('name','?')} | {inc.get('severity','?')} | Thu thập: {s.get('stage')} | {s.get('seconds','?')}s")
    from connection import describe
    if s.get("diagnostic"):
        print(describe(s))
        if not s.get("anchors"):return
    rows=summaries(s)
    from investigation import file_summary
    if s.get("platforms"):print(" / ".join(s["platforms"])+" | "+str(len(s.get("queries",[])))+" truy vấn bổ sung")
    if s.get("file_events"):print(file_summary(s))
    if rows:
        for host,user,d,t in rows[:2]:
            print(f"{host} | {user} | {d[1]}")
        if len(rows)>2: print(f"+{len(rows)-2} nhóm khác. Xem note.")
    else:
        a=next(iter(s.get("anchors",[])),{})
        if a:
            print(" | ".join(f"{k}={safe(a[k])[:120]}" for k in ("host","asset_ip","user","pid","ppid","src","dst","port","fw_action","object","process","cmd","parent","domain_name","path") if a.get(k)))
        else:
            print("Chưa lấy được log gốc.", " ".join(s.get("warnings",[])[:1]))
    from auto_trace import lines,result
    for line in lines(s)[:4]: print("  "+line)
    from login_evidence import login_lines
    if s.get("links") or s.get("category") in ("FILE","AUTH","PROCESS/AUTH"):
        for login in login_lines(s,limit=2): print("Login | "+login)
    if any(link.get("linked_accounts") for link in s.get("links",[])):
        print(who(s))
    for obs in s.get("observations",[])[:3]: print(obs)
    if s.get("assets"):print("Tài sản | "+str(s["assets"]))
    if s.get("baseline") or s.get("scope"):
        b=s.get("baseline",{})
        print((f"Lịch sử {b['days']} ngày | {b['count']} dòng khớp trong mẫu | " if b else "")+"Xem history")
    from adaptive import gaps
    missing=gaps(s)
    if missing:print("Chưa xác nhận: "+", ".join(missing[:6]))
    for q in s.get("queries",[]):
        if q.get("status")=="error":
            label="HTTP "+str(q["http"]) if q.get("http") else q.get("error","?")
            print(q["name"],label,"| đã thử bộ trường chuẩn" if q.get("fallback")=="standard" else ("| tra lại theo PID" if q.get("fallback") else ""))
    from workflow import limits
    if limits(s): print("Giới hạn | "+limits(s))
    from investigation import confidence
    print(" → ".join(s.get("triage") or result(s))+" | Độ tin cậy nhận định: "+confidence(s))
