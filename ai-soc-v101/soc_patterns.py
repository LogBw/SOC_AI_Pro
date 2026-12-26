"""Local case guidance. Matches are hypotheses only."""
import re
from urllib.parse import parse_qs, urlsplit
from fast_evidence import known_pattern

GUIDANCE={
"loopback_health":("Truy vấn HTTP tới /healthz trên máy cục bộ. Riêng lệnh này chưa chứng minh có reverse shell.",
"Chưa xác minh tiến trình gọi lệnh có thuộc cấu hình kiểm tra sức khỏe ứng dụng.",
"đối chiếu lệnh với cấu hình probe và lịch triển khai ứng dụng"),
"exchange_health":("Tiến trình Exchange Health Manager Worker có tiến trình cha phù hợp.",
"Cần xác minh nguồn khởi chạy dịch vụ và các tiến trình con bất thường.",
"đối chiếu phiên khởi động Exchange Health Manager với nhật ký dịch vụ"),
"traps_forensics":("Script forensic Traps gọi gzip để nén nhật ký hệ thống.",
"Log có thể chứa dữ liệu nhạy cảm. Chưa xác định nơi lưu hoặc chuyển tệp.",
"kiểm tra tác vụ thu thập forensic và nơi lưu gói log"),
"oracle_ahf":("Lệnh gọi công cụ Oracle AHF.",
"Cần xác minh quyền và phạm vi của tác vụ trên máy chủ Oracle.",
"đối chiếu tác vụ với lịch ORAchk/TFA và tài khoản vận hành"),
"sigterm":("Lệnh yêu cầu tiến trình kết thúc bằng SIGTERM. Chưa xác nhận kết quả.",
"Nếu PID đích thuộc dịch vụ đang hoạt động, dịch vụ có thể bị gián đoạn.",
"kiểm tra tiến trình đích và lịch khởi động lại dịch vụ"),
"jira_jql":("Request dashboard có cú pháp sắp xếp JQL theo issuekey.",
"Cú pháp ORDER BY có thể trùng mẫu SQLi. Cần kiểm tra toàn bộ request.",
"đối chiếu bộ lọc Jira với người dùng và access log của ứng dụng"),
"git_ci":("Có lệnh Git clone vào thư mục build của GitLab Runner.",
"Cần kiểm tra nguồn mã và quyền truy cập của job.",
"đối chiếu dự án, job CI và nguồn repository"),
"rsyslog_read":("Lệnh grep tìm cấu hình đích chuyển tiếp log.",
"Cấu hình có thể tiết lộ địa chỉ hệ thống thu thập log.",
"đối chiếu tác vụ kiểm tra cấu hình với lịch audit"),
"node_build":("Lệnh Node.js phục vụ build hoặc xử lý dependency.",
"Cần kiểm tra nguồn package và script cài đặt.",
"xác nhận pipeline, phiên bản package và runner tương ứng")
}

def pattern(a):
    cmd=a.get("cmd","")
    q=a.get("query","")
    if q.startswith("GET /rest/sumup/1.0/dashboard?"):
        try:
            fields=parse_qs(urlsplit(q.split()[1]).query,max_num_fields=60)
            if len(fields.get("jql",[]))==1 and re.fullmatch(r'filter\s*=\s*[0-9]+\s+ORDER BY issuekey DESC',fields["jql"][0],re.I):
                return "jira_jql"
        except (ValueError,IndexError): pass
    if not re.search(r'[;&|$<>\x60]',cmd):
        if re.fullmatch(r'(?:/usr/bin/)?git clone [\w./:@ -]+ /(?:home|opt)/gitlab-runner/builds/[\w./-]+',cmd): return "git_ci"
        if cmd.startswith("grep ") and "target" in cmd and "/etc/rsyslog.conf" in cmd: return "rsyslog_read"
    m=known_pattern(a)
    return m[0] if m else None

def guidance(a):
    return GUIDANCE.get(pattern(a))

def enrich(inv,links,skip_prior=False):
    """Use only spare query slots after primary host lookups. Never infer a confirmed actor."""
    from fast_evidence import parent_candidates,stamp
    from trace_fast import pid,lit,MAX_QUERIES
    from ipaddress import ip_address
    def room(): return len(inv.state["queries"]) < MAX_QUERIES
    for link in links:
        if not room(): break
        parents=link.get("parent_candidates",[])
        if len(parents)!=1 or parents[0].get("parent"): continue
        parent=parents[0]
        gp=pid(parent.get("ppid"))
        t=stamp(parent.get("time"))
        if not gp or gp=="0" or t is None: continue
        host=link["host"]
        rows=inv.query("grandparent:"+host,f'event_src.host = {lit(host)} and object.process.id = {lit(gp)}',int(t)-14400,int(t)+1,25)
        matches=parent_candidates(parent,rows)
        link["grandparent_candidates"]=matches[:2]
        inv.state["context"]["grandparent:"+host+":"+gp]=matches[:2]
        inv.checkpoint("grandparent candidates")
    if skip_prior: return
    for link in links:
        if not room(): break
        sessions=link.get("session_candidates",[])
        if len(sessions)!=1: continue
        login=sessions[0]
        try: addr=ip_address(login.get("src"))
        except ValueError: continue
        t=stamp(login.get("time"))
        if not addr.is_private or addr.is_loopback or addr.is_unspecified or addr.is_link_local or t is None: continue
        if str(addr) in (link.get("host"),login.get("asset_ip")): continue
        matches=inv.query("prior_login:"+str(addr),f'recv_ipv4 = {lit(str(addr))} and action = "login" and status = "success"',int(t)-28800,int(t)+1,40)
        candidates=[x for x in matches if x.get("asset_ip")==str(addr) and x.get("host") and x["host"]!=link["host"]
                    and x.get("user") and x.get("src") and x["src"]!=str(addr) and x.get("action")=="login"
                    and x.get("status")=="success" and stamp(x.get("time")) is not None and stamp(x["time"])<=t]
        link["prior_login_candidates"]=sorted(candidates,key=lambda x:stamp(x["time"]),reverse=True)[:3]
        inv.state["context"]["prior_login:"+str(addr)]=link["prior_login_candidates"]
        inv.checkpoint("prior login candidates")
