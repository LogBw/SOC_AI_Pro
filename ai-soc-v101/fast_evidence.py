"""Evidence rules for bounded, read-only investigation. No automatic closure."""
import re
from collections import Counter
from datetime import datetime, timezone


def stamp(s):
    try:
        d = datetime.fromisoformat(str(s).replace("Z", "+00:00"))
        return (d if d.tzinfo else d.replace(tzinfo=timezone.utc)).timestamp()
    except (ValueError, TypeError, OverflowError):
        return None


def process_start(event):
    return event.get("action","").lower() == "start" and event.get("status","").lower() not in {"failure","failed","denied"}


def parent_candidates(anchor, events):
    """Separate corroboration from identity proof; avoid PID reuse and later starts."""
    t = stamp(anchor.get("time"))
    if t is None or not anchor.get("host") or not anchor.get("ppid"):
        return []
    candidates = []
    for e in events:
        pt = stamp(e.get("time"))
        if (e.get("host") != anchor["host"] or e.get("pid") != anchor["ppid"]
                or pt is None or pt > t or not process_start(e) or not e.get("cmd")):
            continue
        if anchor.get("parent") and anchor["parent"].strip().lower()!=e["cmd"].strip().lower():
            continue
        candidates.append(e)
    # Exact parent CMD corroboration is stronger, but PID reuse still possible.
    candidates.sort(key=lambda e:stamp(e["time"]), reverse=True)
    return candidates[:5]


def matching_session(anchor, logins):
    t=stamp(anchor.get("time"))
    session=anchor.get("session")
    if t is None or session in (None,"","0","-1","4294967295","unset"):
        return []
    matches=[]
    for e in logins:
        et=stamp(e.get("time"))
        if (e.get("host")==anchor.get("host") and e.get("session")==session
            and e.get("status","").lower()=="success" and e.get("action")=="login"
            and e.get("src") and et is not None and et<=t):
            matches.append(e)
    return matches[:5]


def kill_target(cmd):
    # Deliberately recognize only a literal single-target TERM command.
    m=re.fullmatch(r'\s*(?:/usr/bin/|/bin/)?kill\s+-(?:TERM|15)\s+([1-9]\d{0,9})\s*',cmd or "",re.I)
    return m.group(1) if m else None


def known_pattern(event):
    cmd=event.get("cmd","").lower()
    parent=event.get("parent","").lower()
    cwd=event.get("cwd","").lower()
    if event.get("directory") and "sftp-server" in (event.get("process","")+event.get("subject_process","")):
        return "sftp_directory","SFTP yêu cầu mở thư mục. Chưa xác nhận truyền tệp."
    if not cmd: return None
    # Never interpret an arbitrary compound script as a pure healthcheck.
    compound=bool(re.search(r'\|\||&&|;\s*(?:curl|wget|bash|sh|nc|python|rm|chmod|sudo)\b',cmd))
    if compound: return None
    if "msexchangehmworker.exe" in cmd and "-workerlistening" in cmd and "msexchangehmhost.exe" in parent:
        return "exchange_health", "CMD và Parent CMD phù hợp Exchange Health Manager."
    if ("urllib.request.urlopen" in cmd and re.search(r"https?://(?:127\.0\.0\.1|localhost):\d+/healthz",cmd)
        and not re.search(r"\b(?:exec|eval|socket|subprocess|os\.system|pty)\s*\(",cmd)):
        return "loopback_health", "CMD truy vấn healthz loopback; cần xác minh cấu hình probe."
    if re.fullmatch(r"(?:/usr/bin/)?gzip\s+-c\s+/var/log/messages(?:-\d{8})?",cmd) and "/opt/traps/scripts/forensics_additional_info.sh" in parent:
        return "traps_forensics", "Nén log với parent script forensic Traps."
    if re.search(r"(?:^|\s)/opt/oracle\.ahf/(?:bin/orachk|tfa/bin/tfactl)\b",cmd) and not re.search(r"[|>&]",cmd):
        return "oracle_ahf", "CMD phù hợp công cụ quản trị/kiểm tra Oracle AHF; cần xác nhận tác vụ."
    if re.fullmatch(r"(?:/bin/sh\s+)?/tmp/xfs-[a-z0-9]+/(?:backstage-cli\s+package\s+build|node-gyp-build)",cmd) and "node" in parent:
        return "node_build", "Build package Node.js với parent node."
    if re.fullmatch(r"(?:/usr/bin/)?dd\s+if=/dev/urandom\s+bs=2\s+count=1",cmd) and ("apt-compat" in parent or "apt-config" in parent):
        return "apt_random_delay", "Đọc 2 byte ngẫu nhiên trong ngữ cảnh apt; không có of=."
    if re.fullmatch(r"bash\s+\./core/04-install-uyuni\.sh",cmd):
        return "uyuni_script", "Tên script phù hợp cài đặt Uyuni; chưa kiểm chứng nội dung."
    if re.fullmatch(r"(?:/usr/bin/)?whoami",cmd) and "discoverorastack.pl" in parent:
        return "oracle_identity", "whoami kiểm tra tài khoản chạy script khám phá Oracle Stack."
    if re.fullmatch(r"(?:/usr/bin/)?python3 /usr/sbin/aa-status --complaining",cmd):
        return "apparmor_status", "Kiểm tra số profile AppArmor đang ở chế độ complain."
    if re.fullmatch(r"(?:/usr/bin/)?ln -s -- /tmp/scicd/general/trivy/java-db /tmp/scicd/[a-z0-9_.-]+/data/trivy/java-db",cmd):
        return "trivy_link", "Tạo liên kết mềm tới cơ sở dữ liệu Java của Trivy."
    if re.fullmatch(r'(?:/usr/bin/)?rpmuncompress /tmp/rhn-org-trusted-ssl-cert-[\w.-]+/rhn-org-trusted-ssl-cert-[\w.-]+\.tar\.gz',cmd) or re.fullmatch(r'/usr/lib/rpm/rpmuncompress /tmp/rhn-org-trusted-ssl-cert-[\w.-]+/rhn-org-trusted-ssl-cert-[\w.-]+\.tar\.gz',cmd):
        return "rpm_cert", "Giải nén gói nguồn chứng chỉ RHN trong thư mục build RPM."
    if re.fullmatch(r'(?:/usr/bin/)?fping -q -c 5 (?:[0-9]{1,3}\.){3}[0-9]{1,3}',cmd) or re.fullmatch(r'/usr/sbin/fping -q -c 5 (?:[0-9]{1,3}\.){3}[0-9]{1,3}',cmd):
        return "fping_single", "Gửi 5 yêu cầu ICMP tới một địa chỉ để kiểm tra kết nối."
    if kill_target(cmd):
        return "sigterm", "Lệnh yêu cầu kết thúc PID; chưa khẳng định tiến trình đã dừng."
    return None


def assess(category, anchors, context, queries=()):
    matches=[]
    for a in anchors:
        p=known_pattern(a)
        if p:
            matches.append({"pattern":p[0],"evidence":p[1],"host":a.get("host"),"pid":a.get("pid")})
    flags=[]
    blocking={"reset-server","reset-client","reset-both","drop","deny","block","blocked","discard"}
    if category in ("IOC","WEB/SCAN"):
        seen=Counter((a.get("fw_action") or a.get("action") or "").lower() for a in anchors)
        flags.append("Chỉ thống kê mẫu log gốc, không đại diện tổng số phiên; detect/success không chứng minh khai thác thành công.")
        if any(k in blocking for k in seen):
            flags.append("Mẫu log gốc có hành động firewall chặn/reset; không suy ra mọi phiên đã bị chặn.")
        return {"decision":"CẦN XÁC MINH", "priority":"kiểm tra nguồn gốc và kết quả kết nối",
                "matches":matches[:5],"flags":flags,"observed_actions":{k:v for k,v in seen.items() if k}}
    # All outputs remain recommendations, never verified customer approval.
    if matches:
        flags.append("Mẫu nhận diện chỉ là gợi ý theo log, chưa xác nhận nghiệp vụ.")
    if any(q.get("status")!="ok" or q.get("possibly_truncated") for q in queries):
        flags.append("Truy vấn thiếu/giới hạn dữ liệu; không tự đề xuất đóng.")
    return {"decision":"CẦN XÁC MINH","priority":"đối chiếu process/session",
            "matches":matches[:5],"flags":flags}
