"""Deterministic triage routing, not an incident disposition or auto-closure."""
import re
from collections import Counter

# Identify review signals, not proof of malicious intent or success.
RISK_RULE = re.compile(r"ransomware|credential.dump|dcsync|exfiltrat|command.and.control|malware|container.escape|memfd_create|lateral.movement", re.I)
RISK_CMD = re.compile(r"\b(?:mimikatz|procdump(?:64)?\.exe)\b|\b(?:sekurlsa|lsadump)::|\b(?:dd)\b[^\r\n]*\bof=/dev/(?:sd[a-z]|nvme|vd[a-z])|\b(?:powershell(?:\.exe)?|pwsh)\b[^\r\n]*-enc(?:odedcommand)?\b",re.I)
INCOMPLETE_STAGES={"partial","timeout/partial","blocked","lookup"}
HIGH={"high","critical","very high","severe"}
UNKNOWN={"","-","chưa xác minh","none","null","không có dữ liệu"}
CANDIDATE_PATTERNS={"exchange_health","loopback_health","traps_forensics","oracle_ahf","node_build","apt_random_delay"}


def present(v):
    return v is not None and str(v).strip().lower() not in UNKNOWN and not str(v).startswith("[đã ẩn")


def decision(state, anchors=None):
    """Generate next review route, missing evidence and exact source signals.
    Never return a verified classification, downgrade severity or close a case.
    """
    incident=state.get("incident",{})
    rule=str(incident.get("name",""))
    severity=str(incident.get("severity","")).lower()
    category=state.get("category","")
    rows=state.get("anchors",[]) if anchors is None else anchors
    assessment=state.get("assessment",{})
    context=state.get("context",{})
    matches=assessment.get("matches",[])
    queries=state.get("queries",[])
    gaps=[]
    signals=[]
    if not rows: gaps.append("log gốc chi tiết")
    process_case=category not in ("IOC","WEB/SCAN","AUTH","FILE")
    required=("host","cmd","user","pid","parent") if process_case else (
        ("host","src","user","session") if category=="AUTH" else ("src",))
    if category=="FILE":
        required=("host","user")
        if not state.get("files"): gaps.append("tên tệp/luồng ADS")
        for f in state.get("files",[]):
            if not (f.get("creator") or f.get("creator_candidate")):gaps.append("tiến trình ghi tệp")
            if not f.get("sha256"):gaps.append("hash tệp")
            if not f.get("origin"):gaps.append("nguồn tải")
        if not any(x.get("session_candidates") for x in state.get("links",[])):gaps.append("login khớp session")
    if rows:
        for k in required:
            n=sum(present(a.get(k)) for a in rows)
            if n<len(rows): gaps.append(f"{k} ({len(rows)-n}/{len(rows)} mẫu thiếu)")
        if category=="IOC" and not all(a.get("dst") or a.get("query") for a in rows):
            gaps.append("IOC đích/domain")
        if category=="WEB/SCAN" and any(not a.get("dst") for a in rows):
            gaps.append("IP đích")
    if state.get("stage") in INCOMPLETE_STAGES or any(q.get("status")!="ok" or q.get("possibly_truncated") for q in queries):
        gaps.append("kế hoạch truy vấn chưa đầy đủ")
    if state.get("sample_limited"):
        gaps.append("chỉ lấy mẫu log")
    if state.get("unverified_uuid_rows"):
        gaps.append("UUID log chưa đối chiếu đầy đủ")
    if process_case:
        # Explicitly not a verified login chain or stable process identity.
        gaps.append("định danh tiến trình/nguồn đăng nhập gốc chưa xác minh")
    if category in ("IOC","WEB/SCAN"):
        gaps.append("nguồn request ban đầu và tác động ứng dụng")
    for a in rows:
        if RISK_CMD.search(str(a.get("cmd",""))):
            signals.append("Mẫu CMD gốc cần kiểm tra hành vi rủi ro.")
        if str(a.get("user","")).lower().startswith("unknown("):
            gaps.append("định danh tài khoản unknown(UID)")
    context_risk=any(RISK_CMD.search(str(a.get("cmd",""))) for block in context.values() for a in block if isinstance(a,dict))
    if context_risk:
        signals.append("Log ngữ cảnh có CMD rủi ro; chưa chứng minh cùng chuỗi.")
    if RISK_RULE.search(rule):
        signals.append("Tên cảnh báo thuộc nhóm tác động tiềm năng cao.")
    if any(m.get("analyst_history",{}).get("TP",0) for m in matches):
        signals.append("Có TP lịch sử cùng rule/host/pattern; chỉ là ngữ cảnh.")
    if category in ("IOC","WEB/SCAN"):
        observed=assessment.get("observed_actions",{})
        if any(observed.get(x,0) for x in ("allow","accept","alert","pass")):
            signals.append("Mẫu có action allow/accept/alert/pass; cần kiểm tra ý nghĩa theo logsource.")
        queue="PRIORITY_REVIEW" if severity in HIGH or signals else "VERIFY_NETWORK"
        next_step="Đối chiếu log firewall/WAF/DNS, action gốc, NAT/XFF và ứng dụng đích."
    elif category=="FILE":
        queue="PRIORITY_REVIEW" if severity in HIGH or signals else "VERIFY_FILE"
        next_step="Đối chiếu lịch sử tải, hash, phiên đăng nhập và hành vi mở tệp."
    elif category=="AUTH":
        queue="PRIORITY_REVIEW" if severity in HIGH or signals else "VERIFY_LOGIN"
        next_step="Đối chiếu session, IP nguồn, logon type và luồng Jump Host."
    elif signals or severity=="critical":
        queue="PRIORITY_REVIEW"
        next_step="Kiểm tra log gốc, chuỗi hành vi và phạm vi ảnh hưởng; chuyển analyst/Tier 2 xem xét."
    elif (rows and matches and all(m.get("pattern") in CANDIDATE_PATTERNS for m in matches)
          and len(matches)==len(rows) and not any(q.get("status")!="ok" or q.get("possibly_truncated") for q in queries)
          and state.get("stage") not in INCOMPLETE_STAGES
          and not state.get("sample_limited") and not state.get("unverified_uuid_rows")
          and all(all(present(a.get(k)) for k in ("host","cmd","parent","user","pid")) for a in rows)
          and not any(str(a.get("user","")).lower().startswith("unknown(") for a in rows)):
        queue="VERIFY_OPERATION"
        next_step="Mẫu nghiệp vụ phù hợp; xác nhận lịch/tác vụ và nguồn đăng nhập trước khi kết luận."
    else:
        queue="PRIORITY_REVIEW" if severity in HIGH else "VERIFY_EVIDENCE"
        next_step="Bổ sung trường còn thiếu và đối chiếu process chain."
    if state.get("stage")=="blocked":
        queue="BLOCKED"
        next_step="Dừng truy vấn. Kiểm tra quyền/phiên kết nối hợp lệ."
    return {"verdict":"CẦN XÁC MINH","review_queue":queue,"original_severity":incident.get("severity"),
            "gaps":list(dict.fromkeys(gaps)),"signals":list(dict.fromkeys(signals)),
            "next_step":next_step,"eligible_for_auto_close":False,
            "sample_size":len(rows)}
