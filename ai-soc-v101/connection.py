"""No URL, headers, raw error messages or credentials in diagnostic output."""
import errno,json,socket,ssl,time
from urllib.error import HTTPError,URLError

def classify(exc):
    if isinstance(exc,HTTPError):
        return "HTTP_"+str(exc.code) if isinstance(exc.code,int) else "HTTP"
    r=exc.reason if isinstance(exc,URLError) else exc
    n=getattr(r,"winerror",None) or getattr(r,"errno",None)
    if isinstance(r,ssl.SSLCertVerificationError):return "TLS_CERT"
    if isinstance(r,ssl.SSLError):return "TLS"
    if isinstance(r,socket.gaierror) or n in (11001,11002):return "DNS"
    if isinstance(r,PermissionError) or n in (10013,errno.EACCES,errno.EPERM):return "WIN_10013" if n==10013 else "DENIED"
    if isinstance(r,TimeoutError) or n in (10060,errno.ETIMEDOUT):return "TIMEOUT"
    if isinstance(r,ConnectionRefusedError) or n in (10061,errno.ECONNREFUSED):return "REFUSED"
    if isinstance(r,(ConnectionResetError,ConnectionAbortedError)) or n in (10054,10053):return "RESET"
    if n in (10051,10065,errno.ENETUNREACH,errno.EHOSTUNREACH):return "UNREACHABLE"
    if isinstance(exc,json.JSONDecodeError):return "NON_JSON"
    if isinstance(exc,URLError):return "URL_ERROR"
    if type(exc) is LookupError:return "INC_NOT_FOUND"
    return type(exc).__name__

HINTS={
"WIN_10013":"Socket bị từ chối (WinError 10013). Đối chiếu quyền mạng của môi trường đang chạy.",
"DENIED":"Bị từ chối quyền truy cập. Kiểm tra quyền ứng dụng và chính sách máy.",
"DNS":"Không phân giải được tên máy. Kiểm tra DNS nội bộ và VPN.",
"UNREACHABLE":"Không có đường tới máy đích. Kiểm tra kết nối mạng công ty.",
"TIMEOUT":"Hết thời gian chờ kết nối hoặc phản hồi.",
"REFUSED":"Kết nối bị từ chối. Kiểm tra dịch vụ, proxy và cổng.",
"RESET":"Kết nối bị ngắt giữa chừng.",
"TLS_CERT":"Không xác minh được chứng chỉ. Kiểm tra CA nội bộ và tên máy.",
"TLS":"Lỗi phiên TLS. Kiểm tra proxy và cấu hình TLS.",
"HTTP_401":"Kiểm tra phiên xác thực SIEM/PAM.",
"HTTP_403":"Máy chủ từ chối truy cập. Kiểm tra quyền đọc.",
"HTTP_407":"Proxy yêu cầu xác thực.",
"HTTP_429":"Máy chủ giới hạn tần suất. Tạm dừng lượt truy vấn.",
"NON_JSON":"Phản hồi không phải JSON. Kiểm tra trang đăng nhập PAM hoặc proxy.",
"INC_NOT_FOUND":"Không tìm được đúng mã INC trong 30 ngày.",
"URL_ERROR":"Lỗi kết nối chưa xác định. So sánh với PowerShell trên cùng máy."}
def describe(s):
    d=s.get("diagnostic",{})
    if not d:return ""
    return d["step"]+" | "+d["code"]+" | "+HINTS.get(d["code"],"Kiểm tra kết nối hoặc bộ đọc SIEM.")

def read(inv,step,method,*args,**kw):
    inv.state["step"]=step
    inv.checkpoint(step)
    for attempt in range(2):
        try:return method(*args,**kw)
        except Exception as exc:
            code=classify(exc)
            if attempt==0 and code in ("RESET","TIMEOUT","HTTP_502","HTTP_504") and time.monotonic()-inv.started<35:
                inv.state.setdefault("retries",[]).append({"step":step,"code":code})
                inv.checkpoint(step)
                time.sleep(.4)
                continue
            raise

def batch(keys,runner):
    stop=None
    for k in keys:
        if stop:
            yield {"target":k,"stage":"skipped","reason":stop}
            continue
        s=runner(k)
        yield s
        code=s.get("diagnostic",{}).get("code","")
        if s.get("stage")=="blocked" or code in ("HTTP_429","HTTP_407","HTTP_401","HTTP_403","DENIED","WIN_10013","DNS","TLS_CERT","UNREACHABLE","TLS"):
            stop=code or "blocked"
