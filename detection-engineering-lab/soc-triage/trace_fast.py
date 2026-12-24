"""Fast, bounded, read-only MaxPatrol triage. Offline portfolio edition.
No AI, no external enrichment, no incident changes. Python 3.10+.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from fast_evidence import parent_candidates, matching_session, kill_target, assess
from feedback_store import history
from decision_engine import decision

UNKNOWN = "chưa xác minh"
MAX_QUERIES = 5
VN = timezone(timedelta(hours=7))
FIELDS = {
    "host": ("event_src.host",),
    "asset_ip": ("recv_ipv4",),
    "user": ("object.account.name", "subject.account.name"),
    "subject_user": ("subject.account.name",),
    "object_user": ("object.account.name",),
    "cmd": ("object.process.cmdline",),
    "pid": ("object.process.id",),
    "ppid": ("object.process.parent.id",),
    "parent": ("object.process.parent.cmdline",),
    "parent_name": ("object.process.parent.name",),
    "process": ("object.process.name",),
    "cwd": ("object.process.cwd",),
    "session": ("subject.account.session_id",),
    "src": ("src.ip",),
    "dst": ("dst.ip",),
    "port": ("dst.port",),
    "query": ("object.query",),
    "http_status": ("datafield17", "object.state"),
    "object": ("object.name",),
    "action": ("action",),
    "status": ("status",),
    "fw_action": ("datafield3",),
    "msgid": ("msgid",),
    "uuid": ("uuid",),
    "time": ("time", "date"),
}
MISSING = {"", "-", "none", "null", "không có dữ liệu", UNKNOWN}
SENSITIVE = re.compile(r'(?i)(?:authorization\s*:\s*(?:basic|bearer)|private-token\s*:|(?:password|passwd|api[_-]?key|token|secret)\s*[=:]|--(?:password|token|secret)\b|(?:glpat|glcbt)-|://[^/\s]+:[^/\s]+@)')


def safe(value):
    s = str(value).replace("\r", " ").replace("\n", " ")
    # Hide whole credential-bearing field rather than risk partial disclosure.
    s = re.sub(r"[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]", " ", s)
    if SENSITIVE.search(s) or re.search(r"(?i)cookie\s*:|\b(?:bearer|basic)\s+[A-Za-z0-9+/=_-]{12,}",s):
        return "[đã ẩn trường chứa thông tin xác thực]"
    return s[:1200]


def field(row, key):
    if key in row:
        return row[key]
    cur = row
    parts = key.split(".")
    for i, part in enumerate(parts):
        if not isinstance(cur, dict):
            return None
        rest = ".".join(parts[i:])
        if rest in cur:
            return cur[rest]
        cur = cur.get(part)
    return cur


def rows(value):
    if isinstance(value, list):
        return [x for x in value if isinstance(x, dict)]
    if isinstance(value, dict):
        for k in ("events", "items", "data", "rows"):
            if isinstance(value.get(k), (list, dict)):
                return rows(value[k])
    return []


def extract(row):
    # Handle flat, nested and wrapped field values used by event responses.
    out = {}
    for key, aliases in FIELDS.items():
        for alias in aliases:
            val = field(row, alias)
            if val is None:
                for wrapper in ("fields", "event", "data"):
                    sub = row.get(wrapper)
                    if isinstance(sub, dict):
                        val = field(sub, alias)
                        if val is not None:
                            break
            if isinstance(val, list) and len(val) == 1:
                val = val[0]
            if isinstance(val, (str, int)) and str(val).strip().lower() not in MISSING:
                out[key] = safe(val)
                break
    return out


def ts(value):
    try:
        if isinstance(value, (int, float)):
            return int(value / 1000 if value > 1e12 else value)
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return int(dt.timestamp())
    except (TypeError, ValueError, OverflowError):
        return None


def vn(value):
    t = ts(value)
    return datetime.fromtimestamp(t, VN).strftime("%H:%M:%S %d/%m/%y") if t is not None else UNKNOWN


def lit(value):
    return '"' + str(value).replace("\\", "\\\\").replace('"', '\\"') + '"'


def pid(value):
    return str(value) if re.fullmatch(r"[0-9]{1,10}", str(value)) else None


def distinct(items, keys, limit=5):
    seen, result = set(), []
    for row in items:
        signature = tuple(row.get(k) for k in keys)
        if signature in seen:
            continue
        seen.add(signature)
        result.append(row)
        if len(result) >= limit:
            break
    return result


def hints(row):
    cmd, parent = row.get("cmd", "").lower(), row.get("parent", "").lower()
    if ("msexchangehmworker.exe" in cmd and "msexchangehmhost.exe" in parent):
        return "Exchange Health Manager: CMD và parent phù hợp healthcheck."
    if "urllib.request.urlopen" in cmd and re.search(r"http://(?:127\.0\.0\.1|localhost):\d+/healthz", cmd):
        return "Có truy vấn HTTP healthz loopback trong CMD; cần xác minh toàn bộ script/parent."
    if "/opt/traps/scripts/forensics_additional_info.sh" in parent and "gzip -c /var/log/messages" in cmd:
        return "Nén log có parent script forensic Traps; cần xác minh tác vụ."
    if "/opt/oracle.ahf/" in cmd or "/opt/oracle.ahf/" in parent:
        return "Có dấu hiệu tác vụ Oracle AHF; cần kiểm tra process chain."
    return None


def category(rule):
    low = rule.lower()
    if re.search(r"demo_ioc_|ioc|blacklist", low):
        return "IOC"
    if re.search(r"sql.injection|web.attack|scan|fuzz|vulnerability|paloalto|exploit|log4j", low):
        return "WEB/SCAN"
    if re.search(r"login|logon|authentication|brute.force|ssh_login|rdp",low):
        return "AUTH"
    return "PROCESS/AUTH"


class Investigator:
    def __init__(self, client, target, emit):
        self.client, self.emit = client, emit
        self.state = {"target": target, "stage": "lookup", "queries": [], "anchors": [],
                      "context": {}, "warnings": [], "decision": "CẦN XÁC MINH"}
        self.cache = {}
        self.started = time.monotonic()

    def checkpoint(self, stage):
        self.state["stage"] = stage
        self.state["seconds"] = round(time.monotonic() - self.started, 2)
        self.emit(self.state)

    def query(self, name, condition, start, end, limit=60):
        if not condition:
            return []
        if len(self.state["queries"]) >= MAX_QUERIES:
            self.state["sample_limited"]=True
            self.checkpoint("query budget exhausted")
            return []
        key = (condition, start, end, limit)
        if key in self.cache:
            return self.cache[key]
        info = {"name": name, "count": None, "status": "running"}
        self.state["queries"].append(info)
        self.checkpoint(name)
        try:
            result = rows(self.client.search_events_window(condition, start, end, limit=limit))
        except Exception as exc:
            # Never echo exception messages containing credentials/URLs.
            info.update(status="error", error=type(exc).__name__)
            self.checkpoint(name)
            if type(exc).__name__ == "ReadOnlyViolation" or getattr(exc, "code", None) in (401, 403):
                raise
            return []
        info.update(status="ok", count=len(result), possibly_truncated=len(result) >= limit)
        normalized = [extract(x) for x in result]
        self.cache[key] = normalized
        self.checkpoint(name)
        return normalized

    def run(self, incident, events):
        self.state["incident"] = {k: safe(incident[k]) for k in ("key", "name", "severity", "status", "detected", "created") if incident.get(k)}
        self.state["event_count"] = len(events)
        direct = [extract(x) for x in events]
        anchors = [x for x in direct if x.get("cmd") or x.get("src") or x.get("query") or x.get("user") or x.get("pid")]
        self.state["anchors"] = distinct(anchors, ("host","cmd","pid","src","dst","query"))
        self.checkpoint("log gốc")
        times = [t for e in events if (t := ts(e.get("date") or e.get("time"))) is not None]
        center = max(times) if times else ts(incident.get("detected") or incident.get("created"))
        if center is None:
            self.state["warnings"].append("Không có thời điểm tin cậy: không truy vấn ngoài phạm vi.")
            return self.checkpoint("partial")
        ids = list(dict.fromkeys(str(e.get("id") or e.get("uuid")) for e in events
                                 if re.fullmatch(r"[0-9a-fA-F-]{36}", str(e.get("id") or e.get("uuid") or ""))))
        if ids:
            if len(ids) > 40:
                self.state["warnings"].append("Chỉ lấy mẫu 40 UUID sự kiện; không đại diện toàn bộ case.")
                self.state["sample_limited"]=True
                ids = ids[:20] + ids[-20:]
            found = self.query("incident_uuid", "uuid in [" + ", ".join(map(lit, ids)) + "]",
                               min(times or [center])-300, center+300, 80)
            wanted={x.lower() for x in ids}
            self.state["unverified_uuid_rows"]=sum(1 for a in found if not a.get("uuid"))
            mismatches=sum(1 for a in found if a.get("uuid") and a["uuid"].lower() not in wanted)
            if mismatches:
                self.state["warnings"].append(f"Loại {mismatches} dòng có UUID ngoài danh sách incident.")
                self.state["sample_limited"]=True
            anchors.extend([a for a in found if (not a.get("uuid") or a["uuid"].lower() in wanted)
                            and (a.get("cmd") or a.get("src") or a.get("query") or a.get("pid") or a.get("user"))])
            self.state["anchor_origin"] = "incident events/UUID-filtered search"
        if not anchors:
            self.state["warnings"].append("Không có trường log gốc đủ chi tiết; không gán CMD từ log lân cận.")
        anchors = distinct(anchors, ("host","cmd","pid","src","dst","query","user","action","status","fw_action"), 80)
        self.state["anchors"] = anchors[:5]
        if len(anchors) > 5:
            self.state["warnings"].append("Hiển thị tối đa 5 mẫu sự kiện khác nhau.")
        if len(anchors)>=80:
            self.state["sample_limited"]=True
        self.state["hints"] = sorted({h for a in anchors if (h := hints(a))})
        self.checkpoint("trích xuất")
        kind = category(str(incident.get("name", "")))
        self.state["category"] = kind
        context = self.state["context"]
        if kind in ("IOC", "WEB/SCAN"):
            sources = sorted({a["src"] for a in anchors if a.get("src")})[:8]
            domains = sorted({a["query"] for a in anchors if a.get("query") and re.fullmatch(r"[a-zA-Z0-9._-]+", a["query"])})[:8]
            pairs = sorted({(a["src"],a["dst"]) for a in anchors if a.get("src") and a.get("dst")})[:8]
            terms = []
            if kind == "IOC":
                if domains:
                    terms.append("object.query in ["+", ".join(map(lit, domains))+"]")
                else:
                    for src,dst in pairs:
                        terms.append(f"(src.ip = {lit(src)} and dst.ip = {lit(dst)})")
            else:
                for src,dst in pairs:
                    terms.append(f"(src.ip = {lit(src)} and dst.ip = {lit(dst)})")
            if terms:
                traffic = self.query("traffic", " or ".join(terms), center-1800, center+600, 100)
                context["traffic"] = distinct(traffic, ("src","dst","port","query","action","fw_action","status"), 10)
                self.checkpoint("traffic context")
            if kind == "WEB/SCAN" and sources:
                incoming=self.query("upstream_candidates", "dst.ip in ["+", ".join(map(lit,sources))+"]",center-1800,center+60,60)
                context["upstream_candidates"]=distinct(incoming,("src","dst","port","action","fw_action"),8)
                self.checkpoint("upstream candidates")
            self.state["warnings"].append("Không suy ra IP gốc hoặc khai thác thành công từ detect/success; không tự đóng IOC/scan.")
        elif kind == "AUTH":
            hosts=sorted({a["host"] for a in anchors if a.get("host")})[:2]
            for host in hosts:
                logins=self.query("auth:"+host,f'event_src.host = {lit(host)} and action = "login"',center-14400,center+600,60)
                context["auth:"+host]=distinct([e for e in logins if e.get("host")==host],("time","src","user","session","status"),8)
                self.checkpoint("auth context")
            self.state["warnings"].append("Đăng nhập lân cận không xác định được người thực hiện nếu chưa khớp session và nguồn.")
        else:
            by_host = {}
            for a in anchors:
                if a.get("host") and pid(a.get("pid")):
                    by_host.setdefault(a["host"], []).append(a)
            links=[]
            for host, group in list(by_host.items())[:2]:
                pids = sorted({p for a in group for p in (pid(a.get("pid")), pid(a.get("ppid")), kill_target(a.get("cmd"))) if p})[:16]
                clause = ", ".join(pids)
                evidence = self.query("process:"+host, f"event_src.host = {lit(host)} and (object.process.id in [{clause}] or object.process.parent.id in [{clause}])",
                                      center-1800, center+600)
                evidence=[e for e in evidence if e.get("host")==host]
                context["process:"+host] = distinct(evidence, ("pid","ppid","cmd","parent","user"), 8)
                for a in group[:5]:
                    parents=parent_candidates(a,evidence)
                    target=kill_target(a.get("cmd"))
                    item={"host":host,"pid":a.get("pid"),"ppid":a.get("ppid"),
                          "parent_candidates":parents[:2]}
                    if target:
                        item["termination_target_pid"]=target
                        item["termination_target_candidates"]=[e for e in evidence if e.get("pid")==target and ts(e.get("time")) is not None and ts(a.get("time")) is not None and ts(e["time"])<=ts(a["time"])][:3]
                    links.append(item)
                self.state["links"]=links
                self.checkpoint("process context")
                sessions=sorted({a["session"] for a in group if a.get("session") not in (None,"","0","-1","4294967295","unset")})[:8]
                cond=f'event_src.host = {lit(host)} and action = "login"'
                if sessions:
                    cond+=" and subject.account.session_id in ["+", ".join(map(lit,sessions))+"]"
                logins=self.query("login:"+host,cond,center-14400,center,40)
                logins=[e for e in logins if e.get("host")==host]
                context["login:"+host]=distinct(logins,("time","user","src","session","status"),5)
                for a,item in zip(group[:5],[x for x in links if x["host"]==host]):
                    item["session_candidates"]=matching_session(a,logins)
                self.checkpoint("login context")
            from soc_patterns import enrich
            enrich(self,links)
            if len(by_host)>2:
                self.state["sample_limited"]=True
                self.state["warnings"].append("Chỉ truy vết bổ sung tối đa 2 host; còn host chưa kiểm tra.")
            self.state["warnings"].append("PID có thể tái sử dụng; parent/session/nguồn và PID bị kill chỉ là ứng viên (chưa xác minh danh tính).")
        self.state["assessment"]=assess(kind, anchors, context, self.state["queries"])
        if not self.state.get("mock") and kind not in ("IOC","WEB/SCAN"):
            for match in self.state["assessment"]["matches"]:
                if match.get("host"):
                    prior=history(str(incident.get("name","")),match["host"],match["pattern"],str(incident.get("key","")))
                    if prior:
                        match["analyst_history"]=prior
        stage="partial" if any(q.get("status") == "error" or q.get("possibly_truncated") for q in self.state["queries"]) or not anchors or self.state.get("sample_limited") or self.state.get("unverified_uuid_rows") else "complete"
        self.state["stage"]=stage
        self.state["review"]=decision(self.state,anchors)
        self.checkpoint(stage)


def worker(args):
    emit = lambda state: print(json.dumps(state, ensure_ascii=True), flush=True)
    inv = Investigator(None, args.incident, emit)
    inv.state["mock"] = args.mock
    inv.checkpoint("lookup")
    try:
        from scenarios import scenario
        inc, events, context = scenario(args.incident)

        class Mock:
            def search_events_window(self, condition, start, end, limit):
                if args.mock_delay:
                    time.sleep(args.mock_delay)
                if condition.startswith("dst.ip in"):
                    return []
                return context[:limit]

        inv.client = Mock()
        inv.run(inc, events)
    except Exception as exc:
        inv.state["warnings"].append("Lỗi: "+type(exc).__name__+" (không in thông tin xác thực)")
        if type(exc).__name__=="ReadOnlyViolation" or getattr(exc,"code",None) in (401,403):
            inv.state["blocked_reason"]="read-only/authentication"
            inv.checkpoint("blocked")
        else:
            inv.checkpoint("partial")


def render(s, details=False):
    inc=s.get("incident", {})
    if s.get("mock"): print("[MOCK — dữ liệu giả lập, không phải kết quả SIEM]")
    print(f"{inc.get('key',s.get('target',UNKNOWN))} | {inc.get('name',UNKNOWN)} | {inc.get('severity',UNKNOWN)} | {inc.get('status',UNKNOWN)}")
    print("Thời gian:",vn(inc.get("detected") or inc.get("created")),"(UTC+7)")
    print("Số log incident:",s.get("event_count",UNKNOWN))
    for i,a in enumerate(s.get("anchors",[]),1):
        print(f"[{i}] Host={a.get('host',UNKNOWN)} | IP log source={a.get('asset_ip',UNKNOWN)} | User={a.get('user',UNKNOWN)} | PID={a.get('pid',UNKNOWN)} | PPID={a.get('ppid',UNKNOWN)}")
        print("  CMD:",a.get("cmd",UNKNOWN))
        print("  Parent CMD:",a.get("parent",UNKNOWN))
        if a.get("subject_user") and a.get("object_user") and a["subject_user"] != a["object_user"]:
            print("  Subject / Object account:",a["subject_user"],"/",a["object_user"])
        for key in ("src","dst","port","query","object","action","status","fw_action"):
            if a.get(key): print(f"  {key}: {a[key]}")
    if not s.get("anchors"): print("CMD/User/IP: chưa xác minh")
    for name,items in (s.get("context",{}).items() if details else []):
        print(f"Context {name} (ứng viên, không phải bằng chứng gốc):")
        for item in items:
            print("  "+" | ".join(f"{k}={item[k]}" for k in ("host","time","user","pid","ppid","cmd","parent","src","dst","port","query","action","status","fw_action") if item.get(k)))
    for link in s.get("links",[])[:5]:
        print("  Liên kết ứng viên:",link.get("host"),"PID",link.get("pid"))
        for p in link.get("parent_candidates",[])[:1]:
            print("    Parent CMD (ứng viên):",p.get("cmd",UNKNOWN),"| Grandparent CMD (ứng viên):",p.get("parent",UNKNOWN))
        for e in link.get("session_candidates",[])[:1]:
            print("    Login cùng session (ứng viên):",e.get("src",UNKNOWN),"|",e.get("user",UNKNOWN))
        for g in link.get("grandparent_candidates",[]):
            print("    Grandparent ứng viên:",g.get("cmd",UNKNOWN))
        for a in link.get("prior_login_candidates",[]):
            print("    Login trước đó trên máy nguồn (chưa xác minh người thao tác):",a.get("host"),a.get("user"),a.get("src"))
        if link.get("termination_target_pid"):
            print("    PID bị gửi SIGTERM:",link["termination_target_pid"])
            for e in link.get("termination_target_candidates",[])[:1]:
                print("    CMD đích (ứng viên):",e.get("cmd",UNKNOWN))
    assessment=s.get("assessment",{})
    for m in assessment.get("matches",[]):
        print("Gợi ý:",m["evidence"],"| pattern:",m["pattern"])
        if m.get("analyst_history"):
            print("  Case đã xác nhận cùng rule/host/pattern:",m["analyst_history"],"(chỉ tham khảo)")
    if not assessment:
        for hint in s.get("hints",[]): print("Gợi ý:",hint)
    for f in assessment.get("flags",[]): print("Đánh giá bằng chứng:",f)
    if not details and s.get("context"):
        print("Có dữ liệu ngữ cảnh; dùng --details hoặc --json để xem.")
    for warning in s.get("warnings",[]): print("Lưu ý:",warning)
    review=s.get("review") or decision(s)
    print("Đánh giá:",review["verdict"],"| Queue:",review["review_queue"])
    for signal in review["signals"][:3]: print("  Tín hiệu:",signal)
    if review["gaps"]: print("  Thiếu:", "; ".join(review["gaps"][:8]))
    print("  Tiếp theo:",review["next_step"])
    print("Trace:",s.get("stage"),"|",s.get("seconds"),"s |",len(s.get("queries",[])),"query bổ sung | 0 AI calls")


def run_case(incident, timeout=60, mock=True, mock_delay=0):
    if not 2 <= timeout <= 60: raise ValueError("timeout must be between 2 and 60 seconds")
    started=time.monotonic()
    cmd=[sys.executable,"-u",str(Path(__file__).resolve()),incident,"--worker"]
    mock = True
    cmd += ["--mock","--mock-delay",str(mock_delay)]
    # communicate() consumes both streams; timeout is independent of client request timeout.
    p=subprocess.Popen(cmd,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
    timed_out=False
    try:
        out,_=p.communicate(timeout=max(0.1,timeout-(time.monotonic()-started)-0.5))
    except subprocess.TimeoutExpired:
        timed_out=True
        p.kill()
        out,_=p.communicate()
    except KeyboardInterrupt:
        p.kill()
        p.communicate()
        raise
    state={"target":incident,"stage":"partial","warnings":[],"mock":mock}
    for line in out.splitlines():
        try:
            value=json.loads(line)
            if isinstance(value,dict): state=value
        except (ValueError,UnicodeError):
            continue
    if timed_out:
        state["stage"]="timeout/partial"
        state.setdefault("warnings",[]).append("Hết ngân sách thời gian; chỉ trả dữ liệu đã thu được.")
    elif p.returncode:
        state.setdefault("warnings",[]).append("Worker lỗi; kết quả chưa đầy đủ.")
        state["stage"]="partial"
    state["seconds"]=round(time.monotonic()-started,2)
    if not state.get("review") or state.get("stage") in ("timeout/partial","blocked"): state["review"]=decision(state)
    return state


def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("incident")
    ap.add_argument("--timeout",type=float,default=60)
    ap.add_argument("--mock",action="store_true",default=True,help="Offline mode (always enabled)")
    ap.add_argument("--mock-delay",type=float,default=0,help=argparse.SUPPRESS)
    ap.add_argument("--worker",action="store_true",help=argparse.SUPPRESS)
    ap.add_argument("--json",action="store_true")
    ap.add_argument("--details",action="store_true")
    args=ap.parse_args()
    if not 2 <= args.timeout <= 60: ap.error("timeout must be between 2 and 60 seconds")
    if args.worker:
        worker(args)
        return
    state=run_case(args.incident,args.timeout,args.mock,args.mock_delay)
    if args.json: print(json.dumps(state,ensure_ascii=True))
    else:
        if hasattr(sys.stdout,"reconfigure"): sys.stdout.reconfigure(encoding="utf-8",errors="replace")
        render(state,args.details)
    return 0 if state.get("stage")=="complete" else 2


if __name__=="__main__":
    sys.exit(main())
