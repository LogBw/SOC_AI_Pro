"""Fast, bounded, read-only MaxPatrol triage. Requires existing trace_incident.py.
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

from decision_engine import decision

UNKNOWN = "chưa xác minh"
MAX_QUERIES = 5
VN = timezone(timedelta(hours=7))
FIELDS = {
    "host": ("event_src.host",),
    "vendor":("event_src.vendor",),"product":("event_src.title",),"subsys":("event_src.subsys",),
    "syscall":("syscall","auditd.data.syscall"),"uid":("uid","user.id"),"auid":("auid",),
    "asset_ip": ("recv_ipv4",),
    "user": ("object.account.name", "subject.account.name"),
    "subject_user": ("subject.account.name",),
    "object_user": ("object.account.name",),
    "cmd": ("object.process.cmdline",),
    "pid": ("object.process.id",),
    "ppid": ("object.process.parent.id",),
    "parent": ("object.process.parent.cmdline",),
    "parent_name": ("object.process.parent.name",),
    "subject_process": ("subject.process.name","subject.process.fullpath"),
    "sha256": ("object.hash.sha256",),
    "process": ("object.process.name",),
    "cwd": ("object.process.cwd",),
    "session": ("subject.account.session_id","TargetLogonId"),
    "logon_type": ("logon_type","LogonType"),
    "target_user": ("TargetUserName",),
    "sid": ("subject.account.id",),
    "domain": ("subject.account.domain",),
    "path": ("object.fullpath","object.path"),
    "protocol": ("protocol",),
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


def extract(row,inventory=None):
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
    from evidence_map import augment
    augment(row,out,inventory)
    from trace_context import metadata
    metadata(row,out)
    from investigation import normalize
    normalize(row,out)
    if "sha256" not in out:
        value=field(row,"object.hash")
        if isinstance(value,str) and re.fullmatch("[0-9a-fA-F]{64}",value):
            out["sha256"]=value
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
    if re.search(r"\buc001\b|uc001_|ioc|blacklist", low):
        return "IOC"
    if re.search(r"sql.injection|web.attack|scan|fuzz|vulnerability|paloalto|exploit|log4j|uc117|uc250", low):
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
        self.inventory=set()
        self.enable_followups=True
        self.roles={}
        self.extended=False
        self.projection=None
        self.started = time.monotonic()

    def checkpoint(self, stage):
        self.state["schema"]=sorted(self.inventory)[:350]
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
            from evidence_map import EXTRA
            selected=self.projection
            extended=selected is not None and (name in ("incident_uuid","audit_files","audit_retry") or name.startswith(("process:","process_links:","file_context:","lineage:")))
            before=list(selected) if extended else []
            try:
                if extended:
                    selected.extend(k for k in (("body","event_src.subsys","event_src.vendor","event_src.title") if name in ("incident_uuid","audit_files","audit_retry") else EXTRA[:-1]) if k not in selected)
                    info["expanded"]=True
                result=rows(self.client.search_events_window(condition,start,end,limit=limit))
            finally:
                if extended:selected[:]=before
        except Exception as exc:
            # Never echo exception messages containing credentials/URLs.
            from connection import classify
            code=classify(exc)
            info.update(status="error", error=code)
            if code in ("WIN_10013","DENIED","DNS","TLS_CERT","TLS","UNREACHABLE","HTTP_401","HTTP_403","HTTP_429","HTTP_407"):
                self.state["diagnostic"]=dict(step=name,code=code)
                raise
            if isinstance(getattr(exc,"code",None),int):
                info["http"]=exc.code
            if extended and info.get("http") in (400,422) and len(self.state["queries"])<MAX_QUERIES:
                self.projection=None
                info["fallback"]="standard"
                return self.query("standard:"+name,condition,start,end,limit)
            self.checkpoint(name)
            if type(exc).__name__ == "ReadOnlyViolation" or getattr(exc, "code", None) in (401, 403):
                raise
            return []
        info.update(status="ok", count=len(result), possibly_truncated=len(result) >= limit)
        normalized = [extract(x,self.inventory) for x in result]
        self.cache[key] = normalized
        self.checkpoint(name)
        return normalized

    def run(self, incident, events):
        self.state["incident"] = {k: safe(incident[k]) for k in ("key", "name", "severity", "status", "detected", "created") if incident.get(k)}
        self.state["event_count"] = len(events)
        direct = [extract(x,self.inventory) for x in events]
        anchors = [x for x in direct if x.get("cmd") or x.get("src") or x.get("query") or x.get("user") or x.get("pid") or x.get("object") or any(x.get(k) for k in ("host","dst","sha256","source_pid","target_pid","domain_name","path"))]
        self.state["anchors"] = distinct(anchors, ("host","cmd","pid","session","user","object","src","dst","query","time"))
        self.checkpoint("log gốc")
        times = [t for e in direct if (t := ts(e.get("time"))) is not None]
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
            if wanted-{x.get("uuid","").lower() for x in found}:
                self.state["sample_limited"]=True
                self.state["warnings"].append("Không xác minh đủ UUID log gốc.")
            mismatches=sum(1 for a in found if a.get("uuid") and a["uuid"].lower() not in wanted)
            if mismatches:
                self.state["warnings"].append(f"Loại {mismatches} dòng có UUID ngoài danh sách incident.")
                self.state["sample_limited"]=True
            anchors.extend([a for a in found if (not a.get("uuid") or a["uuid"].lower() in wanted)
                            and (a.get("cmd") or a.get("src") or a.get("query") or a.get("pid") or a.get("user") or a.get("object") or any(a.get(k) for k in ("host","dst","sha256","source_pid","target_pid","domain_name","path")))])
            self.state["anchor_origin"] = "incident events/UUID-filtered search"
        if not anchors:
            self.state["warnings"].append("Không có trường log gốc đủ chi tiết; không gán CMD từ log lân cận.")
        anchors = distinct(anchors, ("host","session","time","subject_user","cmd","pid","src","dst","query","user","object","action","status","fw_action","source_pid","target_pid","msgid","guid","path","sha256","domain_name"), 80)
        from brief import priority
        anchors.sort(key=priority,reverse=True)
        self.state["anchors"] = anchors[:5]
        self.state["hidden_anchors"]=max(0,len(anchors)-5)
        self.state["curl_samples"] = [a for a in anchors if priority(a)>=2]
        if len(anchors) > 5:
            self.state["warnings"].append("Hiển thị tối đa 5 mẫu sự kiện khác nhau.")
        if len(anchors)>=80:
            self.state["sample_limited"]=True
        self.state["hints"] = sorted({h for a in anchors if (h := hints(a))})
        self.checkpoint("trích xuất")
        kind = category(str(incident.get("name", "")))
        from auto_trace import ZONE
        if any(ZONE.search(a.get("object","")) for a in anchors) or re.search(r"(?i)(?:^|_)ADS_File|FileCreateStreamHash",str(incident.get("name",""))):
            kind="FILE"
            anchors.sort(key=lambda a:bool(ZONE.search(a.get("object",""))),reverse=True)
            self.state["anchors"]=anchors[:5]
        from evidence_map import facet
        kind,self.state["facets"]=facet(anchors,kind)
        from investigation import platform,scope_files,file_event
        self.state["platforms"]=sorted({platform(r) for r in anchors})
        if any(file_event(r) for r in anchors) and kind!="FILE":
            kind="PROCESS/AUTH"
            anchors.sort(key=lambda x:bool(file_event(x)),reverse=True)
            self.state["anchors"]=anchors[:5]
            scope_files(self,anchors,center)
        self.state["category"] = kind
        if self.enable_followups and kind in ("WEB/SCAN","IOC") and "PROCESS" in self.state["facets"]:
            from operator_trace import trace_sessions
            from trace_context import groups_for
            trace_sessions(self,groups_for(anchors),center)
        context = self.state["context"]
        if kind in ("IOC", "WEB/SCAN"):
            sources = sorted({a["src"] for a in anchors if a.get("src")})[:8]
            domains = sorted({v for a in anchors for v in (a.get("query"),a.get("domain_name")) if v and re.fullmatch(r"[a-zA-Z0-9._-]+",v)})[:8]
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
            from operator_trace import trace_sessions
            from trace_context import groups_for
            trace_sessions(self,groups_for(anchors),center,auth=True)
        else:
            from auto_trace import streams, process_rows, lineage
            from operator_trace import trace_sessions
            from trace_context import groups_for
            by_host=groups_for(anchors)
            trace_sessions(self,by_host,center)
            streams(self,anchors)
            links=self.state["links"]
            for host, group in list(by_host.items())[:2]:
                pids = sorted({p for a in group for p in (pid(a.get("pid")), pid(a.get("ppid")),pid(a.get("source_pid")),pid(a.get("target_pid")), kill_target(a.get("cmd"))) if p})[:16]
                if not pids: continue
                evidence=process_rows(self,host,pids,center-1800,center+600)
                context["process:"+host] = distinct(evidence, ("pid","ppid","cmd","parent","user"), 8)
                for a,item in zip(group,[x for x in links if x["host"]==host]):
                    if not pid(a.get("pid")): continue
                    target=kill_target(a.get("cmd"))
                    lineage(self,a,item,evidence)
                    if target:
                        item["termination_target_pid"]=target
                        item["termination_target_candidates"]=[e for e in evidence if e.get("pid")==target and ts(e.get("time")) is not None and ts(a.get("time")) is not None and ts(e["time"])<=ts(a["time"])][:3]
                if self.enable_followups:
                    from adaptive import fill
                    fill(self,host,group,evidence,center)
                self.checkpoint("process context")
            from soc_patterns import enrich
            enrich(self,links,skip_prior=True)
            if len(by_host)>2:
                self.state["sample_limited"]=True
                self.state["warnings"].append("Chỉ truy vết bổ sung tối đa 2 host; còn host chưa kiểm tra.")
            if kind!="FILE": self.state["warnings"].append("PID có thể tái sử dụng; parent/session/nguồn và PID bị kill chỉ là ứng viên (chưa xác minh danh tính).")
        from trace_context import follow, summarize
        follow(self,anchors,center)
        from adaptive import pivot,findings
        if self.enable_followups:
            from investigation import enrich
            if self.state.get("file_events"):enrich(self,anchors,center)
            pivot(self,anchors,center)
            if not self.state.get("file_events"):enrich(self,anchors,center)
        self.state["observations"]=findings(self.state)+summarize(self.state)
        self.state["assessment"]=assess(kind, anchors, context, self.state["queries"])
        stage="partial" if any(q.get("status") == "error" or q.get("possibly_truncated") for q in self.state["queries"]) or not anchors or self.state.get("sample_limited") or self.state.get("unverified_uuid_rows") else "complete"
        self.state["stage"]=stage
        self.state["review"]=decision(self.state,anchors)
        from auto_trace import result
        self.state["triage"]=result(self.state)
        from adaptive import gaps
        self.state["outstanding"]=gaps(self.state)
        self.checkpoint(stage)


def worker(args):
    emit = lambda state: print(json.dumps(state, ensure_ascii=True), flush=True)
    inv = Investigator(None, args.incident, emit)
    global MAX_QUERIES
    MAX_QUERIES=9
    inv.extended=True
    inv.state["mock"] = args.mock
    inv.enable_followups=True
    from connection import read,classify
    inv.state["step"]="backend"
    inv.checkpoint("lookup")
    try:
        if args.mock:
            now = "2026-12-24T00:00:00Z"
            inc = {"key": args.incident, "name": "UC176_Reverse_Shell_Checking", "severity": "High", "detected": now}
            events = [{"time": now,"event_src":{"host":"lab-host"},"subject":{"account":{"name":"unknown(10001)"}},"object":{"process":{"id":1828447,"parent":{"id":1828434},"cmdline":"python -c urllib.request.urlopen('http://127.0.0.1:8081/healthz', timeout=2)"}}}]
            class Mock:
                def search_events_window(self, *a, **kw):
                    if args.mock_delay:
                        time.sleep(args.mock_delay)
                    return []
            inv.client = Mock()
            if args.incident=="INC-16":
                from demo_linux import fixture
                inc,events,inv.client=fixture()
            if args.incident=="INC-15":
                from demo_file import fixture
                inc,events,inv.client=fixture()
        else:
            from runtime_paths import enable_backend
            root=enable_backend()
            import trace_incident as backend
            from trace_incident import create_mp_client, load_env, UUID_RE
            # Add observed SIEM field names to existing read-only selector in memory only.
            selected=getattr(backend,"RICH_EVENT_SELECT",None)
            if isinstance(selected,list):
                inv.projection=selected
                for key in ("datafield3","uuid"):
                    if key not in selected: selected.append(key)
            if hasattr(backend,"load_known_ip_roles"):
                try:inv.roles=backend.load_known_ip_roles() or {}
                except (ValueError,OSError,TypeError,AttributeError):pass
            load_env(root/".env")
            inv.client = create_mp_client()
            if not hasattr(inv.client, "search_events_window"):
                raise RuntimeError("Client does not support bounded time-window search")
            if UUID_RE.fullmatch(args.incident):
                inc_id = args.incident
            else:
                if not re.fullmatch(r"INC-[0-9]+", args.incident, re.I):
                    raise ValueError("Invalid incident key")
                if not hasattr(inv.client, "find_incident_by_key"):
                    raise RuntimeError("Client does not support direct incident lookup")
                found = read(inv,"lookup",inv.client.find_incident_by_key,args.incident,hours=720)
                if not found or str(found.get("key", "")).upper() != args.incident.upper() or not UUID_RE.fullmatch(str(found.get("id", ""))):
                    raise LookupError("Exact incident not found")
                inc_id = found["id"]
            inc = read(inv,"incident",inv.client.get_incident,inc_id)
            inv.state["incident"] = {k:safe(inc[k]) for k in ("key","name","severity","status") if inc.get(k)}
            inv.checkpoint("incident metadata")
            events = rows(read(inv,"events",inv.client.incident_events,inc_id))
            inv.state["step"]="investigation"
        inv.run(inc, events)
    except Exception as exc:
        if isinstance(getattr(exc,"code",None),int):
            inv.state["warnings"].append(f"HTTP {exc.code}")
        inv.state.setdefault("diagnostic",dict(step=inv.state.get("step","lookup"),code=classify(exc)))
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
        if s.get("category")=="FILE":
            print(f"[{i}]", " | ".join(f"{k}={a[k]}" for k in ("host","asset_ip","user","object","path","subject_process","sha256","action","status") if a.get(k)))
            continue
        print(f"[{i}] Host={a.get('host',UNKNOWN)} | IP log source={a.get('asset_ip',UNKNOWN)} | User={a.get('user',UNKNOWN)} | PID={a.get('pid',UNKNOWN)} | PPID={a.get('ppid',UNKNOWN)}")
        print("  CMD:",a.get("cmd",UNKNOWN))
        print("  Parent CMD:",a.get("parent",UNKNOWN))
        if a.get("subject_user") and a.get("object_user") and a["subject_user"] != a["object_user"]:
            print("  Subject / Object account:",a["subject_user"],"/",a["object_user"])
        for key in ("src","dst","port","query","object","action","status","fw_action"):
            if a.get(key): print(f"  {key}: {a[key]}")
    if not s.get("anchors"): print("Chưa có log gốc")
    if details:
        from auto_trace import lines
        for text in lines(s)+s.get("observations",[]):print(text)
    for name,items in (s.get("context",{}).items() if details else []):
        print(f"Context {name} (ứng viên, không phải bằng chứng gốc):")
        for item in items:
            print("  "+" | ".join(f"{k}={item[k]}" for k in ("host","time","user","pid","ppid","cmd","parent","src","dst","port","query","action","status","fw_action") if item.get(k)))
    if details and s.get("links"):
        from login_evidence import login_lines
        for line in login_lines(s,limit=20): print("Login:",line)
    for link in s.get("links",[])[:5]:
        if not link.get("pid"):continue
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
    if s.get("triage"): print("Nhận định:", *s["triage"])
    if details:
        for q in s.get("queries",[]):
            if q.get("http"): print(q["name"],"HTTP",q["http"],q.get("fallback",""))
    print("Trace:",s.get("stage"),"|",s.get("seconds"),"s |",len(s.get("queries",[])),"query bổ sung | 0 AI calls")


def run_case(incident, timeout=60, mock=False, mock_delay=0):
    if not 2 <= timeout <= 60: raise ValueError("timeout must be between 2 and 60 seconds")
    started=time.monotonic()
    cmd=[sys.executable,"-u",str(Path(__file__).resolve()),incident,"--worker"]
    if mock: cmd += ["--mock","--mock-delay",str(mock_delay)]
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
        state["diagnostic"]=dict(step=state.get("stage_before_timeout") or state.get("step","worker"),code="TIMEOUT")
        state.setdefault("warnings",[]).append("Hết ngân sách thời gian; chỉ trả dữ liệu đã thu được.")
    elif p.returncode:
        state.setdefault("warnings",[]).append("Worker lỗi; kết quả chưa đầy đủ.")
        state["stage"]="partial"
    state["seconds"]=round(time.monotonic()-started,2)
    if not state.get("review") or state.get("stage") in ("timeout/partial","blocked"): state["review"]=decision(state)
    from auto_trace import result
    if not state.get("triage") or state.get("stage")!="complete": state["triage"]=result(state)
    return state


def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("incident")
    ap.add_argument("--timeout",type=float,default=60)
    ap.add_argument("--mock",action="store_true")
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
    sys.modules["trace_fast"]=sys.modules[__name__]
    sys.exit(main())
