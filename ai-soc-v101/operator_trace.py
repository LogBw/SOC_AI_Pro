"""Read-only attribution. A nearby login alone never establishes identity."""
from ipaddress import ip_address
from fast_evidence import stamp
from login_evidence import account, session, lookup, correlate, login_lines


def valid_session(row):
    return bool(session(row))


def trace_sessions(inv, groups, center, auth=False):
    from trace_fast import lit,MAX_QUERIES
    links=inv.state["links"]=[]
    sources={}
    if len(groups)>2:inv.state["sample_limited"]=True
    for host,group in list(groups.items())[:2]:
        rows=lookup(inv,host,group,center,auth)
        for a in group:
            item={k:a.get(k) for k in ("host","pid","ppid","session","asset_ip","time")}
            item["account"]=account(a)
            links.append(item)
            correlate(a,rows,item)
            exact=item["session_candidates"]
            if not exact or item["ambiguous"] or not exact[0].get("src"):continue
            login=exact[0]
            try:addr=ip_address(login["src"])
            except ValueError:continue
            if not addr.is_private or addr.is_loopback or addr.is_unspecified or addr.is_link_local or str(addr)==a.get("asset_ip"):continue
            sources.setdefault(str(addr),[]).append((item,stamp(login["time"])))
        inv.checkpoint("login context")
    if inv.state.get("category")=="FILE" and len(inv.state["queries"])>=MAX_QUERIES-1:
        if sources:inv.state["sample_limited"]=True
        return
    if len(sources)>4:
        inv.state["sample_limited"]=True
    if not sources:
        return
    # Share a single lookup across source hosts. Bind outgoing connections
    # to logins on that same source using its own local session identifier.
    ips=list(sources)[:4]
    times=[t for ip in ips for _,t in sources[ip]]
    targets=sorted({a["asset_ip"] for ip in ips for a,t in sources[ip] if a.get("asset_ip")})
    where='(action = "login" and status = "success")'
    if targets:
        where+=' or dst.ip in ['+', '.join(map(lit,targets))+']'
    q='recv_ipv4 in ['+', '.join(map(lit,ips))+'] and ('+where+')'
    history=inv.query("source_sessions",q,int(min(times))-28800,int(max(times))+61,160)
    for ip in ips:
        events=[r for r in history if r.get("asset_ip")==ip and r.get("host") and stamp(r.get("time")) is not None]
        for item,t in sources[ip]:
            logins=[r for r in events if r["host"]!=item["host"] and r.get("action")=="login"
                    and r.get("status")=="success" and account(r) and r.get("src") not in (None,"",ip,"-")
                    and t-28800<=stamp(r["time"])<=t]
            item["prior_login_candidates"]=sorted(logins,key=lambda r:stamp(r["time"]),reverse=True)[:3]
            matches=[]
            for e in events:
                if not (item.get("asset_ip") and e.get("src")==ip and e.get("dst")==item["asset_ip"]
                        and e.get("status")=="success" and e.get("action") in ("connect","connection","start") and valid_session(e)
                        and abs(stamp(e["time"])-t)<=60):
                    continue
                for r in logins:
                    if (r["host"]==e["host"] and r.get("session")==e["session"]
                            and account(r)==account(e) and stamp(r["time"])<=stamp(e["time"])):
                        matches.append(r)
            item["linked_accounts"]=sorted({account(r) for r in matches})
            if matches and inv.extended and not inv.state.get("upstream_checked"):
                inv.state["upstream_checked"]=True
                item["upstream"]=upstream(inv,matches,ip)
    inv.checkpoint("source sessions")


def who(state, name=""):
    from trace_fast import safe
    output=[]
    seen=set()
    for item in state.get("links",[]):
        user=item.get("account") or "?"
        if name and user.casefold()!=name.casefold():
            continue
        src=sorted({e["src"] for e in item.get("session_candidates",[]) if e.get("src")})
        if not src:
            continue
        accounts=item.get("linked_accounts",[])
        prior=sorted({account(r) for r in item.get("prior_login_candidates",[])})
        line=f"{', '.join(src)} → {user}@{item['host']}"
        if len(src)>1 or item.get("ambiguous"):
            line+=" | nhiều IP cùng session"
        elif accounts:
            line+=" | Tài khoản nguồn khớp phiên và kết nối: "+", ".join(accounts)
        elif prior:
            line+=" | Chỉ đăng nhập trước đó: "+", ".join(prior)
        else:
            line+=" | Chưa khớp phiên trên máy nguồn"
        if item.get("upstream"):line+=" | Ứng viên thêm một chặng: "+", ".join(item["upstream"])
        if line not in seen:
            output.append(safe(line))
            seen.add(line)
    if not output:
        output.extend(login_lines(state,name))
    return "\n".join(output+["Người thao tác chưa xác minh. Đối chiếu nhật ký PAM/SSH hoặc chủ tài khoản."])

def upstream(inv,matched,ip):
    """One more hop only for an unambiguous source session with an outbound event."""
    from trace_fast import lit
    from investigation import usable
    if not usable(inv):return []
    keys={(r.get("src"),session(r),account(r),r.get("time")) for r in matched}
    if len(keys)!=1:return []
    src,_,_,when=keys.pop()
    try:addr=ip_address(src)
    except ValueError:return []
    if not addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_unspecified or src==ip:return []
    t=int(stamp(when))
    q='recv_ipv4 = '+lit(src)+' and (action = "login" or dst.ip = '+lit(ip)+')'
    rows=inv.query("upstream_session",q,t-28800,t+61,120)
    rows=[r for r in rows if r.get("host") and r.get("asset_ip")==src and r.get("status")=="success"
          and session(r) and account(r) and stamp(r.get("time")) is not None]
    hits=set()
    for e in rows:
        if e.get("src")!=src or e.get("dst")!=ip or abs(stamp(e["time"])-t)>60 or e.get("action")!="connect":continue
        for r in rows:
            if r.get("action")!="login" or r.get("host")!=e["host"] or session(r)!=session(e) or account(r)!=account(e):continue
            if t-28800<=stamp(r["time"])<=stamp(e["time"]):
                hits.add(account(r)+"@"+src)
    return sorted(hits)
