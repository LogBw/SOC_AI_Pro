"""Infer evidence from event shapes, without rule IDs or content execution."""
import json
import re

# Read the complete supplied record in memory. Keep only approved evidence
# values and sanitized schema names. Never retain body, clipboard or headers.
EXTRA=("subject.process.id","subject.process.cmdline","subject.account.domain",
       "subject.account.id","subject.process.parent.id","object.process.guid",
       "object.process.parent.guid","body")
ALIASES={
 "pid":"ProcessId NewProcessId process.pid process.entity_pid",
 "ppid":"ParentProcessId process.parent.pid",
 "cmd":"CommandLine ProcessCommandLine process.command_line",
 "parent":"ParentCommandLine process.parent.command_line",
 "process":"Image NewProcessName process.executable process.name object.process.fullpath",
 "parent_name":"ParentImage ParentProcessName process.parent.name object.process.parent.fullpath",
 "guid":"ProcessGuid object.process.guid process.entity_id",
 "parent_guid":"ParentProcessGuid object.process.parent.guid process.parent.entity_id",
 "source_pid":"SourceProcessId subject.process.id",
 "source_image":"SourceImage subject.process.fullpath subject.process.name",
 "source_cmd":"subject.process.cmdline",
 "source_guid":"SourceProcessGuid subject.process.guid",
 "target_pid":"TargetProcessId","target_image":"TargetImage","target_guid":"TargetProcessGuid",
 "thread_module":"StartModule","thread_function":"StartFunction","access":"GrantedAccess",
 "host":"host.name Computer","user":"User user.name TargetUserName",
 "msgid":"EventID event.code","time":"UtcTime @timestamp","path":"TargetFilename file.path",
 "object":"TargetFilename file.name","src":"SourceIp IpAddress source.ip","dst":"DestinationIp destination.ip",
 "port":"DestinationPort destination.port","source_port":"SourcePort src.port source.port",
 "session":"LogonId TargetLogonId","logon_guid":"LogonGuid","logon_type":"LogonType",
 "sha256":"file.hash.sha256","provider":"event_src.provider Provider.Name winlog.provider_name",
 "service":"ServiceName","domain_name":"QueryName dns.question.name dst.fqdn",
 "source_host":"src.host WorkstationName","dest_host":"dst.host",
}
def flatten(row):
    fields={}
    todo=[("",row,0)]
    visits=0
    while todo and visits<2500:
        path,x,depth=todo.pop()
        visits+=1
        if depth>12:continue
        if isinstance(x,dict):
            if isinstance(x.get("Name"),str) and "text" in x:
                todo.append((x["Name"],x["text"],depth+1))
            for k,v in list(x.items())[:350]:
                if not isinstance(k,str) or len(k)>120:continue
                todo.append(((path+"."+k).strip("."),v,depth+1))
        elif isinstance(x,list):
            for v in x[:200]:todo.append((path,v,depth+1))
        elif isinstance(x,(str,int)) and str(x).strip().lower() not in ("","-","null","none"):
            if path.lower().split(".")[-1] in ("body","original","raw","raw_event","message"):
                if isinstance(x,str) and len(x)<=256000 and x.lstrip().startswith("{"):
                    try:todo.append(("",json.loads(x),depth+1))
                    except (ValueError,RecursionError):pass
                continue
            if re.fullmatch(r"[A-Za-z_@][A-Za-z0-9._@-]{0,119}",path):
                fields.setdefault(path.lower(),str(x))
    return fields

def augment(row,out,inventory=None):
    from trace_fast import safe
    fields=flatten(row)
    if inventory is not None:
        inventory.update(k for k in fields if not re.search("token|secret|password|cookie|authorization|header|^_",k))
    for key,names in ALIASES.items():
        if out.get(key):continue
        for name in names.split():
            name=name.lower()
            v=next((fields[p+name] for p in ("","fields.","data.","event.","event.system.","winlog.event_data.","eventdata.") if p+name in fields),None)
            if v is None:continue
            if key in ("pid","ppid","source_pid","target_pid"):
                if re.fullmatch("0x[0-9a-fA-F]{1,8}",v):v=str(int(v,16))
                if not re.fullmatch("[0-9]{1,10}",v):continue
            out[key]=safe(v)
            break
    if out.get("msgid")=="4688" and fields.get("newprocessid"):
        for key,n in (("pid","newprocessid"),("ppid","processid")):
            v=fields.get(n,"")
            if re.fullmatch(r"(?:0x[0-9a-fA-F]{1,8}|[0-9]{1,10})",v):
                out[key]=str(int(v,16) if v.startswith("0x") else int(v))
    if out.get("msgid") in ("8","10") and (out.get("source_pid") or out.get("target_pid")):
        if out.get("pid") and not out.get("target_pid"):out["target_pid"]=out["pid"]
        if out.get("process") and not out.get("target_image"):out["target_image"]=out["process"]
    if out.get("msgid")=="3" and not out.get("pid") and out.get("source_pid"):
        out["pid"]=out["source_pid"]
    if out.get("msgid") in ("1","4688") and out.get("pid") and out.get("cmd"):
        out.setdefault("action","start")
    if out.get("path") and ":zone.identifier" in out["path"].lower():
        out.setdefault("object",out["path"])
    if out.get("msgid")=="15" and fields.get("contents"):
        from trace_context import metadata
        metadata({"text":fields["contents"]},out)
    if not out.get("sha256") and out.get("msgid")=="15":
        m=re.search(r"(?i)\bSHA256=([a-f0-9]{64})\b",fields.get("hash",""))
        if m:out["sha256"]=m[1]
    return out

def facet(rows,default):
    kinds=[]
    for r in rows:
        if any(r.get(k) for k in ("target_pid","target_image")) and (r.get("source_pid") or r.get("source_image")):kinds.append("PAIR")
        if r.get("pid") or r.get("cmd") or r.get("source_pid"):kinds.append("PROCESS")
        if r.get("action")=="login" or r.get("msgid") in ("4624","4625"):kinds.append("AUTH")
        if r.get("object") or r.get("path") or r.get("sha256"):kinds.append("OBJECT")
        if r.get("src") and r.get("dst"):kinds.append("NETWORK")
        if r.get("domain_name"):kinds.append("DOMAIN")
    kinds=list(dict.fromkeys(kinds))
    if default=="PROCESS/AUTH" and "PROCESS" not in kinds and "PAIR" not in kinds:
        if "AUTH" in kinds:default="AUTH"
        elif "NETWORK" in kinds:default="WEB/SCAN"
        elif "DOMAIN" in kinds:default="IOC"
    return default,kinds

def service(r):
    return r.get("logon_type")=="5" or (str(r.get("session","")).lower() in ("999","0x3e7")
        and str(r.get("subject_user") or r.get("user","")).lower().split("\\")[-1]=="system")
