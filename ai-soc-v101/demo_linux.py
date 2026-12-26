"""Fabricated SFTP events for offline validation."""
def fixture():
    common={"event_src.host":"lab-linux","event_src.subsys":"auditd","subject.account.name":"demo",
            "recv_ipv4":"192.0.2.18","status":"success"}
    files=[]
    logins=[]
    for n in range(3):
        item={**common,"subject.account.session_id":str(31+n)}
        files.append({**item,"time":f"2026-01-10T09:07:{21+n*4}Z","msgid":"openat","object.fullpath":"/etc/pki/tls/openssl.d",
                      "datafield1":"sftp-server","object.process.id":str(120+n),"body":"type=SYSCALL flags=O_RDONLY|O_DIRECTORY"})
        logins.append({**item,"time":f"2026-01-10T09:07:{20+n*4}Z","action":"login","msgid":"USER_LOGIN","src.ip":"192.0.2.11"})
    class Client:
        def search_events_window(self,q,start,end,limit):
            if "recv_ipv4 in" in q:return []
            if 'action = "login"' in q:return logins
            if "subject.account.session_id in" in q:return files
            return []
    return {"key":"INC-16","name":"Lab_Audit","severity":"Low","detected":files[-1]["time"]},files,Client()
