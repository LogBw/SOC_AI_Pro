"""Offline file incident with a successful logon but no session on the file."""
def fixture():
    base={"event_src.host":"demo-ws","recv_ipv4":"192.0.2.8","subject.account.name":"demo"}
    inc=dict(key="INC-15",name="DEMO_ADS_File",detected="2026-01-01T08:00:00Z",severity="Medium")
    file=dict(base,time=inc["detected"],msgid=15,action="create",status="success",
              **{"object.name":"monthly.xlsx:Zone.Identifier","subject.process.name":"msedge.exe",
                 "text":"ZoneId=3 HostUrl=https://files.example.invalid/monthly.xlsx"})
    login=dict(base,time="2026-01-01T07:47:00Z",msgid=4624,logon_type=10,action="login",status="success",
               **{"src.ip":"192.0.2.15","subject.account.session_id":"551"})
    class Fixture:
        def search_events_window(self,q,*args,**kwargs):
            return [login] if "4624" in q else [file]
    return inc,[file],Fixture()
