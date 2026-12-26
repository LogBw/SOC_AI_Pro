import unittest,io
from contextlib import redirect_stdout
from urllib.error import HTTPError
from trace_fast import Investigator
from login_evidence import login_lines
from operator_trace import who
from soc_console_tools import draft
from brief import brief

HOST={"event_src.host":"lab-ws","recv_ipv4":"10.0.0.9","subject.account.name":"demo"}
FILE=dict(HOST,time="2026-01-02T08:00:00Z",action="create",status="success",
          **{"object.name":"report.xlsx:Zone.Identifier","object.fullpath":"C:/Downloads/report.xlsx:Zone.Identifier"})
LOGIN=dict(HOST,time="2026-01-02T07:00:00Z",action="login",status="success",msgid=4624,logon_type=10,
           **{"subject.account.session_id":"27","src.ip":"10.0.0.1"})
class Fake:
    def __init__(self,login,other=()):
        self.login=login
        self.other=list(other)
        self.q=[]
    def search_events_window(self,q,start,end,limit):
        self.q.append(q)
        if "recv_ipv4 in" in q:return []
        if 'action = "login"' in q:
            if self.login is None:raise HTTPError("",503,"secret",{},None)
            return self.login
        return self.other

def replay(logins,anchor=FILE,other=(),name="UC_ADS_File"):
    client=Fake(logins,other)
    i=Investigator(client,"INC-1",lambda _:None)
    i.run(dict(name=name,detected=anchor["time"],key="INC-1",severity="Medium"),[anchor])
    return i.state

class V09(unittest.TestCase):
    def test_no_pid(self):
        s=replay([LOGIN])
        self.assertEqual(s["category"],"FILE")
        self.assertTrue(s["queries"][0]["name"].startswith("login:"))
        self.assertFalse(any(q["name"].startswith("process:") for q in s["queries"]))
        self.assertIn("chưa khớp session",who(s))
        self.assertNotIn("parent",str(s["review"]["gaps"]))
        self.assertEqual(s["review"]["review_queue"],"VERIFY_FILE")
        for k in ("note","ticket"):
            self.assertIn("10.0.0.1",draft(s,k))
    def test_console(self):
        with redirect_stdout(io.StringIO()) as out:brief(replay([LOGIN]))
        self.assertIn("Type 10 RDP",out.getvalue())
        self.assertIn("14:00:00",out.getvalue())
    def test_zero(self):
        s=replay([])
        self.assertEqual(s["queries"][1]["name"],"login_retry:lab-ws")
        self.assertIn("Chưa tìm",who(s))
    def test_4625(self):
        self.assertNotIn("10.0.0.1",who(replay([dict(LOGIN,msgid=4625)])))
    def test_no_ip(self):
        s=replay([dict(LOGIN,**{"src.ip":"-","logon_type":2})])
        self.assertIn("thiếu IP nguồn",who(s))
        self.assertNotIn("10.0.0.9",who(s))
    def test_after(self):
        self.assertNotIn("10.0.0.1",who(replay([dict(LOGIN,time="2026-01-02T08:01:00Z")])))
    def test_wrong_user_and_host(self):
        s=replay([dict(LOGIN,**{"event_src.host":"other"}),dict(LOGIN,**{"subject.account.name":"other"})])
        self.assertNotIn("10.0.0.1",who(s))
    def test_session_match(self):
        s=replay([LOGIN],dict(FILE,**{"subject.account.session_id":"0x1b"}))
        self.assertIn(" | khớp session",login_lines(s)[0])
        self.assertIn("source_sessions",[q["name"] for q in s["queries"]])
    def test_conflict(self):
        s=replay([LOGIN],dict(FILE,**{"subject.account.session_id":"26"}))
        self.assertNotIn("10.0.0.1",who(s))
    def test_multi(self):
        s=replay([LOGIN,dict(LOGIN,**{"src.ip":"10.0.0.2","subject.account.session_id":"99"})])
        self.assertEqual(len(login_lines(s)),2)
        self.assertNotIn("source_sessions",[q["name"] for q in s["queries"]])
    def test_error(self):
        s=replay(None)
        self.assertIn("lỗi",who(s))
        self.assertEqual(s["stage"],"partial")
        self.assertNotIn("secret",str(s))
    def test_origin(self):
        s=replay([LOGIN],dict(FILE,text="ZoneId=3 HostUrl=https://demo.invalid/path?private=secret"))
        self.assertIn("demo.invalid",draft(s,"ticket"))
        self.assertNotIn("secret",str(s))
    def test_file_net(self):
        app=dict(HOST,time="2026-01-02T08:00:01Z",action="start",**{"object.process.id":"77","object.process.cmdline":"excel.exe report.xlsx"})
        net=dict(HOST,time="2026-01-02T08:00:03Z",msgid=3,**{"object.process.id":"77","dst.ip":"192.0.2.5"})
        s=replay([LOGIN],other=[app,net])
        self.assertIn("192.0.2.5",str(s["observations"]))
        self.assertLessEqual(len(s["queries"]),5)
    def test_auth(self):
        a=dict(LOGIN,msgid=4625,status="failure",time="2026-01-02T06:59:00Z")
        s=replay([a,LOGIN],a,name="Brute_Force")
        self.assertIn("sau lỗi: có",str(s["observations"]))
    def test_sid(self):
        s=replay([dict(LOGIN,**{"subject.account.id":"s-1"})],dict(FILE,**{"subject.account.id":"s-2"}))
        self.assertNotIn("10.0.0.1",who(s))
    def test_message_no_ip_ticket(self):
        a=dict(FILE,**{"subject.account.session_id":"27"})
        s=replay([dict(LOGIN,**{"src.ip":"-"})],a)
        self.assertIn("thiếu IP nguồn",draft(s,"ticket"))
    def test_session_not_pid(self):
        s=replay([LOGIN],dict(FILE,**{"object.process.id":"27"}))
        self.assertIn("chưa khớp session",login_lines(s)[0])
    def test_old(self):
        self.assertNotIn("10.0.0.1",who(replay([dict(LOGIN,time="2025-12-31T07:00:00Z")])))
    def test_path(self):
        a=dict(FILE)
        del a["object.name"]
        self.assertEqual(replay([LOGIN],a)["files"][0]["file"],"report.xlsx")
    def test_mock(self):
        from trace_fast import run_case
        s=run_case("INC-15",mock=True)
        self.assertTrue(s["mock"])
        self.assertIn("192.0.2.15",login_lines(s)[0])
    def test_interactive_prioritized(self):
        s=replay([LOGIN,dict(LOGIN,logon_type="3",time="2026-01-02T07:30:00Z")])
        self.assertIn("Type 10",login_lines(s)[0])
