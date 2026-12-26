import unittest,os
from unittest.mock import patch
from demo_linux import fixture
from trace_fast import Investigator,extract,run_case
from soc_console_tools import draft
from investigation import timeline,history,platform,file_summary
class Suite(unittest.TestCase):
    def investigate(self,extra=(),src=()):
        inc,files,client=fixture()
        calls=[]
        class Feed:
            def search_events_window(self,q,start,end,limit):
                calls.append(q)
                if 'recv_ipv4 in' in q:return list(src)
                if 'subject.account.session_id in' in q and 'action = "login"' not in q:return list(extra)
                return client.search_events_window(q,start,end,limit)
        with patch("trace_fast.MAX_QUERIES",9):
            inv=Investigator(Feed(),"INC-16",lambda _:None)
            inv.extended=True
            inv.state["mock"]=True
            inv.run(inc,files+files[:1])
        self.calls=calls
        return inv.state
    def test_linux(self):
        s=self.investigate()
        self.assertIn("3 ID phiên, 3 khớp",file_summary(s))
        self.assertTrue(all("4624" not in q and "4688" not in q for q in self.calls))
        self.assertEqual(s["triage"][0],"CHƯA ĐỦ BẰNG CHỨNG")
        self.assertIn("thư mục",draft(s,"ticket"))
        self.assertIn("31, 32, 33",draft(s,"ticket"))
        self.assertIn("session=33",timeline(s))
        self.assertNotIn("type=SYSCALL",str(s))
        self.assertIn("16:07:20",timeline(s))
        self.assertIn("24h",history(s))
        self.assertLessEqual(len(self.calls),9)
    def test_path(self):
        r=fixture()[1][0]
        r["object.fullpath"]="/tmp/demo.key"
        r.pop("body")
        self.assertEqual(self.investigate([r])["triage"][0],"ƯU TIÊN ĐIỀU TRA")
        for k in ("subject.account.session_id","subject.account.name","event_src.host","time"):
            self.assertEqual(self.investigate([{**r,k:"other"}])["triage"][0],"CHƯA ĐỦ BẰNG CHỨNG")
    def test_scope(self):
        s=self.investigate()
        self.assertEqual(len(s["scope"]),1)
        self.assertFalse(any(x.get("linked_accounts") for x in s["links"]))
    def test_days(self):
        with patch.dict(os.environ,SOC_HISTORY_DAYS="30"):
            self.assertEqual(self.investigate()["baseline"]["days"],30)
    def test_os(self):
        for osname,k,v in [("Cloud","event_src.title","CloudTrail"),("Windows","msgid","4688"),("Linux","event_src.subsys","auditd")]:
            self.assertEqual(platform(extract({k:v})),osname)
    def test_mock(self):
        s=run_case("INC-16",10,True)
        self.assertTrue(s["mock"])
        self.assertEqual(len(s["file_events"]),3)
        self.assertIn("baseline",s)
        self.assertLessEqual(len(s["queries"]),9)
        self.assertIn("MOCK",draft(s,"note"))

class Additional(unittest.TestCase):
    def test_hop(self):
        from operator_trace import upstream
        class Client:
            def search_events_window(self,*args,**kwargs):
                r={"recv_ipv4":"10.0.0.1","event_src.host":"jump2","status":"success","subject.account.name":"alice","subject.account.session_id":"4"}
                return [dict(r,action="login",time="2026-01-01T10:00:00Z"),dict(r,action="connect",time="2026-01-01T10:30:01Z",**{"src.ip":"10.0.0.1","dst.ip":"10.0.0.2"})]
        i=Investigator(Client(),"INC-123",lambda _:None)
        evidence=[dict(src="10.0.0.1",session="8",user="ops",time="2026-01-01T10:30:02Z")]
        self.assertEqual(upstream(i,evidence,"10.0.0.2"),["alice@10.0.0.1"])
        self.assertEqual(upstream(i,evidence+[dict(evidence[0],session="9")],"10.0.0.2"),[])
    def test_report(self):
        from codex_trace import report
        brief=report(run_case("INC-16",10,True))
        self.assertNotIn("type=SYSCALL",str(brief))
        self.assertTrue(brief["mock"])
        self.assertIn("16:07",brief["timeline"])
    def test_failed_login(self):
        from login_evidence import successful
        self.assertFalse(successful(extract({"msgid":"USER_LOGIN","status":"failure"})))
        self.assertFalse(successful(extract({"msgid":"USER_LOGIN","status":"ongoing"})))
