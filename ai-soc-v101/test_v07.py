import unittest
from trace_fast import Investigator
from operator_trace import who
from soc_console_tools import draft
from brief import describe

NOW="2026-01-01T08:00:00Z"
HOST={"event_src.host":"demo","recv_ipv4":"10.0.0.3","subject.account.session_id":"77","subject.account.name":"sre"}
CMD="""curl -s -X PATCH http://127.0.0.1:9180/apisix/admin/routes/demo --data-binary {"status":0}"""
HEALTH="curl -s -o /tmp/tmp.X123 -w %{http_code} --connect-timeout 3 --max-time 5 http://10.0.0.4:8388/actuator/health"


def run(session="28",user="sre"):
    class Source:
        def search_events_window(self,q,start,end,limit):
            base={"event_src.host":"jump","recv_ipv4":"10.0.0.2","subject.account.name":"alice",
                  "subject.account.session_id":"28","status":"success"}
            if "recv_ipv4 in" in q:
                return [dict(base,time="2026-01-01T07:30:00Z",action="login",**{"src.ip":"10.0.0.1"}),
                        dict(base,time="2026-01-01T07:59:49Z",action="connect",
                             **{"src.ip":"10.0.0.2","dst.ip":"10.0.0.3","subject.account.session_id":session})]
            if 'action = "login"' in q:
                return [dict(HOST,time="2026-01-01T07:59:50Z",action="login",status="success",
                             **{"src.ip":"10.0.0.2","subject.account.name":user})]
            return []
    inv=Investigator(Source(),"INC-1",lambda _:None)
    events=[dict(HOST,time=NOW,**{"object.process.id":i+50,"object.account.name":"root","object.process.cmdline":cmd}) for i,cmd in enumerate(["curl http://localhost"]*7+[CMD,HEALTH])]
    inv.run(dict(key="INC-1",name="Curl_Usage",detected=NOW),events)
    return inv.state


class V07(unittest.TestCase):
    def test_origin(self):
        s=run()
        self.assertIn("kết nối: alice",who(s,"sre"))
        self.assertIn("chưa xác minh",who(s))
        self.assertEqual([q["name"] for q in s["queries"]],["login:demo","source_sessions","process:demo","lineage:demo","process_links:demo"])
        self.assertEqual(who(s).count("alice"),1)
    def test_unrelated_session(self):
        self.assertNotIn("kết nối: alice",who(run("29")))
        self.assertNotIn("alice",draft(run("29"),"ticket"))
    def test_account_mismatch(self):
        self.assertNotIn("alice",who(run(user="other")))
    def test_ticket(self):
        ticket=draft(run(),"ticket")
        for word in ("PATCH routes/demo","status=0","actuator/health","sre","root","10.0.0.2","9. Rule"):
            self.assertIn(word,ticket)
        self.assertNotIn("--data-binary",ticket)
    def test_health(self):
        self.assertEqual(describe(HEALTH)[0],3)
        self.assertNotEqual(describe(HEALTH+" ; other")[0],3)
    def test_no_leak(self):
        self.assertNotIn("dummysecret",draft({"anchors":[{"cmd":CMD+" --header X-Key:dummysecret"}]},"ticket"))
