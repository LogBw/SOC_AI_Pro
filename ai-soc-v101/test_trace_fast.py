import json
import subprocess
import sys
import time
import unittest
from pathlib import Path

from trace_fast import Investigator, extract, hints, safe, category

SCRIPT = Path(__file__).with_name("trace_fast.py")
INC = {"key":"INC-1","name":"UC176","detected":"2026-12-24T00:00:00Z"}
EVENT = {"time":INC["detected"],"event_src.host":"host-a","subject.account.name":"SYSTEM",
         "object.process.id":4440,"object.process.parent.id":54864,
         "object.process.cmdline":r"E:\V15\Bin\MSExchangeHMWorker.exe -pipe:6076",
         "object.process.parent.cmdline":r"E:\V15\Bin\MSExchangeHMHost.exe"}


class Fake:
    def __init__(self): self.calls=[]
    def search_events_window(self,q,start,end,limit=60):
        self.calls.append(q)
        return [{"event_src.host":"host-b","object.process.id":4440,"object.process.cmdline":"wrong-host"}]


class Tests(unittest.TestCase):
    def test_flat(self):
        a=extract(EVENT)
        self.assertEqual(a["user"],"SYSTEM")
        self.assertEqual(a["pid"],"4440")
        self.assertIn("Exchange", hints(a))

    def test_nested(self):
        a=extract({"fields":{"subject":{"account":{"name":["unknown(10001)"]}},
                          "object":{"process":{"cmdline":"python health","id":4}}}})
        self.assertEqual(a["user"],"unknown(10001)")
        self.assertEqual(a["cmd"],"python health")

    def test_redact(self):
        self.assertNotIn("example-secret",safe("curl --header PRIVATE-TOKEN: example-secret"))
        self.assertNotIn("example-secret",safe("git -c http.extraHeader=Authorization: Basic example-secret"))

    def test_host_scope(self):
        f=Fake()
        i=Investigator(f,"INC-1",lambda s:None)
        i.run(INC,[EVENT])
        self.assertTrue(all("host-a" in q for q in f.calls))
        self.assertNotIn("wrong-host",json.dumps(i.state))
        self.assertEqual(i.state["decision"],"CẦN XÁC MINH")

    def test_budget(self):
        f=Fake()
        i=Investigator(f,"INC-1",lambda s:None)
        events=[dict(EVENT,**{"event_src.host":f"host-{n}"}) for n in range(9)]
        events[0]["id"]="00000000-0000-0000-0000-000000000001"
        i.run(INC,events)
        self.assertLessEqual(len(f.calls),5)

    def test_missing_time(self):
        f=Fake()
        i=Investigator(f,"INC-1",lambda s:None)
        i.run({"name":"unknown"},[])
        self.assertEqual(f.calls,[])
        self.assertEqual(i.state["stage"],"partial")

    def test_ioc_not_closed(self):
        self.assertEqual(category("UC001_IOC_Blacklist_from_TI"),"IOC")
        f=Fake()
        i=Investigator(f,"INC-1",lambda s:None)
        i.run(dict(INC,name="UC117_High_Severity_PaloAlto_Events"),[{"time":INC["detected"],"src.ip":"10.1.2.3","dst.ip":"10.2.3.4"}])
        self.assertTrue(any("dst.ip" in q for q in f.calls))
        self.assertEqual(i.state["decision"],"CẦN XÁC MINH")

    def test_mock(self):
        p=subprocess.run([sys.executable,str(SCRIPT),"INC-1","--mock","--json"],capture_output=True,check=True)
        state=json.loads(p.stdout)
        self.assertTrue(state["mock"])
        self.assertEqual(state["anchors"][0]["user"],"unknown(10001)")

    def test_timeout(self):
        start=time.monotonic()
        p=subprocess.run([sys.executable,str(SCRIPT),"INC-1","--mock","--json","--timeout","2","--mock-delay","15"],capture_output=True,timeout=4)
        state=json.loads(p.stdout)
        self.assertEqual(p.returncode,2)
        self.assertLess(time.monotonic()-start,3)
        self.assertEqual(state["stage"],"timeout/partial")
        self.assertTrue(state["anchors"])

if __name__=="__main__": unittest.main()
