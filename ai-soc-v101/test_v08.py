import unittest
from urllib.error import HTTPError
from trace_fast import Investigator
from auto_trace import result,lines

T="2026-01-01T10:00:00Z"
A={"time":T,"event_src.host":"lab","object.process.id":"22","object.process.parent.id":"11",
   "subject.account.name":"demo","action":"start","status":"success"}
F={"time":T,"event_src.host":"lab","object.name":"test.xlsx:Zone.Identifier","subject.account.name":"demo",
   "subject.process.name":"chrome.exe","action":"create"}
P=dict(A,**{"object.process.id":"11","object.process.parent.id":"1","object.process.cmdline":"service"})
class Backend:
    def __init__(self,rows,code=None):self.rows,self.code,self.calls=rows,code,[]
    def search_events_window(self,q,*args,**kw):
        self.calls.append(q)
        if "action =" in q and '"login"' in q:return []
        if self.code and "object.process.parent.id in" in q:raise HTTPError("",self.code,"secret",{},None)
        return self.rows

def run(a,backend,rule="Sus_Shell",severity="High"):
    inv=Investigator(backend,"INC-1",lambda s:None)
    inv.run(dict(key="INC-1",name=rule,severity=severity,detected=T),[a])
    return inv.state

class Agent(unittest.TestCase):
    def test_retry(self):
        b=Backend([P],400)
        s=run(A,b)
        self.assertIn('object.process.id = "11"',b.calls[2])
        self.assertIn("service",str(lines(s)))
        self.assertEqual(s["stage"],"partial")
        self.assertNotIn("secret",str(s))
    def test_no_retry(self):
        b=Backend([],503)
        s=run(A,b)
        self.assertEqual(s["queries"][-1]["http"],503)
        self.assertEqual(len(b.calls),2)
    def test_auth(self):
        b=Backend([],403)
        with self.assertRaises(HTTPError):run(A,b)
        self.assertEqual(len(b.calls),2)
    def test_wrong_host(self):
        s=run(A,Backend([dict(P,**{"event_src.host":"wrong"})]))
        self.assertFalse(lines(s))
    def test_process_recovery(self):
        e=dict(A,**{"object.process.cmdline":"demo cmd"})
        s=run(A,Backend([e]))
        self.assertIn("demo cmd",str(lines(s)))
        self.assertNotIn("cmd",s["anchors"][0])
    def test_whoami(self):
        s=run(dict(A,**{"object.process.cmdline":"whoami"}),Backend([]),"Discovery","Low")
        self.assertIn("whoami",s["triage"][1])
        self.assertNotEqual(s["triage"][0],"NGHI TP")
    def test_zone(self):
        s=run(F,Backend([]),"ADS","Medium")
        self.assertEqual(s["triage"][0],"NGHI BP")
    def test_zone_no_creator(self):
        s=run(dict(F,**{"subject.process.name":""}),Backend([]),"ADS","Medium")
        self.assertEqual(s["triage"][0],"CHƯA ĐỦ BẰNG CHỨNG")
    def test_office(self):
        r=dict(A,**{"object.process.cmdline":"excel.exe test.xlsx"})
        c=dict(A,**{"object.process.parent.id":"22","object.process.id":"23","object.process.name":"cmd.exe"})
        s=run(F,Backend([r,c]),"ADS","Medium")
        self.assertEqual(s["triage"][0],"NGHI TP")
    def test_history(self):
        s=dict(stage="complete",anchors=[dict(host="a",user="u",parent="p",cmd="c",pid="1")],
               assessment={"matches":[{"analyst_history":{"FP":2}}]})
        self.assertEqual(result(s)[0],"NGHI FP")
        s["stage"]="partial"
        self.assertNotEqual(result(s)[0],"NGHI FP")
