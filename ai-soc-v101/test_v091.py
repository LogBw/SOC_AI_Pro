import unittest,json
from urllib.error import HTTPError
from trace_fast import Investigator,extract
from evidence_map import facet,service
from adaptive import field_report
from test_v09 import replay,HOST
from auto_trace import result

def win(code,**values):
    return {"body":json.dumps({"Event":{"System":{"Computer":"lab","EventID":code},"EventData":{"Data":[dict(Name=k,text=v) for k,v in values.items()]}}})}

class Adaptive(unittest.TestCase):
    def test_pair(self):
        seen=set()
        a=extract(win(8,SourceProcessId="21",TargetProcessId="53",StartModule="a.dll",Cookie="privatevalue"),seen)
        self.assertEqual((a["source_pid"],a["target_pid"],a["thread_module"]),("21","53","a.dll"))
        self.assertNotIn("privatevalue",str(a))
        self.assertNotIn("cookie",seen)
        self.assertIn("PAIR",facet([a],"PROCESS/AUTH")[1])
    def test_4688(self):
        a=extract(win(4688,NewProcessId="0x80",ProcessId="0x14"))
        self.assertEqual((a["pid"],a["ppid"]),("128","20"))
    def test_service(self):
        self.assertTrue(service(extract(win(4624,TargetUserName="SYSTEM",TargetLogonId="0x3e7",LogonType="5"))))
    def test_network(self):
        s=replay([],dict(HOST,time="2026-01-02T08:00:00Z",**{"src.ip":"192.0.2.5","dst.ip":"192.0.2.7"}),name="Random_87")
        self.assertEqual(s["category"],"WEB/SCAN")
        self.assertIn("traffic",field_report(s))
    def test_projection(self):
        select=["uuid"]
        class Client:
            def search_events_window(self,*args,**kw):
                if "body" in select:raise HTTPError("",400,"privatevalue",{},None)
                return [win(8,SourceProcessId="12",TargetProcessId="44")]
        i=Investigator(Client(),"INC-1",lambda _:None)
        i.projection=select
        self.assertEqual(i.query("incident_uuid","filter",0,10)[0]["target_pid"],"44")
        self.assertEqual(select,["uuid"])
        self.assertNotIn("privatevalue",str(i.state))
        self.assertEqual(len(i.state["queries"]),2)
    def test_unknown(self):
        class Client:
            def search_events_window(self,q,start,end,limit):
                if end-start>10000 and "4688" in q:
                    return [dict(HOST,time="2026-01-02T07:00:00Z",action="start",**{"object.process.id":"11","object.process.cmdline":"launcher"})]
                return []
        i=Investigator(Client(),"INC-1",lambda _:None)
        ev=dict(HOST,time="2026-01-02T08:00:00Z",**{"object.process.id":"42","object.process.parent.id":"11","object.process.cmdline":"tool"})
        i.run(dict(key="INC-1",name="PreviouslyUnseen_981",detected=ev["time"]),[ev])
        self.assertLessEqual(len(i.state["queries"]),5)
        self.assertEqual(i.state["links"][0]["parent_candidate"],"launcher")
        self.assertNotIn("Bổ sung trường",result(i.state)[1])
