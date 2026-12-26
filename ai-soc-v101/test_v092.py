import unittest
from test_v09 import HOST,replay
from soc_console_tools import draft
from auto_trace import result
from workflow import context
def case():
    a=dict(HOST,time="2026-01-02T08:00:00Z",action="start",**{"object.process.id":"42","object.process.parent.id":"11","object.process.cmdline":"mkdir -p /builds/org/demo/.m2/repository"})
    b=dict(HOST,time="2026-01-02T07:59:59Z",action="start",**{"object.process.id":"11","object.process.cmdline":"/bin/sh -eu /usr/local/bin/mvn-entrypoint.sh sh -c demo"})
    return replay([],a,[b],"NewRule")
class Workflow(unittest.TestCase):
    def test_partial(self):
        s=dict(case(),stage="partial",sample_limited=True)
        for k in ("note","ticket"):
            out=draft(s,k)
            self.assertIn("Maven",out)
            self.assertIn("ứng viên",out)
            self.assertNotIn("Bổ sung trường",out)
            self.assertNotIn("Chưa có mẫu",out)
        self.assertNotEqual(result(s)[0],"NGHI BP")
    def test_ambiguous(self):
        s=case()
        s["links"][0]["parent_candidates"]*=2
        self.assertFalse(context(s,s["anchors"][0])[1])
    def test_no_command_chain(self):
        s=case()
        s["anchors"][0]["cmd"]+=" && other"
        self.assertIsNone(context(s,s["anchors"][0]))
    def test_low(self):
        s=case()
        s["incident"]["severity"]="Low"
        self.assertEqual(result(s)[0],"NGHI BP")
