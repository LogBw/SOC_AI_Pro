import unittest,tempfile,json
from pathlib import Path
from types import SimpleNamespace
from trace_fast import run_case
from soc_patterns import guidance,enrich
from trace_fast import safe
from replay_reports import bench
from soc_console_tools import draft

class V06(unittest.TestCase):
    def test_health_not_proof(self):
        a={"cmd":"python -c urllib.request.urlopen('http://127.0.0.1:8081/healthz', timeout=2)"}
        self.assertIn("chưa chứng minh",guidance(a)[0])
        self.assertIn("probe",draft({"anchors":[a]},"ticket"))
    def test_jira(self):
        q="GET /rest/sumup/1.0/dashboard?jql=filter%20%3D%2012%20ORDER%20BY%20issuekey%20DESC HTTP/2.0"
        self.assertIn("JQL",guidance(dict(query=q))[0])
        self.assertIsNone(guidance(dict(query=q.replace("DESC","DESC%20other"))))
    def test_rsyslog(self):
        self.assertIn("grep",guidance({"cmd":"grep target /etc/rsyslog.conf"})[0])
        self.assertIsNone(guidance({"cmd":"grep target /etc/rsyslog.conf; other"}))
    def test_git(self):
        self.assertIn("Git clone",guidance(dict(cmd="git clone https://example.invalid/proj /opt/gitlab-runner/builds/project"))[0])
    def test_secrets(self):
        self.assertNotIn("secretvalue",safe("Cookie: secretvalue"))
        self.assertNotIn("\x1b",safe("\x1b[31mtest"))
    def test_offline(self):
        self.assertTrue(run_case("INC-1")["mock"])

    def test_auth_context(self):
        s = run_case("INC-2")
        self.assertEqual(s["category"], "AUTH")
        self.assertEqual([e["status"] for e in s["context"]["auth:lab-win"]], ["failure"]*3 + ["success"])

    def test_firewall(self):
        s = run_case("INC-3")
        self.assertEqual(s["category"], "WEB/SCAN")
        self.assertEqual(s["context"]["upstream_candidates"], [])
        self.assertEqual(s["anchors"][0]["fw_action"], "reset-server")

    def test_bench(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)
            for n in range(2):
                (p/f"trace-{n}.json").write_text(json.dumps({"incident":{"key":"INC-1"},"raw_events":[{"object.process.cmdline":"dummy"}]}))
            (p/"trace-x.json").write_text("{")
            b=bench(p)
            self.assertEqual((b["processed"],b["unique_incidents"],b["errors"]),(2,1,1))
            self.assertNotIn("dummy",str(b))
    def test_enrich(self):
        e={"time":"2026-12-24T01:00:00Z","host":"a","pid":"23","ppid":"12","action":"start","cmd":"bash"}
        g=dict(e,pid="12",time="2026-12-24T00:59:00Z",cmd="service")
        i=SimpleNamespace(state={"queries":[],"context":{}},query=lambda *args:[g,dict(g,host="b")],checkpoint=lambda _:None)
        item={"host":"a","parent_candidates":[e]}
        enrich(i,[item])
        self.assertEqual(item["grandparent_candidates"],[g])
    def test_budget(self):
        i=SimpleNamespace(state={"queries":[1]*5},query=lambda *args:self.fail())
        enrich(i,[{"host":"a","parent_candidates":[{"ppid":"123","time":"2026-12-24T01:00:00Z"}]}])
    def test_login(self):
        l={"time":"2026-12-24T01:00:00Z","src":"10.0.0.1","host":"target"}
        prior=dict(l,asset_ip=l["src"],host="jump",user="test",src="10.0.0.2",action="login",status="success")
        i=SimpleNamespace(state={"queries":[],"context":{}},query=lambda *args:[prior,dict(prior,status="failure")],checkpoint=lambda _:None)
        item={"host":"target","session_candidates":[l]}
        enrich(i,[item])
        self.assertEqual(item["prior_login_candidates"],[prior])
