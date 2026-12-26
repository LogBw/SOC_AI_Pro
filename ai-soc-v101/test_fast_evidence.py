import tempfile
import unittest
from pathlib import Path
from fast_evidence import parent_candidates,matching_session,kill_target,known_pattern,assess
from feedback_store import record,history
from trace_fast import Investigator,category

A={"host":"a","time":"2026-12-24T00:01:00Z","pid":"11","ppid":"10","parent":"bash parent","session":"958"}
P={"host":"a","time":"2026-12-24T00:00:00Z","pid":"10","cmd":"bash parent","action":"start","status":"success"}

class EvidenceTests(unittest.TestCase):
    def test_parent_good(self): self.assertEqual(parent_candidates(A,[P]),[P])
    def test_parent_wrong_host(self): self.assertEqual(parent_candidates(A,[dict(P,host="b")]),[])
    def test_parent_later(self): self.assertEqual(parent_candidates(A,[dict(P,time="2026-12-24T00:02:00Z")]),[])
    def test_parent_wrong_cmd(self): self.assertEqual(parent_candidates(A,[dict(P,cmd="other")]),[])
    def test_parent_failed(self): self.assertEqual(parent_candidates(A,[dict(P,status="failure")]),[])
    def test_parent_not_start(self): self.assertEqual(parent_candidates(A,[dict(P,action="stop")]),[])
    def test_session(self):
        e=dict(P,session="958",action="login",src="10.1.1.1")
        self.assertEqual(matching_session(A,[e]),[e])
        self.assertEqual(matching_session(dict(A,session="4294967295"),[e]),[])
        self.assertEqual(matching_session(A,[dict(e,session="959")]),[])
    def test_kill(self):
        self.assertEqual(kill_target("kill -TERM 38965"),"38965")
        self.assertIsNone(kill_target("kill -TERM 38965; whoami"))
        self.assertIsNone(kill_target("kill -TERM -1"))
    def test_false_healthcheck(self):
        self.assertIsNone(known_pattern({"cmd":"python -c urllib.request.urlopen('http://127.0.0.1:8081/healthz'); bash -i"}))
    def test_no_dd_overwrite_hint(self):
        self.assertIsNone(known_pattern({"cmd":"dd if=/dev/urandom bs=2 count=1 of=/dev/sda","parent":"apt-compat"}))
    def test_firewall_not_tp(self):
        result=assess("WEB/SCAN",[{"action":"detect","status":"success","fw_action":"reset-server"}],{})
        self.assertEqual(result["decision"],"CẦN XÁC MINH")
        self.assertEqual(result["observed_actions"],{"reset-server":1})
    def test_exchange_hint(self):
        self.assertEqual(known_pattern({"cmd":"MSExchangeHMWorker.exe -workerListening","parent":"MSExchangeHMHost.exe"})[0],"exchange_health")
    def test_feedback_scope_and_correction(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"feedback.db"
            record("INC-1","UC176","a","loopback_health","BP","TICKET-1",p)
            self.assertEqual(history("UC176","a","loopback_health",db=p),{"BP":1})
            self.assertEqual(history("UC176","b","loopback_health",db=p),{})
            self.assertEqual(history("UC176","a","loopback_health","INC-1",p),{})
            record("INC-1","UC176","a","loopback_health","TP","TICKET-2",p)
            self.assertEqual(history("UC176","a","loopback_health",db=p),{"TP":1})
    def test_feedback_reject_raw_ref(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(ValueError):
                record("INC-1","UC176","a","loopback_health","BP","Authorization: Bearer token",Path(d)/"db")
    def test_rule_routes(self):
        self.assertEqual(category("UC250_web_sql_injection_in_access_logs"),"WEB/SCAN")
        self.assertEqual(category("UC394_SSH_Login_not_from_PAM_Jump_Server"),"AUTH")

if __name__=="__main__": unittest.main()
