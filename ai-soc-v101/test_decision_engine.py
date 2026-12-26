import unittest
from decision_engine import decision
from trace_batch import batch,parse_ids
from trace_fast import Investigator,run_case

BASE={"stage":"complete","category":"PROCESS/AUTH","incident":{"name":"UC176","severity":"High"},
      "anchors":[{"host":"lab","user":"SYSTEM","pid":"10","cmd":"worker","parent":"parent"}],
      "assessment":{"matches":[{"pattern":"exchange_health"}]},"queries":[{"status":"ok","count":1}]}

def state(**kwargs):
    return dict(BASE,**kwargs)

class DecisionTests(unittest.TestCase):
    def test_known(self): self.assertEqual(decision(BASE)["review_queue"],"VERIFY_OPERATION")
    def test_severity_not_downgraded(self): self.assertEqual(decision(BASE)["original_severity"],"High")
    def test_no_auto_close(self): self.assertFalse(decision(BASE)["eligible_for_auto_close"])
    def test_no_verdict(self): self.assertEqual(decision(BASE)["verdict"],"CẦN XÁC MINH")
    def test_missing_account(self):
        a=dict(BASE["anchors"][0],user="unknown(10001)")
        self.assertEqual(decision(state(anchors=[a]))["review_queue"],"PRIORITY_REVIEW")
    def test_missing_parent(self):
        a=dict(BASE["anchors"][0],parent="")
        self.assertEqual(decision(state(anchors=[a]))["review_queue"],"PRIORITY_REVIEW")
    def test_timeout(self): self.assertEqual(decision(state(stage="timeout/partial"))["review_queue"],"PRIORITY_REVIEW")
    def test_truncated(self): self.assertEqual(decision(state(queries=[{"status":"ok","possibly_truncated":True}]))["review_queue"],"PRIORITY_REVIEW")
    def test_failed_query(self): self.assertEqual(decision(state(queries=[{"status":"error"}]))["review_queue"],"PRIORITY_REVIEW")
    def test_unknown_uuid(self): self.assertEqual(decision(state(unverified_uuid_rows=1))["review_queue"],"PRIORITY_REVIEW")
    def test_critical(self): self.assertEqual(decision(state(incident={"severity":"Critical"}))["review_queue"],"PRIORITY_REVIEW")
    def test_scan(self): self.assertEqual(decision(state(category="WEB/SCAN"))["review_queue"],"PRIORITY_REVIEW")
    def test_ioc_low(self): self.assertEqual(decision(state(category="IOC",incident={"severity":"Low"}))["review_queue"],"VERIFY_NETWORK")
    def test_auth(self): self.assertEqual(decision(state(category="AUTH",incident={"severity":"Low"}))["review_queue"],"VERIFY_LOGIN")
    def test_past_tp(self):
        a={"matches":[{"pattern":"exchange_health","analyst_history":{"TP":1,"BP":12}}]}
        self.assertEqual(decision(state(assessment=a))["review_queue"],"PRIORITY_REVIEW")
    def test_risky_context(self):
        self.assertEqual(decision(state(context={"process":[{"cmd":"procdump.exe"}]}))["review_queue"],"PRIORITY_REVIEW")
    def test_blocked(self): self.assertEqual(decision(state(stage="blocked"))["review_queue"],"BLOCKED")
    def test_missing_log(self): self.assertIn("log gốc chi tiết",decision(state(anchors=[]))["gaps"])
    def test_batch_dedup(self): self.assertEqual(parse_ids(["inc-1","INC-1","INC-2"]),["INC-1","INC-2"])
    def test_batch_bad_input(self):
        with self.assertRaises(ValueError): parse_ids(["INC-1","bad"])
    def test_batch_stops(self):
        calls=[]
        def runner(key,*args):
            calls.append(key)
            return {"stage":"blocked","review":{"review_queue":"BLOCKED"}}
        done,_=batch(["INC-1","INC-2"],runner=runner,emit=lambda x:None)
        self.assertEqual(done,1)
        self.assertEqual(calls,["INC-1"])
    def test_batch_save_and_fail_stop(self):
        saved=[]
        def runner(key,*args): return {"target":key,"stage":"partial","review":{"review_queue":"VERIFY_EVIDENCE"}}
        done,_=batch(["INC-1","INC-2","INC-3","INC-4"],runner=runner,emit=lambda x:None,save=saved.append)
        self.assertEqual(done,3)
        self.assertEqual(len(saved),3)
    def test_case_supervisor(self):
        s=run_case("INC-123",mock=True)
        self.assertTrue(s["mock"])
        self.assertIn("review_queue",s["review"])
    def test_uuid_mismatch(self):
        class Fake:
            def search_events_window(self,*a,**kw):
                return [{"uuid":"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa","object.process.cmdline":"wrong"}]
        i=Investigator(Fake(),"INC-1",lambda s:None)
        i.run({"key":"INC-1","name":"UC176","detected":"2026-12-24T00:00:00Z"},[{"id":"bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb","date":"2026-12-24T00:00:00Z"}])
        self.assertEqual(i.state["anchors"],[])
        self.assertEqual(i.state["stage"],"partial")

if __name__=="__main__": unittest.main()
