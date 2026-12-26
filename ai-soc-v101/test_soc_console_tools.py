import unittest, tempfile, re, subprocess, sys
from pathlib import Path
from soc_console_tools import draft, feedback, handle, Stats, explain
from inc_console import parse
from feedback_store import history

def case(num=1):
    return dict(target=f"INC-{num}",incident=dict(key=f"INC-{num}",name="UC176",severity="High"),
                anchors=[dict(host="lab",cmd="kill -TERM 12",user="svc",time="2026-12-24T00:01:02Z")],
                stage="complete",mock=False,category="PROCESS/AUTH",seconds=1.0)

class TestTools(unittest.TestCase):
    def test_ticket(self):
        t=draft(case(),"ticket")
        self.assertEqual(len(re.findall(r"(?m)^[1-9]\. ",t)),9)
        self.assertIn("07:01:02",t)
    def test_no_secret(self):
        s=case()
        s["anchors"][0]["cmd"]="curl --header PRIVATE-TOKEN: dummysecret"
        for k in ("note","ticket"): self.assertNotIn("dummysecret",draft(s,k))
    def test_mock_mark(self):
        for k in ("ticket","note"): self.assertIn("MOCK",draft(dict(case(),mock=True),k))
    def test_partial(self):
        self.assertIn("chưa hoàn tất",draft(dict(case(),stage="timeout/partial"),"ticket"))
    def test_case_selection(self):
        self.assertIn("INC-1 ",handle("note 1",[case(),case(2)],Stats(),parse,False))
        self.assertIn("INC-2 ",handle("note",[case(),case(2)],Stats(),parse,False))
    def test_cache_miss(self):
        self.assertIn("Không có",handle("ticket 999",[case()],Stats(),parse,False))
    def test_stats(self):
        stat=Stats()
        for n in range(1,21): stat.add(dict(case(),seconds=n))
        self.assertIn("P95 19.00s",stat.report())
    def test_no_feedback_mock(self):
        self.assertIn("MOCK",feedback(dict(case(),mock=True),"BP",lambda _:self.fail()))
    def test_no_feedback_partial(self):
        self.assertIn("thiếu",feedback(dict(case(),stage="partial"),"TP",lambda _:self.fail()))
    def test_no_feedback_mixed(self):
        s=case()
        s["anchors"].append(dict(s["anchors"][0],host="other"))
        self.assertIn("Nhiều",feedback(s,"FP",lambda _:self.fail()))
    def test_save_and_cancel(self):
        with tempfile.TemporaryDirectory() as d:
            db=Path(d)/"feedback.db"
            for reply in ("no","YES"):
                answers=iter(["T-1",reply])
                feedback(case(),"BP",lambda _:next(answers),db)
                self.assertEqual(history("UC176","lab","sigterm",db=db),{"BP":1} if reply=="YES" else {})
    def test_new_patterns(self):
        for cmd in ("ln -s -- /tmp/scicd/general/trivy/java-db /tmp/scicd/project/data/trivy/java-db",
                    "/usr/sbin/fping -q -c 5 10.0.0.1","/usr/bin/python3 /usr/sbin/aa-status --complaining",
                    "/usr/lib/rpm/rpmuncompress /tmp/rhn-org-trusted-ssl-cert-1.0-build/rhn-org-trusted-ssl-cert-1.0.tar.gz","whoami"):
            self.assertNotIn("Chưa có",explain(dict(cmd=cmd,parent="discoverOraStack.pl")))
    def test_session(self):
        p=subprocess.run([sys.executable,str(Path(__file__).with_name("inc_console.py")),"--mock"],
          input="154200\ncmd\nnote\nticket\nbp\nstats\nq\n",capture_output=True,encoding="utf-8",timeout=10,check=True)
        self.assertIn("1 lượt",p.stdout)
        self.assertIn("9. Rule",p.stdout)
        self.assertIn("MOCK — không lưu",p.stdout)
