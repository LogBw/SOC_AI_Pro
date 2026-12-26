import io
import sqlite3
import tempfile
import unittest
from contextlib import closing, redirect_stdout
from pathlib import Path

from inc_console import parse
from learning import command, search, handbook
from learning_eval import evaluate


class Learning(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = Path(tmp.name)/"cases.sqlite3"
        self.state = dict(target="INC-1", incident=dict(key="INC-1",name="UC1"),
                          stage="complete",mock=False,anchors=[dict(host="lab",action="login",
                          status="success",user="hidden_user",cmd="secret raw",product="auditd")])

    def run_cmd(self,line,scope=("a","dev"),confirm="YES",ref="EV-1"):
        replies = iter(["analyst1",ref,confirm])
        with redirect_stdout(io.StringIO()):
            return command(line,[self.state],scope,parse,False,lambda _:next(replies),self.db)

    def test_isolation_comparison(self):
        self.run_cmd("feedback TP 1")
        self.run_cmd("feedback BP")
        self.run_cmd("learn authentication")
        self.assertIn("Không có",self.run_cmd("similar"))
        self.state["target"] = self.state["incident"]["key"] = "INC-2"
        self.state["anchors"][0]["status"] = "failure"
        for scope in [("b","dev"),("a","prod")]:
            self.assertIn("Không có",self.run_cmd("similar",scope))
        out = self.run_cmd("similar")
        for word in ["Giống","Khác","success","failure","BP","authentication","EV-1"]:
            self.assertIn(word,out)
        self.assertNotIn("TP",out)
        with closing(sqlite3.connect(self.db)) as c:
            rows = c.execute("SELECT * FROM cases").fetchall()
            self.assertEqual(len(rows),2)
            self.assertIn("analyst1",rows[0])
            self.assertTrue(rows[0][-1])
        for word in (b"hidden_user",b"secret raw"):
            self.assertNotIn(word,self.db.read_bytes())

    def test_block(self):
        self.run_cmd("feedback FP",confirm="no")
        self.run_cmd("learn linux",confirm="no")
        with self.assertRaises(ValueError):
            self.run_cmd("feedback FP",ref="cookie=abc")
        with self.assertRaises(ValueError):
            self.run_cmd("feedback FP",scope=(None,None))
        for change in (dict(stage="partial"),dict(stage="complete",mock=True)):
            self.state.update(change)
            with self.assertRaises(ValueError):
                self.run_cmd("feedback BP")
        self.assertFalse(self.db.exists())

    def test_wrong_schema_unchanged(self):
        with closing(sqlite3.connect(self.db)) as c:
            c.execute("CREATE TABLE feedback(verdict TEXT)")
        before = self.db.read_bytes()
        with self.assertRaises(ValueError):
            self.run_cmd("feedback FP")
        self.assertEqual(self.db.read_bytes(),before)

    def test_topics(self):
        for word in ("auditd","sysmon","4624","dst","path","unknown"):
            self.assertNotIn("Không có",search({word}))
        self.assertIn("Không có",self.run_cmd("knowledge unrelated"))
        self.assertIn("Linux",self.run_cmd("knowledge INC-1"))
        self.assertIn("Xác thực",self.run_cmd("knowledge"))
        self.assertIn("Handbook",self.run_cmd("gaps"))

    def test_handbook_metadata(self):
        root = self.db.parent
        folder = root/"handbook"
        folder.mkdir()
        path = folder/"demo.md"
        def index():
            return list(handbook(root,root))
        path.write_text("demo.pdf\n2\n17\nauditd\n\nFixture")
        self.assertFalse(index())
        (root/"demo.pdf").touch()
        self.assertIn("chương 2, trang 17",index()[0][1])
        for header in ("demo.pdf\n\n17", "demo.pdf\n2\n0", "../demo.pdf\n2\n17"):
            path.write_text(header+"\nauditd\n\nFixture")
            self.assertFalse(index())

    def test_eval(self):
        report = evaluate()
        self.assertTrue(all(x==1 for x in report["accuracy"].values()),report)
        self.assertTrue(all(0<r["queries"]<=10 for r in report["cases"].values()))
