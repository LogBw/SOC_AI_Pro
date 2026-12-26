import unittest, io, subprocess, sys
from contextlib import redirect_stdout
from pathlib import Path
from inc_console import parse,execute

class ConsoleTests(unittest.TestCase):
    def test_numeric(self): self.assertEqual(parse("154200"),["INC-154200"])
    def test_short(self): self.assertEqual(parse("inc154200"),["INC-154200"])
    def test_trace(self): self.assertEqual(parse("trace INC-1"),["INC-1"])
    def test_batch(self): self.assertEqual(parse("1, INC-2 inc1"),["INC-1","INC-2"])
    def test_reject(self):
        for s in ("INC-1;cmd","INC-2 abc","-1","INC-","--mock",""):
            with self.assertRaises(ValueError): parse(s)
    def test_limit(self):
        with self.assertRaises(ValueError): parse(" ".join(map(str,range(201))))
    def test_blocked(self):
        cache=[]
        with redirect_stdout(io.StringIO()):
            self.assertFalse(execute(["INC-1","INC-2"],cache,runner=lambda *a:{"stage":"blocked"}))
        self.assertEqual(len(cache),1)
    def test_details(self):
        result=subprocess.run([sys.executable,str(Path(__file__).with_name("inc_console.py")),"--mock"],input="154200\nd 154200\nclear\nd\nq\n",capture_output=True,encoding="utf-8",timeout=10,check=True)
        self.assertIn("INC-154200",result.stdout)
        self.assertEqual(result.stdout.count("Trace: complete"),1)
        self.assertIn("Không có kết quả",result.stdout)
