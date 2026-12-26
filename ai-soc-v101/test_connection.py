import unittest,socket,ssl
from unittest.mock import patch
from urllib.error import URLError,HTTPError
from connection import classify,batch,read
from inc_console import parse
from trace_fast import Investigator

class Diagnostics(unittest.TestCase):
    def test_codes(self):
        for reason,code in [(socket.gaierror(-2,"private"),"DNS"),(TimeoutError(),"TIMEOUT"),(ssl.SSLCertVerificationError(),"TLS_CERT"),(OSError(10013,"private"),"WIN_10013"),(ConnectionResetError(),"RESET"),(ConnectionRefusedError(),"REFUSED"),("private","URL_ERROR")]:
            self.assertEqual(classify(URLError(reason)),code)
        self.assertEqual(classify(HTTPError("",403,"private",{},None)),"HTTP_403")
    def test_range(self):
        for x in ("155191-> 155193","155191..155193","INC-155191 → INC-155193","155191 đến 155193"):
            self.assertEqual(parse(x),["INC-155191","INC-155192","INC-155193"])
        for x in ("2..1","1..201","1..2;exit"):
            with self.assertRaises(ValueError):parse(x)
    def test_skip(self):
        for code,n in [("RESET",3),("HTTP_403",1),("WIN_10013",1),("INC_NOT_FOUND",3)]:
            result=list(batch(parse("1..3"),lambda k:dict(stage="partial",diagnostic={"code":code})))
            self.assertEqual(sum(s["stage"]!="skipped" for s in result),n)
    @patch("connection.time.sleep")
    def test_retry(self,_):
        inv=Investigator(None,"INC-1",lambda _:None)
        calls=[]
        def run():
            calls.append(True)
            if len(calls)==1:raise URLError(ConnectionResetError("private"))
            return 5
        self.assertEqual(read(inv,"lookup",run),5)
        self.assertEqual(len(calls),2)
        self.assertNotIn("private",str(inv.state))
