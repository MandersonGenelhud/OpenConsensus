import os
import json
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import council_provider as p

def config():
    return dict(provider="openai",model="gpt-5-mini",budget_usd="0.10",
                input_per_million_usd="0.25",output_per_million_usd="2",
                max_input_tokens=10000,max_output_tokens=700)

def req(stage="propose"):
    return dict(protocol="oc.council/1",kind="request",task_id="test-nonce",
                stage=stage,round=1,goal="Choose a modular architecture",
                context={"required_references":[22]},deadline=9999999999,
                limits={"max_chars":2200,"max_tokens":25000,"max_usd":0.2})

def body(text=None):
    return dict(id="resp_1",model="gpt-5-mini",status="completed",
                usage={"input_tokens":500,"output_tokens":30},
                output=[{"type":"message","content":[{"type":"output_text","text": text or
                    '{"text":"Proposta", "evidence":["Cite only the supplied requirements."]}'}]}])

@unittest.skipUnless(os.name == "posix", "POSIX private ledger required")
class ProviderTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path=os.path.join(self.tmp.name,"budget.db")

    def test_actual_receipt_and_one_dispatch(self):
        with patch.dict(os.environ,{"OPENAI_API_KEY":"placeholder"}):
            with patch.object(p,"send",return_value=body()) as mock:
                x=p.run(req(),config(),self.path,True)
                self.assertEqual(x["usage"]["provider_request_id"],"resp_1")
                self.assertEqual(x["references"],[22])
                self.assertIsNone(x["usage"].get("billed_usd"))
                with self.assertRaises(p.Rejected):
                    p.run(req(),config(),self.path,True)
                self.assertEqual(mock.call_count,1)

    def test_explicit_cap_required(self):
        with patch.dict(os.environ,{"OPENAI_API_KEY":"placeholder"}):
            with patch.object(p,"send") as mock:
                with self.assertRaises(p.Rejected):
                    p.run(req(),config(),self.path,False)
                mock.assert_not_called()

    def test_unknown_usage_keeps_reservation(self):
        with patch.dict(os.environ,{"OPENAI_API_KEY":"placeholder"}):
            with patch.object(p,"send",side_effect=OSError("timeout")):
                with self.assertRaises(OSError):
                    p.run(req(),config(),self.path,True)
            with sqlite3.connect(self.path) as db:
                self.assertEqual(db.execute("select status from charges").fetchone()[0],"reserved")

    def test_cap_pinned_in_ledger(self):
        c=config()
        with patch.dict(os.environ,{"OPENAI_API_KEY":"placeholder"}), patch.object(p,"send",return_value=body()):
            p.run(req(),c,self.path,True)
            c["budget_usd"]="0.20"
            other=req()
            other["task_id"]="other"
            with self.assertRaises(p.Rejected):
                p.run(other,c,self.path,True)

    def test_reserved_unknown_blocks_later_dispatch(self):
        c=config()
        c["budget_usd"]="0.006"
        with patch.dict(os.environ,{"OPENAI_API_KEY":"placeholder"}):
            with patch.object(p,"send",side_effect=OSError("timeout")):
                with self.assertRaises(OSError):
                    p.run(req(),c,self.path,True)
            other=req()
            other["task_id"]="other"
            with patch.object(p,"send") as mock:
                with self.assertRaises(p.Rejected):
                    p.run(other,c,self.path,True)
                mock.assert_not_called()

    def test_gemini_response_shape_and_thoughts(self):
        c=config()
        c["provider"],c["model"]="gemini","gemini-2.5-flash"
        response={"responseId":"gemid","modelVersion":"gemini-2.5-flash","usageMetadata":{"promptTokenCount":25,"candidatesTokenCount":17,
                   "thoughtsTokenCount":40,"totalTokenCount":82},
                  "candidates":[{"finishReason":"STOP","content":{"parts":[{"thought":True,"text":"private"},
                   {"text":'{"text":"ok","evidence":["Given requirements"],"position":"object"}'}]}}]}
        with patch.dict(os.environ,{"GEMINI_API_KEY":"placeholder"}), patch.object(p,"send",return_value=response) as send:
            x=p.run(req("endorse"),c,self.path,True)
        self.assertEqual(x["position"],"object")
        self.assertEqual(x["usage"]["output_tokens"],57)
        self.assertIn("generativelanguage.googleapis.com",send.call_args.args[0])

    def test_over_usage_rejected_and_ledger_blocks(self):
        result=body()
        result["usage"]["output_tokens"]=701
        with patch.dict(os.environ,{"OPENAI_API_KEY":"placeholder"}), patch.object(p,"send",return_value=result):
            with self.assertRaises(p.Rejected):
                p.run(req(),config(),self.path,True)
        with sqlite3.connect(self.path) as db:
            self.assertEqual(db.execute("select status from charges").fetchone()[0],"over_limit")

    def test_opt_in_private_receipt(self):
        result=body()
        result["model"]="gpt-5-mini-2026-12-03"
        with patch.dict(os.environ,{"OPENAI_API_KEY":"placeholder"}), patch.object(p,"send",return_value=result):
            fields=p.run(req(),config(),self.path,True,record_receipt=True)
        with sqlite3.connect(self.path) as db:
            receipt=json.loads(db.execute("select receipt from provider_receipts").fetchone()[0])
        self.assertEqual(receipt["model"],"gpt-5-mini-2026-12-03")
        self.assertEqual(receipt["provider_request_id"],"resp_1")
        self.assertTrue(receipt["utc"].endswith("+00:00"))
        self.assertEqual(receipt["input_tokens"],500)
        self.assertNotIn("placeholder",str(receipt))
        self.assertNotIn("model",fields)

    def test_undeclared_keys_rejected(self):
        value=body('{"text":"a","evidence":["x"],"position":"support"}')
        with patch.dict(os.environ,{"OPENAI_API_KEY":"placeholder"}), patch.object(p,"send",return_value=value):
            with self.assertRaises(p.Rejected):
                p.run(req(),config(),self.path,True)

class PlatformTests(unittest.TestCase):
    def test_unsupported_platform_fails_before_network(self):
        with patch.object(p.os,"name","nt"), patch.object(p,"send") as send:
            with self.assertRaises(p.Rejected):
                p.run(req(),config(),"unused",True)
            send.assert_not_called()

if __name__=="__main__":
    unittest.main()
