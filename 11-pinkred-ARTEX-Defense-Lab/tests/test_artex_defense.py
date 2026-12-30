# pinkred | Redha Ferdi
import copy
import io
import json
from pathlib import Path
import tempfile
import unittest
from src import artex_defense as a

class ArtexTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw=a.read_json(a.ROOT/"data/events.json")
        cls.expected=a.read_json(a.ROOT/"data/expectations.json")
        cls.events=a.parse_events(cls.raw)
        cls.report=a.evaluate(cls.events,cls.expected)
    def test_all_cases(self):
        self.assertEqual(self.report["passed"],10)
        self.assertEqual(self.report["total"],10)
    def test_alert_count(self):
        self.assertEqual(self.report["alert_count"],8)
    def test_negative_cases(self):
        records={c["id"]:c for c in self.report["cases"]}
        for ix in range(6,10):self.assertEqual(records[f"ARTEX-{ix:03}"]["observed"],[])
    def test_multiple_rules(self):
        r=self.report["cases"][-1]
        self.assertEqual(r["observed"],["ARX-002","ARX-004","ARX-005"])
    def test_no_actions(self):
        self.assertIs(self.report["actions_executed"],False)
        self.assertTrue(all(x["status"]=="review_required" for x in self.report["alerts"]))
    def test_evidence(self):
        ids={e["event_id"] for e in self.raw}
        for alert in self.report["alerts"]:
            self.assertTrue(alert["evidence_ids"])
            self.assertTrue(set(alert["evidence_ids"])<=ids)
    def test_reject_real_marker(self):
        e=dict(self.raw[0],synthetic=False)
        with self.assertRaises(ValueError):a.parse_events([e])
    def test_duplicate_ids(self):
        with self.assertRaises(ValueError):a.parse_events([self.raw[0],self.raw[0]])
    def test_naive_timestamp(self):
        with self.assertRaises(ValueError):a.parse_events([dict(self.raw[0],time="2026-01-01T10:00:00")])
    def test_unknown_kind(self):
        with self.assertRaises(ValueError):a.parse_events([dict(self.raw[0],kind="unknown")])
    def test_order_invariant(self):
        self.assertEqual(a.analyze(a.parse_events(list(reversed(self.raw)))),self.report["alerts"])
    def test_mismatch_observed(self):
        expectation=copy.deepcopy(self.expected);expectation["ARTEX-001"]["rules"]=[]
        self.assertEqual(a.evaluate(self.events,expectation)["passed"],9)
    def test_dashboard_escape(self):
        r=copy.deepcopy(self.report);r["cases"][0]["description"]="<script>alert(1)</script>"
        self.assertIn("&lt;script&gt;",a.dashboard(r))
        self.assertNotIn("<script>",a.dashboard(r))
    def test_ollama_contract_mock(self):
        class Fake:
            def open(self,request,timeout):
                assert request.full_url=="http://127.0.0.1:11434/api/generate"
                data=json.loads(request.data);assert data["stream"] is False
                return io.BytesIO(b'{"done":true,"response":"Review only"}')
        self.assertEqual(a.ollama_review(self.report,"demo-local",Fake()),"Review only")
    def test_cloud_model_rejected(self):
        with self.assertRaises(ValueError):a.ollama_review(self.report,"test-cloud")
    def test_output_no_overwrite(self):
        with tempfile.TemporaryDirectory() as d:
            out=Path(d)/"report"
            self.assertEqual(a.main(["--output",str(out)]),0)
            original=(out/"report.json").read_bytes()
            with self.assertRaises(SystemExit):a.main(["--output",str(out)])
            self.assertEqual((out/"report.json").read_bytes(),original)
