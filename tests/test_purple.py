# Author: Redha Ferdi | Brand: pinkred
import unittest
from src import purple_team as p

class PurpleTests(unittest.TestCase):
    def test_catalog(self):
        cases=p.catalog()
        self.assertEqual([x["id"] for x in cases],[f"PUR-{n:03}" for n in range(1,13)])
        self.assertTrue(all(x["playbook"].startswith("PB-") for x in cases))
    def test_web_positive(self):
        self.assertEqual(p.web_findings(dict(test_id="PT-01",status=200,observations={"foreign_demo_record_returned":True})),["WEB-01"])
    def test_web_negative(self):
        self.assertEqual(p.web_findings(dict(test_id="PT-01",status=404,observations={"foreign_demo_record_returned":False})),[])
    def test_web_inconsistent(self):
        with self.assertRaises(ValueError):
            p.web_findings(dict(test_id="PT-01",status=500,observations={"foreign_demo_record_returned":False}))
    def test_marker_inconsistent(self):
        with self.assertRaises(ValueError):
            p.web_findings(dict(test_id="PT-03",status=200,observations={"raw_marker":True,"encoded_marker":True}))
    def test_wrong_schema(self):
        with self.assertRaises(ValueError): p.validate_telemetry({})
    def test_wrong_count(self):
        with self.assertRaises(ValueError): p.validate_telemetry(dict(schema=p.SCHEMA,fixture_only=True,events=[]))
    def test_soc_positive(self):
        for pid,expected in [("PUR-006","D001"),("PUR-007","D002"),("PUR-008","D003"),("PUR-011","D004")]:
            with self.subTest(pid=pid):
                self.assertIn(expected,[x["rule"] for x in p.detect(p.soc_fixture(pid,True))])
    def test_soc_negative(self):
        for pid in ("PUR-006","PUR-007","PUR-008","PUR-011"):
            self.assertEqual(p.detect(p.soc_fixture(pid,False)),[])
    def test_pr_fixture(self):
        self.assertEqual(len(p.pr_fixture("PUR-006",True)),5)
        self.assertEqual(len(p.pr_fixture("PUR-006",False)),4)
        self.assertEqual(p.pr_fixture("PUR-009",True)[0]["signal"],"review")
        self.assertEqual(p.pr_fixture("PUR-009",False)[0]["signal"],"normal")
    def test_dashboard_escape(self):
        row=dict(id="PUR-X",title="<script>alert(1)</script>",mode="test",expected=["X"],playbook="PB-X",passed=True,evidence={"positive":{"rule_ids":["X"]},"negative":{"rule_ids":[]}})
        report=dict(count=1,passed=1,positive_passed=1,negative_passed=1,scenarios=[row])
        page=p.dashboard(report)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;",page)
        self.assertNotIn("<script>alert(1)</script>",page)
