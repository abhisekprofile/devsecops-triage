"""Unit tests for reading ZAP results."""

import json
import tempfile
import unittest
from pathlib import Path

from triage.prioritize import prioritize_findings
from triage.zap import classify_alerts, load_zap_report

OPERATIONS = [("GET", "/items/{id}"), ("GET", "/items")]


def make_site(uris, risk="3", parameter="id"):
    """Build one ZAP site with a single alert."""

    return {
        "alerts": [{
            "pluginid": "40018",
            "alert": "SQL Injection",
            "riskcode": risk,
            "riskdesc": "High (Medium)",
            "cweid": "89",
            "instances": [
                {"uri": uri, "method": "GET", "param": parameter,
                 "attack": "1 OR 1=1"}
                for uri in uris
            ]
        }]
    }


class TestClassifyAlerts(unittest.TestCase):

    def test_describes_the_route_and_the_attack(self):
        site = make_site(["http://demo-app:3000/items/1%20OR%201=1"])
        finding = classify_alerts([site], OPERATIONS)[0]

        self.assertEqual(finding["file"], "GET /items/{id}")
        self.assertEqual(finding["cwe"], ["CWE-89"])
        self.assertIn("SQL Injection in parameter id", finding["message"])
        self.assertIn("1 OR 1=1", finding["message"])

    def test_reports_many_attacks_on_one_route_once(self):
        site = make_site([
            "http://demo-app:3000/items/1'", "http://demo-app:3000/items/2'",
            "http://demo-app:3000/items?id=1"
        ])
        findings = classify_alerts([site], OPERATIONS)

        self.assertEqual(
            [f["file"] for f in findings], ["GET /items/{id}", "GET /items"])

    def test_uses_the_risk_from_zap(self):
        cases = {"3": "HIGH", "2": "MEDIUM", "1": "LOW",
                 "0": "INFORMATIONAL", "?": "HIGH"}

        for risk, expected in cases.items():
            with self.subTest(risk=risk):
                site = make_site(["http://demo-app:3000/items"], risk)
                findings = classify_alerts([site], OPERATIONS)
                self.assertEqual(
                    prioritize_findings(findings)[0]["risk_level"], expected)


class TestLoadReport(unittest.TestCase):

    def test_rejects_empty_and_malformed_reports(self):
        for content in ([], {}, {"site": None}, {"site": []}):
            with self.subTest(content=content):
                with tempfile.TemporaryDirectory() as folder:
                    path = Path(folder, "zap.json")
                    path.write_text(json.dumps(content), encoding="utf-8")

                    with self.assertRaises(ValueError):
                        load_zap_report(path)

    def test_rejects_a_missing_report(self):
        with self.assertRaises(FileNotFoundError):
            load_zap_report(Path("does-not-exist.json"))


if __name__ == "__main__":
    unittest.main()
