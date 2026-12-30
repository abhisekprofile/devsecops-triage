"""Unit tests for reading Trivy results."""

import json
import tempfile
import unittest
from pathlib import Path

from triage.prioritize import prioritize_findings
from triage.trivy import classify_vulnerabilities, load_trivy_report

LOCK = "demo-app/package-lock.json"


def raw_result(**changes):
    """Build one Trivy result with a single vulnerable package."""

    return {
        "Target": LOCK,
        "Packages": [{"Name": "lodash"}],
        "Vulnerabilities": [{
            "VulnerabilityID": "CVE-2019-10744",
            "PkgName": "lodash",
            "InstalledVersion": "4.17.11",
            "FixedVersion": "4.17.12",
            "Title": "Prototype pollution",
            "Severity": "CRITICAL",
            "CweIDs": ["CWE-1321"],
            **changes
        }]
    }


class TestClassifyVulnerabilities(unittest.TestCase):

    def test_describes_the_package_and_the_fix(self):
        finding = classify_vulnerabilities([raw_result()])[0]

        self.assertEqual(finding["rule_id"], "trivy.CVE-2019-10744")
        self.assertEqual(finding["file"], LOCK)
        self.assertEqual(
            finding["message"],
            "lodash@4.17.11: Prototype pollution. Upgrade to 4.17.12.")

    def test_says_when_there_is_no_fix(self):
        finding = classify_vulnerabilities([raw_result(FixedVersion="")])[0]

        self.assertIn("No fixed version", finding["message"])

    def test_uses_the_rating_from_trivy(self):
        cases = {
            "CRITICAL": "CRITICAL", "HIGH": "HIGH", "MEDIUM": "MEDIUM",
            "LOW": "LOW", "UNKNOWN": "HIGH"
        }

        for severity, expected in cases.items():
            with self.subTest(severity=severity):
                findings = classify_vulnerabilities(
                    [raw_result(Severity=severity)])
                result = prioritize_findings(findings)[0]
                self.assertEqual(result["risk_level"], expected)


class TestLoadReport(unittest.TestCase):

    def load(self, content, lock_files=(LOCK,)):
        """Save content to a temporary file and load it."""

        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder, "trivy.json")
            path.write_text(json.dumps(content), encoding="utf-8")
            return load_trivy_report(path, lock_files)

    def test_accepts_a_report_that_covers_the_lock_file(self):
        report = {"SchemaVersion": 2, "Results": [raw_result()]}

        self.assertEqual(len(self.load(report)), 1)

    def test_rejects_a_report_that_missed_a_lock_file(self):
        with self.assertRaisesRegex(ValueError, "did not check"):
            self.load({"SchemaVersion": 2})

    def test_rejects_unknown_formats(self):
        for content in ([], {}, {"SchemaVersion": 1}):
            with self.subTest(content=content):
                with self.assertRaisesRegex(ValueError, "unknown format"):
                    self.load(content)


if __name__ == "__main__":
    unittest.main()
