"""Unit tests for reading Gitleaks results."""

import json
import tempfile
import unittest
from pathlib import Path

from triage.gitleaks import classify_secrets, load_gitleaks_report
from triage.prioritize import calculate_risk_score, get_risk_level


def raw_secret(**changes):
    """Build one result in Gitleaks' own JSON format."""

    return {
        "RuleID": "generic-api-key",
        "Description": "Detected a Generic API Key.",
        "StartLine": 3,
        "EndLine": 3,
        "File": "demo-app/config.js",
        "Match": "unexpected-value",
        "Secret": "unexpected-value",
        **changes
    }


class TestClassifySecrets(unittest.TestCase):

    def test_creates_a_serious_security_finding(self):
        finding = classify_secrets([raw_secret()])[0]

        self.assertEqual(finding["rule_id"], "gitleaks.generic-api-key")
        self.assertEqual(finding["file"], "demo-app/config.js")
        self.assertEqual(finding["start_line"], 3)
        self.assertEqual(finding["category"], "security")
        self.assertEqual(
            get_risk_level(calculate_risk_score(finding)), "CRITICAL")

    def test_never_copies_the_secret(self):
        # Reports are redacted already. This is a second line of defence.
        findings = classify_secrets([raw_secret()])

        self.assertNotIn("unexpected-value", json.dumps(findings))


class TestLoadReport(unittest.TestCase):

    def load(self, content):
        """Save content to a temporary file and load it."""

        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder, "gitleaks.json")
            path.write_text(json.dumps(content), encoding="utf-8")
            return load_gitleaks_report(path)

    def test_accepts_valid_reports(self):
        self.assertEqual(self.load([]), [])
        self.assertEqual(len(self.load([raw_secret()])), 1)

    def test_rejects_malformed_reports(self):
        incomplete = raw_secret()
        del incomplete["StartLine"]

        for content in (None, {}, ["text"], [incomplete]):
            with self.subTest(content=content):
                with self.assertRaises(ValueError):
                    self.load(content)

    def test_rejects_missing_file(self):
        with self.assertRaises(FileNotFoundError):
            load_gitleaks_report(Path("does-not-exist.json"))


if __name__ == "__main__":
    unittest.main()
