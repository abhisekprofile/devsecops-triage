
import unittest

from triage.classify import (
    classify_findings,
    deduplicate_findings
)


class TestClassifyFindings(unittest.TestCase):

    def test_classifies_semgrep_finding(self):
        sample_finding = {
            "check_id": "python.lang.security.audit.sql-injection",
            "path": "app.py",
            "start": {"line": 25},
            "end": {"line": 25},
            "extra": {
                "message": "Possible SQL injection",
                "severity": "ERROR",
                "fingerprint": "abc123",
                "metadata": {
                    "category": "security",
                    "cwe": ["CWE-89"],
                    "owasp": ["A03:2021"],
                    "likelihood": "HIGH",
                    "impact": "HIGH",
                    "confidence": "HIGH"
                }
            }
        }

        result = classify_findings([sample_finding])

        self.assertEqual(len(result), 1)
        self.assertEqual(
            result[0]["rule_id"],
            "python.lang.security.audit.sql-injection"
        )
        self.assertEqual(result[0]["severity"], "ERROR")
        self.assertEqual(result[0]["category"], "security")
        self.assertEqual(result[0]["start_line"], 25)
        self.assertEqual(result[0]["fingerprint"], "abc123")

    def test_handles_missing_metadata(self):
        sample_finding = {
            "check_id": "test.rule",
            "path": "app.py",
            "extra": {}
        }

        result = classify_findings([sample_finding])

        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["category"], "uncategorized")
        self.assertEqual(result[0]["severity"], "UNKNOWN")
        self.assertIsNone(result[0]["fingerprint"])

    def test_handles_empty_results(self):
        result = classify_findings([])

        self.assertEqual(result, [])

    def test_deduplicates_using_fingerprint(self):
        findings = [
            {
                "rule_id": "test.rule",
                "file": "app.py",
                "fingerprint": "abc123"
            },
            {
                "rule_id": "test.rule",
                "file": "app.py",
                "fingerprint": "abc123"
            },
            {
                "rule_id": "test.other",
                "file": "other.py",
                "fingerprint": "xyz789"
            }
        ]

        unique, duplicates = deduplicate_findings(findings)

        self.assertEqual(len(unique), 2)
        self.assertEqual(duplicates, 1)

    def test_deduplicates_without_fingerprint(self):
        findings = [
            {
                "rule_id": "test.rule",
                "file": "app.py",
                "start_line": 25,
                "end_line": 25,
                "message": "Possible SQL injection",
                "fingerprint": None
            },
            {
                "rule_id": "test.rule",
                "file": "app.py",
                "start_line": 25,
                "end_line": 25,
                "message": "Possible SQL injection",
                "fingerprint": None
            }
        ]

        unique, duplicates = deduplicate_findings(findings)

        self.assertEqual(len(unique), 1)
        self.assertEqual(duplicates, 1)

    def test_ignores_invalid_fingerprint_placeholder(self):
        findings = [
            {
                "check_id": "rule.one",
                "path": "app.py",
                "start": {"line": 10},
                "end": {"line": 10},
                "extra": {
                    "fingerprint": "requires login",
                    "message": "Issue one"
                }
            },
            {
                "check_id": "rule.two",
                "path": "app.py",
                "start": {"line": 20},
                "end": {"line": 20},
                "extra": {
                    "fingerprint": "requires login",
                    "message": "Issue two"
                }
            }
        ]

        classified = classify_findings(findings)

        unique, duplicates = deduplicate_findings(classified)

        self.assertEqual(len(unique), 2)
        self.assertEqual(duplicates, 0)
        self.assertIsNone(unique[0]["fingerprint"])
        self.assertIsNone(unique[1]["fingerprint"])


if __name__ == "__main__":
    unittest.main()

