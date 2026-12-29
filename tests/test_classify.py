
import unittest

from triage.classify import classify_findings


class TestClassifyFindings(unittest.TestCase):

    def test_classifies_semgrep_finding(self):
        sample_finding = {
            "check_id": "python.lang.security.audit.sql-injection",
            "path": "app.py",
            "start": {"line": 25},
            "extra": {
                "message": "Possible SQL injection",
                "severity": "ERROR",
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

    def test_handles_empty_results(self):
        result = classify_findings([])

        self.assertEqual(result, [])


if __name__ == "__main__":
    unittest.main()
