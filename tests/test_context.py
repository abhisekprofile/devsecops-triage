"""Unit tests for labelling production and non-production code."""

import unittest

from triage.context import (
    NON_PRODUCTION,
    PRODUCTION,
    get_code_context,
    label_findings,
)


class TestCodeContext(unittest.TestCase):

    def test_labels_paths(self):
        cases = [
            ("target/data/static/codefixes/a.ts", NON_PRODUCTION),
            ("data/static/codefixes/a.ts", NON_PRODUCTION),
            ("target\\data\\static\\codefixes\\a.ts", NON_PRODUCTION),
            ("target/routes/login.ts", PRODUCTION),
            ("target/data/static/codefixes.ts", PRODUCTION),
            ("target/data/static/codefixes-new/a.ts", PRODUCTION),
            ("target/mydata/static/codefixes/a.ts", PRODUCTION),
        ]

        for file, expected in cases:
            with self.subTest(file=file):
                self.assertEqual(get_code_context(file), expected)

    def test_unknown_path_counts_as_production(self):
        self.assertEqual(get_code_context(None), PRODUCTION)
        self.assertEqual(get_code_context(""), PRODUCTION)


class TestLabelFindings(unittest.TestCase):

    def test_keeps_every_finding_and_its_score(self):
        findings = [
            {"file": "data/static/codefixes/a.ts", "risk_score": 100},
            {"file": "routes/login.ts", "risk_score": 80}
        ]

        result = label_findings(findings)

        self.assertEqual([f["risk_score"] for f in result], [100, 80])
        self.assertEqual(
            [f["code_context"] for f in result], [NON_PRODUCTION, PRODUCTION])
        self.assertNotIn("code_context", findings[0])


if __name__ == "__main__":
    unittest.main()
