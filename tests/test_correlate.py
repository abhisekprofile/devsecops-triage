"""Unit tests for merging related security findings."""

import unittest

from triage.correlate import correlate_findings, get_cwe_ids


def make_finding(rule="rule.a", file="app.js", line=10, cwe="CWE-89: SQLi",
                 category="security", score=80):
    """Build a prioritized finding for the tests."""

    return {
        "rule_id": rule,
        "file": file,
        "start_line": line,
        "cwe": [cwe] if cwe else [],
        "category": category,
        "risk_score": score
    }


class TestCweIds(unittest.TestCase):

    def test_reads_list_text_and_missing_values(self):
        self.assertEqual(
            get_cwe_ids({"cwe": ["CWE-89: SQLi", "CWE-20: Input"]}),
            ("CWE-20", "CWE-89"))
        self.assertEqual(get_cwe_ids({"cwe": "CWE-79: XSS"}), ("CWE-79",))
        self.assertEqual(get_cwe_ids({}), ())


class TestCorrelateFindings(unittest.TestCase):

    def test_merges_and_keeps_highest_score(self):
        result, merged = correlate_findings([
            make_finding("rule.a", score=100),
            make_finding("rule.b", score=80),
            make_finding("rule.c", score=50)
        ])

        self.assertEqual(merged, 2)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["risk_score"], 100)
        self.assertEqual(
            result[0]["matched_rules"], ["rule.a", "rule.b", "rule.c"])

    def test_keeps_different_problems_apart(self):
        base = make_finding()
        others = {
            "line": make_finding(line=11),
            "file": make_finding(file="other.js"),
            "cwe": make_finding(cwe="CWE-79: XSS")
        }

        for name, other in others.items():
            with self.subTest(different=name):
                result, merged = correlate_findings([base, other])
                self.assertEqual((len(result), merged), (2, 0))

    def test_never_merges_when_unsure(self):
        cases = {
            "no CWE": make_finding(cwe=None),
            "no line": make_finding(line=None),
            "not security": make_finding(category="correctness")
        }

        for name, finding in cases.items():
            with self.subTest(case=name):
                result, merged = correlate_findings([finding, finding])
                self.assertEqual((len(result), merged), (2, 0))

    def test_lists_a_repeated_rule_once(self):
        result, _ = correlate_findings([make_finding(), make_finding()])

        self.assertEqual(result[0]["matched_rules"], ["rule.a"])

    def test_does_not_change_the_input(self):
        finding = make_finding()
        correlate_findings([finding, make_finding("rule.b")])

        self.assertNotIn("matched_rules", finding)


if __name__ == "__main__":
    unittest.main()
