"""Unit tests for risk scoring and prioritization."""

import unittest

from triage.prioritize import (
    calculate_risk_score,
    get_risk_level,
    prioritize_findings,
)


def make_finding(severity="ERROR", likelihood="HIGH", impact="HIGH",
                 confidence="HIGH", **extra):
    """Build a finding, so each test states only the values it cares about."""

    return {
        "severity": severity,
        "likelihood": likelihood,
        "impact": impact,
        "confidence": confidence,
        **extra,
    }


class TestRiskScore(unittest.TestCase):

    def test_maximum_score(self):
        self.assertEqual(calculate_risk_score(make_finding()), 100)

    def test_lowest_score_with_known_values(self):
        finding = make_finding("INFO", "LOW", "LOW", "LOW")
        self.assertEqual(calculate_risk_score(finding), 25)

    def test_unknown_metadata_adds_no_points(self):
        finding = make_finding("ERROR", "UNKNOWN", "UNKNOWN", "UNKNOWN")
        self.assertEqual(calculate_risk_score(finding), 35)

    def test_missing_metadata_scores_zero(self):
        self.assertEqual(calculate_risk_score({}), 0)

    def test_unexpected_values_score_zero(self):
        finding = make_finding("BANANA", None, 42, "")
        self.assertEqual(calculate_risk_score(finding), 0)

    def test_uses_the_score_from_the_scanner(self):
        finding = make_finding("INFO", "LOW", "LOW", "LOW", scanner_score=95)
        self.assertEqual(calculate_risk_score(finding), 95)

    def test_values_are_case_insensitive(self):
        finding = make_finding("error", "high", "High", "hIgH")
        self.assertEqual(calculate_risk_score(finding), 100)


class TestRiskLevel(unittest.TestCase):

    def test_boundaries(self):
        cases = [
            (100, "CRITICAL"), (80, "CRITICAL"),
            (79, "HIGH"), (60, "HIGH"),
            (59, "MEDIUM"), (40, "MEDIUM"),
            (39, "LOW"), (20, "LOW"),
            (19, "INFORMATIONAL"), (0, "INFORMATIONAL"),
        ]
        for score, expected in cases:
            with self.subTest(score=score):
                self.assertEqual(get_risk_level(score), expected)


class TestPrioritizeFindings(unittest.TestCase):

    def test_sorts_highest_risk_first(self):
        findings = [
            make_finding("INFO", "LOW", "LOW", "LOW", rule_id="low"),
            make_finding(rule_id="critical"),
            make_finding("WARNING", "MEDIUM", "MEDIUM", "MEDIUM", rule_id="high"),
        ]
        result = prioritize_findings(findings)
        self.assertEqual(
            [f["rule_id"] for f in result], ["critical", "high", "low"])
        self.assertEqual([f["risk_score"] for f in result], [100, 65, 25])

    def test_does_not_change_the_input(self):
        findings = [make_finding()]
        prioritize_findings(findings)
        self.assertNotIn("risk_score", findings[0])

    def test_empty_list(self):
        self.assertEqual(prioritize_findings([]), [])


if __name__ == "__main__":
    unittest.main()
