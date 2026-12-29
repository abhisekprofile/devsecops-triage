"""Unit tests for the full triage pipeline."""

import json
import tempfile
import unittest
from pathlib import Path

from triage.report import build_summary, load_semgrep_report


def raw_finding(rule="rule.sqli", line=10, severity="ERROR", level="HIGH"):
    """Build one finding in Semgrep's own JSON format."""

    return {
        "check_id": rule,
        "path": "app.js",
        "start": {"line": line},
        "end": {"line": line},
        "extra": {
            "message": "Example",
            "severity": severity,
            "fingerprint": "requires login",
            "validation_state": "NO_VALIDATOR",
            "metadata": {
                "category": "security",
                "likelihood": level,
                "impact": level,
                "confidence": level
            }
        }
    }


class TestBuildSummary(unittest.TestCase):

    def test_runs_every_stage(self):
        data = {
            "results": [
                raw_finding("rule.minor", 5, "INFO", "LOW"),
                raw_finding(),
                raw_finding()
            ],
            "errors": [{"type": "Syntax error"}]
        }

        summary = build_summary(data)

        self.assertEqual(summary["total_findings"], 3)
        self.assertEqual(summary["unique_findings"], 2)
        self.assertEqual(summary["duplicates_removed"], 1)
        self.assertEqual(summary["scan_warnings"], 1)
        self.assertEqual(
            summary["risk_distribution"], {"CRITICAL": 1, "LOW": 1})
        self.assertEqual(summary["findings"][0]["rule_id"], "rule.sqli")

    def test_merges_rules_that_agree(self):
        first = raw_finding("rule.a")
        second = raw_finding("rule.b")

        for finding in (first, second):
            finding["extra"]["metadata"]["cwe"] = ["CWE-89: SQL Injection"]

        summary = build_summary({"results": [first, second]})

        self.assertEqual(summary["unique_findings"], 2)
        self.assertEqual(summary["findings_merged"], 1)
        self.assertEqual(summary["final_findings"], 1)
        self.assertEqual(summary["risk_distribution"], {"CRITICAL": 1})

    def test_counts_timeouts_separately(self):
        summary = build_summary({
            "results": [],
            "errors": [
                {"type": "Timeout"},
                {"type": "Syntax error"},
                {"type": ["PartialParsing", []]}
            ]
        })

        self.assertEqual(summary["scan_warnings"], 3)
        self.assertEqual(summary["scan_timeouts"], 1)

    def test_labels_code_context(self):
        snippet = raw_finding("rule.snippet")
        snippet["path"] = "target/data/static/codefixes/example.ts"

        summary = build_summary({"results": [raw_finding(), snippet]})

        self.assertEqual(summary["final_findings"], 2)
        self.assertEqual(
            summary["context_distribution"],
            {"production": 1, "non-production": 1})

    def test_reads_validation_state(self):
        summary = build_summary({"results": [raw_finding()]})

        self.assertEqual(
            summary["findings"][0]["validation_state"], "NO_VALIDATOR")

    def test_clean_scan(self):
        summary = build_summary({"results": []})

        self.assertEqual(summary["total_findings"], 0)
        self.assertEqual(summary["findings"], [])


class TestLoadReport(unittest.TestCase):

    def load(self, content):
        """Save content to a temporary file and load it."""

        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "semgrep.json"
            path.write_text(json.dumps(content), encoding="utf-8")
            return load_semgrep_report(path)

    def test_accepts_valid_report(self):
        report = {"results": [], "paths": {"scanned": ["app.js"]}}

        self.assertEqual(self.load(report), report)

    def test_rejects_scan_that_read_no_files(self):
        cases = (
            {"results": []},
            {"results": [], "paths": None},
            {"results": [], "paths": {"scanned": []}},
        )

        for content in cases:
            with self.subTest(content=content):
                with self.assertRaisesRegex(ValueError, "no files"):
                    self.load(content)

    def test_rejects_malformed_reports(self):
        for content in ({}, {"results": None}, {"results": {}}, []):
            with self.subTest(content=content):
                with self.assertRaises(ValueError):
                    self.load(content)

    def test_rejects_missing_file(self):
        with self.assertRaises(FileNotFoundError):
            load_semgrep_report(Path("does-not-exist.json"))


if __name__ == "__main__":
    unittest.main()
