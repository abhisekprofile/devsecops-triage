"""Unit tests for the security gate."""

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from triage.gate import is_blocking, main


def raw_finding(category="security", severity="ERROR", level="HIGH"):
    """Build one finding in Semgrep's own JSON format."""

    return {
        "check_id": "rules.sqli",
        "path": "demo-app/server.js",
        "start": {"line": 1},
        "end": {"line": 1},
        "extra": {
            "message": "SQL injection",
            "severity": severity,
            "metadata": {
                "category": category,
                "cwe": ["CWE-89: SQL Injection"],
                "likelihood": level,
                "impact": level,
                "confidence": level
            }
        }
    }


class TestIsBlocking(unittest.TestCase):

    def test_blocks_only_serious_security_findings(self):
        cases = [
            ("security", "CRITICAL", True),
            ("security", "HIGH", True),
            ("security", "MEDIUM", False),
            ("correctness", "CRITICAL", False),
        ]

        for category, level, expected in cases:
            with self.subTest(category=category, level=level):
                finding = {"category": category, "risk_level": level}
                self.assertEqual(is_blocking(finding), expected)

    def test_context_label_cannot_bypass_the_gate(self):
        self.assertTrue(is_blocking({
            "category": "security",
            "risk_level": "CRITICAL",
            "code_context": "non-production"
        }))


class TestGate(unittest.TestCase):

    def run_gate(self, results, baseline=(), errors=(), scanned=("a.js",),
                 secrets=(), vulnerabilities=(), zap=None):
        """Run the gate on temporary files; return the exit code and text."""

        with tempfile.TemporaryDirectory() as folder:
            report = Path(folder, "report.json")
            report.write_text(json.dumps({
                "results": list(results),
                "errors": list(errors),
                "paths": {"scanned": list(scanned)}
            }), encoding="utf-8")

            leaks = Path(folder, "leaks.json")

            if secrets is not None:
                leaks.write_text(
                    json.dumps(list(secrets)), encoding="utf-8")

            self.write_app(folder)
            packages = Path(folder, "packages.json")
            packages.write_text(json.dumps({
                "SchemaVersion": 2,
                "Results": [{
                    "Target": "demo-app/package-lock.json",
                    "Vulnerabilities": list(vulnerabilities)
                }]
            }), encoding="utf-8")

            accepted = Path(folder, "baseline.json")
            accepted.write_text(json.dumps(list(baseline)), encoding="utf-8")

            options = []

            if zap is not None:
                zap_report = Path(folder, "zap.json")
                zap_report.write_text(json.dumps(zap), encoding="utf-8")
                options = ["--zap", str(zap_report)]

            output = io.StringIO()

            with contextlib.redirect_stdout(output):
                code = main([
                    "--input", str(report),
                    "--secrets", str(leaks),
                    "--packages", str(packages),
                    "--root", folder,
                    "--baseline", str(accepted),
                    *options
                ])

        return code, output.getvalue()

    def write_app(self, folder):
        """Create an app without any dependencies."""

        app = Path(folder, "demo-app")
        app.mkdir()
        Path(app, "package.json").write_text("{}", encoding="utf-8")
        Path(app, "package-lock.json").write_text(
            json.dumps({"packages": {"": {}}}), encoding="utf-8")
        Path(app, "openapi.json").write_text(
            json.dumps({"paths": {"/items": {"get": {}}}}), encoding="utf-8")

    def get_id(self):
        """Return the ID that the gate prints for the example finding."""

        _, text = self.run_gate([raw_finding()])
        return text.split("id=")[1].split()[0]

    def test_passes_without_serious_findings(self):
        minor = raw_finding(severity="INFO", level="LOW")

        self.assertEqual(self.run_gate([])[0], 0)
        self.assertEqual(self.run_gate([minor])[0], 0)

    def test_blocks_a_new_serious_finding(self):
        code, text = self.run_gate([raw_finding()])

        self.assertEqual(code, 1)
        self.assertIn("BLOCKED", text)
        self.assertIn("demo-app/server.js:1", text)

    def test_accepts_a_finding_in_the_baseline(self):
        entry = {"id": self.get_id(), "reason": "Accepted for this test"}

        self.assertEqual(self.run_gate([raw_finding()], [entry])[0], 0)

    def test_baseline_entry_needs_a_reason(self):
        for reason in (None, "", "   "):
            with self.subTest(reason=reason):
                entry = {"id": self.get_id(), "reason": reason}
                code, text = self.run_gate([raw_finding()], [entry])

                self.assertEqual(code, 2)
                self.assertIn("needs a reason", text)

    def test_blocks_a_new_secret(self):
        secret = {
            "RuleID": "generic-api-key",
            "Description": "Detected a Generic API Key.",
            "File": "demo-app/server.js",
            "StartLine": 7,
            "EndLine": 7
        }
        code, text = self.run_gate([], secrets=[secret])

        self.assertEqual(code, 1)
        self.assertIn("generic-api-key  demo-app/server.js:7", text)

    def test_accepts_one_vulnerability_but_not_another(self):
        def vulnerability(number):
            return {
                "VulnerabilityID": f"CVE-2099-000{number}",
                "PkgName": "example",
                "InstalledVersion": "1.0.0",
                "Severity": "HIGH"
            }

        code, text = self.run_gate([], vulnerabilities=[vulnerability(1)])
        entry = {
            "id": text.split("id=")[1].split()[0],
            "reason": "Accepted for this test"
        }

        self.assertEqual(code, 1)
        self.assertNotIn("None", text)
        self.assertEqual(
            self.run_gate(
                [], [entry], vulnerabilities=[vulnerability(1)])[0], 0)
        self.assertEqual(
            self.run_gate(
                [], [entry], vulnerabilities=[vulnerability(2)])[0], 1)

    def test_zap_adds_findings_and_confirms_others(self):
        report = {"site": [{"alerts": [{
            "pluginid": "40018",
            "alert": "SQL Injection",
            "riskcode": "3",
            "cweid": "89",
            "instances": [
                {"uri": "http://demo-app:3000/items", "method": "GET"}]
        }]}]}

        code, text = self.run_gate([], zap=report)
        self.assertEqual(code, 1)
        self.assertIn("GET /items", text)

        code, text = self.run_gate([raw_finding()], zap=report)
        self.assertEqual(code, 1)
        self.assertIn("ZAP also attacked this weakness: GET /items", text)

    def test_zap_cannot_hide_other_findings(self):
        clean = {"site": [{"alerts": []}]}

        self.assertEqual(self.run_gate([raw_finding()], zap=clean)[0], 1)

    def test_empty_zap_report_does_not_pass(self):
        code, text = self.run_gate([], zap={"site": []})

        self.assertEqual(code, 2)
        self.assertIn("ZAP did not reach the app", text)

    def test_missing_secret_scan_does_not_pass(self):
        code, text = self.run_gate([], secrets=None)

        self.assertEqual(code, 2)
        self.assertIn("Gitleaks report not found", text)

    def test_incomplete_scans_do_not_pass(self):
        self.assertEqual(self.run_gate([], scanned=())[0], 2)
        self.assertEqual(
            self.run_gate([], errors=[{"type": "Syntax error"}])[0], 2)


if __name__ == "__main__":
    unittest.main()
