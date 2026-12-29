"""Unit tests for stable finding IDs."""

import tempfile
import unittest
from pathlib import Path

from triage.fingerprint import add_fingerprints, read_code

FLAW = "db.query('SELECT ' + name)"


def make_finding(line, rule="rule.a", cwe="CWE-89: SQLi", file="app.js"):
    """Build a one-line finding."""

    return {
        "rule_id": rule,
        "file": file,
        "start_line": line,
        "end_line": line,
        "cwe": [cwe] if cwe else []
    }


class TestFingerprints(unittest.TestCase):

    def ids(self, code, *findings):
        """Save code as app.js and return the ID of each finding."""

        with tempfile.TemporaryDirectory() as folder:
            Path(folder, "app.js").write_text(code, encoding="utf-8")
            result = add_fingerprints(findings, folder)

        return [finding["finding_id"] for finding in result]

    def test_moving_or_indenting_code_keeps_the_id(self):
        before = self.ids(FLAW, make_finding(1))
        after = self.ids(f"// new line\n\n    {FLAW}", make_finding(3))

        self.assertEqual(before, after)

    def test_changed_code_gets_a_new_id(self):
        before = self.ids(FLAW, make_finding(1))
        after = self.ids(FLAW.replace("name", "email"), make_finding(1))

        self.assertNotEqual(before, after)

    def test_pasted_copy_gets_its_own_id(self):
        first = self.ids(FLAW, make_finding(1))
        both = self.ids(f"{FLAW}\n{FLAW}", make_finding(1), make_finding(2))

        self.assertEqual(both[0], first[0])
        self.assertNotEqual(both[0], both[1])

    def test_different_weaknesses_get_different_ids(self):
        result = self.ids(
            FLAW,
            make_finding(1),
            make_finding(1, cwe="CWE-79: XSS"),
            make_finding(1, cwe=None)
        )

        self.assertEqual(len(set(result)), 3)

    def test_never_reads_outside_the_project(self):
        with tempfile.TemporaryDirectory() as folder:
            Path(folder, "secret.txt").write_text("secret", encoding="utf-8")
            root = Path(folder, "project")
            root.mkdir()

            finding = make_finding(1, file="../secret.txt")

            self.assertEqual(read_code(root, finding), "")

    def test_does_not_change_the_input(self):
        finding = make_finding(1)
        self.ids(FLAW, finding)

        self.assertNotIn("finding_id", finding)


if __name__ == "__main__":
    unittest.main()
