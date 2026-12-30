"""Give each finding an ID that survives unrelated code changes."""

import hashlib
from collections import defaultdict
from pathlib import Path

from triage.correlate import get_cwe_ids


def read_code(root, finding):
    """Return the flagged code with its whitespace normalized."""

    root = Path(root).resolve()
    path = (root / str(finding.get("file"))).resolve()
    start = finding.get("start_line")

    # The path comes from a report, so never read outside the project.
    if start is None or not path.is_relative_to(root) or not path.is_file():
        return ""

    end = finding.get("end_line") or start
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()

    return " ".join(" ".join(lines[start - 1:end]).split())


def add_fingerprints(findings, root):
    """Return copies of the findings with a stable finding_id.

    The ID uses the file, weakness and code, but not the line number,
    because adding a line higher up would change every ID below it.
    """

    findings = [dict(finding) for finding in findings]
    groups = defaultdict(list)

    for finding in findings:
        line = finding.get("start_line")
        rule = str(finding.get("rule_id")).split(".")[-1]
        weakness = ",".join(get_cwe_ids(finding)) or rule
        # Findings without a line, such as a vulnerable package, bring their
        # own identity.
        code = (
            finding.get("identity")
            or read_code(root, finding)
            or f"line {line}"
        )

        groups[(str(finding.get("file")), weakness, code)].append(finding)

    for key, group in groups.items():
        # The same code pasted again is a new finding, so number each copy.
        group.sort(key=lambda f: (f.get("start_line") or 0, f["rule_id"]))

        for copy, finding in enumerate(group):
            text = "\n".join((*key, str(copy)))
            digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
            finding["finding_id"] = digest[:16]

    return findings
