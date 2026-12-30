"""Fail the build when a scan contains new serious security findings.

Exit codes: 0 = passed, 1 = blocked, 2 = the gate could not run.
"""

import argparse
import json
from pathlib import Path

from triage.fingerprint import add_fingerprints
from triage.gitleaks import classify_secrets, load_gitleaks_report
from triage.report import build_summary, load_semgrep_report

BLOCKING_LEVELS = ("CRITICAL", "HIGH")


def is_blocking(finding):
    """Return True if a new finding like this must stop the build.

    The code_context label is ignored on purpose. Otherwise, moving code
    into a "non-production" folder would be a way around the gate.
    """

    return (
        finding.get("category") == "security"
        and finding.get("risk_level") in BLOCKING_LEVELS
    )


def load_baseline(path):
    """Read the accepted findings. Every entry must explain itself."""

    if not path.exists():
        raise FileNotFoundError(f"Baseline not found: {path}")

    entries = json.loads(path.read_text(encoding="utf-8"))

    if not isinstance(entries, list):
        raise ValueError("Invalid baseline: expected a list.")

    baseline = {}

    for entry in entries:
        if not isinstance(entry, dict) or not entry.get("id"):
            raise ValueError("Invalid baseline: every entry needs an id.")

        if not str(entry.get("reason") or "").strip():
            raise ValueError(f"Baseline entry {entry['id']} needs a reason.")

        baseline[entry["id"]] = entry

    return baseline


def find_serious_findings(data, secrets, root):
    """Run the triage pipeline and return the findings that can block."""

    # The gated app is small, so any unread code is treated as a failure.
    if data.get("errors"):
        raise ValueError(
            f"Semgrep reported {len(data['errors'])} errors, "
            "so some code was not checked."
        )

    summary = build_summary(data, classify_secrets(secrets))
    findings = add_fingerprints(summary["findings"], root)

    return [finding for finding in findings if is_blocking(finding)]


def describe(finding):
    """Return one readable line for a finding."""

    rule = finding["rule_id"].split(".")[-1]

    return (
        f"[{finding['risk_score']:>3}] {finding['risk_level']:<8} {rule}  "
        f"{finding['file']}:{finding['start_line']}  "
        f"id={finding['finding_id']}"
    )


def main(argv=None):
    """Compare a scan with the baseline and return an exit code."""

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--input", type=Path, default=Path("reports/demo-semgrep.json"))
    parser.add_argument(
        "--secrets", type=Path, default=Path("reports/demo-gitleaks.json"))
    parser.add_argument(
        "--root", type=Path, default=Path("."),
        help="project folder that contains the scanned code")
    parser.add_argument(
        "--baseline", type=Path, default=Path("baseline.json"))
    args = parser.parse_args(argv)

    try:
        baseline = load_baseline(args.baseline)
        serious = find_serious_findings(
            load_semgrep_report(args.input),
            load_gitleaks_report(args.secrets),
            args.root
        )
    except (OSError, ValueError) as error:
        print(f"GATE ERROR: {error}")
        return 2

    new = [f for f in serious if f["finding_id"] not in baseline]

    print("===== SECURITY GATE =====")
    print("Serious findings:", len(serious))
    print("Already accepted:", len(serious) - len(new))
    print("New:", len(new))

    if not new:
        print("\nPASSED: no new serious findings.")
        return 0

    print("\nBLOCKED: fix these findings before merging.")

    for finding in new:
        print(f"  {describe(finding)}")
        print(f"        {finding['message'].strip()}")

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
