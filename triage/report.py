"""Run the full triage pipeline and write the security report."""

import json
from collections import Counter
from pathlib import Path

from triage.classify import classify_findings, deduplicate_findings
from triage.prioritize import prioritize_findings

INPUT_FILE = Path("reports/semgrep.json")
OUTPUT_FILE = Path("reports/triage-summary.json")
TOP_FINDINGS = 10


def load_semgrep_report(path):
    """Read a Semgrep JSON report and refuse anything malformed."""

    if not path.exists():
        raise FileNotFoundError(f"Input report not found: {path}")

    with path.open(encoding="utf-8") as file:
        data = json.load(file)

    if not isinstance(data, dict):
        raise ValueError("Invalid Semgrep JSON: expected an object.")

    # No default here: a missing key means a broken scan, not a clean one.
    if not isinstance(data.get("results"), list):
        raise ValueError("Invalid Semgrep JSON: results must be a list.")

    return data


def build_summary(data):
    """Classify, deduplicate and prioritize findings, then count them."""

    classified = classify_findings(data["results"])
    unique, duplicates_removed = deduplicate_findings(classified)
    findings = prioritize_findings(unique)

    return {
        "total_findings": len(classified),
        "unique_findings": len(findings),
        "duplicates_removed": duplicates_removed,
        "scan_warnings": len(data.get("errors") or []),
        "category_distribution": dict(
            Counter(f["category"] for f in findings)
        ),
        "severity_distribution": dict(
            Counter(f["severity"] for f in findings)
        ),
        "risk_distribution": dict(
            Counter(f["risk_level"] for f in findings)
        ),
        "findings": findings
    }


def print_summary(summary):
    """Print the totals and the highest-risk findings."""

    print("\n===== SECURITY TRIAGE SUMMARY =====")
    print("Total findings:", summary["total_findings"])
    print("Unique findings:", summary["unique_findings"])
    print("Duplicates removed:", summary["duplicates_removed"])
    print("Scan warnings:", summary["scan_warnings"])

    for name in ("category", "severity", "risk"):
        print(f"\n{name.capitalize()} distribution:")

        for value, count in summary[f"{name}_distribution"].items():
            print(f"  {value}: {count}")

    print(f"\nTop {TOP_FINDINGS} findings by risk:")

    for finding in summary["findings"][:TOP_FINDINGS]:
        rule = finding["rule_id"].split(".")[-1]
        print(
            f"  [{finding['risk_score']:>3}] {finding['risk_level']:<13} "
            f"{rule}  {finding['file']}:{finding['start_line']}"
        )


def main():
    """Read the scan report, run the pipeline and save the result."""

    summary = build_summary(load_semgrep_report(INPUT_FILE))

    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)

    with OUTPUT_FILE.open("w", encoding="utf-8") as file:
        json.dump(summary, file, indent=4)

    print_summary(summary)
    print(f"\nReport saved to: {OUTPUT_FILE}")


if __name__ == "__main__":
    main()
