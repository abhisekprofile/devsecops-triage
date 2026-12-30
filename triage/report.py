"""Run the full triage pipeline and write the security report."""

import json
from collections import Counter
from pathlib import Path

from triage.classify import classify_findings, deduplicate_findings
from triage.context import PRODUCTION, label_findings
from triage.correlate import correlate_findings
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

    # A scan that read no files also has no findings, but it is not clean.
    if not (data.get("paths") or {}).get("scanned"):
        raise ValueError("Semgrep scanned no files. Check the scan command.")

    return data


def count_timeouts(errors):
    """Count the rules that ran out of time, so files may be unchecked."""

    return sum(1 for error in errors if error.get("type") == "Timeout")


def build_summary(data, extra_findings=()):
    """Run every triage stage and count the results.

    extra_findings holds normalized findings from other scanners.
    """

    classified = classify_findings(data["results"]) + list(extra_findings)
    unique, duplicates_removed = deduplicate_findings(classified)
    prioritized = prioritize_findings(unique)
    correlated, findings_merged = correlate_findings(prioritized)
    findings = label_findings(correlated)
    errors = data.get("errors") or []

    return {
        "files_scanned": len((data.get("paths") or {}).get("scanned") or []),
        "total_findings": len(classified),
        "unique_findings": len(unique),
        "duplicates_removed": duplicates_removed,
        "findings_merged": findings_merged,
        "final_findings": len(findings),
        "scan_warnings": len(errors),
        "scan_timeouts": count_timeouts(errors),
        "category_distribution": dict(
            Counter(f["category"] for f in findings)
        ),
        "severity_distribution": dict(
            Counter(f["severity"] for f in findings)
        ),
        "risk_distribution": dict(
            Counter(f["risk_level"] for f in findings)
        ),
        "context_distribution": dict(
            Counter(f["code_context"] for f in findings)
        ),
        "findings": findings
    }


def print_findings(title, findings):
    """Print the highest-risk findings from a sorted list."""

    print(f"\n{title} (top {min(TOP_FINDINGS, len(findings))} "
          f"of {len(findings)}):")

    for finding in findings[:TOP_FINDINGS]:
        rule = finding["rule_id"].split(".")[-1]
        rule_count = len(finding["matched_rules"])
        note = f"  ({rule_count} rules agree)" if rule_count > 1 else ""

        print(
            f"  [{finding['risk_score']:>3}] {finding['risk_level']:<13} "
            f"{rule}  {finding['file']}:{finding['start_line']}{note}"
        )


def print_summary(summary):
    """Print the totals, then production and non-production findings."""

    print("\n===== SECURITY TRIAGE SUMMARY =====")
    print("Files scanned:", summary["files_scanned"])
    print("Total findings:", summary["total_findings"])
    print("Unique findings:", summary["unique_findings"])
    print("Duplicates removed:", summary["duplicates_removed"])
    print("Related findings merged:", summary["findings_merged"])
    print("Final findings:", summary["final_findings"])
    print("Scan warnings:", summary["scan_warnings"])

    if summary["scan_timeouts"]:
        print(
            f"WARNING: {summary['scan_timeouts']} rule timeouts. "
            "Some files were not fully checked, so findings may be missing."
        )

    for name in ("category", "severity", "risk", "context"):
        print(f"\n{name.capitalize()} distribution:")

        for value, count in summary[f"{name}_distribution"].items():
            print(f"  {value}: {count}")

    production = []
    other = []

    for finding in summary["findings"]:
        if finding["code_context"] == PRODUCTION:
            production.append(finding)
        else:
            other.append(finding)

    print_findings("Production code", production)

    if other:
        print_findings("Non-production code", other)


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
