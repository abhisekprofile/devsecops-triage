
import json
from pathlib import Path
from collections import Counter


INPUT_FILE = Path("reports/semgrep.json")
OUTPUT_FILE = Path("reports/triage-summary.json")


def get_valid_fingerprint(finding):
    """Return a usable fingerprint or None if it is a placeholder."""

    fingerprint = finding.get("fingerprint")

    if not isinstance(fingerprint, str):
        return None

    fingerprint = fingerprint.strip()

    invalid_values = {
        "",
        "requires login",
        "unknown",
        "none",
        "null",
        "n/a"
    }

    if fingerprint.lower() in invalid_values:
        return None

    return fingerprint


def classify_findings(results):
    """Extract and normalize Semgrep finding information."""

    classified = []

    for finding in results:
        extra = finding.get("extra") or {}
        metadata = extra.get("metadata") or {}
        start = finding.get("start") or {}
        end = finding.get("end") or {}

        record = {
            "rule_id": finding.get("check_id", "UNKNOWN"),
            "file": finding.get("path", "UNKNOWN"),
            "start_line": start.get("line"),
            "end_line": end.get("line"),
            "category": metadata.get("category", "uncategorized"),
            "severity": extra.get("severity", "UNKNOWN"),
            "message": extra.get("message", ""),
            "rule_url": metadata.get("source", ""),
            "cwe": metadata.get("cwe", []),
            "owasp": metadata.get("owasp", []),
            "likelihood": metadata.get("likelihood", "UNKNOWN"),
            "impact": metadata.get("impact", "UNKNOWN"),
            "confidence": metadata.get("confidence", "UNKNOWN"),
            "validation_state": metadata.get(
                "validation_state", "UNKNOWN"
            ),
            "fingerprint": get_valid_fingerprint(extra)
        }

        classified.append(record)

    return classified


def deduplicate_findings(findings):
    """Remove duplicate findings using valid fingerprints or fallback keys."""

    unique_findings = []
    seen = set()

    for finding in findings:
        fingerprint = finding.get("fingerprint")

        if fingerprint:
            dedup_key = ("fingerprint", fingerprint)

        else:
            dedup_key = (
                "fallback",
                finding.get("rule_id", "UNKNOWN"),
                finding.get("file", "UNKNOWN"),
                finding.get("start_line"),
                finding.get("end_line"),
                finding.get("message", "")
            )

        if dedup_key in seen:
            continue

        seen.add(dedup_key)
        unique_findings.append(finding)

    duplicates_removed = len(findings) - len(unique_findings)

    return unique_findings, duplicates_removed


def main():
    """Run classification, deduplication and report generation."""

    if not INPUT_FILE.exists():
        raise FileNotFoundError(
            f"Input report not found: {INPUT_FILE}"
        )

    with INPUT_FILE.open(encoding="utf-8") as file:
        data = json.load(file)

    if not isinstance(data, dict):
        raise ValueError("Invalid Semgrep JSON: expected an object.")

    results = data.get("results", [])

    if not isinstance(results, list):
        raise ValueError("Invalid Semgrep JSON: results must be a list.")

    classified_findings = classify_findings(results)

    findings, duplicates_removed = deduplicate_findings(
        classified_findings
    )

    summary = {
        "total_findings": len(classified_findings),
        "unique_findings": len(findings),
        "duplicates_removed": duplicates_removed,

        "category_distribution": dict(
            Counter(f["category"] for f in findings)
        ),

        "severity_distribution": dict(
            Counter(f["severity"] for f in findings)
        ),

        "findings": findings
    }

    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)

    with OUTPUT_FILE.open("w", encoding="utf-8") as file:
        json.dump(summary, file, indent=4)

    print("\n===== SECURITY TRIAGE SUMMARY =====")

    print("Total findings:", summary["total_findings"])
    print("Unique findings:", summary["unique_findings"])
    print("Duplicates removed:", summary["duplicates_removed"])

    print("\nCategory distribution:")

    for category, count in summary["category_distribution"].items():
        print(f"{category}: {count}")

    print("\nSeverity distribution:")

    for severity, count in summary["severity_distribution"].items():
        print(f"{severity}: {count}")

    print(f"\nReport saved to: {OUTPUT_FILE}")


if __name__ == "__main__":
    main()

