
import json
from pathlib import Path
from collections import Counter

INPUT_FILE = Path("reports/semgrep.json")
OUTPUT_FILE = Path("reports/triage-summary.json")


def classify_findings(results):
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
            "fingerprint": extra.get("fingerprint")
        }

        classified.append(record)

    return classified


def main():
    if not INPUT_FILE.exists():
        raise FileNotFoundError(
            f"Input report not found: {INPUT_FILE}"
        )

    with INPUT_FILE.open(encoding="utf-8") as file:
        data = json.load(file)

    if not isinstance(data, dict):
        raise ValueError("Invalid Semgrep report: expected JSON object")

    results = data.get("results")

    if not isinstance(results, list):
        raise ValueError("Invalid Semgrep report: results must be a list")

    findings = classify_findings(results)

    summary = {
        "total_findings": len(findings),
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

    print("\nCategory distribution:")
    for category, count in summary["category_distribution"].items():
        print(f"{category}: {count}")

    print("\nSeverity distribution:")
    for severity, count in summary["severity_distribution"].items():
        print(f"{severity}: {count}")

    print(f"\nReport saved to: {OUTPUT_FILE}")


if __name__ == "__main__":
    main()

