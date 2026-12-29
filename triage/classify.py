"""Extract, normalize and deduplicate Semgrep findings."""


INVALID_FINGERPRINTS = {
    "",
    "requires login",
    "unknown",
    "none",
    "null",
    "n/a"
}


def get_valid_fingerprint(finding):
    """Return a usable fingerprint or None if it is a placeholder."""

    fingerprint = finding.get("fingerprint")

    if not isinstance(fingerprint, str):
        return None

    fingerprint = fingerprint.strip()

    if fingerprint.lower() in INVALID_FINGERPRINTS:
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
            # Semgrep stores this in "extra", not in "metadata".
            "validation_state": extra.get("validation_state", "UNKNOWN"),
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
