"""Merge security findings that describe the same weakness."""


def get_cwe_ids(finding):
    """Return the CWE IDs of a finding, such as ("CWE-89",)."""

    cwe = finding.get("cwe") or []

    if isinstance(cwe, str):
        cwe = [cwe]

    # "CWE-89: Improper Neutralization..." becomes "CWE-89".
    return tuple(sorted({str(item).split(":")[0].strip() for item in cwe}))


def get_correlation_key(finding):
    """Return the key shared by matching findings, or None if unsure."""

    cwe_ids = get_cwe_ids(finding)
    file = finding.get("file")
    line = finding.get("start_line")

    if finding.get("category") != "security":
        return None

    if not cwe_ids or not file or line is None:
        return None

    return (file, line, cwe_ids)


def correlate_findings(findings):
    """Merge matching findings and record every rule that agreed.

    Expects findings sorted by risk, highest first. The first finding in
    each group is kept, so a merged finding keeps its highest score.
    """

    correlated = []
    groups = {}

    for finding in findings:
        key = get_correlation_key(finding)
        rule_id = finding.get("rule_id", "UNKNOWN")

        if key is not None and key in groups:
            rules = groups[key]["matched_rules"]

            if rule_id not in rules:
                rules.append(rule_id)

            continue

        finding = dict(finding)
        finding["matched_rules"] = [rule_id]
        correlated.append(finding)

        if key is not None:
            groups[key] = finding

    findings_merged = len(findings) - len(correlated)

    return correlated, findings_merged
