"""Convert Trivy results into the finding format used by the pipeline."""

import json

# Trivy rates each vulnerability itself, so its rating becomes the score.
# UNKNOWN counts as high: a new CVE without a rating is not proof of safety.
SEVERITY_SCORES = {
    "CRITICAL": 95,
    "HIGH": 75,
    "MEDIUM": 50,
    "LOW": 25,
    "UNKNOWN": 75
}


def load_trivy_report(path, lock_files):
    """Read a Trivy report and make sure it covers every lock file."""

    if not path.exists():
        raise FileNotFoundError(f"Trivy report not found: {path}")

    data = json.loads(path.read_text(encoding="utf-8"))

    if not isinstance(data, dict) or data.get("SchemaVersion") != 2:
        raise ValueError("Invalid Trivy report: unknown format.")

    results = data.get("Results") or []
    checked = {r.get("Target") for r in results if r.get("Packages")}

    for lock_file in lock_files:
        if lock_file not in checked:
            raise ValueError(f"Trivy did not check {lock_file}.")

    return results


def classify_vulnerabilities(results):
    """Return one normalized finding for each vulnerable package."""

    findings = []

    for result in results:
        for item in result.get("Vulnerabilities") or []:
            package = f"{item['PkgName']}@{item['InstalledVersion']}"
            title = item.get("Title") or "No description available"
            fixed = item.get("FixedVersion")
            advice = (
                f"Upgrade to {fixed}." if fixed
                else "No fixed version is available yet."
            )

            findings.append({
                "rule_id": f"trivy.{item['VulnerabilityID']}",
                "file": result["Target"],
                "start_line": None,
                "end_line": None,
                "category": "security",
                "severity": item["Severity"],
                "message": f"{package}: {title}. {advice}",
                "rule_url": item.get("PrimaryURL", ""),
                "cwe": item.get("CweIDs") or [],
                "owasp": [],
                "validation_state": "UNKNOWN",
                "fingerprint": None,
                "scanner_score": SEVERITY_SCORES.get(item["Severity"], 75),
                "identity": f"{item['VulnerabilityID']} {package}"
            })

    return findings
