"""Convert Gitleaks results into the finding format used by the pipeline."""

import json

# Gitleaks gives no severity. Any committed secret has to be replaced, even
# if it is deleted later, so all of them are treated as serious.
SECRET_RATING = {
    "severity": "ERROR",
    "likelihood": "HIGH",
    "impact": "HIGH",
    "confidence": "MEDIUM"
}

REQUIRED_FIELDS = ("RuleID", "Description", "File", "StartLine", "EndLine")


def load_gitleaks_report(path):
    """Read a Gitleaks JSON report and refuse anything malformed."""

    if not path.exists():
        raise FileNotFoundError(f"Gitleaks report not found: {path}")

    results = json.loads(path.read_text(encoding="utf-8"))

    if not isinstance(results, list):
        raise ValueError("Invalid Gitleaks report: expected a list.")

    for result in results:
        if not isinstance(result, dict):
            raise ValueError("Invalid Gitleaks report: expected objects.")

        for field in REQUIRED_FIELDS:
            if field not in result:
                raise ValueError(f"Invalid Gitleaks report: no {field}.")

    return results


def classify_secrets(results):
    """Return normalized findings that never contain the secret itself."""

    return [
        {
            "rule_id": f"gitleaks.{result['RuleID']}",
            "file": result["File"],
            "start_line": result["StartLine"],
            "end_line": result["EndLine"],
            "category": "security",
            "message": (
                f"{result['Description']} Remove it from the code and "
                "replace it at the provider, because it stays in Git history."
            ),
            "rule_url": "",
            "cwe": ["CWE-798: Use of Hard-coded Credentials"],
            "owasp": [],
            "validation_state": "UNKNOWN",
            "fingerprint": None,
            **SECRET_RATING
        }
        for result in results
    ]
