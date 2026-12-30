"""Risk scoring and prioritization for security findings."""


SEVERITY_WEIGHTS = {
    "ERROR": 35,
    "WARNING": 25,
    "INFO": 10
}

LIKELIHOOD_WEIGHTS = {
    "HIGH": 25,
    "MEDIUM": 15,
    "LOW": 5
}

IMPACT_WEIGHTS = {
    "HIGH": 25,
    "MEDIUM": 15,
    "LOW": 5
}

CONFIDENCE_WEIGHTS = {
    "HIGH": 15,
    "MEDIUM": 10,
    "LOW": 5
}


def get_risk_level(score):
    """Convert a numerical risk score into a risk level."""

    if score >= 80:
        return "CRITICAL"
    elif score >= 60:
        return "HIGH"
    elif score >= 40:
        return "MEDIUM"
    elif score >= 20:
        return "LOW"
    else:
        return "INFORMATIONAL"


def calculate_risk_score(finding):
    """Calculate a weighted risk score for a security finding.

    Some scanners, such as Trivy, already rate each finding. Their score is
    used as it is, because likelihood and impact are not reported separately.
    """

    if finding.get("scanner_score") is not None:
        return finding["scanner_score"]

    severity = str(finding.get("severity", "UNKNOWN")).upper()
    likelihood = str(finding.get("likelihood", "UNKNOWN")).upper()
    impact = str(finding.get("impact", "UNKNOWN")).upper()
    confidence = str(finding.get("confidence", "UNKNOWN")).upper()

    severity_score = SEVERITY_WEIGHTS.get(severity, 0)
    likelihood_score = LIKELIHOOD_WEIGHTS.get(likelihood, 0)
    impact_score = IMPACT_WEIGHTS.get(impact, 0)
    confidence_score = CONFIDENCE_WEIGHTS.get(confidence, 0)

    total_score = (
        severity_score
        + likelihood_score
        + impact_score
        + confidence_score
    )

    return total_score


def prioritize_findings(findings):
    """Add risk scores and risk levels to classified findings."""

    prioritized = []

    for finding in findings:
        finding = dict(finding)

        risk_score = calculate_risk_score(finding)

        finding["risk_score"] = risk_score
        finding["risk_level"] = get_risk_level(risk_score)

        prioritized.append(finding)

    prioritized.sort(
        key=lambda item: item["risk_score"],
        reverse=True
    )

    return prioritized
