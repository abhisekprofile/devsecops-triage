"""Convert ZAP results into the finding format used by the pipeline."""

import json
from urllib.parse import unquote, urlsplit

from triage.openapi import match_route

# ZAP risk codes: 3 = high, 2 = medium, 1 = low, 0 = informational.
RISK_SCORES = {"3": 75, "2": 50, "1": 25, "0": 10}


def load_zap_report(path):
    """Read a ZAP JSON report and refuse anything malformed."""

    if not path.exists():
        raise FileNotFoundError(f"ZAP report not found: {path}")

    data = json.loads(path.read_text(encoding="utf-8"))

    if not isinstance(data, dict) or not isinstance(data.get("site"), list):
        raise ValueError("Invalid ZAP report: no list of sites.")

    # Even the safe app produces small alerts, so no site means no scan.
    if not data["site"]:
        raise ValueError("ZAP did not reach the app.")

    return data["site"]


def classify_alerts(sites, operations):
    """Return one normalized finding per alert, route and parameter."""

    findings = {}

    for site in sites:
        for alert in site.get("alerts") or []:
            cwe = str(alert.get("cweid", ""))

            for instance in alert.get("instances") or []:
                path = unquote(urlsplit(instance["uri"]).path)
                route = match_route(path, operations)
                place = f"{instance['method']} {route}"
                parameter = instance.get("param") or "-"
                identity = f"{alert['pluginid']} {parameter}"
                attack = instance.get("attack")

                # The same alert appears once per attack. Keep the first.
                findings.setdefault((place, identity), {
                    "rule_id": f"zap.{alert['pluginid']}",
                    "file": place,
                    "start_line": None,
                    "end_line": None,
                    "category": "security",
                    "severity": alert.get("riskdesc", "UNKNOWN"),
                    "message": (
                        f"{alert['alert']} in parameter {parameter}."
                        + (f" Attack that worked: {attack!r}" if attack else "")
                    ),
                    "rule_url": "",
                    "cwe": [f"CWE-{cwe}"] if cwe.isdigit() and cwe != "0"
                           else [],
                    "owasp": [],
                    "validation_state": "UNKNOWN",
                    "fingerprint": None,
                    # An unknown risk code is not proof of safety.
                    "scanner_score": RISK_SCORES.get(
                        str(alert.get("riskcode")), 75),
                    "identity": identity
                })

    return list(findings.values())
