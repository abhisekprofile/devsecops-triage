"""Label findings by whether the affected code runs in production."""

PRODUCTION = "production"
NON_PRODUCTION = "non-production"

# Keep this list short and specific. Every entry lowers a finding's
# visibility, so only add folders you have checked by hand.
NON_PRODUCTION_FOLDERS = (
    "data/static/codefixes",    # Juice Shop coding-challenge snippets
)


def get_code_context(file, folders=NON_PRODUCTION_FOLDERS):
    """Return the context label for a file path."""

    # Slashes on both sides make sure only whole folder names match.
    path = "/" + str(file or "").replace("\\", "/").lstrip("/")

    for folder in folders:
        if f"/{folder.strip('/')}/" in path:
            return NON_PRODUCTION

    return PRODUCTION


def label_findings(findings):
    """Return copies of the findings with a code_context label."""

    return [
        {**finding, "code_context": get_code_context(finding.get("file"))}
        for finding in findings
    ]
