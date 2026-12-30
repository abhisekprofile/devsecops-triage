#!/usr/bin/env bash
# Download the pinned tools and rules, then run the scanners.
#
# bash scan.sh                 scan Juice Shop  -> reports/semgrep.json
# bash scan.sh demo [project]  scan demo-app    -> reports/demo-*.json
set -euo pipefail

# Remember the project folder before moving to this script's own folder.
MODE="${1:-juice-shop}"
PROJECT="$(cd "${2:-$(dirname "$0")}" && pwd)"
cd "$(dirname "$0")"
ROOT="$(pwd)"

TARGET_VERSION="v20.5.0"
RULES_COMMIT="$(cat semgrep-rules.sha)"

GITLEAKS_VERSION="8.30.1"
GITLEAKS_SHA256="551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb"

download_rules() {
    if [ ! -d rules/.git ]; then
        git init --quiet rules
    fi

    git -C rules config remote.origin.url https://github.com/semgrep/semgrep-rules

    # Keep only the rule folders this scan uses. The full repository also holds
    # example attack code that antivirus tools flag, such as a reverse shell.
    git -C rules sparse-checkout set javascript typescript
    git -C rules fetch --quiet --depth 1 --filter=blob:none origin "$RULES_COMMIT"
    git -C rules checkout --quiet --force "$RULES_COMMIT"
}

download_gitleaks() {
    GITLEAKS="$ROOT/tools/gitleaks-$GITLEAKS_VERSION"

    if [ -x "$GITLEAKS" ]; then
        return
    fi

    if [ "$(uname -sm)" != "Linux x86_64" ]; then
        echo "This script downloads Gitleaks for 64-bit Linux or WSL only." >&2
        exit 2
    fi

    local archive="tools/gitleaks.tar.gz"
    mkdir -p tools

    curl --fail --silent --show-error --location --output "$archive" \
        "https://github.com/gitleaks/gitleaks/releases/download/v$GITLEAKS_VERSION/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz"

    # Stop if the download is not exactly the file that was reviewed.
    echo "$GITLEAKS_SHA256  $archive" | sha256sum --check --quiet
    tar -xzf "$archive" -O gitleaks > "$GITLEAKS"
    chmod +x "$GITLEAKS"
}

scan_juice_shop() {
    if [ ! -d target ]; then
        git clone --depth 1 --branch "$TARGET_VERSION" \
            https://github.com/juice-shop/juice-shop target
    fi

    # --no-git-ignore: target/ is listed in .gitignore, so without this
    # option Semgrep skips it and reports zero findings.
    #
    # three.js: a large third-party library. Its rules time out on slower
    # machines, which would make the results depend on the computer.
    semgrep scan --metrics off --disable-version-check --no-git-ignore \
        --exclude three.js --timeout 30 \
        --config rules/javascript --config rules/typescript \
        --json --output reports/semgrep.json target/
}

scan_demo() {
    # Scan a clean copy, so that files in the project cannot change what
    # Semgrep checks. An empty .semgrepignore inside the scanned folder also
    # replaces Semgrep's default list, which skips tests/, vendor/ and others.
    COPY="$(mktemp -d)"
    trap 'rm -rf "$COPY"' EXIT

    (
        cd "$PROJECT"
        git ls-files -z --cached --others --exclude-standard demo-app |
            while IFS= read -r -d '' file; do
                if [ -f "$file" ]; then
                    mkdir -p "$COPY/$(dirname "$file")"
                    cp "$file" "$COPY/$file"
                fi
            done
    )

    # Gitleaks always skips node_modules, and installed packages do not
    # belong in Git, so refuse them instead of leaving them unchecked.
    if [ -n "$(find "$COPY" -name node_modules -print -quit)" ]; then
        echo "node_modules must not be committed to demo-app." >&2
        exit 1
    fi

    find "$COPY" \( -name .semgrepignore -o -name .gitleaksignore \) -delete
    : > "$COPY/demo-app/.semgrepignore"

    # --disable-nosem: a "nosemgrep" comment must not switch off the gate.
    (
        cd "$COPY"
        semgrep scan --metrics off --disable-version-check --no-git-ignore --disable-nosem \
            --timeout 30 --max-target-bytes 0 \
            --config "$ROOT/rules/javascript" --config "$ROOT/rules/typescript" \
            --json --output "$ROOT/reports/demo-semgrep.json" demo-app

        # --redact: the report must never contain the secret itself.
        # --ignore-gitleaks-allow: a comment must not switch off the gate.
        "$GITLEAKS" dir demo-app --config "$ROOT/gitleaks.toml" \
            --redact --ignore-gitleaks-allow --no-banner --exit-code 0 \
            --report-format json \
            --report-path "$ROOT/reports/demo-gitleaks.json"
    )
}

mkdir -p reports

case "$MODE" in
    juice-shop) download_rules; scan_juice_shop ;;
    demo)       download_rules; download_gitleaks; scan_demo ;;
    *)          echo "Usage: bash scan.sh [demo [project-folder]]" >&2; exit 2 ;;
esac
