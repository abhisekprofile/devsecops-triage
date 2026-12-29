#!/usr/bin/env bash
# Download the pinned rules, then run Semgrep.
#
# bash scan.sh                 scan Juice Shop  -> reports/semgrep.json
# bash scan.sh demo [project]  scan demo-app    -> reports/demo-semgrep.json
set -euo pipefail

# Remember the project folder before moving to this script's own folder.
MODE="${1:-juice-shop}"
PROJECT="$(cd "${2:-$(dirname "$0")}" && pwd)"
cd "$(dirname "$0")"
ROOT="$(pwd)"

TARGET_VERSION="v20.5.0"
RULES_COMMIT="$(cat semgrep-rules.sha)"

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

    find "$COPY" -name .semgrepignore -delete
    : > "$COPY/demo-app/.semgrepignore"

    # --disable-nosem: a "nosemgrep" comment must not switch off the gate.
    (
        cd "$COPY"
        semgrep scan --metrics off --disable-version-check --no-git-ignore --disable-nosem \
            --timeout 30 --max-target-bytes 0 \
            --config "$ROOT/rules/javascript" --config "$ROOT/rules/typescript" \
            --json --output "$ROOT/reports/demo-semgrep.json" demo-app
    )
}

mkdir -p reports

case "$MODE" in
    juice-shop) download_rules; scan_juice_shop ;;
    demo)       download_rules; scan_demo ;;
    *)          echo "Usage: bash scan.sh [demo [project-folder]]" >&2; exit 2 ;;
esac
