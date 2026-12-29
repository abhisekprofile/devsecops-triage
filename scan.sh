#!/usr/bin/env bash
# Download the pinned target and rules, then run Semgrep.
# Usage: bash scan.sh
set -euo pipefail
cd "$(dirname "$0")"

TARGET_VERSION="v20.5.0"
RULES_COMMIT="$(cat semgrep-rules.sha)"

if [ ! -d target ]; then
    git clone --depth 1 --branch "$TARGET_VERSION" \
        https://github.com/juice-shop/juice-shop target
fi

if [ ! -d rules/.git ]; then
    git init --quiet rules
fi

git -C rules config remote.origin.url https://github.com/semgrep/semgrep-rules

# Keep only the rule folders this scan uses. The full repository also holds
# example attack code that antivirus tools flag, such as a reverse shell.
git -C rules sparse-checkout set javascript typescript
git -C rules fetch --quiet --depth 1 --filter=blob:none origin "$RULES_COMMIT"
git -C rules checkout --quiet --force "$RULES_COMMIT"

mkdir -p reports

# --no-git-ignore: target/ is listed in .gitignore, so without this
# option Semgrep skips it and reports zero findings.
#
# three.js: a large third-party library. Its rules time out on slower
# machines, which would make the results depend on the computer.
semgrep scan --metrics off --no-git-ignore \
    --exclude three.js --timeout 30 \
    --config rules/javascript --config rules/typescript \
    --json --output reports/semgrep.json target/
