#!/usr/bin/env bash
# Start the demo app in Docker and attack it with ZAP.
#
# bash dynamic-scan.sh [project]  -> reports/demo-zap.json
#
# This runs the project's own code, which may be hostile in a pull request. The
# app gets no internet access, no secrets and a read-only copy of its files.
set -euo pipefail

PROJECT="$(cd "${1:-$(dirname "$0")}" && pwd)"
cd "$(dirname "$0")"
ROOT="$(pwd)"

# Images are pinned to an exact version, because tags can be moved.
NODE_IMAGE="node:24-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202"
ZAP_IMAGE="zaproxy/zap-stable@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c"

# The same limit as maxScanDurationInMins in zap.yaml.
MAX_SECONDS=600

# Unique names, so two scans on one computer do not disturb each other.
ID="demo-scan-$$"
WORK="$(mktemp -d)"

cleanup() {
    docker rm --force "$ID-app" "$ID-zap" >/dev/null 2>&1 || true
    docker network rm "$ID" >/dev/null 2>&1 || true
    rm -rf "${WORK:?}"
}
trap cleanup EXIT

# Stop early if a route is missing from openapi.json, because ZAP only tests
# the routes listed there.
ROUTES="$(python3 -m triage.openapi "$PROJECT")"

mkdir -p "$WORK/app" "$WORK/zap/out" reports
cp "$PROJECT"/demo-app/*.js "$PROJECT"/demo-app/package.json \
    "$PROJECT"/demo-app/package-lock.json "$WORK/app/"
cp "$PROJECT/demo-app/openapi.json" "$WORK/zap/"
sed "s/ROUTE_COUNT/$ROUTES/" zap.yaml > "$WORK/zap/zap.yaml"
chmod -R a+rX "$WORK"
chmod 777 "$WORK/zap/out"

echo "Installing the app's packages without running their scripts..."
docker run --rm --user "$(id -u):$(id -g)" --env HOME=/tmp \
    --volume "$WORK/app:/app" --workdir /app "$NODE_IMAGE" \
    npm ci --ignore-scripts --no-audit --no-fund --loglevel=error

# --internal: containers on this network cannot reach the internet.
docker network create --internal "$ID" >/dev/null

echo "Starting the app..."
docker run --detach --name "$ID-app" \
    --network "$ID" --network-alias demo-app \
    --read-only --cap-drop ALL --security-opt no-new-privileges \
    --user node --memory 512m --pids-limit 200 \
    --env HOST=0.0.0.0 --volume "$WORK/app:/app:ro" \
    "$NODE_IMAGE" node /app/server.js >/dev/null

is_running() {
    docker exec "$ID-app" node -e \
        "fetch('http://127.0.0.1:3000/health').then(r => process.exit(r.ok ? 0 : 1), () => process.exit(1))"
}

for attempt in $(seq 1 30); do
    if is_running 2>/dev/null; then
        break
    fi

    if [ "$attempt" = 30 ]; then
        echo "The app did not start:" >&2
        docker logs "$ID-app" >&2
        exit 1
    fi

    sleep 1
done

echo "Attacking $ROUTES routes with ZAP. This can take a few minutes..."
SECONDS=0
docker run --rm --name "$ID-zap" --network "$ID" \
    --cap-drop ALL --security-opt no-new-privileges \
    --volume "$WORK/zap:/zap/wrk:ro" --volume "$WORK/zap/out:/zap/wrk/out:rw" \
    "$ZAP_IMAGE" zap.sh -cmd -silent -autorun /zap/wrk/zap.yaml

# ZAP stops at its time limit without reporting an error.
if [ "$SECONDS" -ge "$MAX_SECONDS" ]; then
    echo "ZAP reached its time limit, so the results are incomplete." >&2
    exit 1
fi

# If the app crashed during the scan, later attacks tested nothing.
if ! is_running; then
    echo "The app stopped during the scan, so the results are incomplete." >&2
    exit 1
fi

cp "$WORK/zap/out/demo-zap.json" "$ROOT/reports/demo-zap.json"
echo "Saved reports/demo-zap.json"
