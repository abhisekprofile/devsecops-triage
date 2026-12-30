"""Read the API description that tells ZAP which routes to test."""

import json
import re
import sys
from pathlib import Path

APP_FOLDER = "demo-app"
METHODS = ("get", "post", "put", "patch", "delete")

# Finds routes such as: app.get('/products/:id', ...)
ROUTE = re.compile(
    r"\bapp\s*\.\s*(" + "|".join(METHODS) + r")\s*\(\s*(['\"`])(/.*?)\2")


def load_operations(root):
    """Return every (method, path) listed in openapi.json."""

    path = Path(root, APP_FOLDER, "openapi.json")

    if not path.exists():
        raise ValueError(f"No openapi.json in {APP_FOLDER}.")

    data = json.loads(path.read_text(encoding="utf-8"))
    paths = data.get("paths") if isinstance(data, dict) else None

    if not isinstance(paths, dict) or not paths:
        raise ValueError("openapi.json does not list any routes.")

    return sorted(
        (method.upper(), route)
        for route, operations in paths.items()
        for method in operations if method in METHODS
    )


def find_code_routes(root):
    """Return every (method, path) that the app's code defines."""

    routes = set()

    for path in sorted(Path(root, APP_FOLDER).glob("*.js")):
        for method, _, route in ROUTE.findall(path.read_text("utf-8")):
            # Express writes :id where OpenAPI writes {id}.
            route = re.sub(r":(\w+)", r"{\1}", route)
            routes.add((method.upper(), route))

    return routes


def check_routes(root):
    """Return the listed routes, or fail if one in the code is missing."""

    operations = load_operations(root)
    missing = sorted(find_code_routes(root) - set(operations))

    if missing:
        names = ", ".join(f"{method} {route}" for method, route in missing)
        raise ValueError(f"Missing from openapi.json: {names}")

    return operations


def match_route(path, operations):
    """Return the listed route for a tested path, or the path itself.

    ZAP puts attacks into the path, so /products/1' becomes /products/{id}.
    """

    routes = {route for _, route in operations}

    if path in routes:
        return path

    # Check routes with fewer parameters first: they are more specific.
    for route in sorted(routes, key=lambda r: (r.count("{"), r)):
        pattern = re.sub(r"\\{\w+\\}", ".+", re.escape(route))

        if "{" in route and re.fullmatch(pattern, path):
            return route

    return path


def main():
    """Print the number of routes for dynamic-scan.sh."""

    try:
        print(len(check_routes(sys.argv[1] if len(sys.argv) > 1 else ".")))
    except (OSError, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
