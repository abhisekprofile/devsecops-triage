"""Check that lock files describe what npm would really install.

Trivy trusts the lock file. If it is missing, out of date or points to a
different download, the scan would look clean while the app is not.
"""

import json
from pathlib import Path

DEPENDENCY_FIELDS = (
    "dependencies", "devDependencies", "optionalDependencies",
    "peerDependencies"
)
UNSUPPORTED_LOCKS = ("npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
                     "bun.lock", "bun.lockb")
REGISTRY = "https://registry.npmjs.org"


def read_json(path):
    """Read a JSON file that must contain an object."""

    data = json.loads(path.read_text(encoding="utf-8"))

    if not isinstance(data, dict):
        raise ValueError(f"{path.name} must contain a JSON object.")

    return data


def check_package(path, entry):
    """Check that one locked package is the one its name claims."""

    name = entry.get("name") or path.split("node_modules/")[-1]
    version = entry.get("version")
    file_name = f"{name.split('/')[-1]}-{version}.tgz"
    expected = f"{REGISTRY}/{name}/-/{file_name}"

    if entry.get("resolved") != expected:
        raise ValueError(
            f"{name}@{version} does not come from its normal npm address."
        )


def check_lock_file(package_file):
    """Compare package.json with its lock file.

    Return True if the lock file lists any packages.
    """

    lock_file = package_file.with_name("package-lock.json")

    for name in UNSUPPORTED_LOCKS:
        if package_file.with_name(name).exists():
            raise ValueError(f"{name} is not supported. Use package-lock.json.")

    if not lock_file.exists():
        raise ValueError(f"No package-lock.json next to {package_file}.")

    package = read_json(package_file)
    packages = read_json(lock_file).get("packages")

    if not isinstance(packages, dict) or "" not in packages:
        raise ValueError("package-lock.json is too old. Run npm install.")

    for field in DEPENDENCY_FIELDS:
        if (package.get(field) or {}) != (packages[""].get(field) or {}):
            raise ValueError(
                f"package-lock.json does not match package.json ({field})."
            )

    installed = {path: entry for path, entry in packages.items() if path}

    for path, entry in installed.items():
        check_package(path, entry)

    return bool(installed)


def find_lock_files(root, app):
    """Check every package.json in the app and list lock files to scan."""

    root = Path(root)
    package_files = [
        path for path in sorted((root / app).rglob("package.json"))
        if "node_modules" not in path.relative_to(root).parts
    ]

    if not package_files:
        raise ValueError(f"No package.json found in {app}.")

    return [
        path.with_name("package-lock.json").relative_to(root).as_posix()
        for path in package_files if check_lock_file(path)
    ]
