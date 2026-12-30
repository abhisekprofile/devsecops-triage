"""Unit tests for the lock file checks."""

import json
import tempfile
import unittest
from pathlib import Path

from triage.lockfile import find_lock_files


def locked(name="lodash", version="4.18.1", **changes):
    """Build one normal package-lock.json entry."""

    short_name = name.split("/")[-1]

    return {
        "version": version,
        "resolved": f"https://registry.npmjs.org/{name}/-/"
                    f"{short_name}-{version}.tgz",
        **changes
    }


class TestLockFiles(unittest.TestCase):

    def check(self, dependencies, packages, extra_file=None):
        """Write a small app to a temporary folder and check it."""

        with tempfile.TemporaryDirectory() as folder:
            app = Path(folder, "demo-app")
            app.mkdir()
            Path(app, "package.json").write_text(
                json.dumps({"dependencies": dependencies}), encoding="utf-8")

            if packages is not None:
                Path(app, "package-lock.json").write_text(
                    json.dumps({"packages": packages}), encoding="utf-8")

            if extra_file:
                Path(app, extra_file).write_text("{}", encoding="utf-8")

            return find_lock_files(folder, "demo-app")

    def test_accepts_a_matching_lock_file(self):
        wanted = {"lodash": "4.18.1", "@scope/tool": "1.0.0"}
        result = self.check(wanted, {
            "": {"dependencies": wanted},
            "node_modules/lodash": locked(),
            "node_modules/@scope/tool": locked("@scope/tool", "1.0.0"),
            "node_modules/a/node_modules/lodash": locked(version="4.17.21")
        })

        self.assertEqual(result, ["demo-app/package-lock.json"])

    def test_app_without_packages_has_nothing_to_scan(self):
        self.assertEqual(self.check({}, {"": {}}), [])

    def test_rejects_a_missing_lock_file(self):
        with self.assertRaisesRegex(ValueError, "No package-lock.json"):
            self.check({"lodash": "4.18.1"}, None)

    def test_rejects_an_outdated_lock_file(self):
        with self.assertRaisesRegex(ValueError, "does not match"):
            self.check({"lodash": "4.17.11"}, {
                "": {"dependencies": {"lodash": "4.18.1"}},
                "node_modules/lodash": locked()
            })

    def test_rejects_a_package_from_another_address(self):
        addresses = (
            "https://evil.example/lodash-4.18.1.tgz",
            "https://registry.npmjs.org/lodash/-/lodash-4.17.11.tgz",
            "https://registry.npmjs.org/other/-/lodash-4.18.1.tgz",
            None
        )

        for address in addresses:
            with self.subTest(address=address):
                with self.assertRaisesRegex(ValueError, "normal npm address"):
                    self.check({}, {
                        "": {},
                        "node_modules/lodash": locked(resolved=address)
                    })

    def test_rejects_other_lock_files(self):
        with self.assertRaisesRegex(ValueError, "not supported"):
            self.check({}, {"": {}}, extra_file="npm-shrinkwrap.json")

    def test_rejects_a_missing_app(self):
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaisesRegex(ValueError, "No package.json"):
                find_lock_files(folder, "demo-app")


if __name__ == "__main__":
    unittest.main()
