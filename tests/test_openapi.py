"""Unit tests for the list of routes that ZAP tests."""

import json
import tempfile
import unittest
from pathlib import Path

from triage.openapi import check_routes, match_route


class TestCheckRoutes(unittest.TestCase):

    def check(self, code, paths):
        """Write a small app to a temporary folder and check its routes."""

        with tempfile.TemporaryDirectory() as folder:
            app = Path(folder, "demo-app")
            app.mkdir()
            Path(app, "server.js").write_text(code, encoding="utf-8")

            if paths is not None:
                Path(app, "openapi.json").write_text(
                    json.dumps({"paths": paths}), encoding="utf-8")

            return check_routes(folder)

    def test_accepts_listed_routes(self):
        code = "app.get('/items/:id', a)\napp.post(\"/items\", b)"
        paths = {"/items/{id}": {"get": {}}, "/items": {"post": {}}}

        self.assertEqual(
            self.check(code, paths),
            [("GET", "/items/{id}"), ("POST", "/items")])

    def test_rejects_a_route_that_is_not_listed(self):
        code = "app.get('/a', x)\napp.delete('/a', y)"

        with self.assertRaisesRegex(ValueError, "Missing.*DELETE /a"):
            self.check(code, {"/a": {"get": {}}})

    def test_rejects_a_missing_or_empty_list(self):
        for paths in (None, {}):
            with self.subTest(paths=paths):
                with self.assertRaises(ValueError):
                    self.check("", paths)


class TestMatchRoute(unittest.TestCase):

    def test_finds_the_route_behind_an_attacked_path(self):
        operations = [
            ("GET", "/items/{id}"), ("GET", "/items/all"),
            ("GET", "/items/under/{price}")
        ]
        cases = {
            "/items/all": "/items/all",
            "/items/1' OR 1=1": "/items/{id}",
            "/items/under/5'": "/items/under/{price}",
            "/other": "/other"
        }

        for path, expected in cases.items():
            with self.subTest(path=path):
                self.assertEqual(match_route(path, operations), expected)


if __name__ == "__main__":
    unittest.main()
