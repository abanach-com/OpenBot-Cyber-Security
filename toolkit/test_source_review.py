# SPDX-License-Identifier: MIT
"""Offline regression tests for the standalone imported source reviewer."""

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


SCRIPT = Path(__file__).resolve().parents[1] / "agents/appsec/files/source_review.py"
SPEC = importlib.util.spec_from_file_location("source_review", SCRIPT)
source_review = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(source_review)


class SourceReviewTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()

    def sample(self, name, contents):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(contents.encode("utf-8") if isinstance(contents, str) else contents)
        return path

    def test_tls_aliases_and_line_numbers_without_source_execution(self):
        path = self.sample("client.py", """import requests as web
from httpx import Client as ClientFactory
import ssl
raise RuntimeError('supplied source must never run')
web.get('https://example.invalid',
        verify=False)
ClientFactory(verify=False)
ssl._create_unverified_context()
""")
        result = source_review.review(path)
        self.assertTrue(result["complete"])
        findings = result["files"][0]["findings"]
        self.assertEqual([(item["rule"], item["file"], item["line"]) for item in findings], [
            ("PY-TLS-VERIFY-DISABLED", "client.py", 6),
            ("PY-TLS-VERIFY-DISABLED", "client.py", 7),
            ("PY-TLS-VERIFY-DISABLED", "client.py", 8),
        ])
        self.assertIn("trusted CA bundle", findings[0]["remediation"])
        self.assertIn("create_default_context", findings[2]["remediation"])
        self.assertNotIn("example.invalid", json.dumps(result))

    def test_flask_and_django_cookie_settings(self):
        self.sample("web/app.py", """from flask import Flask
app = Flask(__name__)
app.config['SESSION_COOKIE_SECURE'] = False
app.config.update(SESSION_COOKIE_HTTPONLY=False)
""")
        self.sample("web/settings.py", """SESSION_COOKIE_SECURE = True
CSRF_COOKIE_SECURE: bool = False
""")
        files = source_review.review(self.root)["files"]
        self.assertEqual([item["file"] for item in files], ["web/app.py", "web/settings.py"])
        self.assertEqual([[match["line"] for match in item["findings"]] for item in files], [[3, 4], [2]])
        for item, keys in zip(files, [("SESSION_COOKIE_SECURE", "SESSION_COOKIE_HTTPONLY"),
                                     ("CSRF_COOKIE_SECURE",)]):
            self.assertEqual(item["status"], "candidate")
            for match, key in zip(item["findings"], keys):
                self.assertEqual(match["rule"], "WEB-COOKIE-FLAG-DISABLED")
                self.assertIn(f"{key} to True", match["remediation"])

    def test_flask_cookie_flags_in_literal_mappings(self):
        for method in ("update", "from_mapping"):
            with self.subTest(method=method):
                path = self.sample("app.py", f"""raise RuntimeError('review must stay offline')
app.config.{method}({{
    'SESSION_COOKIE_HTTPONLY': False,
    'SESSION_COOKIE_SECURE': True,
    'DEBUG': False,
}})
other.{method}({{'SESSION_COOKIE_SECURE': False}})
""")
                report = source_review.review(path)
                self.assertTrue(report["complete"])
                result = report["files"][0]
                self.assertEqual(result["status"], "candidate")
                self.assertEqual([(f["rule"], f["line"]) for f in result["findings"]],
                                 [("WEB-COOKIE-FLAG-DISABLED", 3)])
                self.assertIn("SESSION_COOKIE_HTTPONLY", result["findings"][0]["remediation"])

    def test_flask_mapping_overrides_and_unknown_values(self):
        path = self.sample("app.py", """config.update({'SESSION_COOKIE_SECURE': False}, SESSION_COOKIE_SECURE=True)
config.update({'SESSION_COOKIE_SECURE': False, 'SESSION_COOKIE_SECURE': True})
config.from_mapping({'SESSION_COOKIE_SECURE': False, **overrides})
config.update({'SESSION_COOKIE_SECURE': False, computed_key: True})
config.update({'SESSION_COOKIE_SECURE': False}, **overrides)
config.update({'SESSION_COOKIE_SECURE': False}, SESSION_COOKIE_SECURE=setting)
config.from_mapping({**defaults, 'SESSION_COOKIE_SECURE': False})
config.update({'SESSION_COOKIE_SECURE': True}, **{'SESSION_COOKIE_SECURE': False})
config.update(SESSION_COOKIE_SECURE=False, **other_settings)
config.update(**{'SESSION_COOKIE_SECURE': False}, **other_settings)
config.from_mapping({'SESSION_COOKIE_SECURE': False, **{'SESSION_COOKIE_SECURE': True}})
""")
        report = source_review.review(path)
        self.assertTrue(report["complete"])
        self.assertEqual([f["line"] for f in report["files"][0]["findings"]], [7, 8, 9, 10])

    def test_nginx_nested_directive_comments_quotes_and_map(self):
        path = self.sample("site.conf", """map $arg_mode $listing {
    autoindex on;
}
server {
    # autoindex on;
    set $listing_text 'autoindex on;';
    root /srv/${site};
    location /static/ {
        autoindex "on";
    }
}
""")
        result = source_review.review(path)["files"][0]
        self.assertEqual(result["status"], "candidate")
        self.assertEqual(result["findings"], [{
            "rule": "NGINX-AUTOINDEX-ENABLED", "file": "site.conf", "line": 9,
            "remediation": "Set autoindex off in the applicable context and verify the effective configuration.",
        }])

    def test_nginx_autoindex_accepts_case_insensitive_flags(self):
        for flag, status in (("ON", "candidate"), ("'oN'", "candidate"),
                             ("OFF", "clean"), ('"oFf"', "clean")):
            with self.subTest(flag=flag):
                path = self.sample("site.conf", f"server {{\n    autoindex {flag};\n}}\n")
                report = source_review.review(path)
                self.assertTrue(report["complete"])
                result = report["files"][0]
                self.assertEqual(result["status"], status)
                findings = [(item["rule"], item["line"]) for item in result["findings"]]
                expected = [("NGINX-AUTOINDEX-ENABLED", 2)] if status == "candidate" else []
                self.assertEqual(findings, expected)

    def test_clean_examples_do_not_follow_includes(self):
        self.sample("safe.py", """import requests
import ssl
from flask import Flask
app = Flask(__name__)
requests.get('https://example.invalid', verify=True)
requests.get('https://example.invalid', verify='trust-store.pem')
ssl.create_default_context()
other(verify=False)
app.config['SESSION_COOKIE_SECURE'] = True
app.config['SESSION_COOKIE_HTTPONLY'] = True
SESSION_COOKIE_SECURE = True
untouched = 'requests.get(verify=False)'
""")
        self.sample("nginx.conf", """# autoindex on;
include missing.conf;
server { location / { autoindex off; } }
""")
        result = source_review.review(self.root)
        self.assertTrue(result["complete"])
        self.assertEqual(result["counts"], {"candidate": 0, "clean": 2, "unchecked": 0})
        self.assertTrue(all(not item["findings"] for item in result["files"]))

    def test_unsupported_malformed_and_non_utf8_are_unchecked(self):
        samples = {
            "other.js": ("throw new Error();", "unsupported file type"),
            "apache.conf": ("Options Indexes\n", "incomplete nginx block or directive"),
            "other.conf": ("other value;", "unsupported .conf format (no nginx directive recognized)"),
            "broken.py": ("def f(\n", "Python syntax error"),
            "binary.py": (b"\xff", "input is not valid UTF-8"),
            "nginx.conf": ("http { autoindex on;", "incomplete nginx block or directive"),
            "broken.nginx": ("server { autoindex maybe; }", "invalid nginx autoindex directive"),
        }
        for name, (payload, reason) in samples.items():
            with self.subTest(name=name):
                result = source_review.review(self.sample(name, payload))
                self.assertFalse(result["complete"])
                self.assertEqual(result["files"], [{"file": name, "status": "unchecked", "reason": reason}])

    def test_missing_empty_and_unreadable_inputs(self):
        self.assertEqual(source_review.review(self.root / "missing.py")["counts"]["unchecked"], 1)
        self.assertEqual(source_review.review(self.root)["files"][0]["reason"], "directory contains no files")
        path = self.sample("unreadable.py", "pass\n")
        with patch.object(source_review.os, "open", side_effect=PermissionError):
            self.assertEqual(source_review.review(path)["files"][0]["reason"], "unable to read input")

    def test_file_size_and_total_read_budgets(self):
        oversized = self.sample("large.py", b" " * (source_review.MAX_FILE_BYTES + 1))
        with patch.object(source_review, "read_file") as read_file:
            self.assertEqual(source_review.review(oversized)["counts"]["unchecked"], 1)
            read_file.assert_not_called()
        oversized.unlink()
        self.sample("one.py", "pass\n")
        self.sample("two.py", "pass\n")
        with patch.object(source_review, "MAX_TOTAL_BYTES", 5):
            result = source_review.review(self.root)
        self.assertEqual(result["counts"], {"candidate": 0, "clean": 1, "unchecked": 1})
        self.assertFalse(result["complete"])

    def test_entry_depth_and_findings_limits(self):
        self.sample("src/deep/module.py", "pass\n")
        self.sample("ordinary.py", "pass\n")
        repeated = self.sample("fixture.conf", "autoindex on;\n" * 3)
        with patch.object(source_review, "MAX_ENTRIES", 1):
            result = source_review.review(self.root)
        self.assertIn("directory entry limit reached", [item.get("reason") for item in result["files"]])
        with patch.object(source_review, "MAX_DEPTH", 1):
            result = source_review.review(self.root)
        self.assertIn({"file": "src", "status": "unchecked", "reason": "directory depth limit reached"},
                      result["files"])
        with patch.object(source_review, "MAX_FINDINGS", 1):
            result = source_review.review(repeated)
        self.assertFalse(result["complete"])
        self.assertEqual(result["files"][0]["status"], "candidate")
        self.assertEqual(result["files"][0]["reason"], "finding limit reached")
        self.assertEqual(len(result["files"][0]["findings"]), 1)

    def test_links_and_linked_ancestors_are_not_read(self):
        target = self.sample("actual/source.py", "SESSION_COOKIE_SECURE = False\n")
        link = self.root / "pointer"
        if os.name == "nt":
            # A directory junction exercises Windows reparse points without
            # requiring the account privilege for creating symbolic links.
            subprocess.run(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                 "New-Item -ItemType Junction -Path $env:OPENBOT_TEST_LINK "
                 "-Target $env:OPENBOT_TEST_LINK_TARGET -ErrorAction Stop | Out-Null"],
                env={**os.environ, "OPENBOT_TEST_LINK": str(link),
                     "OPENBOT_TEST_LINK_TARGET": str(target.parent)},
                capture_output=True, check=True, timeout=10,
            )
        else:
            link.symlink_to(target.parent, target_is_directory=True)
        with patch.object(source_review, "read_file") as read_file:
            self.assertEqual(source_review.review(link)["files"][0]["status"], "unchecked")
            result = source_review.review(link / "source.py")
            self.assertEqual(result["files"][0]["reason"], "path crosses a symlink or reparse point")
            read_file.assert_not_called()

    @unittest.skipUnless(os.name == "nt", "Windows path semantics")
    def test_windows_network_and_device_paths_are_rejected_before_io(self):
        for raw in (r"\\example.invalid\share\input.py", r"\\.\NUL", r"C:\NUL.py"):
            with self.subTest(raw=raw), patch.object(Path, "lstat") as lstat:
                self.assertEqual(source_review.review(Path(raw))["counts"]["unchecked"], 1)
                lstat.assert_not_called()

    def test_cli_from_copied_import_payload(self):
        command = self.sample("workspace/imported/source_review.py", SCRIPT.read_bytes())
        safe = self.sample("inputs/safe.py", "SESSION_COOKIE_SECURE = True\n")
        candidate = self.sample("inputs/candidate.py", "SESSION_COOKIE_SECURE = False\n")
        self.sample("inputs/unsupported.js", "{}")
        cases = [(safe, 0, (0, 1, 0)), (candidate, 1, (1, 0, 0)), (safe.parent, 2, (1, 1, 1))]
        for path, code, counts in cases:
            with self.subTest(path=path):
                result = subprocess.run(
                    [sys.executable, "-I", "-B", "imported/source_review.py", str(path)],
                    cwd=command.parent.parent, capture_output=True, text=True, timeout=10,
                )
                self.assertEqual(result.returncode, code, result.stderr)
                self.assertEqual(tuple(json.loads(result.stdout)["counts"].values()), counts)


if __name__ == "__main__":
    unittest.main()
