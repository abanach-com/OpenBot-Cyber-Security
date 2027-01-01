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

    def test_tls_verification_in_requests_api_imports(self):
        source = """import requests
import requests.api as api
from requests import api as client
from requests.api import request as send
requests.api.get(url, verify=False)
api.head(url, verify=False)
client.post(url, **{'verify': False})
send('GET', url, verify=False)
api.get(url, verify=True)
api.get(url, verify=policy)
from other.api import get
get(url, verify=False)
def inspect(api):
    api.get(url, verify=False)
"""
        report = source_review.review(self.sample("client.py", source))
        self.assertTrue(report["complete"])
        findings = report["files"][0]["findings"]
        self.assertEqual([(item["rule"], item["line"]) for item in findings], [
            ("PY-TLS-VERIFY-DISABLED", line) for line in (5, 6, 7, 8)
        ])

    def test_tls_verification_on_new_requests_sessions(self):
        source = """import requests as web
from requests.sessions import Session as Client
web.Session().get(url,
                  verify=False)
Client().request('POST', url, **{'verify': False})
web.sessions.session().send(prepared, verify=False)
web.session().head(url, verify=True)
web.Session().put(url, verify=policy)
web.Session().close(verify=False)
web.Session(invalid=True).get(url, verify=False)
other.Session().get(url, verify=False)
def inspect(Client):
    Client().get(url, verify=False)
Client = other_factory
Client().get(url, verify=False)
"""
        report = source_review.review(self.sample("client.py", source))
        self.assertTrue(report["complete"])
        findings = report["files"][0]["findings"]
        self.assertEqual([(item["rule"], item["line"]) for item in findings], [
            ("PY-TLS-VERIFY-DISABLED", line) for line in (4, 5, 6)
        ])

    def test_tls_verification_on_context_managed_requests_sessions(self):
        source = """from requests.sessions import Session as Client
with Client() as session, other() as log:
    session.get(url,
                verify=False)
    session.send(prepared, **{'verify': False})
    session.get(url, verify=True)
    log.get(url, verify=False)
    session.close(verify=False)
    def query():
        return session.head(url, verify=False)
    query()
    session = log
    session.get(url, verify=False)
with other.Session() as session:
    session.get(url, verify=False)
with Client(invalid=True) as session:
    session.get(url, verify=False)
with Client() as Client:
    Client.request('GET', url, verify=False)
"""
        report = source_review.review(self.sample("client.py", source))
        self.assertTrue(report["complete"])
        self.assertEqual([(item["rule"], item["line"]) for item in report["files"][0]["findings"]], [
            ("PY-TLS-VERIFY-DISABLED", line) for line in (4, 5, 10, 19)
        ])

    def test_tls_verification_on_assigned_requests_sessions(self):
        source = """import requests
from requests.sessions import Session as Client
first = second = requests.Session()
first.get(url, verify=False)
second: object
second.send(prepared, **{'verify': False})
first = other_client
first.get(url, verify=False)
client: object = Client()
client.head(url, verify=True)
client.head(url, verify=False)
if (Client := Client()):
    Client.get(url, verify=False)
client = other.Session()
client.get(url, verify=False)
second.close(verify=False)
"""
        report = source_review.review(self.sample("client.py", source))
        self.assertTrue(report["complete"])
        self.assertEqual([(item["rule"], item["line"]) for item in report["files"][0]["findings"]], [
            ("PY-TLS-VERIFY-DISABLED", line) for line in (4, 6, 11, 13)
        ])

    def test_requests_session_verification_setting(self):
        source = """from requests import Session as Client
session = Client()
session.verify = False
session.verify = True
session.verify = 'trusted.pem'
session.verify = policy
session.verify = 0
session.verify: bool
with Client() as other:
    other.verify: bool = False
session.verify = session = False
session.verify = False
session = Client()
session = session.verify = False
def configure(session):
    session.verify = False
foreign = other_library.Session()
foreign.verify = False
"""
        report = source_review.review(self.sample("client.py", source))
        self.assertTrue(report["complete"])
        self.assertEqual([(item["rule"], item["line"]) for item in report["files"][0]["findings"]], [
            ("PY-TLS-VERIFY-DISABLED", line) for line in (3, 10, 11)
        ])

    def test_tls_verification_in_unpacked_keyword_mappings(self):
        path = self.sample("client.py", """import requests as web
from httpx import Client
raise RuntimeError('review must never execute this file')
web.get(url, **{
    'verify': False,
})
Client(**{**defaults, 'verify': False})
web.head(url, **{'verify': False, 'timeout': 5}, **extra)
""")
        report = source_review.review(path)
        self.assertTrue(report["complete"])
        findings = report["files"][0]["findings"]
        self.assertEqual([(item["rule"], item["line"]) for item in findings], [
            ("PY-TLS-VERIFY-DISABLED", 5),
            ("PY-TLS-VERIFY-DISABLED", 7),
            ("PY-TLS-VERIFY-DISABLED", 8),
        ])

    def test_tls_mapping_overrides_and_unrelated_calls(self):
        path = self.sample("client.py", """import requests
requests.get(url, **{'verify': False, **{'verify': True}})
requests.get(url, **{'verify': False, **runtime})
requests.get(url, **{'verify': False, computed_key: setting})
requests.get(url, **{'verify': 'local-ca.pem'})
requests.get(url, **{'verify': flag})
requests.get(url, **{'verify': False}, verify=True)
requests.get(url, **{'verify': False, None: 'not a keyword'})
requests.get(url, {'verify': False})
other.get(url, **{'verify': False})
""")
        report = source_review.review(path)
        self.assertTrue(report["complete"])
        self.assertEqual(report["files"][0]["status"], "clean")

    def test_tls_parameter_shadows_import_only_in_its_scope(self):
        path = self.sample("client.py", """from httpx import Client
def build(Client):
    def nested():
        return Client(**{'verify': False})
    return nested()
build(dict)
Client(**{'verify': False})
factory = lambda *, Client: Client(**{'verify': False})
async def local(Client, /):
    return Client(**{'verify': False})
def configured(Client=Client(**{'verify': False})):
    return Client(verify=False)
""")
        report = source_review.review(path)
        self.assertTrue(report["complete"])
        self.assertEqual([item["line"] for item in report["files"][0]["findings"]], [7, 11])

    def test_duplicate_keyword_is_still_present_after_unknown_dict_override(self):
        path = self.sample("client.py", """import httpx
options = {}
httpx.Client(**{'verify': False}, **{'verify': True, **options})
httpx.Client(**{**{'verify': True}, key: flag}, verify=False)
httpx.Client(**{'timeout': 1, 'verify': False}, **{'timeout': 2, **options})
httpx.Client(**{'verify': False}, **options)
""")
        report = source_review.review(path)
        self.assertTrue(report["complete"])
        self.assertEqual([item["line"] for item in report["files"][0]["findings"]], [6])

    def test_tls_local_imports_assignments_and_comprehension_targets(self):
        path = self.sample("client.py", """def local():
    from httpx import Client
    settings = [Client(**{'verify': False}) for Client in constructors]
    return Client(**{'verify': False})
def unrelated():
    return Client(**{'verify': False})
from httpx import AsyncClient as factory
factory = factory(**{'verify': False})
factory(**{'verify': False})
""")
        report = source_review.review(path)
        self.assertTrue(report["complete"])
        self.assertEqual([item["line"] for item in report["files"][0]["findings"]], [4, 8])

    def test_tls_binding_does_not_cross_sibling_branches(self):
        source = """def build(offline):
    from httpx import Client
    if offline:
        Client = dict
        return Client(**{'verify': False})
    else:
        return Client(verify=False)
"""
        report = source_review.review(self.sample("client.py", source))
        self.assertTrue(report["complete"])
        self.assertEqual([item["line"] for item in report["files"][0]["findings"]], [7])

    def test_tls_closure_uses_import_visible_at_local_call(self):
        prefix = ("from httpx import Client\n\n"
                  "def make_client():\n    return Client(verify=False)\n")
        for suffix, lines in [
            ("make_client()\nClient = dict\n", [4]),
            ("Client = dict\nmake_client()\n", []),
            ("make_client()\nClient = dict\nmake_client()\n", [4]),
        ]:
            with self.subTest(suffix=suffix):
                report = source_review.review(self.sample("client.py", prefix + suffix))
                self.assertTrue(report["complete"])
                self.assertEqual([f["line"] for f in report["files"][0]["findings"]], lines)

    def test_returning_branch_does_not_restore_import_after_join(self):
        source = """def build(offline):
    from httpx import Client
    if offline:
        Client = dict
    else:
        return Client(**{'verify': False})
    return Client(**{'verify': False})
"""
        report = source_review.review(self.sample("client.py", source))
        self.assertEqual([f["line"] for f in report["files"][0]["findings"]], [6])

    def test_local_definition_replaces_tls_import_after_its_defaults(self):
        for definition in ["def Client(**options): return options", "class Client: pass"]:
            with self.subTest(definition=definition):
                source = f"from httpx import Client\n{definition}\nClient(**{{'verify': False}})\n"
                report = source_review.review(self.sample("client.py", source))
                self.assertEqual(report["files"][0]["status"], "clean")
        source = """from httpx import Client
def Client(default=Client(verify=False), **options): return options
Client(**{'verify': False})
"""
        report = source_review.review(self.sample("client.py", source))
        self.assertEqual([f["line"] for f in report["files"][0]["findings"]], [2])

    def test_returning_handler_keeps_the_successful_tls_binding(self):
        source = """def build(action):
    from httpx import Client
    try:
        action()
    except OSError:
        Client = dict
        return Client()
    return Client(verify=False)
"""
        report = source_review.review(self.sample("client.py", source))
        self.assertTrue(report["complete"])
        self.assertEqual([f["line"] for f in report["files"][0]["findings"]], [8])

    def test_try_else_handler_and_finally_bindings(self):
        source = """from httpx import Client
try:
    work()
except OSError as Client:
    Client(**{'verify': False})
except ValueError:
    Client(verify=False)
else:
    Client(**{'verify': False})
finally:
    Client(verify=False)
    Client = dict
Client(verify=False)
"""
        report = source_review.review(self.sample("client.py", source))
        self.assertEqual([f["line"] for f in report["files"][0]["findings"]], [7, 9, 11])

    def test_finally_observes_a_returning_path_without_restoring_it_afterward(self):
        source = """def build(action):
    from httpx import Client
    try:
        action()
    except OSError:
        return
    else:
        Client = dict
    finally:
        Client(verify=False)
    return Client(verify=False)
"""
        report = source_review.review(self.sample("client.py", source))
        self.assertEqual([f["line"] for f in report["files"][0]["findings"]], [10])

    def test_zero_iterations_and_separate_match_cases_preserve_an_import(self):
        source = """from httpx import Client
for item in items:
    Client = dict
Client(verify=False)
from httpx import Client
match mode:
    case "local": Client = dict
    case "remote": Client(**{'verify': False})
    case Client: Client(verify=False)
"""
        report = source_review.review(self.sample("client.py", source))
        self.assertEqual([f["line"] for f in report["files"][0]["findings"]], [4, 8])

    def test_annotated_and_inline_assignments_evaluate_the_previous_binding(self):
        for assignment in ("Client: object = Client(verify=False)", "(Client := Client(verify=False))"):
            with self.subTest(assignment=assignment):
                source = f"from httpx import Client\nClient: object\n{assignment}\nClient(verify=False)"
                report = source_review.review(self.sample("client.py", source))
                self.assertEqual([f["line"] for f in report["files"][0]["findings"]], [3])

    def test_method_can_reference_a_later_module_import(self):
        source = """class Factory:
    def create(self):
        return Client(verify=False)
from httpx import Client
"""
        report = source_review.review(self.sample("client.py", source))
        self.assertEqual([f["line"] for f in report["files"][0]["findings"]], [3])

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

    def test_flask_from_mapping_binds_named_mapping_before_cookie_keywords(self):
        path = self.sample("app.py", """app.config.from_mapping(mapping={
    'SESSION_COOKIE_SECURE': False,
    'CSRF_COOKIE_SECURE': False,
}, SESSION_COOKIE_SECURE=True)
config.from_mapping(SESSION_COOKIE_HTTPONLY=True, mapping={'SESSION_COOKIE_HTTPONLY': False})
config.from_mapping(**{'mapping': {'SESSION_COOKIE_HTTPONLY': False}})
config.from_mapping(mapping={'SESSION_COOKIE_SECURE': False}, **overrides)
config.from_mapping(mapping=defaults, **overrides, SESSION_COOKIE_SECURE=False)
config.from_mapping({}, mapping={'CSRF_COOKIE_SECURE': False})
config.from_mapping(mapping={'CSRF_COOKIE_SECURE': False}, **{'mapping': defaults})
config.update(mapping={'SESSION_COOKIE_SECURE': False})
other.from_mapping(mapping={'SESSION_COOKIE_SECURE': False})
""")
        report = source_review.review(path)
        self.assertTrue(report["complete"])
        findings = report["files"][0]["findings"]
        expected = [(3, "CSRF_COOKIE_SECURE"), (6, "SESSION_COOKIE_HTTPONLY"), (8, "SESSION_COOKIE_SECURE")]
        self.assertEqual([item["line"] for item in findings], [line for line, _ in expected])
        for item, (_, flag) in zip(findings, expected):
            self.assertEqual(item["rule"], "WEB-COOKIE-FLAG-DISABLED")
            self.assertIn(flag, item["remediation"])

    def test_config_call_positional_unpacking_preserves_flags_in_valid_calls(self):
        path = self.sample("app.py", """config.from_mapping({}, *(), SESSION_COOKIE_SECURE=False)
config.update({}, *(), SESSION_COOKIE_HTTPONLY=False)
config.from_mapping(*[], mapping={'CSRF_COOKIE_SECURE': False})
config.from_mapping(*({},), mapping={'CSRF_COOKIE_SECURE': False}, SESSION_COOKIE_SECURE=False)
config.update(*({}, {}), SESSION_COOKIE_SECURE=False)
config.from_mapping({}, *args, SESSION_COOKIE_SECURE=False)
""")
        report = source_review.review(path)
        self.assertTrue(report["complete"])
        findings = report["files"][0]["findings"]
        self.assertEqual([(item["rule"], item["line"]) for item in findings], [
            ("WEB-COOKIE-FLAG-DISABLED", line) for line in (1, 2, 3, 6)
        ])

    def test_cookie_flags_in_in_place_config_updates(self):
        path = self.sample("app.py", """app.config |= {
    'SESSION_COOKIE_SECURE': False,
    'SESSION_COOKIE_HTTPONLY': True,
}
config |= {**defaults, 'SESSION_COOKIE_HTTPONLY': False}
config |= {'CSRF_COOKIE_SECURE': False, **overrides}
config |= {'CSRF_COOKIE_SECURE': False, 'CSRF_COOKIE_SECURE': True}
config |= {'SESSION_COOKIE_SECURE': policy}
config |= {'SESSION_COOKIE_SECURE': 0}
other |= {'SESSION_COOKIE_SECURE': False}
app.config | {'SESSION_COOKIE_SECURE': False}
""")
        report = source_review.review(path)
        self.assertTrue(report["complete"])
        self.assertEqual(report["counts"], {"candidate": 1, "clean": 0, "unchecked": 0})
        findings = report["files"][0]["findings"]
        self.assertEqual([(item["rule"], item["line"]) for item in findings], [
            ("WEB-COOKIE-FLAG-DISABLED", 2), ("WEB-COOKIE-FLAG-DISABLED", 5),
        ])
        self.assertIn("SESSION_COOKIE_SECURE", findings[0]["remediation"])
        self.assertIn("SESSION_COOKIE_HTTPONLY", findings[1]["remediation"])

    def test_cookie_flags_in_literal_pair_updates(self):
        path = self.sample("app.py", """app.config.update([
    ('SESSION_COOKIE_SECURE', False),
    ['SESSION_COOKIE_HTTPONLY', True],
    ['SESSION_COOKIE_HTTPONLY', False],
])
config |= (['CSRF_COOKIE_SECURE',
            False],)
config.update([('SESSION_COOKIE_SECURE', False)], SESSION_COOKIE_SECURE=True)
config |= [('SESSION_COOKIE_SECURE', False), ('SESSION_COOKIE_SECURE', True)]
config.update([('SESSION_COOKIE_SECURE', False), *overrides])
config |= [('CSRF_COOKIE_SECURE', False), (key, enabled)]
config.update([('SESSION_COOKIE_SECURE',), ('CSRF_COOKIE_SECURE', False)])
config.update(**[('CSRF_COOKIE_SECURE', False)])
other.update([('SESSION_COOKIE_SECURE', False)])
config | [('CSRF_COOKIE_SECURE', False)]
""")
        report = source_review.review(path)
        self.assertTrue(report["complete"])
        findings = report["files"][0]["findings"]
        expected = [(2, "SESSION_COOKIE_SECURE"), (4, "SESSION_COOKIE_HTTPONLY"),
                    (7, "CSRF_COOKIE_SECURE")]
        self.assertEqual([item["line"] for item in findings], [line for line, _ in expected])
        for finding, (_, flag) in zip(findings, expected):
            self.assertEqual(finding["rule"], "WEB-COOKIE-FLAG-DISABLED")
            self.assertIn(flag, finding["remediation"])

    def test_cookie_pair_with_dynamic_key_only_obscures_earlier_settings(self):
        path = self.sample("app.py", """app.config.update([
    ("SESSION_COOKIE_HTTPONLY", False),
    (setting_name, default_value),
    ("SESSION_COOKIE_SECURE", False),
])
config |= ([options.key, enabled], ["CSRF_COOKIE_SECURE", False])
config.update([(names[0], enabled), ("SESSION_COOKIE_SECURE", False)], SESSION_COOKIE_SECURE=True)
config |= [("SESSION_COOKIE_SECURE", False), (choose_key(), enabled)]
config.update([([], enabled), ("SESSION_COOKIE_SECURE", False)])
""")
        report = source_review.review(path)
        self.assertTrue(report["complete"])
        findings = report["files"][0]["findings"]
        self.assertEqual([(item["rule"], item["line"]) for item in findings], [
            ("WEB-COOKIE-FLAG-DISABLED", 4), ("WEB-COOKIE-FLAG-DISABLED", 6),
        ])
        self.assertIn("SESSION_COOKIE_SECURE", findings[0]["remediation"])
        self.assertIn("CSRF_COOKIE_SECURE", findings[1]["remediation"])

    def test_starred_pairs_preserve_cookie_setting_order(self):
        source = """app.config.update([
    ("SESSION_COOKIE_HTTPONLY", False),
    *defaults,
    ("SESSION_COOKIE_SECURE", False),
])
config |= (*[*(("CSRF_COOKIE_SECURE", False),)],)
config.update([("SESSION_COOKIE_SECURE", False), *overrides])
config |= [("SESSION_COOKIE_SECURE", False), *[("SESSION_COOKIE_SECURE", True)]]
config.update([*defaults, ("SESSION_COOKIE_SECURE", False)], SESSION_COOKIE_SECURE=True)
config.update([*[("bad",)], ("SESSION_COOKIE_SECURE", False)])
config |= [*42, ("CSRF_COOKIE_SECURE", False)]
"""
        report = source_review.review(self.sample("settings.py", source))
        self.assertTrue(report["complete"])
        findings = report["files"][0]["findings"]
        self.assertEqual([(item["rule"], item["line"]) for item in findings], [
            ("WEB-COOKIE-FLAG-DISABLED", 4), ("WEB-COOKIE-FLAG-DISABLED", 6),
        ])
        self.assertIn("SESSION_COOKIE_SECURE", findings[0]["remediation"])
        self.assertIn("CSRF_COOKIE_SECURE", findings[1]["remediation"])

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

    def test_nginx_hash_in_argument_preserves_the_next_directive(self):
        path = self.sample("site.conf", """server {
    set $help /docs#start; # autoindex on;
    # autoindex on;
    autoindex on;
}
""")
        report = source_review.review(path)
        self.assertTrue(report["complete"])
        findings = report["files"][0]["findings"]
        self.assertEqual([(item["rule"], item["line"]) for item in findings],
                         [("NGINX-AUTOINDEX-ENABLED", 4)])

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
