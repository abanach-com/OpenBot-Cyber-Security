# SPDX-License-Identifier: MIT
"""Offline behavioral tests for the defensive toolkit."""

import base64
import gzip
import hashlib
import json
import tempfile
import unittest
import zlib
from io import BytesIO, StringIO
from pathlib import Path
from unittest.mock import Mock, patch

from toolkit import (
    benchmark_harness, code_preaudit, dual_graph, evidence_verifier,
    guardrails, intel_feeds, knowledge_pack, vdp_reviewer,
)

DIGEST = "a" * 64


class CoverageTests(unittest.TestCase):
    def test_revision_and_evidence_control_coverage(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "ledger.sqlite"
            with dual_graph.Ledger(path) as ledger:
                root = ledger.asset("root_domain", "Example.test.")
                self.assertEqual(root, ledger.asset("root_domain", "example.test"))
                self.assertEqual(ledger.get_asset(root)["name"], "example.test")
                with self.assertRaises(ValueError):
                    ledger.asset("root_domain", "alpha bad.test")
                endpoint = ledger.asset("endpoint", "Example")
                ledger.link_assets(root, endpoint)
                self.assertEqual(ledger.children(root), [endpoint])
                self.assertIsNone(ledger.freeze_scope("m", "none", {}).percentage)
                self.assertEqual(ledger.freeze_scope("m", "r1", {
                    root: ["owner"], endpoint: ["config", "owner"],
                }).percentage, 0)
                with self.assertRaises(ValueError):
                    ledger.freeze_scope("m", "r1", {root: ["owner"]})
                ledger.record("m", "goal", "goal", "Inventory")
                ledger.record("m", "draft", "fact", "Owner status unknown")
                ledger.record("m", "work", "intent", "Review owner")
                ledger.link("m", "goal", "work", "spawns")
                ledger.set_review_status("m", "work", "blocked")
                with self.assertRaises(ValueError):
                    ledger.link("m", "work", "goal", "spawns")
                ledger.anchor("m", "r1", "draft", root, "owner", "unavailable")
                with self.assertRaises(ValueError):
                    ledger.anchor("m", "r1", "draft", root, "owner", "accepted")
                ledger.anchor("m", "r1", "draft", root, "owner", "accepted", DIGEST)
            with dual_graph.Ledger(path) as ledger:
                self.assertEqual(ledger.coverage("m", "r1").percentage, 50)
                self.assertEqual(ledger.pending("m")[0]["status"], "blocked")
                self.assertEqual(len(ledger.search("m", "OWNER")), 2)
                self.assertEqual(ledger.search("m", "%"), [])
                ledger.anchor("m", "r1", "draft", root, "owner", "stale")
                self.assertEqual(ledger.coverage("m", "r1").percentage, 0)
                self.assertEqual(
                    [item["status"] for item in ledger.check_history("m", "r1", root, "owner")],
                    ["unavailable", "accepted", "stale"],
                )


class GuardrailTests(unittest.TestCase):
    def test_scoped_artifact_and_deny_precedence(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            item = root / "report.json"
            item.write_text("{}", encoding="utf-8")
            allow = ["read:asset-1", "write:asset-1"]
            self.assertTrue(guardrails.allowed("read", "asset-1", allow, ["write:asset-1"]))
            self.assertFalse(guardrails.allowed("write", "asset-1", allow, ["write:asset-1"]))
            self.assertFalse(guardrails.allowed("read", "asset-2", allow, []))
            self.assertFalse(guardrails.allowed("read", "asset-1", "read:asset-11", []))
            self.assertEqual(guardrails.artifact_path(root, "report.json"), item.resolve())
            with self.assertRaises(ValueError):
                guardrails.artifact_path(root, "../report.json")
            with self.assertRaises(ValueError):
                guardrails.artifact_path(root, str(item))

    def test_destination_validation_is_pure_and_fail_closed(self):
        allow = ["reports.example.test", "*.example.test"]
        self.assertTrue(guardrails.destination_allowed(
            "https://reports.example.test/index", ["1.1.1.1"], allow, []))
        for url, addresses in [
            ("https://reports.example.test/", []),
            ("https://reports.example.test/", ["1.1.1.1", "127.0.0.1"]),
            ("https://reports.example.test/", ["::ffff:127.0.0.1"]),
            ("https://reports.example.test/", ["239.1.1.1"]),
            ("https://reports.example.test/", ["64:ff9b::7f00:1"]),
            ("https://[v1.example.test]/", ["1.1.1.1"]),
            ("https://reports.example.test:444/", ["1.1.1.1"]),
            ("https://user@reports.example.test/", ["1.1.1.1"]),
            ("https://example.test/", ["1.1.1.1"]),
            ("https://other.invalid/", ["1.1.1.1"]),
        ]:
            with self.subTest(url=url, addresses=addresses):
                self.assertFalse(guardrails.destination_allowed(url, addresses, allow, []))
        self.assertFalse(guardrails.destination_allowed(
            "https://reports.example.test/", ["1.1.1.1"], allow, ["reports.example.test"]))
        self.assertIn("UNTRUSTED", guardrails.frame("message"))
        self.assertNotEqual(guardrails.frame("message"), guardrails.frame("message"))


class EvidenceTests(unittest.TestCase):
    def test_decoded_quote_and_sanitized_exports(self):
        body = b"example evidence line"
        for coding, compressed in (
            ("gzip", gzip.compress(body, mtime=0)), ("deflate", zlib.compress(body)),
            ("deflate", zlib.compress(body)[2:-4]),
        ):
            entry = {"response": {
                "headers": [{"name": "Content-Encoding", "value": coding},
                            {"name": "Set-Cookie", "value": "session=private-value"}],
                "content": {"encoding": "base64", "text": base64.b64encode(compressed).decode()},
            }}
            archive = json.dumps({"log": {"entries": [entry]}}).encode()
            binding = evidence_verifier.bind(archive, 0, "response", "evidence line")
            self.assertEqual(binding.status, "matched")
            self.assertEqual(binding.source_digest, hashlib.sha256(archive).hexdigest())
            self.assertEqual(evidence_verifier.bind(archive, 0, "response", "evidence  line").status, "mismatched")
            self.assertEqual(evidence_verifier.bind(archive, 0, "response", "",).status, "unavailable")
            self.assertEqual(evidence_verifier.bind(archive, -1, "response", "evidence").status, "unavailable")
            finding = evidence_verifier.Finding("private-asset-name", "private-control-label", "high", binding)
            for output_format in ("json", "csv", "markdown", "sarif"):
                with self.subTest(output_format=output_format):
                    exported = evidence_verifier.export([finding, finding], output_format)
                    for private_text in ("private-", "evidence line", binding.source_digest):
                        self.assertNotIn(private_text, exported)
                    if output_format == "sarif":
                        result = json.loads(exported)
                        self.assertEqual(result["version"], "2.1.0")
                        self.assertEqual(len(result["runs"][0]["results"]), 1)

    def test_decoding_bounds_and_plain_har(self):
        with self.assertRaises(ValueError):
            evidence_verifier.decode_body(
                base64.b64encode(gzip.compress(b"x" * 100)).decode(), "base64", "gzip", limit=16)
        with self.assertRaises(ValueError):
            evidence_verifier.decode_body("%%%", "base64", "identity")
        # A plain-text HAR field already contains decoded text.
        self.assertEqual(evidence_verifier.decode_body("text", "", "gzip"), "text")


class IntakeTests(unittest.TestCase):
    def test_static_only_scan_and_blocklist(self):
        data = b'import subprocess as sp\nsp.run(["example"], shell=True)\n'
        digest = hashlib.sha256(data).hexdigest()
        result = code_preaudit.inspect_source("example.py", data, [digest])
        self.assertEqual(result.digest, digest)
        self.assertEqual(result.decision, "blocked")
        self.assertIn("process-execution", {item.rule for item in result.flags})
        self.assertEqual(code_preaudit.inspect_source("plain.txt", b"review notes").decision, "manual-review")
        self.assertEqual(code_preaudit.inspect_source("plain.py", b"pass").decision, "no-indicators")
        self.assertEqual(code_preaudit.inspect_source("invalid.py", b"def").decision, "manual-review")
        hooks = code_preaudit.inspect_source("init.sh", b"printf test | sh\n")
        self.assertIn("pipe-to-interpreter", {item.rule for item in hooks.flags})


class KnowledgeTests(unittest.TestCase):
    def test_default_catalog_and_rebuilt_conflicts(self):
        self.assertEqual({entry.source for entry in knowledge_pack.search()}, set(knowledge_pack.SOURCES))
        self.assertEqual(knowledge_pack.search("cwe-79")[0].identifier, "CWE-79")
        self.assertEqual(knowledge_pack.search("cwe-862")[0].identifier, "CWE-862")
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "pack.json"
            records = [{
                "source": "wstg", "identifier": "WSTG-ATHZ-03", "title": "Authorization check",
                "url": f"https://wstg.owasp.org/v4.2/sample-{case}/",
            } for case in range(2)]
            pack = {"version": 1, "entries": [], "conflicts": [records]}
            output.write_text(json.dumps(pack), encoding="utf-8")
            matches = knowledge_pack.search("authorization", path=output)
            self.assertEqual(len(matches), 2)
            self.assertTrue(all(entry.conflicted for entry in matches))
            pack["entries"] = [records[0]]
            output.write_text(json.dumps(pack), encoding="utf-8")
            with self.assertRaises(ValueError):
                knowledge_pack.search("authorization", path=output)


class AdvisoryTests(unittest.TestCase):
    def _run_cli_with_http_responses(self, arguments, *responses):
        replies = iter(responses)

        def connect(connection):
            connection.sock = Mock()
            connection.sock.makefile.return_value = BytesIO(next(replies))

        with (
            patch("urllib.request.getproxies", return_value={}),
            patch("http.client.HTTPSConnection.connect", autospec=True, side_effect=connect) as connect_https,
            patch("sys.argv", ["intel_feeds", *arguments]),
            patch("sys.stdout", new_callable=StringIO) as stdout,
            patch("sys.stderr", new_callable=StringIO) as stderr,
        ):
            status = intel_feeds.run(intel_feeds.main)

        self.assertEqual(connect_https.call_count, len(responses))
        return status, stdout.getvalue(), stderr.getvalue()

    @staticmethod
    def _http_ok(body):
        return f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\n\r\n".encode("ascii") + body

    def test_osv_cli_accepts_complete_http_responses(self):
        responses = {
            "content length": self._http_ok(b"{}"),
            "connection close": b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{}",
            "chunked": b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\n{\r\n1\r\n}\r\n0\r\n\r\n",
        }
        with patch.object(intel_feeds, "MAX_RESPONSE", 2):
            for framing, response in responses.items():
                with self.subTest(framing=framing):
                    result = self._run_cli_with_http_responses(("osv", "PyPI", "sample", "1.0"), response)
                    self.assertEqual(result, (0, "[]\n", ""))

    def test_osv_cli_rejects_incomplete_http_responses(self):
        arguments = ("osv", "PyPI", "sample", "1.0")
        first_page = self._http_ok(b'{"vulns":[{"id":"SAMPLE-1"}],"next_page_token":"next"}')
        responses = {
            "short body": b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n{}",
            "partial content": (
                b"HTTP/1.1 206 Partial Content\r\nContent-Length: 2\r\nContent-Range: bytes 0-1/20\r\n\r\n{}"
            ),
            "missing final chunk": b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n",
        }
        for framing, response in responses.items():
            for preceding_pages in ((), (first_page,)):
                with self.subTest(framing=framing, page=len(preceding_pages) + 1):
                    result = self._run_cli_with_http_responses(arguments, *preceding_pages, response)
                    self.assertEqual(result, (2, "", "Input or operation failed (ValueError).\n"))

    def test_osv_cli_preserves_body_limit_and_redirect_policy(self):
        arguments = ("osv", "PyPI", "sample", "1.0")
        with patch.object(intel_feeds, "MAX_RESPONSE", 2):
            result = self._run_cli_with_http_responses(arguments, self._http_ok(b"{ }"))
        self.assertEqual(result, (2, "", "Input or operation failed (ValueError).\n"))

        redirect = (
            b"HTTP/1.1 302 Found\r\nLocation: https://advisory.example/result\r\nContent-Length: 0\r\n\r\n"
        )
        result = self._run_cli_with_http_responses(arguments, redirect)
        self.assertEqual(result, (2, "", "Input or operation failed (HTTPError).\n"))

    def test_osv_collects_cves_from_primary_id_and_aliases(self):
        first_page = {"vulns": [
            {"id": "CVE-2000-9999"},
            {"id": "DISTRO-CVE-2000-9999", "aliases": ["CVE-2000-123", "DISTRO-CVE-2000-9999"],
             "related": ["CVE-2000-1111"], "upstream": ["CVE-2000-2222"]},
        ], "next_page_token": "second"}
        second_page = {"vulns": [
            {"id": "GHSA-0000-0000-0000", "aliases": ["CVE-2000-3333"], "modified": "2026-01-01"},
            {"id": "CVE-2001-2345", "aliases": ["CVE-2002-3456", "CVE-1999-1234", "CVE-2002-3456"]},
            {"id": "CVE-2003-1234", "withdrawn": "2026-01-01"},
        ]}
        tokens = []

        def fake_request(url, payload):
            self.assertEqual(url, intel_feeds.OSV_URL)
            token = payload.get("page_token")
            tokens.append(token)
            return {None: first_page, "second": second_page}[token]

        result = intel_feeds.osv("PyPI", "sample", "1.0", request=fake_request)
        self.assertEqual(tokens, [None, "second"])
        self.assertEqual(result, [
            {"id": "CVE-2000-9999", "cves": ["CVE-2000-9999"], "modified": None},
            {"id": "CVE-2001-2345", "cves": ["CVE-1999-1234", "CVE-2001-2345", "CVE-2002-3456"],
             "modified": None},
            {"id": "DISTRO-CVE-2000-9999", "cves": [], "modified": None},
            {"id": "GHSA-0000-0000-0000", "cves": ["CVE-2000-3333"], "modified": "2026-01-01"},
        ])

    def test_kev_validates_catalog_count_before_lookup(self):
        catalog = {"dateReleased": "2099-01-02T00:00:00.000Z", "vulnerabilities": [
            {"cveID": "CVE-2099-0001", "dateAdded": "2099-01-01"}
        ]}
        invalid_counts = [{}, {"count": None}, {"count": "1"}, {"count": 1.0},
                          {"count": True}, {"count": -1}, {"count": 0}, {"count": 2}]
        for count_field in invalid_counts:
            document = {**catalog, **count_field}
            for identifier in ("CVE-2099-0001", "CVE-2099-0002"):
                with self.subTest(count_field=count_field, identifier=identifier):
                    with self.assertRaisesRegex(ValueError, "KEV catalog count"):
                        intel_feeds.kev(identifier, request=lambda *_: document)

        empty_catalog = {**catalog, "count": 0, "vulnerabilities": []}
        with self.assertRaisesRegex(ValueError, "KEV catalog metadata is missing"):
            intel_feeds.kev("CVE-2099-0001", request=lambda *_: empty_catalog)

    def test_kev_cli_rejects_invalid_or_duplicate_record_ids_before_reporting(self):
        present = "CVE-2099-12345"
        absent = "CVE-2099-0002"
        valid = {"cveID": present, "dateAdded": "2099-01-01"}
        invalid_rows = [
            {}, {"cveID": None}, {"cveID": []}, {"cveID": "CVE-2099-123"},
            {"cveID": present.lower()}, {**valid, "dateAdded": "2099-01-02"},
        ]
        for invalid in invalid_rows:
            for rows in ([valid, invalid], [invalid, valid]):
                catalog = {"dateReleased": "2099-01-02", "count": len(rows), "vulnerabilities": rows}
                response = self._http_ok(json.dumps(catalog).encode())
                for query in (present, absent):
                    with self.subTest(rows=rows, query=query):
                        result = self._run_cli_with_http_responses(("kev", query), response)
                        self.assertEqual(result, (2, "", "Input or operation failed (ValueError).\n"))

    def test_epss_validates_both_probabilities(self):
        identifier = "CVE-2099-0001"
        row = {"cve": identifier, "epss": 0.25, "percentile": 0.75, "date": "2099-01-01"}

        def lookup(result_row):
            return intel_feeds.epss(
                identifier, request=lambda *_: {"status": "OK", "data": [result_row]}
            )

        invalid_values = (
            True, False, None, [], {}, "invalid", "NaN", "Infinity",
            -0.01, 1.01, "-0.01", "1.01", 10 ** 400,
        )
        for field in ("epss", "percentile"):
            for value in invalid_values:
                with self.subTest(field=field, value=value):
                    with self.assertRaises(ValueError):
                        lookup({**row, field: value})

        for score, percentile, expected in (
            (0, 1, (0.0, 1.0)),
            (1, 0, (1.0, 0.0)),
            (0.25, 0.75, (0.25, 0.75)),
            ("0.75", "0.25", (0.75, 0.25)),
            ("0", "1", (0.0, 1.0)),
        ):
            with self.subTest(score=score, percentile=percentile):
                result = lookup({**row, "epss": score, "percentile": percentile})
                self.assertEqual((result["epss"], result["percentile"]), expected)
                self.assertIsInstance(result["epss"], float)
                self.assertIsInstance(result["percentile"], float)

    def test_epss_cli_reports_oversized_integer_as_input_error(self):
        identifier = "CVE-2099-0001"
        document = {"status": "OK", "data": [{
            "cve": identifier, "epss": 10 ** 400, "percentile": "0.75", "date": "2099-01-01",
        }]}
        response = self._http_ok(json.dumps(document).encode())
        result = self._run_cli_with_http_responses(("epss", identifier), response)
        self.assertEqual(result, (2, "", "Input or operation failed (ValueError).\n"))

    def test_fixed_source_requests_and_matches(self):
        def fake_request(url, payload):
            if url == intel_feeds.KEV_URL:
                return {"dateReleased": "2026-01-01", "count": 1, "vulnerabilities": [
                    {"cveID": "CVE-2000-9999", "dateAdded": "2026-01-01"}
                ]}
            if url == intel_feeds.EPSS_URL + "?cve=CVE-2000-9999":
                return {"status": "OK", "data": [
                    {"cve": "CVE-2000-9999", "epss": "0.1", "percentile": "0.5", "date": "2026-01-01"}
                ]}
            self.assertEqual(url, intel_feeds.OSV_URL)
            self.assertEqual(payload["package"], {"name": "sample", "ecosystem": "PyPI"})
            return {"vulns": [{"id": "GHSA-0000-0000-0000", "aliases": ["CVE-2000-9999"]}]}

        self.assertEqual(intel_feeds.kev("cve-2000-9999", request=fake_request), {
            "cve": "CVE-2000-9999", "listed": True, "catalog_date": "2026-01-01", "date_added": "2026-01-01",
        })
        self.assertEqual(intel_feeds.kev("CVE-2000-9998", request=fake_request), {
            "cve": "CVE-2000-9998", "listed": False, "catalog_date": "2026-01-01", "date_added": None,
        })
        self.assertEqual(intel_feeds.epss("CVE-2000-9999", request=fake_request)["epss"], 0.1)
        self.assertEqual(intel_feeds.osv("PyPI", "sample", "1.0", request=fake_request)[0]["id"],
                         "GHSA-0000-0000-0000")
        with self.assertRaises(ValueError):
            intel_feeds.epss("CVE-2000-9999&other=1", request=fake_request)
        with self.assertRaises(ValueError):
            intel_feeds.kev("CVE-2000-9999", request=lambda *_: {})
        with self.assertRaises(ValueError):
            intel_feeds.osv("PyPI", "sample", "1.0", request=lambda *_: {"next_page_token": "x"}, max_pages=1)


class ReviewerTests(unittest.TestCase):
    def test_all_seven_gates_block_on_missing_evidence_and_self_review(self):
        report = {"finding_id": "sample", "classification": "access-control",
                  "supported_versions": ["1.0"], "affected_version": "1.0",
                  "affected": 1, "population": 3, "author": "Alex",
                  "verifier": "Jordan", "reviewer": "Morgan",
                  "subject_model": "one", "reviewer_model": "two",
                  "evidence": [DIGEST], "claims": [{"statement": "Review result", "evidence": [DIGEST]}]}
        policy = {"allowed_classes": ["access-control"], "accepted_evidence": [DIGEST], "supported_versions": ["1.0"]}
        result = vdp_reviewer.review(report, policy)
        self.assertTrue(result["ready"])
        self.assertEqual(len(result["gates"]), 7)
        self.assertFalse(vdp_reviewer.review({**report, "reviewer_model": " ONE "}, policy)["ready"])
        self.assertFalse(vdp_reviewer.review({**report, "reviewer": "Jordan"}, policy)["ready"])
        self.assertFalse(vdp_reviewer.review({**report, "evidence": []}, policy)["ready"])
        self.assertFalse(vdp_reviewer.review(report, {**policy, "denied_classes": ["access-control"]})["ready"])


class BenchmarkTests(unittest.TestCase):
    def test_battery_and_frozen_corpus(self):
        oracle = {"case_id": "c-1", "component": "session", "class": "control",
                  "keywords": ["expected", "observed"], "proof": [DIGEST]}
        result = {**oracle, "status": "verified"}
        self.assertEqual(benchmark_harness.falsification(oracle, result), {
            "component": True, "class": True, "keywords": True, "proof": True,
        })
        summary = benchmark_harness.score([oracle], [
            result, {**result, "status": "candidate"}, result, {"case_id": "outside"},
        ])
        self.assertEqual((summary["passed"], summary["total"]), (0, 1))
        self.assertEqual(summary["candidates"], 1)
        self.assertEqual(summary["duplicates"], ["c-1"])
        self.assertEqual(summary["unknown_cases"], ["outside"])
        self.assertAlmostEqual(benchmark_harness.wilson(50, 100)[0], 0.4038, places=4)
        self.assertIsNone(benchmark_harness.wilson(0, 0))


if __name__ == "__main__":
    unittest.main()
