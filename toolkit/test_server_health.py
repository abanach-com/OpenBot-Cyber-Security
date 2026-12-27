"""Offline tests for the standalone health helper shipped in the agent import."""

from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
import importlib.util
import io
import json
import os
from pathlib import Path
import ssl
import stat
import subprocess
import tempfile
from threading import Thread
from types import SimpleNamespace
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "agents/artifact-assurance/files/server_health.py"
SPEC = importlib.util.spec_from_file_location("server_health", SCRIPT)
health = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(health)

NOW = datetime(2026, 1, 1, 12, tzinfo=timezone.utc)
NOW_NS = int(NOW.timestamp()) * 1_000_000_000
SAMPLE = {
    "service": "fixture",
    "observed_at": "2026-01-01T12:00:00Z",
    "service_state": "running",
    "disk_free_percent": 10,
    "http_5xx_count": 4,
}


def invoke(*args):
    with redirect_stdout(io.StringIO()) as output:
        code = health.main(list(args))
    return code, output.getvalue()


def snapshot_routine():
    manifest = json.loads((ROOT / "openbot-import.json").read_text(encoding="utf-8"))
    iona = next(agent for agent in manifest["agents"] if agent["key"] == "artifact-assurance")
    return next(item for item in iona["routines"] if item["name"] == "Monitor one local service snapshot")


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name).resolve() / "sample.json"

    def assess(self, **fields):
        self.path.write_text(json.dumps({**SAMPLE, **fields}), encoding="utf-8")
        return health.snapshot(self.path, now=NOW)

    def test_imported_routine_catches_http_burst_missed_at_legacy_interval(self):
        routine = snapshot_routine()
        self.assertIs(routine["active"], False)
        schedule = routine["schedule"]
        self.assertEqual((schedule["kind"], schedule["unit"]), ("interval", "minutes"))
        interval = schedule["amount"] * 60
        anchor = datetime.fromisoformat(schedule["anchorAt"].replace("Z", "+00:00"))
        legacy_interval = 15 * 60
        burst_seconds = range(60, 65)
        metric = "http_5xx_count"

        def replay(interval_seconds):
            readings = []
            with patch.object(health.time, "time_ns") as clock:
                for elapsed in range(0, legacy_interval + 1, interval_seconds):
                    observed_at = anchor + timedelta(seconds=elapsed)
                    count = sum(elapsed - health.COUNTER_WINDOW < event <= elapsed for event in burst_seconds)
                    clock.return_value = health._datetime_ns(observed_at)
                    self.path.write_text(json.dumps({
                        **SAMPLE, "observed_at": observed_at.isoformat(), metric: count,
                    }), encoding="utf-8")
                    code, output = invoke("snapshot", str(self.path), "--service", SAMPLE["service"])
                    report = json.loads(output)
                    self.assertIn(metric, report["checked"])
                    readings.append((elapsed, count, code, report["status"], report.get("alerts", [])))
            return readings

        self.assertEqual(replay(legacy_interval), [
            (0, 0, 0, "healthy", []),
            (legacy_interval, 0, 0, "healthy", []),
        ])
        self.assertIn((interval, 5, 1, "alert", [metric]), replay(interval),
                      "The imported schedule missed the five-event HTTP burst")
        self.assertEqual(interval, 3 * 60)

    def test_imported_routine_binds_option_like_service_labels(self):
        instruction = snapshot_routine()["instruction"]
        template = next(json.loads(line) for line in instruction.splitlines() if line.startswith('["python"'))
        self.assertEqual(template[:4], ["python", "-I", "-B", "imported/server_health.py"])
        self.path = self.path.with_name("service snapshot.json")
        with patch.object(health.time, "time_ns", return_value=NOW_NS):
            for label in ("web", "-worker", "--help", "--", "-night worker=blue"):
                with self.subTest(label=label):
                    args = [str(self.path) if arg == "PATH" else arg.replace("LABEL", label)
                            for arg in template[4:]]
                    sample = {**SAMPLE, "service": label, "service_state": "stopped"}
                    self.path.write_text(json.dumps(sample), encoding="utf-8")
                    code, output = invoke(*args)
                    self.assertEqual(code, 1)
                    self.assertEqual(json.loads(output)["alerts"], ["service_state"])

                    sample["service"] = "other"
                    self.path.write_text(json.dumps(sample), encoding="utf-8")
                    code, output = invoke(*args)
                    self.assertEqual(code, 2)
                    self.assertEqual(json.loads(output), {"status": "unknown", "reason": "service_mismatch"})

    def test_pinned_recovery_requires_same_service_newer_time_and_rechecked_metric(self):
        open_alerts = set()
        last_observed_at = None
        observations = []
        with patch.object(health.time, "time_ns", return_value=NOW_NS):
            for label, age, http_count, expected_code in (
                ("fixture-a", 20, 5, 1),
                ("fixture-b", 15, None, 2),
                ("fixture-a", 10, None, 0),
                ("fixture-a", 12, 0, 0),
                ("fixture-a", 0, 0, 0),
            ):
                observed_at = (NOW - timedelta(seconds=age)).isoformat()
                self.path.write_text(json.dumps({
                    **SAMPLE,
                    "service": label, "observed_at": observed_at,
                    "http_5xx_count": http_count, "login_failure_count": 0,
                    "unreported_detail": "fixture-private-value",
                }), encoding="utf-8")
                code, output = invoke("snapshot", str(self.path), "--service", "fixture-a")
                self.assertEqual(code, expected_code)
                for private_value in ("fixture-a", "fixture-b", "fixture-private-value"):
                    self.assertNotIn(private_value, output)
                report = json.loads(output)
                if label == "fixture-b":
                    self.assertEqual(report, {"status": "unknown", "reason": "service_mismatch"})
                else:
                    self.assertEqual(report["observed_at"], observed_at)
                    checked = ["service_state", "disk_free_percent", "login_failure_count"]
                    if http_count is not None:
                        checked.insert(2, "http_5xx_count")
                    self.assertEqual(report["checked"], checked)

                if report["status"] == "alert":
                    self.assertEqual(report["alerts"], ["http_5xx_count"])
                if report["status"] in ("healthy", "alert"):
                    report_time = datetime.fromisoformat(report["observed_at"])
                    if last_observed_at is None or report_time > last_observed_at:
                        breached = set(report.get("alerts", []))
                        open_alerts.difference_update(set(report["checked"]) - breached)
                        open_alerts.update(breached)
                        last_observed_at = report_time
                observations.append((last_observed_at, open_alerts.copy()))
        alarm = {"http_5xx_count"}
        self.assertEqual(observations, [
            (NOW - timedelta(seconds=20), alarm),
            (NOW - timedelta(seconds=20), alarm),
            (NOW - timedelta(seconds=10), alarm),
            (NOW - timedelta(seconds=10), alarm),
            (NOW, set()),
        ])

    def test_healthy_at_boundary_with_either_counter(self):
        self.assertEqual(self.assess()["status"], "healthy")
        result = self.assess(
            observed_at="2026-01-01T11:55:00.0+00:00",
            http_5xx_count=None, login_failure_count=9,
        )
        self.assertEqual(result["status"], "healthy")

    def test_each_threshold_and_missing_data_precedence(self):
        for field, value in (
            ("service_state", "stopped"), ("service_state", "degraded"),
            ("disk_free_percent", 9.99), ("http_5xx_count", 5), ("login_failure_count", 10),
        ):
            with self.subTest(field=field, value=value):
                result = self.assess(**{field: value})
                self.assertEqual(result["status"], "alert")
                self.assertEqual(result["alerts"], [field])
        result = self.assess(service_state="unknown", disk_free_percent=0, http_5xx_count=None)
        self.assertEqual(result["status"], "alert")
        self.assertEqual(result["missing"], ["service_state", "http_5xx_count", "login_failure_count"])

    def test_snapshot_compares_the_reported_decimal_disk_percentage(self):
        sample = json.dumps({**SAMPLE, "disk_free_percent": "DISK"})
        for token, status in (
            ("9.9999999999999999", "alert"),
            ("99999999999999999e-16", "alert"),
            ("10.0000000000000000", "healthy"),
            ("10.0000000000000001", "healthy"),
            ("100.0000000000000000", "healthy"),
            ("100.0000000000000001", "unknown"),
            ("1e-400", "alert"),
            ("-1e-400", "unknown"),
            ("1e-99999999999999999999", "alert"),
            ("-1e-99999999999999999999", "unknown"),
            ("0e99999999999999999999", "alert"),
            ("1e99999999999999999999", "unknown"),
            ("-0.0", "alert"),
            ('"9.9"', "unknown"),
        ):
            with self.subTest(token=token):
                # Insert the producer's JSON number without rounding it in the fixture.
                self.path.write_text(sample.replace('"DISK"', token), encoding="utf-8")
                report = health.snapshot(self.path, service=SAMPLE["service"], now=NOW)
                self.assertEqual(report["status"], status)
                if status == "unknown":
                    self.assertEqual(report["invalid_fields"], ["disk_free_percent"])
                elif status == "alert":
                    self.assertEqual(report["alerts"], ["disk_free_percent"])

    def test_high_precision_observations_keep_the_original_alert_timestamp(self):
        for stamp in ("2026-01-01T11:59:59.1234567Z", "2026-01-01T11:59:59.12345678+00:00",
                      "2026-01-01T11:59:59.123456789Z"):
            with self.subTest(stamp=stamp):
                result = self.assess(observed_at=stamp, service_state="stopped")
                self.assertEqual(result["status"], "alert")
                self.assertEqual(result["alerts"], ["service_state"])
                self.assertEqual(result["observed_at"], stamp)
        invalid = self.assess(observed_at="2026-01-01T11:59:59.1234567890Z")
        self.assertEqual(invalid["invalid_fields"], ["observed_at"])

    def test_nanosecond_freshness_limits_in_pinned_snapshot(self):
        # 123 ns past the fixture's whole second, including at the older boundary.
        check_ns = NOW_NS + 123
        for stamp, code, reason in (
            ("2026-01-01T11:55:00.000000122Z", 2, "stale_sample"),
            ("2026-01-01T11:55:00.000000123Z", 0, "checks_passed"),
            ("2026-01-01T11:55:00.000000124Z", 0, "checks_passed"),
            ("2026-01-01T12:00:00.000000122Z", 0, "checks_passed"),
            ("2026-01-01T12:00:00.000000123Z", 0, "checks_passed"),
            ("2026-01-01T12:00:00.000000124Z", 2, "future_sample"),
        ):
            with self.subTest(stamp=stamp), patch.object(health.time, "time_ns", return_value=check_ns):
                self.path.write_text(json.dumps({**SAMPLE, "observed_at": stamp}), encoding="utf-8")
                exit_code, output = invoke("snapshot", str(self.path), "--service", SAMPLE["service"])
                self.assertEqual((exit_code, json.loads(output)["reason"]), (code, reason))

    def test_incomplete_sample_and_unavailable_file(self):
        self.assertEqual(health.snapshot(self.path, now=NOW)["reason"], "sample_unavailable")
        result = self.assess(service_state=None, disk_free_percent=None, http_5xx_count=None)
        self.assertEqual(result["status"], "unknown")
        self.assertEqual(result["reason"], "incomplete_sample")
        self.assertEqual(result["observed_at"], SAMPLE["observed_at"])
        self.assertEqual(result["checked"], [])
        self.assertEqual(result["missing"], [
            "service_state", "disk_free_percent", "http_5xx_count", "login_failure_count",
        ])
        result = self.assess(service_state="unknown", disk_free_percent=None, http_5xx_count=0)
        self.assertEqual(result["status"], "unknown")
        self.assertEqual(result["checked"], ["http_5xx_count"])
        self.assertEqual(result["missing"], ["service_state", "disk_free_percent"])

    def test_stale_and_future_samples_do_not_alert(self):
        for delta, reason in ((-301, "stale_sample"), (1, "future_sample")):
            with self.subTest(delta=delta):
                observed_at = (NOW + timedelta(seconds=delta)).isoformat()
                result = self.assess(observed_at=observed_at, service_state="stopped")
                self.assertEqual(result, {"status": "unknown", "reason": reason})

    def test_invalid_fields_do_not_echo_sample_values(self):
        for field, value in (
            ("observed_at", "2026-01-01T12:00:00"),
            ("observed_at", "2026-01-01T13:00:00+01:00"),
            ("observed_at", "2026-02-31T12:00:00Z"),
            ("service", None), ("service", " "), ("service_state", "fixture-private-value"),
            ("service_state", []), ("disk_free_percent", 101), ("disk_free_percent", True),
            ("http_5xx_count", False), ("http_5xx_count", -1), ("login_failure_count", 2.5),
        ):
            with self.subTest(field=field, value=value):
                self.assertEqual(self.assess(**{field: value}), {
                    "status": "unknown", "reason": "invalid_sample", "invalid_fields": [field],
                })

    def test_invalid_json_and_size_bound(self):
        for data in (b"{", b'{"a": 0, "a": 1}', b'{"a": NaN}', b"[]", b"\xff"):
            with self.subTest(data=data):
                self.path.write_bytes(data)
                self.assertEqual(health.snapshot(self.path, now=NOW)["reason"], "invalid_sample")
        self.path.write_bytes(b" " * (health.MAX_SAMPLE_BYTES + 1))
        self.assertEqual(health.snapshot(self.path, now=NOW)["reason"], "sample_too_large")

    def test_pinned_path_rejects_network_and_device_prefixes_before_io(self):
        for raw in (
            r"\\example.invalid\share\sample.json", "//example.invalid/share/sample.json",
            "///example.invalid/share/sample.json", r"\\?\UNC\example.invalid\share\sample.json",
            r"\\.\pipe\fixture", "file://example.invalid/share/sample.json",
            "smb://example.invalid/share/sample.json",
        ):
            with self.subTest(raw=raw), patch.object(Path, "lstat") as lstat, patch.object(os, "open") as opened:
                code, output = invoke("snapshot", raw, "--service", "fixture")
                self.assertEqual(code, 2)
                self.assertEqual(json.loads(output), {"status": "unknown", "reason": "unsafe_sample_path"})
                lstat.assert_not_called()
                opened.assert_not_called()

    @unittest.skipUnless(os.name == "nt", "Windows drive types")
    def test_pinned_path_rejects_a_mapped_drive_before_io(self):
        with (
            patch("ctypes.windll.kernel32.GetDriveTypeW", return_value=4),
            patch.object(Path, "lstat") as lstat,
            patch.object(os, "open") as opened,
        ):
            result = health.snapshot(self.path, service="fixture", now=NOW)
            self.assertEqual(result, {"status": "unknown", "reason": "unsafe_sample_path"})
            lstat.assert_not_called()
            opened.assert_not_called()

    def test_pinned_path_rejects_nonregular_and_reparse_leaves_before_open(self):
        with patch.object(os, "open") as opened:
            result = health.snapshot(self.path.parent, service="fixture", now=NOW)
            self.assertEqual(result, {"status": "unknown", "reason": "unsafe_sample_path"})
            opened.assert_not_called()

        lstat = Path.lstat

        def reparse_leaf(path):
            if path == self.path:
                return SimpleNamespace(
                    st_mode=stat.S_IFREG, st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT
                )
            return lstat(path)

        with patch.object(Path, "lstat", reparse_leaf), patch.object(os, "open") as opened:
            result = health.snapshot(self.path, service="fixture", now=NOW)
            self.assertEqual(result, {"status": "unknown", "reason": "unsafe_sample_path"})
            opened.assert_not_called()

    def test_pinned_path_rejects_linked_ancestor_before_open(self):
        self.path.write_text(json.dumps(SAMPLE), encoding="utf-8")
        with tempfile.TemporaryDirectory() as link_parent:
            link = Path(link_parent).resolve() / "redirect"
            if os.name == "nt":
                subprocess.run(
                    ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                     "New-Item -ItemType Junction -Path $env:HEALTH_TEST_LINK "
                     "-Target $env:HEALTH_TEST_TARGET -ErrorAction Stop | Out-Null"],
                    env={**os.environ, "HEALTH_TEST_LINK": str(link),
                         "HEALTH_TEST_TARGET": str(self.path.parent)},
                    capture_output=True, check=True, timeout=10,
                )
            else:
                link.symlink_to(self.path.parent, target_is_directory=True)
            with patch.object(os, "open") as opened:
                result = health.snapshot(link / self.path.name, service="fixture", now=NOW)
                self.assertEqual(result, {"status": "unknown", "reason": "unsafe_sample_path"})
                opened.assert_not_called()

    def test_pinned_path_checks_identity_of_the_open_file(self):
        self.path.write_text(json.dumps({**SAMPLE, "http_5xx_count": 5}), encoding="utf-8")
        other = self.path.with_name("other.json")
        other.write_text(json.dumps(SAMPLE), encoding="utf-8")
        actual_open = os.open
        with patch.object(os, "open", side_effect=lambda _, flags: actual_open(other, flags)) as opened:
            result = health.snapshot(self.path, service="fixture", now=NOW)
            self.assertEqual(result, {"status": "unknown", "reason": "sample_unavailable"})
            opened.assert_called_once()

    def test_cli_collects_live_disk_space_and_reads_its_sample(self):
        code, output = invoke("collect", str(self.path.parent), "--service", "fixture")
        self.assertEqual(code, 0)
        partial = json.loads(output)
        self.assertGreaterEqual(partial["disk_free_percent"], 0)
        self.assertLessEqual(partial["disk_free_percent"], 100)
        self.assertTrue(partial["observed_at"].endswith("Z"))

        # Pin the measurement and clock for predictable states on every test host.
        disk_usage = SimpleNamespace(total=100, free=50)
        with (
            patch.object(health, "datetime", wraps=datetime) as clock,
            patch.object(health.time, "time_ns", return_value=NOW_NS),
            patch.object(health.shutil, "disk_usage", return_value=disk_usage) as disk,
        ):
            clock.now.return_value = NOW
            code, output = invoke("collect", str(self.path.parent), "--service", "fixture")
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(output)["disk_free_percent"], 50)
            self.path.write_text(output, encoding="utf-8-sig")
            code, output = invoke("snapshot", str(self.path))
            self.assertEqual(code, 2)
            self.assertEqual(json.loads(output)["reason"], "incomplete_sample")
            code, output = invoke(
                "collect", str(self.path.parent), "--service", "fixture",
                "--service-state", "running", "--http-5xx-count", "0",
            )
            self.assertEqual(code, 0)
            self.path.write_text(output, encoding="utf-8")
            self.assertEqual(invoke("snapshot", str(self.path))[0], 0)
            self.assertEqual(disk.call_count, 2)

    def test_collected_percentage_preserves_the_disk_alert_boundary(self):
        free_blocks = 2**50
        for extra_blocks, expected_code in ((1, 1), (0, 0), (-1, 0)):
            usage = SimpleNamespace(
                total=(10 * free_blocks + extra_blocks) * 512, free=free_blocks * 512,
            )
            with (
                self.subTest(extra_blocks=extra_blocks),
                patch.object(health.shutil, "disk_usage", return_value=usage),
            ):
                code, sample = invoke(
                    "collect", str(self.path.parent), "--service", "fixture",
                    "--service-state", "running", "--http-5xx-count", "0",
                )
                self.assertEqual(code, 0)
                self.path.write_text(sample, encoding="utf-8")
                code, report = invoke("snapshot", str(self.path), "--service", "fixture")
                self.assertEqual(code, expected_code)
                alerts = ["disk_free_percent"] if expected_code == 1 else []
                self.assertEqual(json.loads(report).get("alerts", []), alerts)

    def test_collect_and_snapshot_preserve_double_hyphen_service_label(self):
        usage = SimpleNamespace(total=100, free=50)
        with patch.object(health.shutil, "disk_usage", return_value=usage):
            code, sample = invoke(
                "collect", str(self.path.parent), "--service=--", "--service-state", "stopped",
            )
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(sample)["service"], "--")
        self.path.write_text(sample, encoding="utf-8")
        code, report = invoke("snapshot", str(self.path), "--service=--")
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(report)["alerts"], ["service_state"])

    def test_collect_reports_measurement_errors(self):
        code, output = invoke("collect", str(self.path), "--service", "fixture")
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(output)["reason"], "disk_measurement_failed")


class HealthHandler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        self.do_HEAD()

    def do_HEAD(self):
        self.server.requests.append((self.command, self.path, self.headers.get("Authorization")))
        if self.path == "/interim":
            self.wfile.write(self.server.interim_reply)
            return
        if self.path.startswith("/redirect"):
            self.send_response(302, "fixture-reason")
            self.send_header("Location", "/redirect-target")
        elif self.path.startswith("/challenge"):
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="fixture"')
        elif self.path.startswith("/failure"):
            self.send_response(503)
        else:
            self.send_response(204)
        self.send_header("Set-Cookie", "fixture-cookie")
        self.end_headers()


class EndpointTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), HealthHandler)
        cls.server.requests = []
        cls.addClassCleanup(cls.server.server_close)
        worker = Thread(target=cls.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        worker.start()
        cls.addClassCleanup(worker.join, 2)
        cls.addClassCleanup(cls.server.shutdown)
        cls.base_url = f"http://127.0.0.1:{cls.server.server_port}"

    def test_one_head_with_no_redirect_follow_auth_or_sensitive_output(self):
        for path, code, http_status in (
            ("/health?marker=fixture-query", 0, 204), ("/redirect", 1, 302),
            ("/challenge", 1, 401), ("/failure", 1, 503),
        ):
            with self.subTest(path=path):
                self.server.requests.clear()
                exit_code, output = invoke("endpoint", self.base_url + path)
                self.assertEqual(exit_code, code)
                self.assertEqual(json.loads(output)["http_status"], http_status)
                self.assertEqual(self.server.requests, [("HEAD", path, None)])
                for marker in ("127.0.0.1", path, "fixture-", "redirect-target"):
                    self.assertNotIn(marker, output)

    def test_one_head_requires_a_valid_http_version_through_the_final_status(self):
        hints = b"HTTP/1.1 103 Early Hints\r\nLink: </asset>; rel=preload\r\n\r\n"
        interim_limit = b"HTTP/1.1 100 Continue\r\n\r\n" * health.MAX_INTERIM_RESPONSES
        processing = b"HTTP/1.1 102 Processing\r\n\r\n"
        upgrade = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: fixture\r\n\r\n"
        healthy = b"HTTP/1.1 204 No Content\r\n\r\n"
        redirect = b"HTTP/1.1 302 Found\r\nLocation: /other\r\n\r\n"
        failure = b"HTTP/1.1 503 Service Unavailable\r\n\r\n"
        cases = (
            (hints + healthy, 0, "http_success", 204),
            (processing + hints + failure, 1, "http_unhealthy", 503),
            (hints + redirect, 1, "http_unhealthy", 302),
            (hints, 2, "request_failed", None),
            (hints + upgrade + healthy, 2, "unexpected_http_status", 101),
            (interim_limit + healthy, 0, "http_success", 204),
            (interim_limit + hints + healthy, 2, "request_failed", None),
            (b"HTTP/invalid 103 Early Hints\r\n\r\n" + healthy, 2, "request_failed", None),
            (hints + b"HTTP/2.0 102 Processing\r\n\r\n" + failure, 2, "request_failed", None),
            (b"HTTP/1.x 103 Early Hints\r\n\r\n" + healthy, 2, "request_failed", None),
            (b"HTTP/1.2 103 Early Hints\r\n\r\n" + healthy, 0, "http_success", 204),
            (b"HTTP/1.x 200 OK\r\n\r\n", 2, "request_failed", None),
            (hints + b"HTTP/1.10 503 Unavailable\r\n\r\n", 2, "request_failed", None),
            (b"HTTP/0.9 200 OK\r\n\r\n", 2, "request_failed", None),
            (b"HTTP/1.x 101 Switching Protocols\r\n\r\n", 2, "request_failed", None),
            (b"HTTP/1.0 503 Unavailable\r\n\r\n", 1, "http_unhealthy", 503),
            (hints + b"HTTP/1.2 204 No Content\r\n\r\n", 0, "http_success", 204),
        )
        for reply, code, reason, status in cases:
            with self.subTest(reply=reply):
                self.server.interim_reply = reply
                self.server.requests.clear()
                exit_code, output = invoke("endpoint", self.base_url + "/interim")
                self.assertEqual(exit_code, code)
                expected = {"status": ("healthy", "alert", "unknown")[code], "reason": reason}
                if status is not None:
                    expected["http_status"] = status
                self.assertEqual(json.loads(output), expected)
                self.assertEqual(self.server.requests, [("HEAD", "/interim", None)])

    def test_endpoint_requires_three_ascii_digits_in_each_status_code(self):
        hints = b"HTTP/1.1 103 Early Hints\r\n\r\n"
        healthy = b"HTTP/1.1 204 No Content\r\n\r\n"
        for prefix in (b"", hints):
            for token in (b"+200", b"0503", b"2_00", b"+103", b"0100", b"1_03"):
                with self.subTest(prefix=prefix, token=token):
                    self.server.interim_reply = prefix + b"HTTP/1.1 " + token + b" Fixture\r\n\r\n" + healthy
                    self.server.requests.clear()
                    code, output = invoke("endpoint", self.base_url + "/interim")
                    self.assertEqual(code, 2)
                    self.assertEqual(json.loads(output), {"status": "unknown", "reason": "request_failed"})
                    self.assertEqual(self.server.requests, [("HEAD", "/interim", None)])

    def test_endpoint_requires_the_empty_line_that_ends_the_headers(self):
        hints = b"HTTP/1.1 103 Early Hints\r\n\r\n"
        for prefix in (b"", hints):
            for status in (200, 503):
                head = f"HTTP/1.1 {status} Fixture\r\nX-Health: fixture\r\n\r\n".encode("ascii")
                for end in range(len(head) + 1):
                    with self.subTest(prefix=prefix, status=status, end=end):
                        self.server.interim_reply = prefix + head[:end]
                        self.server.requests.clear()
                        code, output = invoke("endpoint", self.base_url + "/interim")
                        if end < len(head):
                            self.assertEqual(code, 2)
                            self.assertEqual(json.loads(output), {"status": "unknown", "reason": "request_failed"})
                        else:
                            self.assertEqual(code, 0 if status == 200 else 1)
                            self.assertEqual(json.loads(output)["http_status"], status)
                        self.assertEqual(self.server.requests, [("HEAD", "/interim", None)])

    def test_ipv6_endpoint_keeps_address_with_default_and_explicit_ports(self):
        for url, port in (
            ("http://[::1]/health", 80), ("https://[::1]/health", 443),
            ("http://[::1]:8080/health", 8080), ("https://[::1]:8443/health", 8443),
        ):
            with self.subTest(url=url), patch("socket.create_connection", side_effect=TimeoutError) as dial:
                result = health.endpoint(url)
                self.assertEqual(result, {"status": "unknown", "reason": "timeout"})
                dial.assert_called_once()
                self.assertEqual(dial.call_args.args[0], ("::1", port))

    def test_invalid_url_and_timeout_do_not_connect(self):
        for url in (
            "ftp://127.0.0.1/", "http://", "http://[::1", "http://[::1]fixture/",
            "http://127.0.0.1:99999/",
            self.base_url.replace("://", "://fixture:fixture@"), self.base_url + "/#fragment",
            self.base_url + "/\r\nheader",
        ):
            with self.subTest(url=url), patch.object(health.http.client, "HTTPConnection") as connection:
                self.assertEqual(health.endpoint(url)["reason"], "invalid_url")
                connection.assert_not_called()
        with patch.object(health.http.client, "HTTPConnection") as connection:
            code, output = invoke("endpoint", self.base_url, "--timeout", "nan")
            self.assertEqual(code, 2)
            self.assertEqual(json.loads(output)["reason"], "invalid_timeout")
            connection.assert_not_called()

    def test_parser_error_omits_raw_arguments(self):
        with redirect_stdout(io.StringIO()) as output, self.assertRaises(SystemExit) as raised:
            health.main(["endpoint", self.base_url, "fixture-private-value"])
        self.assertEqual(raised.exception.code, 2)
        self.assertEqual(json.loads(output.getvalue())["reason"], "invalid_arguments")
        self.assertNotIn("fixture-private-value", output.getvalue())

    def test_https_uses_verifying_context_and_never_reads_body(self):
        with patch.object(health.http.client, "HTTPSConnection") as factory:
            connection = factory.return_value
            response = connection.getresponse.return_value.__enter__.return_value
            response.status = 200
            result = health.endpoint("https://127.0.0.1/health", timeout=1.5)
        self.assertEqual(result["status"], "healthy")
        context = factory.call_args.kwargs["context"]
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(context.check_hostname)
        self.assertIsNone(context.keylog_filename)
        self.assertEqual(factory.call_args.kwargs["timeout"], 1.5)
        connection.request.assert_called_once_with("HEAD", "/health")
        response.read.assert_not_called()
        connection.close.assert_called_once()

    def test_inconclusive_transport_failures_are_sanitized(self):
        for error, reason in (
            (TimeoutError("fixture-private-value"), "timeout"),
            (ssl.SSLCertVerificationError("fixture-private-value"), "tls_error"),
            (OSError("fixture-private-value"), "request_failed"),
        ):
            with self.subTest(reason=reason):
                with patch.object(health.http.client, "HTTPSConnection") as factory:
                    connection = factory.return_value
                    connection.getresponse.side_effect = error
                    self.assertEqual(health.endpoint("https://127.0.0.1/"), {
                        "status": "unknown", "reason": reason,
                    })
                    connection.request.assert_called_once_with("HEAD", "/")
                    connection.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()
