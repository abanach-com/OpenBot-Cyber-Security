#!/usr/bin/env python3
"""Check local service telemetry or send one HEAD request to a health URL."""

import argparse
from datetime import datetime, timedelta, timezone
from decimal import Context, Decimal, ROUND_UP
import http.client
import json
import math
import os
import re
import shutil
import ssl
import stat
import time
from pathlib import Path
from urllib.parse import urlsplit


MAX_SAMPLE_BYTES = 64 * 1024
MAX_SAMPLE_AGE = 300
NS_PER_SECOND = 1_000_000_000
UNIX_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
MIN_DISK_FREE = 10
HTTP_ERROR_LIMIT = 5
LOGIN_FAILURE_LIMIT = 10
COUNTER_WINDOW = 300
DEFAULT_TIMEOUT = 5
MAX_TIMEOUT = 30
MAX_INTERIM_RESPONSES = 16
MAX_STATUS_LINE_BYTES = 65536
SERVICE_STATES = ("running", "degraded", "stopped", "unknown")
UTC_TIMESTAMP = re.compile(
    r"(?P<seconds>[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})"
    r"(?:\.(?P<fraction>[0-9]{1,9}))?(?:Z|\+00:00)"
)
EXIT_CODES = {"healthy": 0, "alert": 1, "unknown": 2}

SAMPLE_HELP = f"""Sample fields (UTF-8 JSON object, up to {MAX_SAMPLE_BYTES // 1024} KiB)
  service              Required service label, 1 to 128 printable characters.
  observed_at          Required UTC timestamp, e.g. 2026-01-01T12:00:00Z.
                       Accepts up to 9 fractional digits and Z or +00:00.
                       Age must be 0 to {MAX_SAMPLE_AGE} seconds, inclusive.
  service_state        running, degraded, stopped, or unknown.
                       degraded and stopped trigger an alert.
  disk_free_percent    Number from 0 to 100. Below {MIN_DISK_FREE}% triggers an alert.
  http_5xx_count       Nonnegative integer. At least {HTTP_ERROR_LIMIT} triggers an alert.
  login_failure_count  Nonnegative integer. At least {LOGIN_FAILURE_LIMIT} triggers an alert.

Both counts cover the {COUNTER_WINDOW} seconds ending at observed_at.
Missing or null metrics are unknown. Healthy requires running, sufficient
free disk space, and at least one error count with no alert.
A confirmed alert in a fresh, valid sample takes precedence over missing data.
Fresh, valid results include observed_at and checked (the measured health fields).
"""


def _result(status: str, reason: str, **details) -> dict:
    return {"status": status, "reason": reason, **details}


def _unique_keys(pairs: list[tuple]) -> dict:
    values = {}
    for key, value in pairs:
        if key in values:
            raise ValueError("Duplicate JSON field")
        values[key] = value
    return values


def _reject_json_constant(_: str) -> None:
    raise ValueError("Nonstandard JSON number")


def _valid_service(value) -> bool:
    return (
        isinstance(value, str)
        and 1 <= len(value) <= 128
        and bool(value.strip())
        and value.isprintable()
    )


def _datetime_ns(value: datetime) -> int:
    microseconds = (value - UNIX_EPOCH) // timedelta(microseconds=1)
    return microseconds * 1_000


def _sample_time_ns(value) -> int | None:
    match = UTC_TIMESTAMP.fullmatch(value) if isinstance(value, str) else None
    if match is None:
        return None
    try:
        second = datetime.fromisoformat(match["seconds"]).replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    fraction = (match["fraction"] or "").ljust(9, "0")
    return _datetime_ns(second) + int(fraction)


def _valid_count(value) -> bool:
    return type(value) is int and value >= 0


class _UnsafeSamplePath(ValueError):
    """The pinned sample path is outside the supported local file types."""


def _network_path(path: str) -> bool:
    portable_path = path.replace("\\", "/")
    return portable_path.startswith("//") or bool(
        re.match(r"(?:[a-z][a-z0-9+.-]+://|(?:file|smb|nfs):)", portable_path, re.IGNORECASE)
    )


def _is_link(info: os.stat_result) -> bool:
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def _pinned_sample_path(raw_path: str | Path) -> tuple[Path, os.stat_result]:
    # Check before pathlib can normalize a network or device prefix.
    if _network_path(os.fspath(raw_path)):
        raise _UnsafeSamplePath
    path = Path(raw_path).absolute()
    if not path.is_absolute() or _network_path(os.fspath(path)):
        raise _UnsafeSamplePath
    if os.name == "nt":
        from ctypes import windll

        is_reserved = getattr(os.path, "isreserved", None)
        for part in path.parts[1:]:
            reserved = is_reserved(part) if is_reserved else Path(part).is_reserved()
            if ":" in part or reserved:
                raise _UnsafeSamplePath
        if windll.kernel32.GetDriveTypeW(path.anchor) in (0, 1, 4):
            # Unknown or unavailable roots and remote drives are unsafe.
            raise _UnsafeSamplePath
    for ancestor in reversed(path.parents):
        info = ancestor.lstat()
        if _is_link(info) or not stat.S_ISDIR(info.st_mode):
            raise _UnsafeSamplePath
    info = path.lstat()
    if _is_link(info) or not stat.S_ISREG(info.st_mode):
        raise _UnsafeSamplePath
    return path, info


def _unchanged_sample(before: os.stat_result, after: os.stat_result) -> bool:
    return os.path.samestat(before, after) and (
        (before.st_size, before.st_mtime_ns) == (after.st_size, after.st_mtime_ns)
    )


def _read_pinned_sample(raw_path: str | Path) -> bytes:
    path, info = _pinned_sample_path(raw_path)
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as source:
        opened = os.fstat(source.fileno())
        if _is_link(opened) or not stat.S_ISREG(opened.st_mode):
            raise _UnsafeSamplePath
        if not _unchanged_sample(info, opened):
            raise OSError("Sample changed before reading")
        data = source.read(MAX_SAMPLE_BYTES + 1)
        if not _unchanged_sample(opened, os.fstat(source.fileno())):
            raise OSError("Sample changed while reading")
        return data


def snapshot(path: str | Path, *, service: str | None = None, now: datetime | None = None) -> dict:
    """Assess one local sample. The optional clock must be timezone-aware."""
    if service is not None and not _valid_service(service):
        return _result("unknown", "invalid_service_label")
    try:
        if service is not None:
            data = _read_pinned_sample(path)
        else:
            path = Path(path)
            if not path.is_file():
                return _result("unknown", "sample_unavailable")
            with path.open("rb") as source:
                data = source.read(MAX_SAMPLE_BYTES + 1)
    except _UnsafeSamplePath:
        return _result("unknown", "unsafe_sample_path")
    except (OSError, ValueError):
        return _result("unknown", "sample_unavailable")
    if len(data) > MAX_SAMPLE_BYTES:
        return _result("unknown", "sample_too_large")
    # Keep every digit that fits in the sample. Rounding away from zero keeps
    # even extreme exponents on the correct side of the percentage limits.
    numbers = Context(prec=MAX_SAMPLE_BYTES, rounding=ROUND_UP, traps=[])
    try:
        sample = json.loads(
            data.decode("utf-8-sig"),
            object_pairs_hook=_unique_keys,
            parse_float=numbers.create_decimal,
            parse_constant=_reject_json_constant,
        )
    except (ValueError, RecursionError):
        return _result("unknown", "invalid_sample")
    if not isinstance(sample, dict):
        return _result("unknown", "invalid_sample")

    sample_service = sample.get("service")
    valid_service = _valid_service(sample_service)
    if service is not None and valid_service and sample_service != service:
        return _result("unknown", "service_mismatch")
    observed_ns = _sample_time_ns(sample.get("observed_at"))
    state = sample.get("service_state")
    disk = sample.get("disk_free_percent")
    http_errors = sample.get("http_5xx_count")
    login_failures = sample.get("login_failure_count")
    field_checks = {
        "service": valid_service,
        "observed_at": observed_ns is not None,
        "service_state": state is None or state in SERVICE_STATES,
        "disk_free_percent": disk is None or (
            (type(disk) is int or (isinstance(disk, Decimal) and disk.is_finite()))
            and 0 <= disk <= 100
        ),
        "http_5xx_count": http_errors is None or _valid_count(http_errors),
        "login_failure_count": login_failures is None or _valid_count(login_failures),
    }
    invalid = [field for field, valid in field_checks.items() if not valid]
    if invalid:
        return _result("unknown", "invalid_sample", invalid_fields=invalid)

    checked_ns = time.time_ns() if now is None else _datetime_ns(now)
    age_ns = checked_ns - observed_ns
    if age_ns < 0:
        return _result("unknown", "future_sample")
    if age_ns > MAX_SAMPLE_AGE * NS_PER_SECOND:
        return _result("unknown", "stale_sample")

    alert_checks = {
        "service_state": None if state in (None, "unknown") else state in ("degraded", "stopped"),
        "disk_free_percent": None if disk is None else disk < MIN_DISK_FREE,
        "http_5xx_count": None if http_errors is None else http_errors >= HTTP_ERROR_LIMIT,
        "login_failure_count": None if login_failures is None else login_failures >= LOGIN_FAILURE_LIMIT,
    }
    checked = [field for field, triggered in alert_checks.items() if triggered is not None]
    alerts = [field for field, triggered in alert_checks.items() if triggered]
    missing = [field for field in ("service_state", "disk_free_percent") if field not in checked]
    if http_errors is None and login_failures is None:
        missing.extend(("http_5xx_count", "login_failure_count"))
    evidence = {"observed_at": sample["observed_at"], "checked": checked}
    if alerts:
        return _result("alert", "health_threshold", alerts=alerts, missing=missing, **evidence)
    if missing:
        return _result("unknown", "incomplete_sample", missing=missing, **evidence)
    return _result("healthy", "checks_passed", **evidence)


class _HeadResponseStream:
    """Keep the HTTP parser's line limits but distinguish EOF from a blank line."""

    def __init__(self, stream):
        self.stream = stream

    def readline(self, limit=-1):
        line = self.stream.readline(limit)
        if not line:
            raise http.client.IncompleteRead(b"")
        return line

    def __getattr__(self, name):
        return getattr(self.stream, name)


class _HealthResponse(http.client.HTTPResponse):
    """Read the status for one HEAD request through any interim responses."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fp = _HeadResponseStream(self.fp)

    def _read_status(self):
        # http.client skips 100 Continue but can return 103 Early Hints as final.
        for skipped in range(MAX_INTERIM_RESPONSES + 1):
            line = self.fp.readline(MAX_STATUS_LINE_BYTES + 1)
            if len(line) > MAX_STATUS_LINE_BYTES:
                raise http.client.LineTooLong("status line")
            fields = line.split(None, 2)
            if (len(fields) < 2 or not re.fullmatch(rb"HTTP/1\.[0-9]", fields[0])
                    or not re.fullmatch(rb"[1-9][0-9]{2}", fields[1])):
                raise http.client.HTTPException("Invalid HTTP status line")
            status = int(fields[1])
            if status == 101 or status >= 200:
                # After 101 the stream no longer carries ordinary HTTP responses.
                reason = fields[2].decode("iso-8859-1") if len(fields) == 3 else ""
                return fields[0].decode("ascii"), status, reason
            if skipped == MAX_INTERIM_RESPONSES:
                raise http.client.HTTPException("Too many informational responses")
            http.client.parse_headers(self.fp)


def endpoint(url: str, *, timeout: float = DEFAULT_TIMEOUT) -> dict:
    """Request only HTTP headers from one explicitly supplied health URL."""
    if not 0 < timeout <= MAX_TIMEOUT:
        return _result("unknown", "invalid_timeout")
    if any(ord(char) <= 32 or ord(char) == 127 for char in url) or "\\" in url or "#" in url:
        return _result("unknown", "invalid_url")
    try:
        target = urlsplit(url)
        host, port = target.hostname, target.port
    except ValueError:
        return _result("unknown", "invalid_url")
    if target.scheme not in ("http", "https") or not host or "@" in target.netloc or port == 0:
        return _result("unknown", "invalid_url")
    if target.netloc.startswith("["):
        suffix = target.netloc.partition("]")[2]
        if suffix and not suffix.startswith(":"):
            return _result("unknown", "invalid_url")
    if port is None:
        # urlsplit removes IPv6 brackets. Give http.client the port separately.
        port = http.client.HTTPS_PORT if target.scheme == "https" else http.client.HTTP_PORT

    request_path = target.path or "/"
    if "?" in url:
        request_path += "?" + target.query
    if not request_path.isascii():
        return _result("unknown", "invalid_url")

    try:
        if target.scheme == "https":
            # Use system trust without enabling TLS key logging from the environment.
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.load_default_certs()
            connection = http.client.HTTPSConnection(
                host, port=port, timeout=timeout, context=context
            )
        else:
            connection = http.client.HTTPConnection(host, port=port, timeout=timeout)
        connection.response_class = _HealthResponse
        try:
            connection.request("HEAD", request_path)
            with connection.getresponse() as response:
                status_code = response.status
        finally:
            connection.close()
    except TimeoutError:
        return _result("unknown", "timeout")
    except ssl.SSLError:
        return _result("unknown", "tls_error")
    except (http.client.HTTPException, OSError, UnicodeError):
        return _result("unknown", "request_failed")

    if 200 <= status_code < 300:
        return _result("healthy", "http_success", http_status=status_code)
    if 300 <= status_code < 600:
        return _result("alert", "http_unhealthy", http_status=status_code)
    return _result("unknown", "unexpected_http_status", http_status=status_code)


def collect(
    directory: Path,
    *,
    service: str,
    service_state: str | None = None,
    http_5xx_count: int | None = None,
    login_failure_count: int | None = None,
) -> dict:
    """Build a sample with measured disk space and any supplied service metrics."""
    if not _valid_service(service):
        return _result("unknown", "invalid_service_label")
    if service_state is not None and service_state not in SERVICE_STATES:
        return _result("unknown", "invalid_service_state")
    counts = {"http_5xx_count": http_5xx_count, "login_failure_count": login_failure_count}
    if any(value is not None and not _valid_count(value) for value in counts.values()):
        return _result("unknown", "invalid_error_count")
    try:
        if not directory.is_dir():
            return _result("unknown", "disk_measurement_failed")
        usage = shutil.disk_usage(directory)
    except OSError:
        return _result("unknown", "disk_measurement_failed")
    if usage.total <= 0 or not 0 <= usage.free <= usage.total:
        return _result("unknown", "disk_measurement_failed")

    scaled_free = 100 * usage.free
    percent_free = scaled_free / usage.total
    if percent_free == MIN_DISK_FREE and scaled_free < MIN_DISK_FREE * usage.total:
        # Preserve a measured breach when the nearest float rounds up to the threshold.
        percent_free = math.nextafter(percent_free, 0)
    return {
        "service": service,
        "observed_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "service_state": service_state,
        "disk_free_percent": percent_free,
        **counts,
    }


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        # Parser errors can include the raw command-line arguments.
        print(json.dumps(_result("unknown", "invalid_arguments", hint="See --help."), indent=2))
        self.exit(2)


def main(argv: list[str] | None = None) -> int:
    parser = _Parser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=SAMPLE_HELP + f"""
Endpoint thresholds: HTTP 2xx is healthy, 3xx-5xx trigger an alert, and a
failed or inconclusive check is unknown. Default socket timeout: {DEFAULT_TIMEOUT} seconds.
Check exit codes: 0 healthy, 1 alert, 2 unknown. Collect: 0 sample written
to standard output, 2 measurement or input failure.
""",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    local = commands.add_parser(
        "snapshot", help="assess a local sample", epilog=SAMPLE_HELP,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    local.add_argument("path", metavar="PATH", help="local UTF-8 sample file")
    local.add_argument(
        "--service", metavar="LABEL",
        help="require an exact label match and a local regular file without links (use --service=LABEL for leading hyphens)",
    )

    remote = commands.add_parser(
        "endpoint", help="send one HEAD request", description=(
            "Send one direct HEAD request with TLS verification for HTTPS, no redirects, "
            f"and no authentication. Read up to {MAX_INTERIM_RESPONSES} interim responses. "
            "Final HTTP 2xx is healthy, 3xx-5xx trigger an alert, "
            "and a failed or inconclusive check is unknown."
        ),
    )
    remote.add_argument("url", metavar="URL", help="explicit HTTP(S) URL without user info or fragment")
    remote.add_argument(
        "--timeout", type=float, metavar="SECONDS", default=DEFAULT_TIMEOUT,
        help=f"socket timeout, above 0 and up to {MAX_TIMEOUT} seconds (default: {DEFAULT_TIMEOUT})",
    )

    capture = commands.add_parser(
        "collect", help="produce a sample with measured disk space", epilog=SAMPLE_HELP,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    capture.add_argument("directory", metavar="DIRECTORY", type=Path, help="directory on the service volume")
    capture.add_argument(
        "--service", metavar="LABEL", required=True,
        help="label for this sample's service (use --service=LABEL for leading hyphens)",
    )
    capture.add_argument("--service-state", choices=SERVICE_STATES, help="observed service state")
    capture.add_argument("--http-5xx-count", type=int, help=f"observed HTTP 5xx count over {COUNTER_WINDOW} seconds")
    capture.add_argument("--login-failure-count", type=int, help=f"observed failed logins over {COUNTER_WINDOW} seconds")

    args = parser.parse_args(argv)
    # Python 3.10 argparse returns an empty list for the explicit value in --service=--.
    if getattr(args, "service", None) == []:
        args.service = "--"
    if args.command == "snapshot":
        result = snapshot(args.path, service=args.service)
    elif args.command == "endpoint":
        result = endpoint(args.url, timeout=args.timeout)
    else:
        result = collect(
            args.directory, service=args.service, service_state=args.service_state,
            http_5xx_count=args.http_5xx_count, login_failure_count=args.login_failure_count,
        )
    print(json.dumps(result, indent=2))
    return EXIT_CODES[result["status"]] if "status" in result else 0


if __name__ == "__main__":
    raise SystemExit(main())
