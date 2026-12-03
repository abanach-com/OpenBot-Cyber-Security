# SPDX-License-Identifier: MIT
"""Verify quotes in supplied HTTP records and export minimized findings."""

import argparse
import base64
import binascii
import csv
import hashlib
import io
import json
import zlib
from dataclasses import dataclass

from ._cli import JSON_LIMIT, decode_json, read_bytes, read_json, run

BODY_LIMIT = 4 * 1024 * 1024
QUOTE_LIMIT = 4096
SEVERITIES = {"note": (0, "note"), "low": (1, "note"), "medium": (2, "warning"),
              "high": (3, "error"), "critical": (4, "error")}
STATES = {"unavailable": 0, "mismatched": 1, "matched": 2}


@dataclass(frozen=True)
class Binding:
    source_digest: str
    entry: int
    direction: str
    status: str

    @property
    def strength(self):
        return "quote-bound" if self.status == "matched" else "unverified"


@dataclass(frozen=True)
class Finding:
    asset: str
    control: str
    severity: str
    binding: Binding

    @property
    def fingerprint(self):
        if not all(isinstance(value, str) and value.strip() for value in (self.asset, self.control)):
            raise ValueError("asset and control identities are required")
        return hashlib.sha256(json.dumps([self.asset.strip(), self.control.strip()]).encode()).hexdigest()


def _inflate(data, method, limit):
    decoder = zlib.decompressobj(method)
    decoded = decoder.decompress(data, limit + 1)
    if len(decoded) > limit or not decoder.eof or decoder.unused_data or decoder.unconsumed_tail:
        raise ValueError("compressed body is oversized, incomplete, or has trailing data")
    return decoded


def decode_body(text, encoding, content_encoding, limit=BODY_LIMIT):
    if not isinstance(text, str) or type(limit) is not int or not 1 <= limit <= BODY_LIMIT:
        raise ValueError("invalid body or limit")
    if encoding in ("", None):
        # A plain-text HAR field is a text representation of the decoded body.
        if len(text) > limit or len(text.encode("utf-8")) > limit:
            raise ValueError("body exceeds limit")
        return text
    if encoding != "base64" or len(text) > 4 * ((limit + 2) // 3):
        raise ValueError("unsupported storage encoding or oversized body")
    try:
        data = base64.b64decode(text, validate=True)
        if len(data) > limit:
            raise ValueError("encoded body exceeds limit")
        codings = [value.strip().lower() for value in content_encoding.split(",")]
        if len(codings) > 4:
            raise ValueError("too many HTTP content encodings")
        for coding in reversed(codings):
            if coding == "gzip":
                data = _inflate(data, 16 + zlib.MAX_WBITS, limit)
            elif coding == "deflate":
                try:
                    data = _inflate(data, zlib.MAX_WBITS, limit)
                except zlib.error:
                    data = _inflate(data, -zlib.MAX_WBITS, limit)
            elif coding not in ("", "identity"):
                raise ValueError("unsupported HTTP content encoding")
        return data.decode("utf-8")
    except (binascii.Error, UnicodeError, zlib.error) as error:
        raise ValueError("body cannot be decoded") from error


def _body(record, direction):
    content = record["content" if direction == "response" else "postData"]
    content_encoding = ",".join(
        header["value"] for header in record.get("headers", [])
        if header["name"].lower() == "content-encoding"
    )
    return decode_body(content["text"], content.get("encoding"), content_encoding)


def bind(archive, entry, direction, quote):
    if len(archive) > JSON_LIMIT:
        raise ValueError("archive exceeds the size limit")
    digest = hashlib.sha256(archive).hexdigest()
    status = "unavailable"
    if (type(entry) is int and entry >= 0 and direction in ("request", "response")
            and isinstance(quote, str) and quote.strip() and len(quote) <= QUOTE_LIMIT):
        try:
            document = decode_json(archive)
            entries = document["log"]["entries"] if "log" in document else [document]
            body = _body(entries[entry][direction], direction)
            status = "matched" if quote in body else "mismatched"
        except (AttributeError, IndexError, KeyError, TypeError, RecursionError, ValueError):
            pass
    return Binding(digest, entry, direction, status)


def export(findings, output_format):
    unique = {}
    for finding in findings:
        fingerprint = finding.fingerprint
        rank = (STATES[finding.binding.status], SEVERITIES[finding.severity][0])
        if fingerprint not in unique or rank > unique[fingerprint][0]:
            unique[fingerprint] = (rank, finding)
    records = [{
        "fingerprint": key,
        "severity": finding.severity,
        "verification": finding.binding.status,
        "strength": finding.binding.strength,
    } for key, (_, finding) in sorted(unique.items())]
    if output_format == "sarif":
        return json.dumps({
            "version": "2.1.0",
            "runs": [{
                "tool": {"driver": {"name": "OpenBot Evidence Verifier"}},
                "results": [{
                    "message": {"text": "Offline control evidence check"},
                    "level": SEVERITIES[record["severity"]][1],
                    "partialFingerprints": {"finding/v1": record["fingerprint"]},
                    "properties": {"verification": record["verification"], "strength": record["strength"]},
                } for record in records],
            }],
        }, indent=2)
    if output_format == "json":
        return json.dumps(records, indent=2)
    columns = ("fingerprint", "severity", "verification", "strength")
    if output_format == "csv":
        stream = io.StringIO(newline="")
        writer = csv.DictWriter(stream, fieldnames=columns, lineterminator="\n")
        writer.writeheader()
        writer.writerows(records)
        return stream.getvalue()
    if output_format == "markdown":
        rows = [columns, ("---",) * len(columns)]
        rows.extend(tuple(record[column] for column in columns) for record in records)
        return "\n".join("| " + " | ".join(row) + " |" for row in rows) + "\n"
    raise ValueError("unknown report format")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", help="Local HAR or single HTTP exchange in HAR shape")
    parser.add_argument("finding", type=read_json, help="Local JSON finding with quote and record locator")
    parser.add_argument("--format", choices=("json", "csv", "markdown", "sarif"), default="json")
    args = parser.parse_args()
    entry = args.finding
    binding = bind(read_bytes(args.archive), entry["entry"], entry["direction"], entry["quote"])
    report = export([Finding(entry["asset"], entry["control"], entry["severity"], binding)], args.format)
    print(report, end="" if report.endswith("\n") else "\n")
    return 0 if binding.status == "matched" else 1


if __name__ == "__main__":
    raise SystemExit(run(main))
