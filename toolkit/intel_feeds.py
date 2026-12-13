# SPDX-License-Identifier: MIT
"""Fetch patch-prioritization data from CISA KEV, FIRST EPSS, and OSV."""

import argparse
import json
import re
from http import HTTPStatus
from http.client import IncompleteRead
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener

from ._cli import decode_json, output, run

KEV_URL = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
OSV_URL = "https://api.osv.dev/v1/query"
MAX_RESPONSE = 8 * 1024 * 1024
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _request(url, payload):
    data = json.dumps(payload).encode() if payload is not None else None
    headers = {"Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    request = Request(url, data=data, headers=headers)
    with build_opener(_NoRedirect()).open(request, timeout=15) as response:
        if response.status == HTTPStatus.PARTIAL_CONTENT:
            raise ValueError("incomplete advisory response")
        # A bounded read may return early at EOF without raising IncompleteRead.
        expected_length = response.length
        try:
            body = response.read(MAX_RESPONSE + 1)
        except IncompleteRead as error:
            raise ValueError("incomplete advisory response") from error
    if len(body) > MAX_RESPONSE:
        raise ValueError("advisory response exceeds the size limit")
    if expected_length is not None and len(body) != expected_length:
        raise ValueError("incomplete advisory response")
    document = decode_json(body)
    if not isinstance(document, dict):
        raise ValueError("unexpected advisory response")
    return document


def _cve(value):
    identifier = value.upper()
    if not CVE.fullmatch(identifier):
        raise ValueError("invalid CVE identifier")
    return identifier


def _rows(document, key):
    rows = document.get(key)
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise ValueError("invalid advisory result list")
    return rows


def kev(identifier, request=_request):
    identifier = _cve(identifier)
    document = request(KEV_URL, None)
    rows = _rows(document, "vulnerabilities")
    if not isinstance(document.get("dateReleased"), str) or not rows:
        raise ValueError("KEV catalog metadata is missing")
    count = document.get("count")
    if type(count) is not int or count != len(rows):
        raise ValueError("KEV catalog count is invalid or does not match the record list")
    records_by_cve = {}
    for row in rows:
        record_id = row.get("cveID")
        if not isinstance(record_id, str) or not CVE.fullmatch(record_id):
            raise ValueError("invalid CVE identifier in KEV catalog")
        if record_id in records_by_cve:
            raise ValueError("duplicate CVE identifier in KEV catalog")
        records_by_cve[record_id] = row
    match = records_by_cve.get(identifier)
    return {"cve": identifier, "listed": match is not None, "catalog_date": document["dateReleased"],
            "date_added": match["dateAdded"] if match is not None else None}


def _epss_probability(value):
    if isinstance(value, str):
        value = float(value)
    if type(value) not in (int, float) or not 0 <= value <= 1:
        raise ValueError("EPSS values must be finite probabilities")
    return float(value)


def epss(identifier, request=_request):
    identifier = _cve(identifier)
    document = request(EPSS_URL + "?" + urlencode({"cve": identifier}), None)
    if document.get("status") != "OK":
        raise ValueError("EPSS returned unsuccessful status")
    rows = _rows(document, "data")
    if not rows:
        return None
    if len(rows) != 1 or rows[0].get("cve") != identifier:
        raise ValueError("unexpected EPSS records")
    row = rows[0]
    score = _epss_probability(row["epss"])
    percentile = _epss_probability(row["percentile"])
    return {"cve": identifier, "epss": score, "percentile": percentile, "date": row["date"]}


def osv(ecosystem, name, version, request=_request, max_pages=5):
    if not all(isinstance(field, str) and 1 <= len(field) <= 256 and field.strip() == field
               and field.isprintable() for field in (ecosystem, name, version)):
        raise ValueError("public package identity is invalid")
    if type(max_pages) is not int or not 1 <= max_pages <= 25:
        raise ValueError("invalid OSV page limit")
    payload = {"package": {"name": name, "ecosystem": ecosystem}, "version": version}
    advisories, seen_tokens = {}, set()
    for _ in range(max_pages):
        document = request(OSV_URL, payload)
        if set(document) - {"vulns", "next_page_token"}:
            raise ValueError("unexpected OSV response")
        rows = _rows(document, "vulns") if "vulns" in document else []
        for row in rows:
            advisory_id, aliases = row["id"], row.get("aliases", [])
            if not isinstance(advisory_id, str) or not isinstance(aliases, list):
                raise ValueError("invalid OSV advisory")
            if row.get("withdrawn"):
                continue
            cves = sorted({
                identifier for identifier in (advisory_id, *aliases)
                if isinstance(identifier, str) and CVE.fullmatch(identifier)
            })
            advisories[advisory_id] = {"id": advisory_id, "cves": cves, "modified": row.get("modified")}
        token = document.get("next_page_token")
        if token is None:
            return [advisories[key] for key in sorted(advisories)]
        if not isinstance(token, str) or not token or token in seen_tokens:
            raise ValueError("invalid or repeated OSV continuation")
        seen_tokens.add(token)
        payload = {**payload, "page_token": token}
    raise ValueError("OSV page limit reached")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("kev", "epss"):
        commands.add_parser(name).add_argument("cve")
    package = commands.add_parser("osv", help="Query using a public package name and version")
    package.add_argument("ecosystem")
    package.add_argument("package")
    package.add_argument("version")
    args = parser.parse_args()
    if args.command == "osv":
        output(osv(args.ecosystem, args.package, args.version))
    elif args.command == "kev":
        output(kev(args.cve))
    else:
        output(epss(args.cve))


if __name__ == "__main__":
    raise SystemExit(run(main))
