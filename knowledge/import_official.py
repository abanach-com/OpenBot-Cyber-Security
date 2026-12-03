"""Build an offline metadata index from local official taxonomy snapshots."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import xml.etree.ElementTree as ET
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urljoin, urlsplit

ROOT = Path(__file__).resolve().parent
MAX_INPUT_BYTES = 96 * 1024 * 1024

STIX_REFERENCES = {
    "attack": ("mitre-attack", re.compile(r"T\d{4}(?:\.\d{3})?"), "attack.mitre.org"),
    "atlas": ("mitre-atlas", re.compile(r"AML\.T\d{4}(?:\.\d{3})?"), "atlas.mitre.org"),
}


def read_snapshot(path: Path) -> bytes:
    with path.open("rb") as handle:
        raw = handle.read(MAX_INPUT_BYTES + 1)
    if not raw or len(raw) > MAX_INPUT_BYTES:
        raise ValueError(f"{path.name}: empty or exceeds {MAX_INPUT_BYTES} bytes")
    return raw


def entry(source: str, identifier: str, title: str, url: str) -> dict[str, str]:
    if not all(isinstance(value, str) and value.strip() for value in (identifier, title, url)):
        raise ValueError(f"{source}: missing identifier, title, or URL")
    address = urlsplit(url)
    if address.scheme != "https" or not address.hostname or address.username or address.password:
        raise ValueError(f"{source}: expected a public HTTPS source URL")
    return {"source": source, "identifier": identifier, "title": title.strip(), "url": url}


def stix_entries(source: str, raw: bytes) -> list[dict[str, str]]:
    reference_source, id_pattern, official_host = STIX_REFERENCES[source]
    records = []
    for item in json.loads(raw)["objects"]:
        if item.get("type") != "attack-pattern" or item.get("revoked") or item.get("x_mitre_deprecated"):
            continue
        for reference in item.get("external_references", ()):
            identifier = reference.get("external_id", "")
            if reference.get("source_name") != reference_source or not id_pattern.fullmatch(identifier):
                continue
            url = reference["url"]
            if urlsplit(url).hostname != official_host:
                raise ValueError(f"{source}: unexpected source URL for {identifier}")
            records.append(entry(source, identifier, item["name"], url))
    return records


def cwe_entries(raw: bytes, edition: str) -> list[dict[str, str]]:
    text = raw.decode("utf-8-sig")
    if "<!DOCTYPE" in text.upper() or "<!ENTITY" in text.upper():
        raise ValueError("cwe: document type and entity declarations are unsupported")
    root = ET.fromstring(text)
    if root.attrib.get("Version") != edition:
        raise ValueError(f"cwe: expected edition {edition}")
    records = []
    for item in root.findall("./{*}Weaknesses/{*}Weakness"):
        identifier = item.attrib["ID"]
        if not re.fullmatch(r"[1-9]\d*", identifier):
            raise ValueError("cwe: invalid identifier")
        url = f"https://cwe.mitre.org/data/definitions/{identifier}.html"
        records.append(entry("cwe", f"CWE-{identifier}", item.attrib["Name"], url))
    return records


def wstg_entries(raw: bytes, edition: str) -> list[dict[str, str]]:
    records = []
    for category in json.loads(raw)["categories"].values():
        for item in category["tests"]:
            url = urlsplit(item["reference"])
            if url.hostname != "owasp.org" or "/stable/" not in url.path:
                raise ValueError(f"wstg: unexpected source URL for {item['id']}")
            page = url.path.split("/stable/", 1)[1].removesuffix(".html")
            canonical = f"https://wstg.owasp.org/v{edition}/{page.rstrip('/')}/"
            records.append(entry("wstg", item["id"], item["name"], canonical))
    return records


class AnchorLinks(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "a":
            href = dict(attrs).get("href")
            if href:
                self.links.append(href)


def top_ten_entries(source: str, raw: bytes, metadata: dict[str, str]) -> list[dict[str, str]]:
    edition = metadata["edition"]
    index_url = metadata["url"]
    parser = AnchorLinks()
    parser.feed(raw.decode("utf-8-sig"))
    if source == "owasp-api":
        official_host = "api-security.owasp.org"
        route = re.compile(rf"/editions/{edition}/en/0xa([1-9a])-([a-z0-9-]+)/")
    else:
        official_host = "genai.owasp.org"
        route = re.compile(rf"/llm{edition}/llm(0[1-9]|10){edition}-([a-z0-9-]+)/")

    records = {}
    for href in parser.links:
        url = urlsplit(urljoin(index_url, href))
        if url.scheme != "https" or url.netloc != official_host:
            continue
        matched = route.fullmatch(url.path)
        if not matched:
            continue
        number = int(matched[1], 16 if source == "owasp-api" else 10)
        identifier = f"API{number}:{edition}" if source == "owasp-api" else f"LLM{number:02}:{edition}"
        title = matched[2].replace("-", " ").capitalize()
        record = entry(source, identifier, title, f"https://{official_host}{url.path}")
        if number in records and records[number] != record:
            raise ValueError(f"{source}: conflicting routes for {identifier}")
        records[number] = record
    if set(records) != set(range(1, 11)):
        raise ValueError(f"{source}: expected ten distinct categories for {edition}")
    return list(records.values())


def build(input_dir: Path) -> dict:
    sources = json.loads((ROOT / "source-releases.json").read_text(encoding="utf-8"))
    indexed = {}
    snapshots = {}
    for source, metadata in sources.items():
        raw = read_snapshot(input_dir / metadata["input"])
        if source in STIX_REFERENCES:
            records = stix_entries(source, raw)
        elif source == "cwe":
            records = cwe_entries(raw, metadata["edition"])
        elif source == "wstg":
            records = wstg_entries(raw, metadata["edition"])
        else:
            records = top_ten_entries(source, raw, metadata)
        if not records:
            raise ValueError(f"{source}: snapshot contained no indexable entries")
        for record in records:
            key = (source, record["identifier"])
            matches = indexed.setdefault(key, [])
            if matches and (source != "wstg" or record in matches):
                raise ValueError(f"{source}: duplicate identifier {key[1]}")
            matches.append(record)
        snapshots[source] = {
            "edition": metadata["edition"],
            "download": metadata["download"],
            "terms": metadata["terms"],
            "sha256": hashlib.sha256(raw).hexdigest(),
        }
    groups = [indexed[key] for key in sorted(indexed)]
    return {
        "version": 1,
        "snapshots": snapshots,
        "entries": [matches[0] for matches in groups if len(matches) == 1],
        "conflicts": [
            sorted(matches, key=lambda record: record["url"])
            for matches in groups
            if len(matches) > 1
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs", type=Path, required=True, help="directory with the six local snapshots")
    parser.add_argument("--output", type=Path, required=True, help="new JSON output file")
    arguments = parser.parse_args()
    try:
        index = build(arguments.inputs)
        with arguments.output.open("x", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(index, ensure_ascii=False, indent=2) + "\n")
    except (OSError, ValueError, KeyError, TypeError, ET.ParseError) as error:
        print(f"Cannot build taxonomy index: {error}", file=sys.stderr)
        return 1
    print(f"Indexed {len(index['entries'])} identifiers from {len(index['snapshots'])} snapshots.")
    if index["conflicts"]:
        print(f"Preserved {len(index['conflicts'])} conflicting identifier groups for review.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
