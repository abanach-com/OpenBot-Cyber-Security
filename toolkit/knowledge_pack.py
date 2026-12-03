# SPDX-License-Identifier: MIT
"""Search curated and rebuilt defensive taxonomy indexes offline."""

import argparse
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from urllib.parse import urlsplit

from ._cli import output, read_json, run

SOURCES = {
    "attack": {"attack.mitre.org"},
    "atlas": {"atlas.mitre.org"},
    "wstg": {"owasp.org", "wstg.owasp.org"},
    "owasp-api": {"owasp.org", "api-security.owasp.org"},
    "owasp-llm": {"owasp.org", "genai.owasp.org"},
    "cwe": {"cwe.mitre.org"},
}
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9:_.-]{0,63}")
DEFAULT_INDEX = Path(__file__).resolve().parents[1] / "knowledge" / "catalog.json"


@dataclass(frozen=True)
class Entry:
    source: str
    identifier: str
    title: str
    url: str
    conflicted: bool

    @property
    def identity(self):
        return self.source, self.identifier.casefold()


def _entry(record, conflicted):
    entry = Entry(**record, conflicted=conflicted)
    if not all(isinstance(value, str) for value in (entry.source, entry.identifier, entry.title, entry.url)):
        raise ValueError("taxonomy fields must be strings")
    url = urlsplit(entry.url)
    if (entry.source not in SOURCES or not IDENTIFIER.fullmatch(entry.identifier)
            or not entry.title.strip() or len(entry.title) > 200 or not entry.title.isprintable()
            or not entry.url.isprintable() or "\\" in entry.url or any(c.isspace() for c in entry.url)
            or url.scheme != "https" or url.netloc not in SOURCES[entry.source]
            or not url.path.startswith("/") or url.query):
        raise ValueError("invalid taxonomy index record")
    return entry


def _load(path):
    document = read_json(path)
    if not isinstance(document, dict) or type(document.get("version")) is not int or document["version"] != 1:
        raise ValueError("unsupported taxonomy index version")
    records, conflicts = document["entries"], document.get("conflicts", [])
    if not isinstance(records, list) or not isinstance(conflicts, list):
        raise ValueError("invalid record or conflict list")
    entries = [_entry(record, False) for record in records]
    seen = {entry.identity for entry in entries}
    if len(seen) != len(entries):
        raise ValueError("duplicate taxonomy identifier")
    for group in conflicts:
        if not isinstance(group, list) or len(group) < 2:
            raise ValueError("conflict group requires distinct records")
        conflicting = [_entry(record, True) for record in group]
        identity = conflicting[0].identity
        if (identity in seen or any(entry.identity != identity for entry in conflicting)
                or len({entry.url for entry in conflicting}) != len(conflicting)):
            raise ValueError("inconsistent taxonomy conflict")
        entries.extend(conflicting)
        seen.add(identity)
    return sorted(entries, key=lambda entry: (entry.identity, entry.url))


def search(query="", source=None, path=None):
    if source is not None and source not in SOURCES:
        raise ValueError("unknown taxonomy source")
    index = _load(DEFAULT_INDEX if path is None else path)
    phrase = query.strip().casefold()
    return [entry for entry in index if (source is None or entry.source == source)
            and phrase in f"{entry.identifier} {entry.title}".casefold()]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("query", nargs="?", default="")
    parser.add_argument("--source", choices=sorted(SOURCES))
    parser.add_argument("--index", help="Versioned index built from approved local records")
    args = parser.parse_args()
    output([asdict(entry) for entry in search(args.query, args.source, args.index)])


if __name__ == "__main__":
    raise SystemExit(run(main))
