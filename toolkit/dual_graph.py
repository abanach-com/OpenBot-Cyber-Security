# SPDX-License-Identifier: MIT
"""SQLite asset inventory, defensive review history, and evidence-based coverage."""

import argparse
import hashlib
import ipaddress
import json
import sqlite3
from dataclasses import asdict, dataclass

from ._cli import SHA256, output, read_json, run
from .guardrails import canonical_domain

ASSET_KINDS = frozenset({
    "root_domain", "subdomain", "ip", "service", "app", "endpoint", "cloud_account",
    "cloud_resource", "k8s_cluster", "container_image", "git_repo", "ai_endpoint", "sbom_component",
})
NODE_KINDS = frozenset({"goal", "intent", "fact", "hint", "finding"})
EDGE_KINDS = {
    "spawns": {("goal", "intent"), ("intent", "intent")},
    "derived_from": {(kind, source) for kind in ("fact", "hint", "finding")
                     for source in ("intent", "fact", "hint")},
    "yields": {("intent", kind) for kind in ("fact", "hint", "finding")},
    "proves": {("fact", "finding")},
}
SCHEMA = """
CREATE TABLE IF NOT EXISTS assets (
    id TEXT PRIMARY KEY, kind TEXT NOT NULL, name TEXT NOT NULL, context TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS asset_links (
    parent TEXT REFERENCES assets(id), child TEXT REFERENCES assets(id),
    PRIMARY KEY (parent, child)
);
CREATE TABLE IF NOT EXISTS scopes (
    mission TEXT NOT NULL, revision TEXT NOT NULL, definition TEXT NOT NULL,
    PRIMARY KEY (mission, revision)
);
CREATE TABLE IF NOT EXISTS requirements (
    mission TEXT NOT NULL, revision TEXT NOT NULL,
    asset TEXT NOT NULL REFERENCES assets(id), check_id TEXT NOT NULL,
    PRIMARY KEY (mission, revision, asset, check_id),
    FOREIGN KEY (mission, revision) REFERENCES scopes(mission, revision)
);
CREATE TABLE IF NOT EXISTS nodes (
    mission TEXT NOT NULL, id TEXT NOT NULL, kind TEXT NOT NULL, summary TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    PRIMARY KEY (mission, id)
);
CREATE TABLE IF NOT EXISTS links (
    mission TEXT NOT NULL, source TEXT NOT NULL, target TEXT NOT NULL, kind TEXT NOT NULL,
    PRIMARY KEY (mission, source, target, kind),
    FOREIGN KEY (mission, source) REFERENCES nodes(mission, id),
    FOREIGN KEY (mission, target) REFERENCES nodes(mission, id)
);
CREATE TABLE IF NOT EXISTS exploration_anchors (
    id INTEGER PRIMARY KEY, mission TEXT NOT NULL, revision TEXT NOT NULL,
    node TEXT NOT NULL, asset TEXT NOT NULL, check_id TEXT NOT NULL,
    status TEXT NOT NULL, evidence TEXT,
    FOREIGN KEY (mission, node) REFERENCES nodes(mission, id),
    FOREIGN KEY (mission, revision, asset, check_id)
        REFERENCES requirements(mission, revision, asset, check_id)
);
CREATE INDEX IF NOT EXISTS latest_check
    ON exploration_anchors (mission, revision, asset, check_id, id);
"""


@dataclass(frozen=True)
class Coverage:
    mission: str
    revision: str
    reviewed: int
    in_scope: int
    percentage: float | None


def _text(value):
    if not isinstance(value, str) or not value.strip() or "\x00" in value:
        raise ValueError("nonempty text required")
    return value.strip()


class Ledger:
    def __init__(self, path):
        self.db = sqlite3.connect(path)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA foreign_keys = ON")
        try:
            self.db.executescript(SCHEMA)
        except sqlite3.Error:
            self.db.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.db.close()

    def asset(self, kind, name, context=""):
        if kind not in ASSET_KINDS or not isinstance(context, str):
            raise ValueError("invalid asset kind or context")
        name = _text(name)
        if kind in {"root_domain", "subdomain"}:
            name = canonical_domain(name)
        elif kind == "ip":
            name = str(ipaddress.ip_address(name))
        identity = (kind, name, context.strip())
        asset_id = hashlib.sha256(json.dumps(identity).encode()).hexdigest()
        with self.db:
            self.db.execute("INSERT OR IGNORE INTO assets VALUES (?, ?, ?, ?)", (asset_id, *identity))
        return asset_id

    def get_asset(self, asset):
        row = self.db.execute("SELECT id, kind, name, context FROM assets WHERE id = ?", (asset,)).fetchone()
        return dict(row) if row else None

    def link_assets(self, parent, child):
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            cycle = self.db.execute("""
                WITH RECURSIVE descendants(id) AS (
                    SELECT ? UNION
                    SELECT child FROM asset_links JOIN descendants ON parent = descendants.id
                )
                SELECT 1 FROM descendants WHERE id = ?
            """, (child, parent)).fetchone()
            if cycle:
                raise ValueError("asset lineage would contain a cycle")
            self.db.execute("INSERT OR IGNORE INTO asset_links VALUES (?, ?)", (parent, child))

    def children(self, parent):
        return [row[0] for row in self.db.execute(
            "SELECT child FROM asset_links WHERE parent = ? ORDER BY child", (parent,))]

    def freeze_scope(self, mission, revision, requirements):
        mission, revision = _text(mission), _text(revision)
        if not isinstance(requirements, dict):
            raise ValueError("requirements must map asset IDs to check lists")
        normalized = {}
        for asset, checks in requirements.items():
            if not isinstance(checks, list) or not checks:
                raise ValueError("each asset requires a nonempty check list")
            asset = _text(asset)
            if asset in normalized:
                raise ValueError("duplicate normalized scope asset")
            normalized[asset] = sorted({_text(check) for check in checks})
        definition = json.dumps(normalized, sort_keys=True)
        with self.db:
            inserted = self.db.execute(
                "INSERT OR IGNORE INTO scopes VALUES (?, ?, ?)", (mission, revision, definition))
            stored = self.db.execute(
                "SELECT definition FROM scopes WHERE mission = ? AND revision = ?", (mission, revision))
            if stored.fetchone()[0] != definition:
                raise ValueError("scope revision already has a different definition")
            if inserted.rowcount:
                self.db.executemany("INSERT INTO requirements VALUES (?, ?, ?, ?)", (
                    (mission, revision, asset, check) for asset, checks in normalized.items()
                    for check in checks
                ))
        return self.coverage(mission, revision)

    def record(self, mission, node, kind, summary):
        mission, node, summary = _text(mission), _text(node), _text(summary)
        if kind not in NODE_KINDS:
            raise ValueError("unknown review node type")
        with self.db:
            self.db.execute("INSERT OR IGNORE INTO nodes (mission, id, kind, summary) VALUES (?, ?, ?, ?)",
                            (mission, node, kind, summary))
            current = self.db.execute(
                "SELECT kind, summary FROM nodes WHERE mission = ? AND id = ?", (mission, node))
            if tuple(current.fetchone()) != (kind, summary):
                raise ValueError("node ID already has a different definition")

    def link(self, mission, source, target, kind):
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            pair = {row["id"]: row["kind"] for row in self.db.execute(
                "SELECT id, kind FROM nodes WHERE mission = ? AND id IN (?, ?)", (mission, source, target))}
            if source == target or (pair.get(source), pair.get(target)) not in EDGE_KINDS.get(kind, set()):
                raise ValueError("invalid review edge")
            if kind == "proves" and not self.db.execute("""
                SELECT 1 FROM exploration_anchors AS a
                WHERE a.mission = ? AND a.node = ? AND a.status = 'accepted'
                AND a.id = (SELECT max(b.id) FROM exploration_anchors AS b
                            WHERE (b.mission,b.revision,b.asset,b.check_id) =
                                  (a.mission,a.revision,a.asset,a.check_id))
            """, (mission, source)).fetchone():
                raise ValueError("proof edges require accepted evidence")
            self.db.execute("INSERT OR IGNORE INTO links VALUES (?, ?, ?, ?)", (mission, source, target, kind))

    def set_review_status(self, mission, node, status):
        if status not in {"pending", "blocked", "complete"}:
            raise ValueError("invalid review status")
        with self.db:
            change = self.db.execute(
                "UPDATE nodes SET status = ? WHERE mission = ? AND id = ? AND kind = 'intent'",
                (status, mission, node))
            if not change.rowcount:
                raise ValueError("unknown review intent")

    def pending(self, mission):
        return [dict(row) for row in self.db.execute("""
            SELECT id, summary, status FROM nodes
            WHERE mission = ? AND kind = 'intent' AND status != 'complete' ORDER BY id
        """, (mission,))]

    def search(self, mission, text):
        return [dict(row) for row in self.db.execute("""
            SELECT id, kind, summary, status FROM nodes
            WHERE mission = ? AND instr(lower(summary), lower(?)) > 0 ORDER BY id LIMIT 100
        """, (mission, _text(text)))]

    def anchor(self, mission, revision, node, asset, check, status, evidence=None):
        if status not in {"accepted", "mismatched", "unavailable", "withheld", "stale"}:
            raise ValueError("invalid evidence state")
        if (status == "accepted" or evidence is not None) and (
            not isinstance(evidence, str) or not SHA256.fullmatch(evidence)
        ):
            raise ValueError("valid evidence digest required")
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            record = self.db.execute("SELECT kind FROM nodes WHERE mission = ? AND id = ?",
                                     (mission, node)).fetchone()
            if not record or (status == "accepted" and record["kind"] != "fact"):
                raise ValueError("accepted evidence requires a fact in this mission")
            latest = self.db.execute("""
                SELECT node, status, evidence FROM exploration_anchors
                WHERE mission = ? AND revision = ? AND asset = ? AND check_id = ?
                ORDER BY id DESC LIMIT 1
            """, (mission, revision, asset, check)).fetchone()
            if not latest or tuple(latest) != (node, status, evidence):
                self.db.execute("""
                    INSERT INTO exploration_anchors
                        (mission, revision, node, asset, check_id, status, evidence)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                """, (mission, revision, node, asset, check, status, evidence))

    def coverage(self, mission, revision):
        definition = self.db.execute(
            "SELECT 1 FROM scopes WHERE mission = ? AND revision = ?", (mission, revision))
        if not definition.fetchone():
            raise ValueError("unknown scope revision")
        row = self.db.execute("""
            SELECT count(*) AS total, coalesce(sum(reviewed), 0) AS reviewed FROM (
                SELECT min(coalesce(a.status = 'accepted', 0)) AS reviewed
                FROM requirements AS r
                LEFT JOIN exploration_anchors AS a ON a.id = (
                    SELECT max(id) FROM exploration_anchors
                    WHERE (mission, revision, asset, check_id) =
                          (r.mission, r.revision, r.asset, r.check_id)
                )
                WHERE r.mission = ? AND r.revision = ?
                GROUP BY r.asset
            )
        """, (mission, revision)).fetchone()
        total, reviewed = row["total"], row["reviewed"]
        return Coverage(mission, revision, reviewed, total, 100 * reviewed / total if total else None)

    def check_history(self, mission, revision, asset, check):
        return [dict(row) for row in self.db.execute("""
            SELECT node, status, evidence FROM exploration_anchors
            WHERE mission = ? AND revision = ? AND asset = ? AND check_id = ? ORDER BY id
        """, (mission, revision, asset, check))]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database")
    commands = parser.add_subparsers(dest="command", required=True)
    for name, fields in {
        "asset": ("kind", "name"), "get_asset": ("asset",),
        "link_assets": ("parent", "child"), "children": ("parent",),
        "freeze_scope": ("mission", "revision", "requirements"),
        "record": ("mission", "node", "kind", "summary"), "link": ("mission", "source", "target", "kind"),
        "set_review_status": ("mission", "node", "status"), "pending": ("mission",),
        "search": ("mission", "text"), "coverage": ("mission", "revision"),
        "anchor": ("mission", "revision", "node", "asset", "check", "status"),
        "check_history": ("mission", "revision", "asset", "check"),
    }.items():
        command = commands.add_parser(name)
        for field in fields:
            command.add_argument(field, type=read_json if field == "requirements" else str)
        if name == "asset":
            command.add_argument("--context", default="")
        if name == "anchor":
            command.add_argument("--evidence")
    args = vars(parser.parse_args())
    database, operation = args.pop("database"), args.pop("command")
    try:
        with Ledger(database) as ledger:
            result = getattr(ledger, operation)(**args)
    except sqlite3.Error as error:
        raise ValueError("database refused operation") from error
    output(asdict(result) if isinstance(result, Coverage) else result)


if __name__ == "__main__":
    raise SystemExit(run(main))
