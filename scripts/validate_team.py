# SPDX-License-Identifier: MIT
"""Validate the repository or a standalone OpenBot import ZIP without network access."""

import argparse
from datetime import date, datetime
from html.parser import HTMLParser
import json
import os
from pathlib import Path, PurePosixPath
import posixpath
import re
import stat
import sys
import unicodedata
from urllib.parse import unquote, urlsplit
from zipfile import BadZipFile, ZipFile, ZIP_DEFLATED, ZIP_STORED
import zlib

from markdown_it import MarkdownIt
import yaml

if __package__:
    from . import build_openbot_zip as packaging
else:
    import build_openbot_zip as packaging


ROOT = Path(__file__).resolve().parents[1]
UPSTREAM = "https://github.com/nightly-labs/openbot"
ONBOARDING = "Read imported/AGENTS.md before your first task."
MIB = 1024 * 1024
MAX_BYTES = 100 * MIB
MAX_SKILL_BYTES = 10 * MIB
MAX_ENTRIES = 200_000
SLUG = packaging.SLUG
SKILL_PATH = re.compile(r"agents/([^/]+)/skills/([^/]+)/SKILL\.md")
FRONTMATTER = re.compile(r"\A---[ \t]*\r?\n(.*?)\r?\n---(?:\r?\n|\Z)", re.DOTALL)
REQUIRED_DOCS = (
    "README.md", "BOOTSTRAP.md", "docs/ARCHITECTURE.md", "docs/WORKFLOWS.md",
    "docs/GUARDRAILS_AND_SANDBOX.md", "docs/KNOWLEDGE_AND_BENCHMARK.md",
    "docs/TOOLS_AND_MCP.md", ".gitignore", ".gitattributes",
)
PATTERNS = {
    "private key material": re.compile(r"-{5}BEGIN [A-Z0-9 ]*PRIVATE KEY-{5}"),
    "provider credential": re.compile(
        r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}|"
        r"xox[baprs]-[A-Za-z0-9-]{15,}|(?:AKIA|ASIA)[A-Z0-9]{16}|"
        r"AIza[A-Za-z0-9_-]{35}|sk_(?:live|test)_[A-Za-z0-9]{16,})\b"
    ),
    "credential assignment": re.compile(
        r"""(?im)\b(?:[a-z0-9_-]*(?:api[_-]?key|token|password|secret))["']?"""
        r"""\s*[:=]\s*["']?(?=[a-z0-9_./+=-]*\d)[a-z0-9_./+=-]{16,}"""
    ),
    "bearer credential": re.compile(r"(?i)\bBearer [A-Za-z0-9_./+-]{20,}={0,2}\b"),
    "host-specific home path": re.compile(
        r"(?i)\b[a-z]:[\\/]+(?:users|documents and settings)[\\/]+|"
        r"(?<![\w/])/(?:Users|home)/[^/\s\"']+"
    ),
}
EMAIL = re.compile(r"(?i)\b[A-Z0-9._%+-]+@([A-Z0-9.-]+\.[A-Z]{2,})\b")
EXAMPLE_DOMAINS = {"example.com", "example.net", "example.org", "example.test", "example.invalid"}
TIME = re.compile(r"(?:[01][0-9]|2[0-3]):[0-5][0-9]")
ISO_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")


def sensitive_categories(value):
    hits = {label for label, pattern in PATTERNS.items() if pattern.search(value)}
    for match in EMAIL.finditer(value):
        domain = match[1].casefold()
        if not any(domain == example or domain.endswith("." + example)
                   for example in EXAMPLE_DOMAINS):
            hits.add("email address")
    return hits


def safe_label(value):
    if sensitive_categories(value):
        return "<redacted path>"
    return ascii(value) if any(ord(char) < 32 for char in value) else value


def text_variants(raw):
    # Scan ordinary UTF-8, BOM and BOM-less UTF-16, and printable binary metadata.
    yield raw.decode("utf-8-sig", errors="replace")
    if b"\x00" in raw:
        for encoding in ("utf-16-le", "utf-16-be"):
            yield raw.decode(encoding, errors="replace")
        yield raw.replace(b"\x00", b"").decode("latin-1")


class Entries:
    def __init__(self):
        self.files = {}
        self.directories = {""}
        self.spellings = {}
        self.errors = []

    def add(self, name, directory=False):
        parts = name.split("/")
        if not all(packaging.safe_name(part) for part in parts):
            self.errors.append(f"{safe_label(name)}: forbidden or unsafe path")
            return False
        for index in range(1, len(parts) + 1):
            prefix = "/".join(parts[:index])
            normalized = unicodedata.normalize("NFC", prefix).casefold()
            if self.spellings.setdefault(normalized, prefix) != prefix:
                self.errors.append(f"{safe_label(name)}: path collision on case-insensitive filesystems")
                return False
            if (index < len(parts) or directory) and prefix in self.files:
                self.errors.append(f"{safe_label(name)}: path is both a file and directory")
                return False
        if not directory and (name in self.files or name in self.directories):
            self.errors.append(f"{safe_label(name)}: duplicate file or directory path")
            return False
        self.directories.update("/".join(parts[:index]) for index in range(1, len(parts)))
        if directory:
            self.directories.add(name)
        return True

    def inspect(self):
        for name in sorted(set(self.files) | self.directories):
            for hit in sorted(sensitive_categories(name)):
                self.errors.append(f"<redacted path>: {hit} in path")
        for name, raw in sorted(self.files.items()):
            if raw.startswith(packaging.ARCHIVE_HEADERS) or raw[257:262] == b"ustar":
                self.errors.append(f"{safe_label(name)}: nested archive signature")
            hits = set()
            for variant in text_variants(raw):
                hits.update(sensitive_categories(variant))
                if name.endswith(".json"):
                    # Inspect JSON string escapes without requiring the payload to follow a schema.
                    hits.update(sensitive_categories(re.sub(
                        r"\\u([0-9a-fA-F]{4})", lambda match: chr(int(match[1], 16)), variant
                    )))
            for hit in sorted(hits):
                self.errors.append(f"{safe_label(name)}: possible {hit}")

    def read_text(self, name, *, required=True):
        if name not in self.files:
            if required:
                self.errors.append(f"{safe_label(name)}: required file is missing")
            return ""
        try:
            return self.files[name].decode("utf-8-sig")
        except UnicodeDecodeError:
            self.errors.append(f"{safe_label(name)}: expected UTF-8 text")
            return ""


def source_entries(root):
    entries = Entries()
    info = root.lstat()
    if not stat.S_ISDIR(info.st_mode) or packaging.is_link(info):
        raise ValueError("Source root must be an ordinary directory")
    total = 0
    count = 0
    for parent, directories, filenames in os.walk(root, followlinks=False, onerror=_raise):
        directory = Path(parent)
        for part in sorted(directories + filenames):
            path = directory / part
            name = path.relative_to(root).as_posix()
            info = path.lstat()
            is_dir = stat.S_ISDIR(info.st_mode)
            if packaging.is_link(info):
                entries.errors.append(f"{safe_label(name)}: symlink or reparse point")
            elif directory == root and (part == ".git" or (part == "dist" and is_dir)):
                if is_dir:
                    directories.remove(part)
                continue
            elif entries.add(name, is_dir) and not is_dir:
                if not stat.S_ISREG(info.st_mode):
                    entries.errors.append(f"{safe_label(name)}: expected an ordinary file")
                    continue
                total += info.st_size
                count += 1
                if total > MAX_BYTES or count > MAX_ENTRIES:
                    raise ValueError("Repository content exceeds the validation budget")
                entries.files[name] = path.read_bytes()
                continue
            elif is_dir and name in entries.directories:
                continue
            if part in directories:
                directories.remove(part)
    return entries


def _raise(error):
    raise error


def archive_entries(path):
    entries = Entries()
    if packaging.is_link(path.lstat()):
        raise ValueError("Input ZIP must not be a symlink")
    if path.stat().st_size > MAX_BYTES:
        raise ValueError("Input ZIP exceeds 100 MiB")
    with ZipFile(path) as archive:
        members = archive.infolist()
        if len(members) > MAX_ENTRIES or sum(item.file_size for item in members) > MAX_BYTES:
            raise ValueError("ZIP exceeds the entry or expanded size limit")
        if archive.comment:
            entries.errors.append("ZIP archive comment is not allowed")
        seen = set()
        for item in members:
            name = item.orig_filename
            directory = item.is_dir()
            mode = stat.S_IFMT(item.external_attr >> 16)
            if "\x00" in name or name in seen:
                entries.errors.append(f"{safe_label(name)}: invalid or duplicate ZIP entry")
                continue
            seen.add(name)
            if (mode not in (0, stat.S_IFDIR if directory else stat.S_IFREG)
                    or item.external_attr & stat.FILE_ATTRIBUTE_REPARSE_POINT):
                entries.errors.append(f"{safe_label(name)}: symlink or irregular ZIP entry")
                continue
            if item.comment or item.extra or item.flag_bits & 1:
                entries.errors.append(f"{safe_label(name)}: unsupported ZIP metadata or encryption")
                continue
            if item.compress_type not in (ZIP_STORED, ZIP_DEFLATED):
                entries.errors.append(f"{safe_label(name)}: unsupported ZIP compression")
                continue
            if directory and item.file_size:
                entries.errors.append(f"{safe_label(name)}: ZIP directory contains data")
                continue
            if entries.add(name[:-1] if directory else name, directory) and not directory:
                with archive.open(item) as payload:
                    entries.files[name] = payload.read(item.file_size + 1)
    return entries


def bounded(value, limit, *, blank=False):
    if not isinstance(value, str) or not (blank or value.strip()):
        return False
    try:
        return len(value.encode("utf-16-le")) // 2 <= limit
    except UnicodeEncodeError:
        return False


def integer(value, minimum, maximum):
    return type(value) is int and minimum <= value <= maximum


def valid_key(value):
    return isinstance(value, str) and SLUG.fullmatch(value) is not None


def valid_time(value):
    return isinstance(value, str) and TIME.fullmatch(value) is not None


def iso_date(value):
    if not isinstance(value, str) or not ISO_DATE.fullmatch(value):
        return False
    try:
        return date.fromisoformat(value).year >= 100
    except ValueError:
        return False


def iso_timestamp(value):
    if not isinstance(value, str):
        return False
    try:
        return datetime.fromisoformat(value.removesuffix("Z") + (
            "+00:00" if value.endswith("Z") else ""
        )).tzinfo is not None
    except ValueError:
        return False


def numbers(values, minimum, maximum):
    return isinstance(values, list) and bool(values) and all(
        integer(value, minimum, maximum) for value in values
    )


def valid_advanced_schedule(schedule):
    days, time = schedule.get("days"), schedule.get("time")
    if not (numbers(schedule.get("months"), 1, 12) and isinstance(days, dict)
            and isinstance(time, dict)):
        return False
    kind = days.get("kind")
    if kind == "days-of-week" and not numbers(days.get("days"), 0, 6):
        return False
    if kind == "days-of-month" and not numbers(days.get("days"), 1, 31):
        return False
    if kind not in ("every-day", "days-of-week", "days-of-month"):
        return False
    if time.get("kind") == "at-time":
        return valid_time(time.get("time"))
    return (time.get("kind") == "every" and time.get("unit") in ("minutes", "hours")
            and integer(time.get("amount"), 3 if time.get("unit") == "minutes" else 1, 100_000))


def valid_schedule(schedule):
    if not isinstance(schedule, dict):
        return False
    kind, time = schedule.get("kind"), schedule.get("time")
    if kind == "hourly":
        return integer(schedule.get("minute"), 0, 59)
    if kind in ("daily", "weekdays"):
        return valid_time(time)
    if kind == "weekly":
        return integer(schedule.get("weekday"), 0, 6) and valid_time(time)
    if kind == "monthly":
        return integer(schedule.get("day"), 1, 31) and valid_time(time)
    if kind == "interval":
        unit = schedule.get("unit")
        return (unit in ("minutes", "hours", "days")
                and integer(schedule.get("amount"), 3 if unit == "minutes" else 1, 100_000)
                and ("anchorAt" not in schedule or iso_timestamp(schedule["anchorAt"])))
    if kind == "advanced":
        return valid_advanced_schedule(schedule)
    if kind == "custom":
        return bounded(schedule.get("expression"), 255)
    if kind == "once":
        return iso_date(schedule.get("date")) and valid_time(time)
    return False


def validate_owner(record, where, errors, memory_limit):
    memories = record.get("memories", [])
    if not isinstance(memories, list) or len(memories) > memory_limit:
        errors.append(f"{where}.memories: expected at most {memory_limit} entries")
    else:
        for index, value in enumerate(memories):
            if not bounded(value, 500):
                errors.append(f"{where}.memories[{index}]: expected 1 to 500 UTF-16 units")
    routines = record.get("routines", [])
    if not isinstance(routines, list) or len(routines) > 64:
        errors.append(f"{where}.routines: expected at most 64 entries")
        return
    for index, routine in enumerate(routines):
        label = f"{where}.routines[{index}]"
        if not isinstance(routine, dict):
            errors.append(f"{label}: expected an object")
            continue
        if not bounded(routine.get("name"), 80) or not bounded(routine.get("instruction"), 100_000):
            errors.append(f"{label}: invalid name or instruction")
        if not valid_schedule(routine.get("schedule")):
            errors.append(f"{label}: invalid schedule")
        if "active" in routine and type(routine["active"]) is not bool:
            errors.append(f"{label}.active: expected a boolean")
        if routine.get("timezone") is not None and not bounded(routine["timezone"], 128):
            errors.append(f"{label}.timezone: expected a timezone string")


def validate_identity(record, where, errors, *, agent=False):
    for field, cap in (("name", 80), ("title", 120)):
        if not bounded(record.get(field), cap, blank=field == "title" and not agent):
            errors.append(f"{where}.{field}: expected text of at most {cap} UTF-16 units")
    if agent:
        description = record.get("description")
        if not bounded(description, 2000) or not description.endswith(ONBOARDING):
            errors.append(f"{where}.description: maximum 2000 UTF-16 units and required onboarding ending")
        name = record.get("name")
        if isinstance(name, str) and re.fullmatch(r"agent\s*\d*", name.strip(), re.IGNORECASE):
            errors.append(f"{where}.name: expected a distinct callsign and role")


def validate_avatar(avatar, prefix, entries, where):
    headers = {
        "png": b"\x89PNG\r\n\x1a\n", "jpg": b"\xff\xd8\xff",
        "jpeg": b"\xff\xd8\xff", "webp": b"RIFF",
    }
    for extension, signature in headers.items():
        name = f"{prefix}/avatar.{extension}"
        if avatar != name:
            continue
        raw = entries.files.get(name, b"")
        if (raw.startswith(signature) and len(raw) <= 512 * 1024
                and (extension != "webp" or raw[8:12] == b"WEBP")):
            return
    entries.errors.append(f"{where}.avatar: expected a supported image in the agent folder of at most 512 KiB")


def validate_manifest(entries):
    errors = entries.errors
    raw = entries.read_text(packaging.MANIFEST)
    if not raw:
        if packaging.MANIFEST in entries.files:
            errors.append("openbot-import.json: empty or unreadable manifest")
        return

    def unique_object(pairs):
        record = dict(pairs)
        if len(record) != len(pairs):
            raise ValueError("duplicate JSON field")
        return record

    def reject_constant(_value):
        raise ValueError("invalid JSON value")

    try:
        manifest = json.loads(raw, object_pairs_hook=unique_object, parse_constant=reject_constant)
    except (ValueError, RecursionError):
        errors.append("openbot-import.json: invalid JSON or duplicate field")
        return
    if (not isinstance(manifest, dict) or manifest.get("format") != "openbot-agent-import"
            or not integer(manifest.get("version"), 1, 1)):
        errors.append("openbot-import.json: expected openbot-agent-import version 1")
        return
    source = manifest.get("source")
    if (not isinstance(source, dict) or not bounded(source.get("app"), 64)
            or UPSTREAM not in (source.get("app"), source.get("url"))):
        errors.append("source: expected OpenBot attribution and a source app of at most 64 UTF-16 units")
    elif "exportedAt" in source and not (
        bounded(source["exportedAt"], 64) and iso_timestamp(source["exportedAt"])
    ):
        errors.append("source.exportedAt: expected an ISO timestamp with offset")

    agents = manifest.get("agents")
    if not isinstance(agents, list) or not 1 <= len(agents) <= 500:
        errors.append("agents: expected 1 to 500 agents")
        return
    keys = set()
    names = set()
    declared_skills = set()
    for index, agent in enumerate(agents):
        where = f"agents[{index}]"
        if not isinstance(agent, dict) or not valid_key(agent.get("key")):
            errors.append(f"{where}.key: expected a lowercase slug of at most 64 characters")
            continue
        key = agent["key"]
        if key in keys:
            errors.append(f"{where}.key: duplicate agent key")
            continue
        keys.add(key)
        validate_identity(agent, where, errors, agent=True)
        if isinstance(agent.get("name"), str):
            name = agent["name"].strip().casefold()
            if name in names:
                errors.append(f"{where}.name: duplicate agent name")
            names.add(name)
        validate_owner(agent, where, errors, 64)
        prefix = f"agents/{key}"
        workspace = f"{prefix}/files"
        if agent.get("files") != workspace:
            errors.append(f"{where}.files: expected the agent's files folder")
        charter = f"{workspace}/AGENTS.md"
        if not entries.read_text(charter).strip():
            errors.append(f"{safe_label(charter)}: charter must be non-empty")

        skills = agent.get("skills")
        if not isinstance(skills, list) or not 1 <= len(skills) <= 32:
            errors.append(f"{where}.skills: expected 1 to 32 skill folders")
        else:
            start = f"{prefix}/skills/"
            for skill in skills:
                if not (isinstance(skill, str) and skill.startswith(start) and valid_key(skill[len(start):])):
                    errors.append(f"{where}.skills: expected agent-owned skill folders with slug names")
                    continue
                markdown = f"{skill}/SKILL.md"
                if markdown in declared_skills or markdown not in entries.files:
                    errors.append(f"{safe_label(markdown)}: duplicate skill reference or missing skill file")
                declared_skills.add(markdown)
        if agent.get("avatar") is not None:
            validate_avatar(agent["avatar"], prefix, entries, where)

    validate_channels(manifest.get("channels"), keys, errors)
    validate_skills(entries, declared_skills)


def validate_channels(channels, keys, errors):
    if not isinstance(channels, list) or not 1 <= len(channels) <= 100:
        errors.append("channels: expected 1 to 100 channels")
        return
    channel_keys = set()
    for index, channel in enumerate(channels):
        where = f"channels[{index}]"
        if not isinstance(channel, dict) or not valid_key(channel.get("key")):
            errors.append(f"{where}.key: expected a lowercase slug of at most 64 characters")
            continue
        key = channel["key"]
        if key in channel_keys:
            errors.append(f"{where}.key: duplicate channel key")
        channel_keys.add(key)
        title = channel.get("title")
        validate_identity({**channel, "title": "" if title is None else title}, where, errors)
        validate_owner(channel, where, errors, 32)
        instructions = channel.get("instructions", "")
        if not bounded(instructions, 2000, blank=True):
            errors.append(f"{where}.instructions: maximum 2000 UTF-16 units")
        members = channel.get("members")
        if (not isinstance(members, list) or not members or not all(
                isinstance(member, str) and member in keys for member in members)
                or len(members) != len(set(members))):
            errors.append(f"{where}.members: expected unique declared agents")
        elif channel.get("lead") is not None and channel["lead"] not in members:
            errors.append(f"{where}.lead: expected a channel member or null")


def validate_skills(entries, declared):
    errors = entries.errors
    slugs = set()
    stats = {}
    for path, raw in entries.files.items():
        parts = path.split("/")
        if len(parts) >= 5 and parts[0] == "agents" and parts[2] == "skills":
            count, size = stats.get(tuple(parts[:4]), (0, 0))
            stats[tuple(parts[:4])] = count + 1, size + len(raw)
    for path in sorted(entries.files):
        if PurePosixPath(path).name.casefold() != "skill.md":
            continue
        match = SKILL_PATH.fullmatch(path)
        label = safe_label(path)
        if not match or not all(valid_key(part) for part in match.groups()):
            errors.append(f"{label}: expected agents/<key>/skills/<slug>/SKILL.md")
            continue
        slug = match[2]
        if slug in slugs:
            errors.append(f"{label}: skill slug is already in use")
        slugs.add(slug)
        if path not in declared:
            errors.append(f"{label}: skill is not declared in the manifest")
        count, size = stats[tuple(path.split("/")[:4])]
        if count > 200 or size > MAX_SKILL_BYTES:
            errors.append(f"{label}: skill exceeds 200 files or 10 MiB")
        frontmatter = FRONTMATTER.match(entries.read_text(path))
        if not frontmatter or len(frontmatter[1]) > 65_536:
            errors.append(f"{label}: missing or oversized YAML frontmatter")
            continue
        try:
            node = yaml.compose(frontmatter[1], Loader=yaml.SafeLoader)
        except (yaml.YAMLError, RecursionError):
            node = None
        if not isinstance(node, yaml.MappingNode):
            errors.append(f"{label}: invalid YAML frontmatter")
            continue
        metadata = {}
        for key, value in node.value:
            if not isinstance(key, yaml.ScalarNode) or key.value in metadata:
                errors.append(f"{label}: invalid or duplicate YAML key")
                break
            metadata[key.value] = value
        for field, cap in (("name", 80), ("description", 1024)):
            value = metadata.get(field)
            if (not isinstance(value, yaml.ScalarNode) or value.tag != "tag:yaml.org,2002:str"
                    or not bounded(value.value, cap)):
                errors.append(f"{label}: expected YAML {field} of at most {cap} UTF-16 units")
            elif field == "name" and value.value.strip() != slug:
                errors.append(f"{label}: YAML name must match the unique skill slug")


class HTMLReferences(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links = []
        self.anchors = set()

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        for field in ("href", "src"):
            if values.get(field):
                self.links.append(values[field])
        for field in (("id", "name") if tag == "a" else ("id",)):
            if values.get(field):
                self.anchors.add(values[field])


def markdown_document(parser, body):
    tokens = parser.parse(body)
    html = HTMLReferences()
    links = []
    anchors = set()
    heading_counts = {}
    for index, token in enumerate(tokens):
        if token.type == "heading_open":
            children = tokens[index + 1].children or []
            heading = "".join(item.content for item in children if item.type in ("text", "code_inline", "image"))
            anchor = "".join(
                char for char in heading.strip().lower().replace(" ", "-")
                if char in "-_" or unicodedata.category(char)[0] in "LMN"
            )
            previous = heading_counts.get(anchor, 0)
            candidate = anchor if not previous else f"{anchor}-{previous}"
            while candidate in anchors:
                previous += 1
                candidate = f"{anchor}-{previous}"
            heading_counts[anchor] = previous + 1
            if candidate:
                anchors.add(candidate)
        for item in token.children or [token]:
            if item.type in ("link_open", "image"):
                links.append((item.attrGet("href" if item.type == "link_open" else "src"), token.map))
            elif item.type in ("html_inline", "html_block"):
                html.feed(item.content)
                links.extend((link, token.map) for link in html.links)
                html.links.clear()
    return links, anchors | html.anchors


def validate_links(entries):
    parser = MarkdownIt("commonmark").enable("table")
    # Inspect destinations the renderer would otherwise drop.
    parser.validateLink = lambda _url: True
    documents = {}
    for name in entries.files:
        if not name.lower().endswith(".md"):
            continue
        body = entries.read_text(name)
        if PurePosixPath(name).name == "SKILL.md":
            body = FRONTMATTER.sub(lambda match: "\n" * match[0].count("\n"), body, count=1)
        documents[name] = markdown_document(parser, body)
    for name, (links, _) in documents.items():
        for destination, location in links:
            where = safe_label(name)
            if location:
                where += f":{location[0] + 1}"
            try:
                url = urlsplit(destination or "")
                if url.scheme in ("https", "http", "mailto") or (not url.scheme and url.netloc):
                    continue
                if url.scheme or "\\" in unquote(url.path) or "\x00" in unquote(url.path):
                    raise ValueError
                path = unquote(url.path, errors="strict")
                target = name
                if path:
                    target = posixpath.normpath(
                        path.lstrip("/") if path.startswith("/") else posixpath.join(posixpath.dirname(name), path)
                    )
                    if target == ".":
                        target = ""
                if target not in entries.files and target not in entries.directories:
                    entries.errors.append(f"{where}: broken relative Markdown link ({safe_label(target)})")
                elif url.fragment and target in documents:
                    if unquote(url.fragment, errors="strict") not in documents[target][1]:
                        entries.errors.append(f"{where}: missing Markdown anchor in {safe_label(target)}")
            except (ValueError, UnicodeError):
                entries.errors.append(f"{where}: invalid Markdown destination")


def valid_workflow(body):
    try:
        workflow = yaml.load(body, Loader=yaml.BaseLoader)
    except (yaml.YAMLError, RecursionError):
        return False
    if not isinstance(workflow, dict) or not isinstance(workflow.get("jobs"), dict):
        return False
    return bool(workflow["jobs"]) and all(
        isinstance(job, dict)
        and isinstance(job.get("steps"), list)
        and all(isinstance(step, dict) and (
            "uses" not in step or (
                isinstance(step["uses"], str)
                and re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", step["uses"]) is not None
            )
        ) for step in job["steps"])
        for job in workflow["jobs"].values()
    )


def validate(entries, *, source):
    entries.inspect()
    if not entries.read_text("LICENSE").strip():
        entries.errors.append("LICENSE: expected a non-empty license")
    if source:
        workflow = ".github/workflows/validate.yml"
        workflow_text = entries.read_text(workflow)
        if workflow in entries.files and not valid_workflow(workflow_text):
            entries.errors.append(f"{workflow}: invalid YAML, missing jobs, or unpinned action")
        for name in REQUIRED_DOCS:
            if not entries.read_text(name).strip() and name in entries.files:
                entries.errors.append(f"{name}: required file is empty")
        for name in ("README.md", "BOOTSTRAP.md", "docs/ARCHITECTURE.md"):
            if name in entries.files and UPSTREAM not in entries.read_text(name):
                entries.errors.append(f"{name}: missing OpenBot attribution")
    validate_manifest(entries)
    validate_links(entries)
    return entries.errors


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT, help="repository source directory")
    parser.add_argument("--archive", type=Path, help="validate a ZIP without extracting it")
    arguments = parser.parse_args()
    try:
        entries = archive_entries(arguments.archive) if arguments.archive else source_entries(arguments.root)
        errors = validate(entries, source=not arguments.archive)
    except ValueError as error:
        parser.exit(1, f"Validation failed: {error}\n")
    except (BadZipFile, OSError, RuntimeError, EOFError, zlib.error):
        parser.exit(1, "Validation failed: could not safely read the input.\n")
    if errors:
        print(f"Validation failed with {len(errors)} issue(s):", file=sys.stderr)
        for error in errors:
            print(f"- {error}", file=sys.stderr)
        return 1
    print(f"Validated {len(entries.files)} {'ZIP entries' if arguments.archive else 'source files'}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
