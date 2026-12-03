# SPDX-License-Identifier: MIT
"""Static intake triage for supplied source files and bounded local trees."""

import argparse
import ast
import hashlib
import os
import re
import stat
from dataclasses import asdict, dataclass
from pathlib import Path

from ._cli import SHA256, output, read_bytes, read_json, run

MAX_FILE = 512 * 1024
MAX_TREE = 16 * 1024 * 1024
MAX_ENTRIES = 256
SHELL_RULES = {
    "pipe-to-interpreter": re.compile(r"\|\s*(?:[\w/.-]*/)?(?:ba|da|z|k)?sh\b|\|\s*(?:iex|Invoke-Expression)\b", re.I),
    "encoded-data": re.compile(r"\bbase64\s+(?:-d\b|--decode\b)|\b(?:FromBase64String|-EncodedCommand)\b", re.I),
    "dynamic-evaluation": re.compile(r"\b(?:eval|Invoke-Expression|iex)\s+", re.I),
    "process-wrapper": re.compile(r"\b(?:sudo|xargs|nohup)\s+|\b(?:ba|da|z|k)?sh\s+-c\b", re.I),
    "network-client": re.compile(r"\b(?:curl|wget|Invoke-WebRequest|Invoke-RestMethod)\b", re.I),
    "credential-access": re.compile(r"\b(?:AWS_SECRET_ACCESS_KEY|GITHUB_TOKEN|SSH_AUTH_SOCK)\b", re.I),
}
SHELL_EXTENSIONS = {".sh", ".bash", ".zsh", ".ps1", ".cmd", ".bat"}


@dataclass(frozen=True, order=True)
class Flag:
    line: int
    rule: str


@dataclass(frozen=True)
class Inspection:
    digest: str
    decision: str
    flags: tuple[Flag, ...]


def _dotted(node, aliases):
    if isinstance(node, ast.Name):
        return aliases.get(node.id, node.id)
    if isinstance(node, ast.Attribute):
        parent = _dotted(node.value, aliases)
        return f"{parent}.{node.attr}" if parent else ""
    return ""


def _python_flags(source):
    tree = ast.parse(source)
    aliases = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for item in node.names:
                root = item.name.split(".")[0]
                aliases[item.asname or root] = item.name if item.asname else root
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            for item in node.names:
                aliases[item.asname or item.name] = f"{node.module}.{item.name}"

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            function = _dotted(node.func, aliases)
            if function in {"exec", "eval", "compile", "builtins.exec", "builtins.eval", "builtins.compile"}:
                yield Flag(node.lineno, "dynamic-evaluation")
            if function.startswith(("subprocess.", "os.exec", "os.spawn")) or function in {"os.system", "os.popen"}:
                yield Flag(node.lineno, "process-execution")
            if function.startswith(("base64.", "marshal.loads", "pickle.load")):
                yield Flag(node.lineno, "encoded-or-serialized-data")
            if function.startswith(("urllib.request.", "requests.", "httpx.", "socket.")):
                yield Flag(node.lineno, "network-client")
            if function.startswith(("os.getenv", "os.environ.")):
                yield Flag(node.lineno, "environment-access")
        elif isinstance(node, ast.Subscript) and _dotted(node.value, aliases) == "os.environ":
            yield Flag(node.lineno, "environment-access")


def inspect_source(name, contents, blocklist=()):
    digest = hashlib.sha256(contents).hexdigest()
    if len(contents) > MAX_FILE:
        raise ValueError("file exceeds the intake size limit")
    flags = set()
    classification_complete = False
    try:
        source = contents.decode("utf-8-sig")
        extension = Path(name).suffix.lower()
        if extension in {".py", ".pyw"}:
            flags.update(_python_flags(source))
            classification_complete = True
        elif extension in SHELL_EXTENSIONS:
            for line, text in enumerate(source.splitlines(), 1):
                flags.update(Flag(line, rule) for rule, pattern in SHELL_RULES.items() if pattern.search(text))
            classification_complete = True
    except (UnicodeError, SyntaxError, RecursionError):
        pass
    if any(flag.rule == "network-client" for flag in flags) and any(
        flag.rule in {"environment-access", "credential-access"} for flag in flags
    ):
        flags.add(Flag(0, "network-with-credential-access"))
    if digest in blocklist:
        flags.add(Flag(0, "blocked-digest"))
        decision = "blocked"
    elif flags or not classification_complete:
        decision = "manual-review"
    else:
        decision = "no-indicators"
    return Inspection(digest, decision, tuple(sorted(flags)))


def _is_link(path):
    metadata = path.lstat()
    return stat.S_ISLNK(metadata.st_mode) or bool(
        getattr(metadata, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def inspect_tree(root, blocklist=()):
    root = Path(root)
    if _is_link(root):
        raise ValueError("cannot inspect a linked root")
    if root.is_file():
        return {root.name: asdict(inspect_source(root.name, read_bytes(root, MAX_FILE), blocklist))}
    if not root.is_dir():
        raise ValueError("source must be a regular file or directory")

    def walk_error(error):
        raise error

    total_entries = total_bytes = 0
    results = {}
    for directory, children, files in os.walk(root, onerror=walk_error, followlinks=False):
        children.sort()
        total_entries += len(children) + len(files)
        if total_entries > MAX_ENTRIES:
            raise ValueError("source tree exceeds the entry limit")
        for name in children[:]:
            candidate = Path(directory) / name
            if name == ".git" or _is_link(candidate):
                children.remove(name)
                if name != ".git":
                    results[candidate.relative_to(root).as_posix()] = {"decision": "manual-review", "reason": "link"}
        for name in sorted(files):
            if name == ".git":
                continue
            candidate = Path(directory) / name
            relative = candidate.relative_to(root).as_posix()
            if _is_link(candidate) or not candidate.is_file():
                results[relative] = {"decision": "manual-review", "reason": "not a regular file"}
                continue
            contents = read_bytes(candidate, min(MAX_FILE, MAX_TREE - total_bytes))
            total_bytes += len(contents)
            results[relative] = asdict(inspect_source(name, contents, blocklist))
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source")
    parser.add_argument("--blocklist", type=read_json, default=[], help="JSON array of lowercase SHA-256 digests")
    args = parser.parse_args()
    if not isinstance(args.blocklist, list) or not all(
        isinstance(digest, str) and SHA256.fullmatch(digest) for digest in args.blocklist
    ):
        raise ValueError("blocklist must contain SHA-256 digests")
    report = inspect_tree(args.source, set(args.blocklist))
    output(report)
    return 1 if not report or any(record["decision"] != "no-indicators" for record in report.values()) else 0


if __name__ == "__main__":
    raise SystemExit(run(main))
