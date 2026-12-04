# SPDX-License-Identifier: MIT
"""Review a local Python file or nginx configuration, or a directory of supplied files."""

import argparse
import ast
import json
import os
import re
import stat
from pathlib import Path


MAX_FILE_BYTES = 256 * 1024
MAX_TOTAL_BYTES = 4 * 1024 * 1024
MAX_ENTRIES = 256
MAX_DEPTH = 8
MAX_FINDINGS = 50

TLS_CALLS = {
    f"{module}.{method}"
    for module, methods in (
        ("requests", "delete get head options patch post put request"),
        ("httpx", "delete get head options patch post put request stream Client AsyncClient"),
    )
    for method in methods.split()
}
COOKIE_FLAGS = {
    "SESSION_COOKIE_SECURE", "CSRF_COOKIE_SECURE", "SESSION_COOKIE_HTTPONLY",
}
NGINX_TOKEN = re.compile(
    r'''(?P<space>\s+|\#[^\n]*)|(?P<punct>[{};])|'''
    r'''(?P<quoted>"(?:\\[\s\S]|[^"\\])*"|'(?:\\[\s\S]|[^'\\])*')|'''
    r'''(?P<word>(?:\\[\s\S]|\$\{\w+\}|[^\s{};#'"\\])+)''',
    re.VERBOSE,
)
NGINX_MARKERS = {"autoindex", "events", "http", "location", "proxy_pass", "server", "server_name"}
NGINX_DATA_BLOCKS = {"geo", "map", "split_clients", "types"}


def dotted_name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = dotted_name(node.value)
        return f"{base}.{node.attr}" if base else None
    return None


def literal_false(node):
    return isinstance(node, ast.Constant) and node.value is False


def cookie_setting(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant):
        if isinstance(node.value, ast.Attribute) and node.value.attr == "config":
            return node.slice.value
        if isinstance(node.value, ast.Name) and node.value.id == "config":
            return node.slice.value
    return None


def cookie_mapping(mapping):
    """Map possible cookie keys to value nodes, using None for unknown entries."""
    if not isinstance(mapping, ast.Dict):
        return dict.fromkeys(COOKIE_FLAGS)
    settings = {}
    for key, value in zip(mapping.keys, mapping.values):
        if key is None:  # **mapping
            settings.update(cookie_mapping(value))
        elif not isinstance(key, ast.Constant):
            # A computed key may override any earlier flag.
            settings.update(dict.fromkeys(COOKIE_FLAGS))
        elif isinstance(key.value, str) and key.value in COOKIE_FLAGS:
            settings[key.value] = value
    return settings


def config_call_settings(call):
    positional = cookie_mapping(call.args[0]) if len(call.args) == 1 else {}
    keywords = {}
    for keyword in call.keywords:
        if keyword.arg is None:
            for key, value in cookie_mapping(keyword.value).items():
                positional.pop(key, None)
                # In a valid call, separate keyword arguments cannot overwrite
                # each other. A known keyword survives other unknown mappings.
                if value is not None:
                    keywords[key] = value
        elif keyword.arg in COOKIE_FLAGS:
            keywords[keyword.arg] = keyword.value
    positional.update(keywords)
    return positional.items()


def python_findings(source):
    tree = ast.parse(source)
    imports = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for entry in node.names:
                root = entry.name.split(".", 1)[0]
                imports[entry.asname or root] = entry.name if entry.asname else root
        if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            for entry in node.names:
                imports[entry.asname or entry.name] = f"{node.module}.{entry.name}"

    for node in ast.walk(tree):
        settings = []
        if isinstance(node, ast.Call):
            name = dotted_name(node.func) or ""
            root, dot, member = name.partition(".")
            target = f"{imports[root]}{dot}{member}" if root in imports else None
            if target in TLS_CALLS:
                for keyword in node.keywords:
                    if keyword.arg == "verify" and literal_false(keyword.value):
                        yield (
                            "PY-TLS-VERIFY-DISABLED", keyword.lineno,
                            "Omit verify=False or configure the appropriate trusted CA bundle.",
                        )
            if target == "ssl._create_unverified_context":
                yield (
                    "PY-TLS-VERIFY-DISABLED", node.lineno,
                    "Use ssl.create_default_context() with the required trust store.",
                )
            if name in {"config.update", "config.from_mapping"} or name.endswith(
                (".config.update", ".config.from_mapping")
            ):
                settings = config_call_settings(node)
        elif isinstance(node, ast.Assign):
            settings = [(cookie_setting(target), node.value) for target in node.targets]
        elif isinstance(node, ast.AnnAssign):
            settings = [(cookie_setting(node.target), node.value)]

        for key, value in settings:
            if literal_false(value) and isinstance(key, str) and key in COOKIE_FLAGS:
                yield (
                    "WEB-COOKIE-FLAG-DISABLED", value.lineno,
                    f"Set {key} to True and verify the corresponding cookie attribute over HTTPS.",
                )


def nginx_tokens(source):
    position = 0
    line = 1
    while position < len(source):
        match = NGINX_TOKEN.match(source, position)
        if match is None:
            raise ValueError("unsupported or malformed nginx syntax")
        token = match.group()
        if match.lastgroup != "space":
            literal = token[1:-1] if match.lastgroup == "quoted" else token
            yield match.lastgroup, literal, line
        position = match.end()
        line += token.count("\n")


def nginx_findings(source, named_nginx):
    if "\x00" in source:
        raise ValueError("unsupported or malformed nginx syntax")
    blocks = []
    directive = []
    recognized = named_nginx
    for kind, token, line in nginx_tokens(source):
        if kind != "punct":
            directive.append((token, line))
            continue
        if token == "}":
            if not blocks or directive:
                raise ValueError("unmatched nginx block or missing directive terminator")
            blocks.pop()
            continue
        if not directive:
            raise ValueError("empty nginx directive")
        name, start = directive[0]
        if not blocks or blocks[-1] not in NGINX_DATA_BLOCKS:
            recognized |= name in NGINX_MARKERS
            if name == "autoindex":
                args = [value.lower() for value, _ in directive[1:]]
                if token != ";" or args not in (["on"], ["off"]):
                    raise ValueError("invalid nginx autoindex directive")
                if args == ["on"]:
                    yield (
                        "NGINX-AUTOINDEX-ENABLED", start,
                        "Set autoindex off in the applicable context and verify the effective configuration.",
                    )
        if token == "{":
            blocks.append(name)
        directive.clear()

    if blocks or directive:
        raise ValueError("incomplete nginx block or directive")
    if not recognized:
        raise ValueError("unsupported .conf format (no nginx directive recognized)")


def is_link(info):
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def windows_special_path(path):
    if any(":" in part for part in path.parts[1:]):
        return True
    if hasattr(os.path, "isreserved"):
        return os.path.isreserved(path.name)
    return path.is_reserved()


def ensure_local_root(path):
    if os.name == "nt":
        if path.drive.startswith("\\") or windows_special_path(path):
            raise ValueError("network paths and Windows device paths are unsupported")
        from ctypes import windll

        if windll.kernel32.GetDriveTypeW(str(path.anchor)) == 4:  # DRIVE_REMOTE
            raise ValueError("network drives are unsupported")
    for ancestor in reversed(path.parents):
        if os.name == "nt" and windows_special_path(ancestor):
            raise ValueError("Windows device paths are unsupported")
        if is_link(ancestor.lstat()):
            raise ValueError("path crosses a symlink or reparse point")


def read_file(path, info):
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb", buffering=0) as stream:
        opened = os.fstat(stream.fileno())
        if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(info, opened):
            raise ValueError("file changed before reading")
        if (opened.st_size, opened.st_mtime_ns) != (info.st_size, info.st_mtime_ns):
            raise ValueError("file changed before reading")
        data = stream.read(info.st_size)
        final = os.fstat(stream.fileno())
    if len(data) != info.st_size or (final.st_size, final.st_mtime_ns) != (
        info.st_size, info.st_mtime_ns
    ):
        return data, "file changed while reading"
    return data, None


def review(root):
    root = root.absolute()
    files = []
    remaining = MAX_TOTAL_BYTES
    entries = 0

    def unchecked(file, reason):
        files.append({"file": file, "status": "unchecked", "reason": reason})

    def scan(path, file, depth):
        nonlocal entries, remaining
        try:
            if os.name == "nt" and windows_special_path(path):
                unchecked(file, "Windows device paths are unsupported")
                return
            info = path.lstat()
            if depth == 0 and not stat.S_ISDIR(info.st_mode):
                file = path.name
            if is_link(info):
                unchecked(file, "symlink or reparse point")
                return
            if stat.S_ISDIR(info.st_mode):
                if depth >= MAX_DEPTH:
                    unchecked(file, "directory depth limit reached")
                    return
                with os.scandir(path) as children:
                    for child in children:
                        if entries == MAX_ENTRIES:
                            unchecked(file, "directory entry limit reached")
                            return
                        entries += 1
                        scan(Path(child.path), (Path(file) / child.name).as_posix(), depth + 1)
                return
            if not stat.S_ISREG(info.st_mode):
                unchecked(file, "unsupported filesystem entry")
                return

            extension = path.suffix.casefold()
            if extension not in {".py", ".conf", ".nginx"}:
                unchecked(file, "unsupported file type")
                return
            if info.st_size > MAX_FILE_BYTES or info.st_size > remaining:
                unchecked(file, "file or total byte limit reached")
                return

            # Reserve the read before opening so read errors also consume their budget.
            remaining -= info.st_size
            data, read_issue = read_file(path, info)
            if read_issue:
                unchecked(file, read_issue)
                return
            source = data.decode("utf-8-sig").replace("\r\n", "\n").replace("\r", "\n")
            if extension == ".py":
                matches = python_findings(source)
            else:
                named_nginx = extension == ".nginx" or path.name.casefold() == "nginx.conf"
                matches = nginx_findings(source, named_nginx)
            findings = set()
            truncated = False
            for match in matches:
                if len(findings) < MAX_FINDINGS:
                    findings.add(match)
                elif match not in findings:
                    truncated = True

            result = {
                "file": file,
                "status": "candidate" if findings else "clean",
                "findings": [
                    {"rule": rule, "file": file, "line": line, "remediation": fix}
                    for rule, line, fix in sorted(findings, key=lambda match: (match[1], match[0], match[2]))
                ],
            }
            if truncated:
                result["reason"] = "finding limit reached"
            files.append(result)
        except (OSError, OverflowError):
            unchecked(file, "unable to read input")
        except UnicodeDecodeError:
            unchecked(file, "input is not valid UTF-8")
        except SyntaxError:
            unchecked(file, "Python syntax error")
        except RecursionError:
            unchecked(file, "Python nesting limit reached")
        except ValueError as error:
            unchecked(file, str(error))

    try:
        ensure_local_root(root)
    except OSError:
        unchecked(".", "unable to access input path")
    except ValueError as error:
        unchecked(".", str(error))
    else:
        scan(root, ".", 0)
    if not files:
        unchecked(".", "directory contains no files")
    counts = {status: sum(item["status"] == status for item in files)
              for status in ("candidate", "clean", "unchecked")}
    complete = not any("reason" in item for item in files)
    return {"complete": complete, "counts": counts, "files": sorted(files, key=lambda item: item["file"])}


def main():
    parser = argparse.ArgumentParser(
        description=__doc__,
        epilog=(
            f"Limits: {MAX_FILE_BYTES} bytes per file, {MAX_TOTAL_BYTES} bytes total, "
            f"{MAX_ENTRIES} directory entries, directory depth {MAX_DEPTH}, "
            f"{MAX_FINDINGS} findings per file. Exit 0: clean for these rules, "
            "1: candidates, 2: incomplete review (possibly with candidates)."
        ),
    )
    parser.add_argument("path", type=Path, help="one supplied local file or directory")
    args = parser.parse_args()
    result = review(args.path)
    print(json.dumps(result, indent=2))
    if not result["complete"]:
        return 2
    return int(bool(result["counts"]["candidate"]))


if __name__ == "__main__":
    raise SystemExit(main())
