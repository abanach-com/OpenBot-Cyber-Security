# SPDX-License-Identifier: MIT
"""Review a local Python file or nginx configuration, or a directory of supplied files."""

import argparse
import ast
import json
import os
import re
import stat
from pathlib import Path
from typing import NamedTuple


MAX_FILE_BYTES = 256 * 1024
MAX_TOTAL_BYTES = 4 * 1024 * 1024
MAX_ENTRIES = 256
MAX_DEPTH = 8
MAX_FINDINGS = 50

REQUEST_METHODS = {"delete", "get", "head", "options", "patch", "post", "put", "request"}
SESSION_METHODS = REQUEST_METHODS | {"send"}
REQUESTS_SESSION_INSTANCE = object()
SESSION_FACTORIES = {
    "requests.Session", "requests.session", "requests.sessions.Session", "requests.sessions.session",
}
TLS_CALLS = {
    f"{module}.{method}"
    for module in ("requests", "requests.api", "httpx")
    for method in REQUEST_METHODS
} | {"httpx.stream", "httpx.Client", "httpx.AsyncClient"}
COOKIE_FLAGS = {
    "SESSION_COOKIE_SECURE", "CSRF_COOKIE_SECURE", "SESSION_COOKIE_HTTPONLY",
}
NGINX_TOKEN = re.compile(
    # A hash starts a comment at a token boundary but is literal inside a word.
    r'''(?P<space>\s+|\#[^\n]*)|(?P<punct>[{};])|'''
    r'''(?P<quoted>"(?:\\[\s\S]|[^"\\])*"|'(?:\\[\s\S]|[^'\\])*')|'''
    r'''(?P<word>(?:\\[\s\S]|\$\{\w+\}|[^\s{};'"\\])+)''',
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


def is_config_target(node):
    return (
        isinstance(node, ast.Name) and node.id == "config"
        or isinstance(node, ast.Attribute) and node.attr == "config"
    )


def cookie_setting(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant):
        if is_config_target(node.value):
            return node.slice.value
    return None


UNKNOWN_KEY = object()
RUNTIME_LOOKUPS = (ast.Name, ast.Attribute, ast.Subscript, ast.Call)
TRY_NODES = (ast.Try, getattr(ast, "TryStar", ast.Try))


def dict_entries(mapping):
    """Yield literal dictionary entries in order, marking keys determined at runtime."""
    if not isinstance(mapping, ast.Dict):
        yield UNKNOWN_KEY, None
        return
    for key, value in zip(mapping.keys, mapping.values):
        if key is None:  # **mapping
            yield from dict_entries(value)
        elif not isinstance(key, ast.Constant):
            yield UNKNOWN_KEY, None
        else:
            yield key.value, value


def expanded_sequence_items(items):
    """Yield items in order, unpacking starred list and tuple literals."""
    for item in items:
        if isinstance(item, ast.Starred) and isinstance(item.value, (ast.List, ast.Tuple)):
            yield from expanded_sequence_items(item.value.elts)
        else:
            yield item


def update_entries(argument):
    """A dictionary update also accepts a sequence of key/value pairs."""
    if not isinstance(argument, (ast.List, ast.Tuple)):
        yield from dict_entries(argument)
        return
    for pair in expanded_sequence_items(argument.elts):
        if isinstance(pair, ast.Starred) and isinstance(pair.value, RUNTIME_LOOKUPS):
            # Earlier values are uncertain, but later explicit pairs still apply.
            yield UNKNOWN_KEY, None
            continue
        if isinstance(pair, (ast.List, ast.Tuple)) and len(pair.elts) == 2:
            key, value = pair.elts
            if not isinstance(value, ast.Starred):
                if isinstance(key, ast.Constant):
                    yield key.value, value
                    continue
                if isinstance(key, RUNTIME_LOOKUPS):
                    # A dynamic key can overwrite earlier flags. Later pairs still apply.
                    yield UNKNOWN_KEY, None
                    continue
        # An unresolved sequence may replace any setting.
        yield UNKNOWN_KEY, None
        return


def cookie_settings(entries):
    settings = {}
    for key, value in entries:
        if key is UNKNOWN_KEY:
            settings.update(dict.fromkeys(COOKIE_FLAGS))
        elif key in COOKIE_FLAGS:
            settings[key] = value
    return settings


def config_call_settings(call):
    # Unresolved star arguments may be empty. Reject only definite collisions.
    positional = [arg for arg in expanded_sequence_items(call.args) if not isinstance(arg, ast.Starred)]
    if len(positional) > 1:
        return ()
    keywords = {}
    seen = set()
    unknown_keywords = False
    for keyword in call.keywords:
        entries = dict_entries(keyword.value) if keyword.arg is None else [(keyword.arg, keyword.value)]
        known_values = {}
        keys = set()
        for key, value in entries:
            if key is UNKNOWN_KEY:
                # A runtime key can replace any earlier value in this dictionary.
                known_values.clear()
                unknown_keywords = True
            elif isinstance(key, str):
                keys.add(key)
                known_values[key] = value
            else:
                return ()  # Keyword names must be strings.
        if seen.intersection(keys):
            return ()  # Separate keyword arguments cannot supply the same name.
        seen.update(keys)
        keywords.update(known_values)

    mapping = positional[0] if positional else None
    if call.func.attr == "from_mapping":
        if mapping is not None and "mapping" in seen:
            return ()
        if mapping is None:
            mapping = keywords.pop("mapping", None)
        entries_for = dict_entries
    else:
        entries_for = update_entries
    # Flask applies the mapping first, then the remaining keyword arguments.
    settings = {} if mapping is None or unknown_keywords else cookie_settings(entries_for(mapping))
    settings.update((key, value) for key, value in keywords.items() if key in COOKIE_FLAGS)
    return settings.items()


def disabled_tls_line(call):
    seen = set()
    line = None
    for keyword in call.keywords:
        keys = set()
        value = None
        entries = dict_entries(keyword.value) if keyword.arg is None else [(keyword.arg, keyword.value)]
        for key, entry in entries:
            if key is not UNKNOWN_KEY:
                if not isinstance(key, str):
                    return None  # Python requires string keyword names.
                keys.add(key)
            if key in (UNKNOWN_KEY, "verify"):
                value = entry
        # A later dict entry can replace a value without removing its key.
        # The same key in two separate keyword arguments prevents the call.
        if seen.intersection(keys):
            return None
        seen.update(keys)
        if literal_false(value):
            line = keyword.lineno if keyword.arg is not None else value.lineno
    return line


def merge_bindings(destination, incoming):
    """Retain origins possible on either path. Binding sets are immutable."""
    for name, origins in incoming.items():
        destination[name] = destination.get(name, frozenset()) | origins


class ExitingBinding(NamedTuple):
    """An incoming name visible in cleanup only on paths leaving this try."""

    block: ast.AST
    origin: object


def origins_for(bindings, name):
    for origin in bindings.get(name, ()):
        while isinstance(origin, ExitingBinding):
            origin = origin.origin
        yield origin


def exits_block(statements):
    if not statements:
        return False
    last = statements[-1]
    if isinstance(last, ast.If):
        return exits_block(last.body) and exits_block(last.orelse)
    if isinstance(last, TRY_NODES):
        return exits_block(last.finalbody) or (
            (exits_block(last.body) or exits_block(last.orelse))
            and all(exits_block(handler.body) for handler in last.handlers)
        )
    return isinstance(last, (ast.Return, ast.Raise, ast.Break, ast.Continue))


def comprehension_body(node):
    # The outermost iterable is evaluated in the enclosing scope.
    for index, generator in enumerate(node.generators):
        if index:
            yield generator.iter
        yield generator.target
        yield from generator.ifs
    if isinstance(node, ast.DictComp):
        yield node.key
        yield node.value
    else:
        yield node.elt


class ImportScope:
    """Track import candidates in a single lexical scope without running the source."""

    def __init__(self, inherited, *, class_enclosing=None):
        self.bindings = inherited.copy()
        self.import_names = set(inherited)
        self.class_enclosing = class_enclosing
        self.functions = {}
        self.classes = []
        self.call_sites = {}
        self.loops = []
        self.exception_entries = []

    def visible_imports(self, bindings):
        if self.class_enclosing is not None:
            # Methods and comprehensions do not close over class-local imports.
            return self.class_enclosing.copy()
        result = {}
        for name in self.import_names:
            origins = frozenset(
                item for item in origins_for(bindings, name)
                if isinstance(item, str) or item is REQUESTS_SESSION_INSTANCE
            )
            if origins:
                result[name] = origins
        return result

    def scan(self, body):
        yield from self.walk(body, self.bindings)
        yield from self.scan_deferred()

    def scan_deferred(self):
        for nested in self.classes:
            merge_bindings(nested.class_enclosing, self.visible_imports(self.bindings))
            yield from nested.scan_deferred()
        for node, at_definition in self.functions.items():
            # A local function can run before or after a later reassignment.
            # Direct calls supply the visible imports at those points. For an
            # externally invoked function retain candidates from its enclosing scope.
            if node in self.call_sites:
                visible = self.call_sites[node]
            else:
                visible = at_definition
                merge_bindings(visible, self.visible_imports(self.bindings))
            for argument in ast.iter_child_nodes(node.args):
                if isinstance(argument, ast.arg):
                    visible.pop(argument.arg, None)
            local_body = [node.body] if isinstance(node, ast.Lambda) else node.body
            yield from ImportScope(visible).scan(local_body)

    def visit_definition(self, node, bindings):
        body = [node.body] if isinstance(node, ast.Lambda) else node.body
        statements = set(body)
        headers = [child for child in ast.iter_child_nodes(node) if child not in statements]
        # Defaults, annotations, bases and decorators see the previous binding.
        yield from self.walk(headers, bindings)
        visible = self.visible_imports(bindings)
        if isinstance(node, ast.ClassDef):
            nested = ImportScope(bindings, class_enclosing=visible)
            self.classes.append(nested)
            yield from nested.walk(body, nested.bindings)
            bindings.pop(node.name, None)
        else:
            self.functions[node] = visible
            if not isinstance(node, ast.Lambda):
                self.bind(bindings, node.name, node)
                if self.class_enclosing is None:
                    visible.pop(node.name, None)

    def bind(self, bindings, name, origin):
        bindings[name] = frozenset((origin,))
        # A later statement in any enclosing try suite may raise.
        for entries in self.exception_entries:
            entries[name] = entries.get(name, frozenset()) | bindings[name]

    def bind_session_target(self, target, bindings):
        if isinstance(target, ast.Name):
            self.import_names.add(target.id)
            self.bind(bindings, target.id, REQUESTS_SESSION_INSTANCE)

    def visit_assignment(self, node, bindings):
        # Resolve the right-hand side before a target can replace the factory name.
        session = is_session_factory(node.value, bindings)
        if node.value is not None:
            yield from self.walk([node.value], bindings)
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        for target in targets:
            if node.value is None and isinstance(target, ast.Name):
                continue  # A bare annotation leaves the current binding intact.
            yield from self.walk([target], bindings)
            if session:
                self.bind_session_target(target, bindings)
        if isinstance(node, ast.AnnAssign):
            yield from self.walk([node.annotation], bindings)

    def visit_import(self, node, bindings):
        for entry in node.names:
            if isinstance(node, ast.Import):
                root = entry.name.split(".", 1)[0]
                alias = entry.asname or root
                origin = entry.name if entry.asname else root
            else:
                alias = entry.asname or entry.name
                origin = "" if node.level else f"{node.module}.{entry.name}"
            if origin.split(".", 1)[0] in {"requests", "httpx", "ssl"}:
                self.import_names.add(alias)
                self.bind(bindings, alias, origin)
            else:
                bindings.pop(alias, None)

    def visit_try(self, node, bindings):
        exceptional = bindings.copy()
        self.exception_entries.append(exceptional)
        yield from self.walk(node.body, bindings)
        self.exception_entries.pop()

        leaving = exceptional.copy()
        continuing = {}
        falls_through = not exits_block(node.body)
        if falls_through:
            yield from self.walk(node.orelse, bindings)
            falls_through = not exits_block(node.orelse)
        merge_bindings(continuing if falls_through else leaving, bindings)

        for handler in node.handlers:
            branch = exceptional.copy()
            if handler.type is not None:
                yield from self.walk([handler.type], branch)
            branch.pop(handler.name, None)
            yield from self.walk(handler.body, branch)
            # Python deletes the exception variable when leaving the handler.
            branch.pop(handler.name, None)
            if exits_block(handler.body):
                merge_bindings(leaving, branch)
            else:
                falls_through = True
                merge_bindings(continuing, branch)
            if not isinstance(node, ast.Try):
                # Multiple except* handlers can run for the same exception group.
                merge_bindings(exceptional, branch)

        if node.finalbody:
            # Cleanup also runs on return and uncaught exceptions, but those
            # paths cannot supply names to statements after the try.
            for name, origins in leaving.items():
                active = continuing.get(name, frozenset())
                continuing[name] = active.union(ExitingBinding(node, item) for item in origins - active)
            yield from self.walk(node.finalbody, continuing)
            for name, origins in continuing.items():
                continuing[name] = frozenset(
                    item for item in origins
                    if not (isinstance(item, ExitingBinding) and item.block is node)
                )
        bindings.clear()
        if falls_through and not exits_block(node.finalbody):
            bindings.update(continuing)

    def visit_loop(self, node, bindings):
        is_while = isinstance(node, ast.While)
        yield from self.walk([node.test if is_while else node.iter], bindings)
        iteration = bindings.copy()
        breaks, continues = {}, {}
        self.loops.append((breaks, continues))
        if not is_while:
            yield from self.walk([node.target], iteration)
        yield from self.walk(node.body, iteration)
        self.loops.pop()
        # A loop can run zero times. Completed iterations and continue paths
        # can reach its else clause. Break paths bypass that clause.
        if not exits_block(node.body):
            merge_bindings(bindings, iteration)
        merge_bindings(bindings, continues)
        yield from self.walk(node.orelse, bindings)
        if exits_block(node.orelse):
            bindings.clear()
        merge_bindings(bindings, breaks)

    def visit_match(self, node, bindings):
        yield from self.walk([node.subject], bindings)
        continuing = {}
        exhaustive = False
        for case in node.cases:
            branch = bindings.copy()
            yield from self.walk([case.pattern], branch)
            if case.guard is not None:
                yield from self.walk([case.guard], branch)
            elif isinstance(case.pattern, ast.MatchAs) and case.pattern.pattern is None:
                exhaustive = True
            yield from self.walk(case.body, branch)
            if not exits_block(case.body):
                merge_bindings(continuing, branch)
        if exhaustive:
            bindings.clear()
        merge_bindings(bindings, continuing)

    def walk(self, nodes, bindings):
        pending = list(reversed(nodes))
        while pending:
            node = pending.pop()
            yield node, bindings
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                self.visit_import(node, bindings)
            elif isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
                bindings.pop(node.id, None)
            elif isinstance(node, (ast.MatchAs, ast.MatchStar)):
                bindings.pop(node.name, None)
            elif isinstance(node, ast.MatchMapping):
                bindings.pop(node.rest, None)
            elif isinstance(node, TRY_NODES):
                yield from self.visit_try(node, bindings)
                continue
            elif isinstance(node, (ast.For, ast.AsyncFor, ast.While)):
                yield from self.visit_loop(node, bindings)
                continue
            elif isinstance(node, (ast.Break, ast.Continue)) and self.loops:
                breaks, continues = self.loops[-1]
                merge_bindings(breaks if isinstance(node, ast.Break) else continues, bindings)
            elif isinstance(node, ast.Match):
                yield from self.visit_match(node, bindings)
                continue
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
                yield from self.visit_definition(node, bindings)
                continue
            elif isinstance(node, ast.If):
                yield from self.walk([node.test], bindings)
                alternative = bindings.copy()
                yield from self.walk(node.body, bindings)
                yield from self.walk(node.orelse, alternative)
                if exits_block(node.body):
                    bindings.clear()
                if not exits_block(node.orelse):
                    merge_bindings(bindings, alternative)
                continue
            elif isinstance(node, ast.With):
                for item in node.items:
                    # Session.__enter__ returns the session. Resolve the factory
                    # before the as-target can shadow its name.
                    session = is_session_factory(item.context_expr, bindings)
                    yield from self.walk([item], bindings)
                    if session:
                        self.bind_session_target(item.optional_vars, bindings)
                yield from self.walk(node.body, bindings)
                continue
            elif isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
                yield from self.walk([node.generators[0].iter], bindings)
                local = ImportScope(self.visible_imports(bindings))
                yield from local.scan(list(comprehension_body(node)))
                continue
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                for origin in origins_for(bindings, node.func.id):
                    if origin in self.functions:
                        captured = self.call_sites.setdefault(origin, {})
                        merge_bindings(captured, self.visible_imports(bindings))

            if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
                yield from self.visit_assignment(node, bindings)
                continue
            if isinstance(node, ast.AugAssign):
                children = [node.value, node.target]
            else:
                children = list(ast.iter_child_nodes(node))
            pending.extend(reversed(children))


def imported_targets(name, imports):
    root, dot, member = name.partition(".")
    return {f"{origin}{dot}{member}" for origin in origins_for(imports, root)
            if isinstance(origin, str)}


def is_session_factory(factory, imports):
    if not isinstance(factory, ast.Call) or factory.args or factory.keywords:
        return False
    return bool(SESSION_FACTORIES & imported_targets(dotted_name(factory.func) or "", imports))


def is_session_name(node, imports):
    return isinstance(node, ast.Name) and REQUESTS_SESSION_INSTANCE in origins_for(imports, node.id)


def is_session_method(func, imports):
    if not isinstance(func, ast.Attribute) or func.attr not in SESSION_METHODS:
        return False
    return is_session_name(func.value, imports) or is_session_factory(func.value, imports)


def python_findings(source):
    disabled_verify_targets = set()
    for node, imports in ImportScope({}).scan(ast.parse(source).body):
        settings = []
        if isinstance(node, ast.Call):
            name = dotted_name(node.func) or ""
            targets = imported_targets(name, imports)
            if targets & TLS_CALLS or is_session_method(node.func, imports):
                line = disabled_tls_line(node)
                if line is not None:
                    yield (
                        "PY-TLS-VERIFY-DISABLED", line,
                        "Omit verify=False or configure the appropriate trusted CA bundle.",
                    )
            if "ssl._create_unverified_context" in targets:
                yield (
                    "PY-TLS-VERIFY-DISABLED", node.lineno,
                    "Use ssl.create_default_context() with the required trust store.",
                )
            if name in {"config.update", "config.from_mapping"} or name.endswith(
                (".config.update", ".config.from_mapping")
            ):
                settings = config_call_settings(node)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            settings = [(cookie_setting(target), node.value) for target in targets]
            if literal_false(node.value):
                # Resolve each receiver when its target is visited. An earlier
                # target in a chained assignment can rebind the same name.
                disabled_verify_targets.update(
                    target for target in targets if isinstance(target, ast.Attribute) and target.attr == "verify"
                )
        elif node in disabled_verify_targets:
            disabled_verify_targets.remove(node)
            if is_session_name(node.value, imports):
                yield (
                    "PY-TLS-VERIFY-DISABLED", node.lineno,
                    "Set the Requests session's verify attribute to True or a trusted CA bundle path.",
                )
        elif isinstance(node, ast.AugAssign) and isinstance(node.op, ast.BitOr):
            if is_config_target(node.target):
                settings = cookie_settings(update_entries(node.value)).items()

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
