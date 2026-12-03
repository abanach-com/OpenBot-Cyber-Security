# SPDX-License-Identifier: MIT
"""Build a reproducible OpenBot agent import from the declared repository files."""

import argparse
import json
import os
from pathlib import Path
import re
import stat
from tempfile import NamedTemporaryFile
from zipfile import ZIP_STORED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = "openbot-import.json"
DEFAULT_OUTPUT = Path("dist/openbot-cyber-security.zip")
TIMESTAMP = (1980, 1, 1, 0, 0, 0)
SLUG = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?")
EXCLUDED_NAMES = {
    ".git", ".hg", ".svn", ".openbot", ".venv", "venv", "node_modules", "__pycache__",
    ".cache", ".pytest_cache", ".ruff_cache", ".mypy_cache", ".ds_store", "thumbs.db",
    "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
}
EXCLUDED_SUFFIXES = {
    ".zip", ".tar", ".gz", ".bz2", ".xz", ".zst", ".tgz", ".tbz", ".tbz2", ".txz",
    ".7z", ".rar", ".jar", ".whl", ".iso", ".cab",
    ".pem", ".key", ".pfx", ".p12", ".pyc", ".pyo",
}
TEXT_SUFFIXES = {".md", ".txt", ".json", ".yaml", ".yml", ".csv", ".toml", ".ini", ".py", ".sh", ".ps1", ".xml", ".svg"}
ARCHIVE_HEADERS = (
    b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08", b"\x1f\x8b", b"BZh",
    b"\xfd7zXZ\x00", b"7z\xbc\xaf\x27\x1c", b"Rar!\x1a\x07", b"\x28\xb5\x2f\xfd",
)


def excluded(name: str) -> bool:
    name = name.casefold()
    return (
        name in EXCLUDED_NAMES
        or name.startswith(".env")
        or ("private" in name and "key" in name)
        or Path(name).suffix in EXCLUDED_SUFFIXES
    )


def safe_name(name: str) -> bool:
    windows_devices = {"con", "prn", "aux", "nul", "conin$", "conout$"}
    stem = name.split(".", 1)[0].casefold()
    return (
        bool(name)
        and not name.endswith((" ", "."))
        and not any(ord(character) < 32 or character in '<>:"/\\|?*' for character in name)
        and stem not in windows_devices
        and not re.fullmatch(r"(?:com|lpt)[1-9¹²³]", stem)
        and not excluded(name)
    )


def is_link(info: os.stat_result) -> bool:
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def required_path(root: Path, relative: str, *, directory: bool = False) -> Path:
    path = root
    parts = relative.split("/")
    for index, name in enumerate(parts):
        if not safe_name(name):
            raise ValueError(f"Unsafe import path: {relative}")
        path /= name
        info = path.lstat()
        expected = stat.S_ISDIR if directory or index < len(parts) - 1 else stat.S_ISREG
        if is_link(info) or not expected(info.st_mode):
            raise ValueError(f"Expected an ordinary {'directory' if expected is stat.S_ISDIR else 'file'}: {path}")
    return path


def read_payload(path: Path) -> bytes:
    data = path.read_bytes()
    if data.startswith(ARCHIVE_HEADERS) or data[257:262] == b"ustar":
        raise ValueError(f"Nested archive: {path}")
    if re.search(rb"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----", data):
        raise ValueError(f"Private key material: {path}")
    if path.name == "LICENSE" or path.suffix.casefold() in TEXT_SUFFIXES:
        return data.decode("utf-8-sig").replace("\r\n", "\n").replace("\r", "\n").encode("utf-8")
    return data


def collect_tree(folder: Path, root: Path, entries: dict[str, Path]) -> None:
    for path in folder.iterdir():
        if excluded(path.name):
            continue
        info = path.lstat()
        if is_link(info):
            continue
        if not safe_name(path.name):
            raise ValueError(f"Unsafe import filename: {path}")
        if stat.S_ISDIR(info.st_mode):
            collect_tree(path, root, entries)
        elif stat.S_ISREG(info.st_mode):
            entries[path.relative_to(root).as_posix()] = path
        else:
            raise ValueError(f"Unsupported filesystem entry: {path}")


def import_entries(root: Path, manifest: dict) -> dict[str, Path]:
    entries = {MANIFEST: required_path(root, MANIFEST), "LICENSE": required_path(root, "LICENSE")}
    agents = manifest.get("agents")
    if not isinstance(agents, list) or not agents:
        raise ValueError("The manifest must declare at least one agent")
    keys = set()
    for agent in agents:
        key = agent.get("key") if isinstance(agent, dict) else None
        if not isinstance(key, str) or not SLUG.fullmatch(key) or key in keys:
            raise ValueError("The manifest contains an invalid or duplicate agent key")
        keys.add(key)
        base = f"agents/{key}"
        files = f"{base}/files"
        if agent.get("files") != files:
            raise ValueError(f"Unexpected workspace path for {key}")
        required_path(root, f"{files}/AGENTS.md")
        folders = [files]
        skills = agent.get("skills", [])
        if not isinstance(skills, list):
            raise ValueError(f"Expected a list of skills for {key}")
        for skill in skills:
            prefix = f"{base}/skills/"
            if not isinstance(skill, str) or not skill.startswith(prefix) or not SLUG.fullmatch(skill[len(prefix):]):
                raise ValueError(f"Unexpected skill path for {key}")
            required_path(root, f"{skill}/SKILL.md")
            folders.append(skill)
        for folder in folders:
            collect_tree(required_path(root, folder, directory=True), root, entries)
        avatar = agent.get("avatar")
        if avatar is not None:
            allowed = {f"{base}/avatar.{extension}" for extension in ("png", "jpg", "jpeg", "webp")}
            if not isinstance(avatar, str) or avatar not in allowed:
                raise ValueError(f"Unexpected avatar path for {key}")
            entries[avatar] = required_path(root, avatar)
    if len({name.casefold() for name in entries}) != len(entries):
        raise ValueError("Archive paths collide on a case-insensitive filesystem")
    return entries


def build_zip(root: Path, output: Path) -> int:
    """Write the manifest, license, and declared agent payloads to one ZIP."""
    manifest_data = read_payload(required_path(root, MANIFEST))
    manifest = json.loads(manifest_data)
    if (
        not isinstance(manifest, dict)
        or manifest.get("format") != "openbot-agent-import"
        or type(manifest.get("version")) is not int
        or manifest["version"] != 1
    ):
        raise ValueError("Expected an OpenBot agent import version 1 manifest")
    entries = import_entries(root, manifest)
    if output.suffix.casefold() != ".zip":
        raise ValueError("Output must have a .zip extension")
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with NamedTemporaryFile(dir=output.parent, suffix=".tmp", delete=False) as handle:
            temporary = Path(handle.name)
            with ZipFile(handle, "w", compression=ZIP_STORED) as archive:
                for name, path in sorted(entries.items()):
                    entry = ZipInfo(name, TIMESTAMP)
                    entry.create_system = 3
                    entry.external_attr = (stat.S_IFREG | 0o644) << 16
                    data = manifest_data if name == MANIFEST else read_payload(path)
                    archive.writestr(entry, data)
        temporary.replace(output)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    return len(entries)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / DEFAULT_OUTPUT, help="output ZIP path")
    args = parser.parse_args()
    try:
        count = build_zip(ROOT, args.output)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Could not build OpenBot ZIP: {error}\n")
    print(f"Built {args.output} ({count} entries)")


if __name__ == "__main__":
    main()
