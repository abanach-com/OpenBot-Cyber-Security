# SPDX-License-Identifier: MIT
"""Regression tests for import validation and ZIP hygiene."""

import io
import json
from pathlib import Path
import stat
from tempfile import TemporaryDirectory
import unittest
import warnings
from zipfile import ZipFile, ZipInfo

from scripts import build_openbot_zip, validate_team


def fixture():
    agent = {
        "key": "reviewer",
        "name": "Orion — Review Lead",
        "title": "Evidence Review",
        "description": "Review evidence. " + validate_team.ONBOARDING,
        "files": "agents/reviewer/files",
        "skills": ["agents/reviewer/skills/evidence-review"],
    }
    manifest = {
        "format": "openbot-agent-import",
        "version": 1,
        "source": {"app": "OpenBot", "url": validate_team.UPSTREAM},
        "agents": [agent],
        "channels": [
            {"key": "review-team", "name": "Review Team", "members": ["reviewer"], "lead": "reviewer"},
        ],
    }
    files = validate_team.Entries()
    for name, content in (
        ("LICENSE", b"MIT License\n"),
        ("agents/reviewer/files/AGENTS.md", b"# Charter\nReview evidence.\n"),
        ("agents/reviewer/skills/evidence-review/SKILL.md",
         b"---\nname: evidence-review\ndescription: >-\n  Use for evidence review.\n---\n# Evidence review\n"),
    ):
        files.add(name)
        files.files[name] = content
    return manifest, files


def check(manifest, entries):
    entries.files["openbot-import.json"] = json.dumps(manifest).encode()
    return validate_team.validate(entries, source=False)


class ManifestTests(unittest.TestCase):
    def test_valid_yaml_and_import(self):
        manifest, entries = fixture()
        self.assertEqual(check(manifest, entries), [])

    def test_utf16_limits_at_and_above_boundary(self):
        manifest, entries = fixture()
        agent = manifest["agents"][0]
        agent["name"] = "🦉" * 40
        self.assertEqual(check(manifest, entries), [])
        agent["name"] += "a"
        agent["memories"] = ["🦉" * 251]
        manifest["channels"][0]["instructions"] = "🦉" * 1001
        errors = check(manifest, entries)
        for field in ("agents[0].name", "agents[0].memories[0]", "channels[0].instructions"):
            self.assertTrue(any(error.startswith(field) for error in errors), errors)

    def test_duplicate_json_field_and_boolean_version(self):
        _, entries = fixture()
        entries.files["openbot-import.json"] = b'{"version": 1, "version": 1}'
        self.assertIn("openbot-import.json: invalid JSON or duplicate field",
                      validate_team.validate(entries, source=False))
        manifest, entries = fixture()
        manifest["version"] = True
        self.assertIn("openbot-import.json: expected openbot-agent-import version 1",
                      check(manifest, entries))

    def test_charter_skills_and_members_must_match_manifest(self):
        manifest, entries = fixture()
        entries.files["agents/reviewer/files/AGENTS.md"] = b"\n"
        manifest["agents"][0]["skills"] = ["agents/other/skills/evidence-review"]
        manifest["channels"][0]["members"].append("missing")
        errors = check(manifest, entries)
        for message in ("charter must be non-empty", "agent-owned", "not declared", "unique declared"):
            self.assertTrue(any(message in error for error in errors), errors)

    def test_routine_limits_and_schedule(self):
        manifest, entries = fixture()
        routine = {"name": "Review inventory", "instruction": "Check the approved input.",
                   "schedule": {"kind": "interval", "unit": "minutes", "amount": 3}}
        agent = manifest["agents"][0]
        agent["routines"] = [routine] * 64
        self.assertEqual(check(manifest, entries), [])
        routine["schedule"]["amount"] = 2
        agent["routines"] = [routine]
        self.assertIn("agents[0].routines[0]: invalid schedule", check(manifest, entries))
        manifest, entries = fixture()
        manifest["agents"][0]["routines"] = [routine] * 65
        self.assertIn("agents[0].routines: expected at most 64 entries", check(manifest, entries))

    def test_global_slug_collision_and_skill_file_cap(self):
        manifest, entries = fixture()
        skill = "agents/reviewer/skills/evidence-review"
        entries.files["agents/another/skills/evidence-review/SKILL.md"] = entries.files[f"{skill}/SKILL.md"]
        for index in range(200):
            entries.files[f"{skill}/references/{index}.md"] = b"Reference\n"
        errors = check(manifest, entries)
        self.assertTrue(any("200 files" in error for error in errors), errors)
        self.assertTrue(any("slug is already in use" in error for error in errors), errors)

    def test_skill_size_and_duplicate_yaml_metadata(self):
        manifest, entries = fixture()
        skill = "agents/reviewer/skills/evidence-review"
        entries.files[f"{skill}/reference.dat"] = b"x" * validate_team.MAX_SKILL_BYTES
        entries.files[f"{skill}/SKILL.md"] = (
            b"---\nname: evidence-review\ndescription: Review.\nname: duplicate\n---\n"
        )
        errors = check(manifest, entries)
        self.assertTrue(any("10 MiB" in error for error in errors), errors)
        self.assertTrue(any("duplicate YAML key" in error for error in errors), errors)


class HygieneTests(unittest.TestCase):
    def test_ci_requires_well_formed_yaml_and_action_pins(self):
        valid = ("jobs:\n  verify:\n    steps:\n"
                 "      - uses: actions/checkout@" + "a" * 40 + "\n"
                 "      - run: |\n          python -m pip install --only-binary=:all: -r file.txt\n")
        self.assertTrue(validate_team.valid_workflow(valid))
        self.assertFalse(validate_team.valid_workflow(valid.replace("a" * 40, "v6")))
        self.assertFalse(validate_team.valid_workflow(valid.replace("run: |\n          ", "run: ")))

    def test_links_use_markdown_structure_and_exact_paths(self):
        manifest, entries = fixture()
        entries.files["docs/read me.md"] = b"## One\n## One\n<a id='other'></a>\n"
        entries.files["links.md"] = (
            b"On the [first](docs/read%20me.md#one) and [second][ref].\n\n"
            b"[ref]: docs/read%20me.md#one-1\n\n"
            b"<a href='docs/read%20me.md#other'>Other</a>\n\n"
            b"[Bad](docs/read%20me.md#missing) [Wrong case](Docs/read%20me.md)\n\n"
            b"![Bad image](missing.png)\n\n"
            b"Code: \x60[ignore](ignored.txt)\x60\n\n"
            b"\x60\x60\x60text\n[ignore](ignored.txt)\n\x60\x60\x60\n"
        )
        errors = check(manifest, entries)
        self.assertEqual(len(errors), 3, errors)
        self.assertTrue(any("missing Markdown anchor" in error for error in errors), errors)

    def test_sensitive_content_is_detected_and_redacted_in_utf16(self):
        manifest, entries = fixture()
        token = "gh" + "p_" + "Z" * 36
        home = "C:" + "\\" + "Users" + "\\" + "fixture"
        email = "fixture" + "@" + "private-contact" + ".io"
        key_header = "-" * 5 + "BEGIN " + "PRIVATE KEY" + "-" * 5
        entries.files["audit.txt"] = "\n".join((token, home, email, key_header)).encode("utf-16-be")
        messages = "\n".join(check(manifest, entries))
        for category in ("provider credential", "host-specific home path", "email address", "private key material"):
            self.assertIn(category, messages)
        for value in (token, home, email, key_header):
            self.assertNotIn(value, messages)

    def test_source_forbidden_files_and_archive_signatures(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / ".env.sample").write_text("settings = 1", encoding="utf-8")
            (root / "__pycache__").mkdir()
            (root / "dist").mkdir()
            (root / "dist" / "generated.zip").touch()
            binary = io.BytesIO()
            with ZipFile(binary, "w") as nested:
                nested.writestr("a.txt", "Example")
            (root / "disguised.dat").write_bytes(binary.getvalue())
            entries = validate_team.source_entries(root)
            entries.inspect()
        self.assertEqual(len(entries.errors), 3, entries.errors)
        self.assertTrue(any("nested archive signature" in error for error in entries.errors))

    def test_unsafe_duplicate_and_symlink_archive_members(self):
        with TemporaryDirectory() as temporary:
            path = Path(temporary) / "bundle.zip"
            with ZipFile(path, "w") as archive:
                archive.writestr("one.txt", "Sample")
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", UserWarning)
                    archive.writestr("one.txt", "Duplicate")
                archive.writestr("One.TXT", "Collision")
                archive.writestr("../outside.txt", "Traversal")
                archive.writestr("one.txt/child", "File prefix")
                link = ZipInfo("alias")
                link.create_system = 3
                link.external_attr = (stat.S_IFLNK | 0o777) << 16
                archive.writestr(link, "one.txt")
            entries = validate_team.archive_entries(path)
        self.assertEqual(len(entries.errors), 5, entries.errors)
        self.assertEqual(set(entries.files), {"one.txt"})

    def test_builder_produces_a_deterministic_valid_zip(self):
        manifest, entries = fixture()
        self.assertEqual(check(manifest, entries), [])
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name, raw in entries.files.items():
                target = root / name
                target.parent.mkdir(exist_ok=True, parents=True)
                target.write_bytes(raw)
            first, second = root / "first.zip", root / "second.zip"
            self.assertEqual(build_openbot_zip.build_zip(root, first), len(entries.files))
            build_openbot_zip.build_zip(root, second)
            self.assertEqual(first.read_bytes(), second.read_bytes())
            payload = validate_team.archive_entries(first)
            self.assertEqual(payload.files, entries.files)
            self.assertEqual(validate_team.validate(payload, source=False), [])


if __name__ == "__main__":
    unittest.main()
