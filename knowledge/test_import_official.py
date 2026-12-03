"""Tests for the offline identifier-only taxonomy builder."""

import json
import tempfile
import unittest
from pathlib import Path

from knowledge.import_official import ROOT, build, cwe_entries, top_ten_entries


def encode(data):
    return json.dumps(data).encode("utf-8")


class OfficialImportTests(unittest.TestCase):
    def test_build_keeps_conflicting_wstg_references_and_tracks_snapshot_hashes(self):
        registry = json.loads((ROOT / "source-releases.json").read_bytes())
        test_url = "https://owasp.org/www-project-web-security-testing-guide/stable"
        wstg = {
            "categories": {"example": {"tests": [
                {"id": "WSTG-SYNTH-01", "name": "First reference", "reference": f"{test_url}/a.html"},
                {"id": "WSTG-SYNTH-01", "name": "Second reference", "reference": f"{test_url}/b.html"},
                {"id": "WSTG-SYNTH-02", "name": "Unique reference", "reference": f"{test_url}/c.html"},
            ]}},
        }
        attack_item = {
            "type": "attack-pattern", "name": "Example inventory mapping",
            "external_references": [{
                "source_name": "mitre-attack", "external_id": "T1000",
                "url": "https://attack.mitre.org/techniques/T1000/",
            }],
        }
        atlas_item = {
            "type": "attack-pattern", "name": "Example model mapping",
            "external_references": [{
                "source_name": "mitre-atlas", "external_id": "AML.T1000",
                "url": "https://atlas.mitre.org/techniques/AML.T1000",
            }],
        }
        cwe_edition = registry["cwe"]["edition"]
        cwe = (
            f'<Weakness_Catalog Version="{cwe_edition}"><Weaknesses>'
            '<Weakness ID="1000" Name="Example weakness" />'
            '</Weaknesses></Weakness_Catalog>'
        )
        api_edition = registry["owasp-api"]["edition"]
        llm_edition = registry["owasp-llm"]["edition"]
        api = "".join(f'<a href="/editions/{api_edition}/en/0xa{i:x}-example/">Example</a>' for i in range(1, 11))
        llm = "".join(f'<a href="/llm{llm_edition}/llm{i:02}{llm_edition}-example/">Example</a>' for i in range(1, 11))
        snapshots = {
            "attack": encode({"objects": [attack_item, {**attack_item, "revoked": True}]}),
            "atlas": encode({"objects": [atlas_item]}),
            "cwe": cwe.encode(),
            "wstg": encode(wstg),
            "owasp-api": api.encode(),
            "owasp-llm": llm.encode(),
        }

        with tempfile.TemporaryDirectory() as directory:
            inputs = Path(directory)
            for source, raw in snapshots.items():
                (inputs / registry[source]["input"]).write_bytes(raw)
            first = build(inputs)
            self.assertEqual(first, build(inputs))
        self.assertEqual(len(first["entries"]), 24)
        self.assertEqual(set(first["snapshots"]), set(registry))
        self.assertTrue(all(len(item["sha256"]) == 64 for item in first["snapshots"].values()))
        group, = first["conflicts"]
        self.assertEqual({item["identifier"] for item in group}, {"WSTG-SYNTH-01"})
        self.assertEqual([item["url"] for item in group], [
            "https://wstg.owasp.org/v4.2/a/",
            "https://wstg.owasp.org/v4.2/b/",
        ])

    def test_cwe_rejects_doctype(self):
        with self.assertRaisesRegex(ValueError, "document type"):
            cwe_entries(b"<!DOCTYPE Weakness_Catalog><Weakness_Catalog/>", "4.20")

    def test_missing_owasp_categories_fail_the_rebuild(self):
        metadata = {"edition": "2023", "url": "https://api-security.owasp.org/editions/2023/en/0x11-t10/"}
        with self.assertRaisesRegex(ValueError, "ten distinct categories"):
            top_ten_entries("owasp-api", b'<a href="../0xa1-example/">Example</a>', metadata)
