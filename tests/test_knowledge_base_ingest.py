"""Unit tests use synthetic STIX fixture objects, not copied MITRE records."""

from __future__ import annotations

import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

import yaml
from jsonschema import Draft202012Validator, FormatChecker

from knowledge_base.ingest import (
    IngestionError,
    load_manifest_source,
    load_stix_bundle,
    normalize_attack_patterns,
    serialize_jsonl,
    verify_source_checksum,
    write_jsonl_atomic,
)

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "fixtures" / "synthetic_attack_stix.json"


class NormalizeAttackPatternsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.bundle = load_stix_bundle(FIXTURE)

    def test_extracts_ids_tactics_detection_references_and_source(self) -> None:
        records = normalize_attack_patterns(self.bundle, version="test-version")
        parent = next(record for record in records if record["attack_id"] == "T1059")
        self.assertEqual(parent["name"], "Synthetic Command Interpreter")
        self.assertEqual(parent["stix_id"], "attack-pattern--22222222-2222-4222-8222-222222222222")
        self.assertEqual(
            parent["tactics"],
            [{"short_name": "execution", "name": "Execution", "attack_id": "TA0002"}],
        )
        self.assertEqual(parent["detection_guidance"], "Synthetic detection guidance.")
        self.assertEqual(parent["source"]["version"], "test-version")
        self.assertEqual(parent["attack_url"], "https://attack.mitre.org/techniques/T1059/")
        self.assertTrue(any(ref["source_name"] == "example-source" for ref in parent["references"]))
        # The unrelated T9999 reference stays in references, never as the record ID.
        self.assertEqual(parent["attack_id"], "T1059")

    def test_maps_subtechnique_to_parent(self) -> None:
        records = normalize_attack_patterns(self.bundle, version="test-version")
        child = next(record for record in records if record["attack_id"] == "T1059.001")
        self.assertTrue(child["is_subtechnique"])
        self.assertEqual(child["parent_technique_id"], "T1059")
        self.assertEqual(child["attack_url"], "https://attack.mitre.org/techniques/T1059/001/")

    def test_rejects_missing_or_ambiguous_tactic_object(self) -> None:
        missing = copy.deepcopy(self.bundle)
        missing["objects"] = [
            obj for obj in missing["objects"] if obj.get("type") != "x-mitre-tactic"
        ]
        with self.assertRaisesRegex(IngestionError, "tactic 'execution' cannot be resolved"):
            normalize_attack_patterns(missing, version="test-version")

        ambiguous = copy.deepcopy(self.bundle)
        tactic = next(obj for obj in ambiguous["objects"] if obj.get("type") == "x-mitre-tactic")
        duplicate = copy.deepcopy(tactic)
        duplicate["id"] = "x-mitre-tactic--99999999-9999-4999-8999-999999999999"
        duplicate["name"] = "Different Execution Name"
        ambiguous["objects"].append(duplicate)
        with self.assertRaisesRegex(IngestionError, "tactic 'execution' is ambiguous"):
            normalize_attack_patterns(ambiguous, version="test-version")

    def test_excludes_revoked_and_deprecated_by_default(self) -> None:
        active = normalize_attack_patterns(self.bundle, version="test-version")
        self.assertEqual([record["attack_id"] for record in active], ["T1059", "T1059.001"])

    def test_archival_mode_keeps_inactive_status_flags(self) -> None:
        records = normalize_attack_patterns(
            self.bundle, version="test-version", include_inactive=True
        )
        revoked = next(record for record in records if record["attack_id"] == "T1197")
        deprecated = next(record for record in records if record["attack_id"] == "T1105")
        self.assertTrue(revoked["revoked"])
        self.assertFalse(revoked["active"])
        self.assertTrue(deprecated["deprecated"])
        self.assertFalse(deprecated["active"])

    def test_rejects_malformed_mitre_id_and_never_uses_other_sources(self) -> None:
        bundle = copy.deepcopy(self.bundle)
        pattern = next(obj for obj in bundle["objects"] if obj.get("type") == "attack-pattern")
        pattern["external_references"] = [{"source_name": "example-source", "external_id": "T1234"}]
        with self.assertRaisesRegex(
            IngestionError, "expected exactly one MITRE ATT&CK external_id"
        ):
            normalize_attack_patterns(bundle, version="test-version")

    def test_rejects_invalid_attack_id(self) -> None:
        bundle = copy.deepcopy(self.bundle)
        pattern = next(obj for obj in bundle["objects"] if obj.get("type") == "attack-pattern")
        pattern["external_references"] = [{"source_name": "mitre-attack", "external_id": "T12.34"}]
        with self.assertRaisesRegex(IngestionError, "malformed MITRE ATT&CK technique ID"):
            normalize_attack_patterns(bundle, version="test-version")

    def test_rejects_malformed_stix_object_id(self) -> None:
        bundle = copy.deepcopy(self.bundle)
        pattern = next(obj for obj in bundle["objects"] if obj.get("type") == "attack-pattern")
        pattern["id"] = "attack-pattern--not-a-uuid-at-all-00000000000000000000000000000000"
        with self.assertRaisesRegex(IngestionError, "invalid STIX id"):
            normalize_attack_patterns(bundle, version="test-version")

    def test_rejects_duplicate_stix_and_attack_ids(self) -> None:
        duplicate_stix = copy.deepcopy(self.bundle)
        duplicate_stix["objects"].append(copy.deepcopy(duplicate_stix["objects"][1]))
        with self.assertRaisesRegex(IngestionError, "duplicate attack-pattern STIX id"):
            normalize_attack_patterns(duplicate_stix, version="test-version")

        duplicate_attack = copy.deepcopy(self.bundle)
        duplicate = copy.deepcopy(duplicate_attack["objects"][1])
        duplicate["id"] = "attack-pattern--77777777-7777-4777-8777-777777777777"
        duplicate_attack["objects"].append(duplicate)
        with self.assertRaisesRegex(IngestionError, "duplicate MITRE ATT&CK technique ID"):
            normalize_attack_patterns(duplicate_attack, version="test-version")

    def test_rejects_active_subtechnique_without_parent_relationship(self) -> None:
        bundle = copy.deepcopy(self.bundle)
        bundle["objects"] = [
            obj for obj in bundle["objects"] if obj.get("relationship_type") != "subtechnique-of"
        ]
        with self.assertRaisesRegex(IngestionError, "sub-technique has no resolvable"):
            normalize_attack_patterns(bundle, version="test-version")

    def test_rejects_malformed_bundle_and_json(self) -> None:
        with self.assertRaisesRegex(IngestionError, "objects array"):
            normalize_attack_patterns({"type": "bundle", "objects": None}, version="test-version")
        with tempfile.TemporaryDirectory() as directory:
            bad_file = Path(directory) / "bad.json"
            bad_file.write_text("{invalid", encoding="utf-8")
            with self.assertRaisesRegex(IngestionError, "Invalid JSON"):
                load_stix_bundle(bad_file)

    def test_output_is_deterministic_and_atomic(self) -> None:
        records = normalize_attack_patterns(self.bundle, version="test-version")
        first = serialize_jsonl(records)
        second = serialize_jsonl(list(reversed(records)))
        self.assertEqual(first, second)
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "records.jsonl"
            write_jsonl_atomic(output, records)
            self.assertEqual(output.read_text(encoding="utf-8"), first)
            parsed = [json.loads(line) for line in output.read_text(encoding="utf-8").splitlines()]
            self.assertEqual([record["attack_id"] for record in parsed], ["T1059", "T1059.001"])

    def test_normalized_records_match_schema(self) -> None:
        records = normalize_attack_patterns(self.bundle, version="test-version")
        schema = json.loads(
            (ROOT / "docs/schemas/mitre-technique-record.schema.json").read_text(encoding="utf-8")
        )
        validator = Draft202012Validator(schema, format_checker=FormatChecker())
        for record in records:
            validator.validate(record)


class ManifestTests(unittest.TestCase):
    def test_manifest_parses_and_matches_json_schema(self) -> None:
        manifest_path = ROOT / "data/manifest.yml"
        manifest = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
        schema = json.loads(
            (ROOT / "docs/schemas/data-manifest.schema.json").read_text(encoding="utf-8")
        )
        Draft202012Validator(schema, format_checker=FormatChecker()).validate(manifest)
        source, input_path, output_path = load_manifest_source(manifest_path)
        self.assertEqual(source["source_id"], "mitre_attack_enterprise")
        self.assertEqual(input_path, ROOT / "data/external/mitre/enterprise-attack-v20.0.json")
        self.assertEqual(output_path, ROOT / "data/processed/mitre_enterprise_active.jsonl")


class VerifySourceChecksumTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_directory.cleanup)
        self.input_path = Path(self.temp_directory.name) / "source.json"
        self.input_path.write_bytes(b'{"type":"bundle"}\n')
        self.digest = hashlib.sha256(self.input_path.read_bytes()).hexdigest()

    def test_accepts_matching_official_digest(self) -> None:
        verify_source_checksum(
            {"checksum": {"official_release_asset_digest": self.digest}}, self.input_path
        )

    def test_rejects_mismatched_digest(self) -> None:
        with self.assertRaisesRegex(IngestionError, "SHA-256 mismatch"):
            verify_source_checksum(
                {"checksum": {"official_release_asset_digest": "0" * 64}}, self.input_path
            )

    def test_rejects_missing_or_malformed_checksum_metadata(self) -> None:
        invalid_sources: tuple[dict[str, Any], ...] = (
            {},
            {"checksum": None},
            {"checksum": {}},
            {"checksum": {"official_release_asset_digest": "not-a-digest"}},
        )
        for source in invalid_sources:
            with self.subTest(source=source), self.assertRaises(IngestionError):
                verify_source_checksum(source, self.input_path)

    def test_reports_source_file_read_failure(self) -> None:
        with (
            patch.object(Path, "open", side_effect=OSError("permission denied")),
            self.assertRaisesRegex(IngestionError, "Cannot checksum.*permission denied"),
        ):
            verify_source_checksum(
                {"checksum": {"official_release_asset_digest": self.digest}}, self.input_path
            )


if __name__ == "__main__":
    unittest.main()
