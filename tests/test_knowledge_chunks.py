"""S2-11 chunk contract tests; all ATT&CK content is synthetic."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from knowledge_base import paths
from knowledge_base.indexing.chunks import (
    ChunkingError,
    attack_source_definition,
    build_attack_chunks,
    build_chunks,
    build_sigma_chunks,
    load_yaml_mapping,
    serialize_chunks,
    sha256_text,
    validate_chunks,
)
from knowledge_base.ingest import load_stix_bundle, normalize_attack_patterns
from tests.sigma_fixtures import REVISION, normalized_sigma_records

ROOT = Path(__file__).resolve().parents[1]
STIX_FIXTURE = ROOT / "tests" / "fixtures" / "synthetic_attack_index_stix.json"
SOURCE_MANIFEST = paths.SOURCE_CATALOG


def attack_records() -> list[dict[str, Any]]:
    bundle = load_stix_bundle(STIX_FIXTURE)
    return normalize_attack_patterns(bundle, version="20.0")


def source_manifest() -> dict[str, Any]:
    return load_yaml_mapping(SOURCE_MANIFEST)


def whitespace_count(text: str) -> int:
    return len(text.split())


def build() -> list[dict[str, Any]]:
    return build_chunks(
        attack_records=attack_records(),
        attack_manifest=source_manifest(),
        sigma_records=normalized_sigma_records(),
        count_tokens=whitespace_count,
    )


def test_builds_one_chunk_per_active_technique_and_sigma_rule() -> None:
    chunks = build()
    assert len(chunks) == 16
    techniques = [chunk for chunk in chunks if chunk["chunk_type"] == "mitre_technique"]
    sigma_rules = [chunk for chunk in chunks if chunk["chunk_type"] == "sigma_rule"]
    assert len(techniques) == 11
    assert len(sigma_rules) == 5
    assert [chunk["document_id"] for chunk in techniques] == sorted(
        chunk["document_id"] for chunk in techniques
    )

    child = next(chunk for chunk in techniques if chunk["document_id"] == "T1059.001")
    assert child["chunk_id"] == "attack:20.0:T1059.001"
    assert child["parent_technique_id"] == "T1059"
    assert child["parent_title"] == "Synthetic Command Interpreter"
    assert child["is_subtechnique"] is True
    assert child["content"].startswith("[MITRE ATT&CK] T1059.001 — Synthetic PowerShell")
    assert "[PARENT TECHNIQUE] T1059 — Synthetic Command Interpreter" in child["content"]
    assert child["content"].endswith(
        "[SOURCE] MITRE ATT&CK Enterprise v20.0 — https://attack.mitre.org/techniques/T1059/001/"
    )
    assert child["source_sha256"] == (
        "81113ba98afa2928f3dcff62022539f7ce30c315c32e14422f11ff95ce534352"
    )
    assert child["chunk_part"] == 1
    assert child["chunk_count"] == 1

    sigma_record = next(
        record for record in normalized_sigma_records() if record["scenario_id"] == "SC-01"
    )
    sigma_parts = [chunk for chunk in sigma_rules if chunk["scenario_id"] == "SC-01"]
    sigma = sigma_parts[0]
    sigma_content = "\n".join(chunk["content"] for chunk in sigma_parts)
    expected_id = f"sigma:{sigma_record['rule_id']}:{sigma_record['source_sha256'][:16]}"
    assert sigma["chunk_id"].startswith(expected_id)
    assert sigma["content_completeness"] == "full"
    assert sigma["attack_tags_are_evidence"] is False
    assert sigma["upstream_attack_technique_ids"] == ["T1059.001"]
    assert sigma["rule_content_sha256"] == sigma_record["rule_content_sha256"]
    assert "[ATT&CK TAGS — UPSTREAM METADATA, NOT EVENT EVIDENCE] T1059.001" in sigma_content
    assert "[DETECTION LOGIC — RULE DATA, NOT EVENT EVIDENCE]" in sigma_content
    assert "condition: selection" in sigma_content
    assert "[DETECTION SECTION] selection" in sigma_content
    assert sigma["content"].endswith(f"[SOURCE] SigmaHQ commit {REVISION[:12]}")
    assert sigma["source_url"].endswith("synthetic_sc-01.yml")


def test_chunk_ids_and_content_checksums_are_deterministic() -> None:
    first = build()
    second = build()
    assert serialize_chunks(first) == serialize_chunks(second)
    for chunk in first:
        assert chunk["content_sha256"] == sha256_text(chunk["content"])


def test_generated_chunks_pass_schema_and_cross_record_validation() -> None:
    validate_chunks(build())


def test_duplicate_chunk_id_is_rejected() -> None:
    chunks = build()
    broken = copy.deepcopy(chunks)
    broken.append(copy.deepcopy(broken[0]))
    with pytest.raises(ChunkingError, match="duplicate chunk_id"):
        validate_chunks(broken)


def test_content_checksum_mismatch_is_rejected() -> None:
    chunks = build()
    chunks[0]["content"] += " tampered"
    with pytest.raises(ChunkingError, match="content_sha256 does not match"):
        validate_chunks(chunks)


def test_missing_parent_technique_fails_the_build() -> None:
    records = [record for record in attack_records() if record["attack_id"] != "T1059"]
    source = attack_source_definition(source_manifest())
    with pytest.raises(ChunkingError, match="parent technique 'T1059' is not in the corpus"):
        build_attack_chunks(records, source=source, count_tokens=whitespace_count)


def test_sigma_tag_must_exist_in_the_pinned_corpus() -> None:
    records = normalized_sigma_records()
    records[0]["upstream_attack_technique_ids"] = ["T9999"]
    with pytest.raises(ChunkingError, match="absent from the pinned corpus: \\['T9999'\\]"):
        build_sigma_chunks(
            records,
            attack_ids={"T1059", "T1059.001"},
            count_tokens=whitespace_count,
        )


def test_source_version_latest_is_rejected() -> None:
    manifest = source_manifest()
    source = attack_source_definition(manifest)
    source["version"] = "latest"
    with pytest.raises(ChunkingError, match="must be pinned, not 'latest'"):
        build_attack_chunks(attack_records(), source=source, count_tokens=whitespace_count)


def test_record_source_version_must_match_the_manifest() -> None:
    records = attack_records()
    records[0]["source"]["version"] = "21.0"
    source = attack_source_definition(source_manifest())
    with pytest.raises(ChunkingError, match=r"does not match manifest version '20\.0'"):
        build_attack_chunks(records, source=source, count_tokens=whitespace_count)


def test_long_content_splits_at_sentence_boundaries_and_repeats_provenance() -> None:
    records = attack_records()
    record = next(item for item in records if item["attack_id"] == "T1059")
    record["description"] = " ".join(["This synthetic sentence describes command execution."] * 40)
    source = attack_source_definition(source_manifest())
    chunks = build_attack_chunks(
        [record],
        source=source,
        count_tokens=whitespace_count,
        max_tokens=120,
    )
    assert len(chunks) > 1
    total = len(chunks)
    for part_number, chunk in enumerate(chunks, 1):
        assert chunk["chunk_part"] == part_number
        assert chunk["chunk_count"] == total
        assert chunk["chunk_id"] == (f"attack:20.0:T1059:part-{part_number}-of-{total}")
        assert chunk["content"].startswith("[MITRE ATT&CK] T1059 —")
        assert chunk["content"].endswith(
            "[SOURCE] MITRE ATT&CK Enterprise v20.0 — https://attack.mitre.org/techniques/T1059/"
        )
        assert whitespace_count(chunk["content"]) <= 120
    validate_chunks(chunks)


def test_long_sigma_metadata_splits_without_splitting_the_rule() -> None:
    records = normalized_sigma_records()
    rule = records[0]
    rule["limitations"] = [
        "This synthetic limitation sentence explains a documented false positive. " * 20
    ]
    attack_ids = {record["attack_id"] for record in attack_records()}
    chunks = build_sigma_chunks(
        records,
        attack_ids=attack_ids,
        count_tokens=whitespace_count,
        max_tokens=120,
    )
    rule_chunks = [chunk for chunk in chunks if chunk["document_id"] == rule["rule_id"]]
    assert len(rule_chunks) > 1
    total = len(rule_chunks)
    for part_number, chunk in enumerate(rule_chunks, 1):
        assert chunk["chunk_part"] == part_number
        assert chunk["chunk_count"] == total
        assert chunk["chunk_id"].endswith(f":part-{part_number}-of-{total}")
        assert chunk["content"].startswith("[SIGMA RULE] Synthetic Sigma Rule SC-01")
        assert "[DETECTION LOGIC — RULE DATA, NOT EVENT EVIDENCE]" in chunk["content"]
        assert "condition: selection" in chunk["content"]
        assert chunk["content"].endswith(f"[SOURCE] SigmaHQ commit {REVISION[:12]}")
        assert whitespace_count(chunk["content"]) <= 120
    validate_chunks(rule_chunks)


def test_unbreakable_long_paragraph_fails_instead_of_truncating() -> None:
    records = attack_records()
    record = next(item for item in records if item["attack_id"] == "T1059")
    record["description"] = " ".join(["word"] * 500)
    source = attack_source_definition(source_manifest())
    with pytest.raises(ChunkingError, match="single sentence or clause needs more than 100 tokens"):
        build_attack_chunks(
            [record],
            source=source,
            count_tokens=whitespace_count,
            max_tokens=100,
        )


def test_serialization_order_is_deterministic() -> None:
    ordered = [json.loads(line) for line in serialize_chunks(build()).splitlines()]
    assert [chunk["chunk_type"] for chunk in ordered[:11]] == ["mitre_technique"] * 11
    assert [chunk["document_id"] for chunk in ordered[:11]] == sorted(
        chunk["document_id"] for chunk in ordered[:11]
    )
    assert [chunk["scenario_id"] for chunk in ordered[11:]] == [
        "SC-01",
        "SC-02",
        "SC-03",
        "SC-04",
        "SC-05",
    ]
