"""ChromaDB integration tests with a deterministic, non-semantic embedder."""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
from pathlib import Path
from typing import Any

import pytest
import yaml

pytest.importorskip("chromadb")

from knowledge_base import paths
from knowledge_base.indexing.build import build_index
from knowledge_base.indexing.chunks import (
    build_chunks,
    load_yaml_mapping,
)
from knowledge_base.indexing.store import (
    ChromaIndex,
    chunk_metadata,
)
from knowledge_base.ingest import (
    load_stix_bundle,
    normalize_attack_patterns,
    serialize_jsonl,
)
from tests.sigma_fixtures import normalized_sigma_records

ROOT = Path(__file__).resolve().parents[1]
STIX_FIXTURE = ROOT / "tests" / "fixtures" / "synthetic_attack_index_stix.json"
SOURCE_MANIFEST = paths.SOURCE_CATALOG
SIGMA_MANIFEST = paths.LEGACY_SIGMA_MANIFEST
SIGMA_RECORD = normalized_sigma_records()[0]
SIGMA_RULE_ID = str(SIGMA_RECORD["rule_id"])


class HashingEmbedder:
    """Deterministic bag-of-words vectors; no model download in unit tests."""

    model_id = "test-hashing-embedder"
    embedding_function = "tests.test_knowledge_index.HashingEmbedder"
    dimension = 64
    max_tokens = 256
    normalized = True

    def count_tokens(self, text: str) -> int:
        return len(text.split())

    def embed(self, texts: list[str]) -> list[list[float]]:
        vectors: list[list[float]] = []
        for text in texts:
            vector = [0.0] * self.dimension
            for token in re.findall(r"[a-z0-9]+", text.lower()):
                digest = hashlib.sha256(token.encode("utf-8")).digest()
                vector[int.from_bytes(digest[:4], "big") % self.dimension] += 1.0
            norm = math.sqrt(sum(value * value for value in vector))
            vectors.append([value / norm for value in vector] if norm else vector)
        return vectors


def write_attack_input(tmp_path: Path) -> Path:
    bundle = load_stix_bundle(STIX_FIXTURE)
    records = normalize_attack_patterns(bundle, version="20.0")
    path = tmp_path / "attack.jsonl"
    path.write_text(serialize_jsonl(records), encoding="utf-8")
    return path


def write_sigma_input(tmp_path: Path) -> Path:
    path = tmp_path / "sigma.jsonl"
    path.write_text(
        "".join(
            json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n"
            for record in normalized_sigma_records()
        ),
        encoding="utf-8",
    )
    return path


def write_smoke_config(tmp_path: Path) -> Path:
    payload: dict[str, Any] = {
        "schema_version": 1,
        "top_k": 5,
        "queries": [
            {
                "id": "Q-TECHNIQUE",
                "scenario_id": "SC-01",
                "kind": "technique",
                "query": "Synthetic Command Interpreter",
                "expected_document_ids": ["T1059"],
            },
            {
                "id": "Q-SIGMA",
                "scenario_id": "SC-01",
                "kind": "sigma",
                "query": "Synthetic Sigma Rule SC-01 value-1",
                "expected_document_ids": [SIGMA_RULE_ID],
            },
            {
                "id": "Q-NEGATIVE",
                "kind": "negative",
                "query": "printer spooler driver maintenance",
                "expected_document_ids": [],
                "expect_no_match": True,
                "max_top_distance": 0.2,
            },
        ],
    }
    path = tmp_path / "smoke.yml"
    path.write_text(yaml.safe_dump(payload, sort_keys=False), encoding="utf-8")
    return path


def build_test_index(
    tmp_path: Path,
    *,
    index_version: str | None = "idx-test-1",
    collection: str | None = "test_collection_1",
    dry_run: bool = False,
    attack_input: Path | None = None,
    source_manifest: Path = SOURCE_MANIFEST,
) -> dict[str, Any]:
    return build_index(
        attack_input=attack_input or write_attack_input(tmp_path),
        sigma_input=write_sigma_input(tmp_path),
        source_manifest_path=source_manifest,
        sigma_manifest_path=SIGMA_MANIFEST,
        attack_chunks_output=tmp_path / "attack_chunks.jsonl",
        sigma_chunks_output=tmp_path / "sigma_chunks.jsonl",
        index_root=tmp_path / "index",
        active_index_path=tmp_path / "index" / "ACTIVE.json",
        smoke_queries_path=write_smoke_config(tmp_path),
        embedder=HashingEmbedder(),
        index_version=index_version,
        collection_name=collection,
        dry_run=dry_run,
    )


def test_build_index_writes_chunks_manifest_and_provenance(tmp_path: Path) -> None:
    manifest = build_test_index(tmp_path)
    assert manifest["status"] == "active_full"
    assert manifest["chunks"]["counts"] == {
        "mitre_technique": 11,
        "sigma_rule": 5,
        "total": 16,
    }
    assert manifest["vector_store"]["count"] == 16
    assert manifest["embedding"]["dimension"] == 64
    assert manifest["embedding"]["distance"] == "cosine"
    assert manifest["smoke_tests"]["passed"] is True
    assert (tmp_path / "attack_chunks.jsonl").is_file()
    assert (tmp_path / "sigma_chunks.jsonl").is_file()
    assert (tmp_path / "index" / "ACTIVE.json").is_file()
    assert (tmp_path / "index" / "idx-test-1" / "manifest.json").is_file()

    technique_query = next(
        query for query in manifest["smoke_tests"]["queries"] if query["id"] == "Q-TECHNIQUE"
    )
    assert technique_query["passed"] is True
    top = technique_query["top_results"][0]
    assert top["source_id"] == "mitre_attack_enterprise"
    assert top["source_version"] == "20.0"
    assert top["source_url"].startswith("https://attack.mitre.org/techniques/")
    assert len(top["source_sha256"]) == 64

    index = ChromaIndex(
        tmp_path / "index" / "idx-test-1" / "chroma",
        "test_collection_1",
        index_version="idx-test-1",
        embedding_model="test-hashing-embedder",
        chunk_schema_version="2",
        embedding_dimension=64,
    )
    hits = index.query(
        HashingEmbedder().embed(["value-1"])[0],
        limit=3,
        where={"chunk_type": "sigma_rule"},
    )
    assert hits
    assert hits[0].document_id == SIGMA_RULE_ID
    assert hits[0].metadata["source_version"].startswith("commit:")
    assert hits[0].metadata["source_url"].endswith(".yml")
    assert hits[0].metadata["content_completeness"] == "full"
    assert hits[0].metadata["rule_content_sha256"]
    index.delete()


def test_rebuild_records_the_previous_active_pointer(tmp_path: Path) -> None:
    first = build_test_index(tmp_path, index_version="idx-a", collection="collection_a")
    assert first["previous"] is None
    second = build_test_index(tmp_path, index_version="idx-b", collection="collection_b")
    previous = second["previous"]
    assert previous is not None
    assert previous["index_version"] == "idx-a"
    assert previous["collection"] == "collection_a"
    assert previous["status"] == "active_full"
    assert previous["index_dir"].endswith("index/idx-a")


def test_simulated_update_preserves_document_ids_and_previous_index(tmp_path: Path) -> None:
    attack_input = write_attack_input(tmp_path)
    first = build_test_index(
        tmp_path, index_version=None, collection=None, attack_input=attack_input
    )
    index_root = tmp_path / "index"
    active_path = index_root / "ACTIVE.json"
    saved_pointer = active_path.read_bytes()
    old_chunks = [
        json.loads(line)
        for line in (tmp_path / "attack_chunks.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    old_ids = {chunk["document_id"] for chunk in old_chunks}
    old_sigma_ids = {
        json.loads(line)["document_id"]
        for line in (tmp_path / "sigma_chunks.jsonl").read_text(encoding="utf-8").splitlines()
    }

    records = [json.loads(line) for line in attack_input.read_text(encoding="utf-8").splitlines()]
    technique = next(record for record in records if record["attack_id"] == "T1059")
    technique["description"] += " Simulated source update for the reindexing check."
    for record in records:
        record["source"]["version"] = "21.0-synthetic"
    attack_input.write_text(
        "".join(json.dumps(record, sort_keys=True) + "\n" for record in records),
        encoding="utf-8",
    )

    source_catalog = yaml.safe_load(SOURCE_MANIFEST.read_text(encoding="utf-8"))
    attack_source = next(
        source
        for source in source_catalog["sources"]
        if source["source_id"] == "mitre_attack_enterprise"
    )
    attack_source["version"] = "21.0-synthetic"
    attack_source["source_revision"] = "synthetic-test-revision"
    candidate_catalog = tmp_path / "candidate-source-manifest.yml"
    candidate_catalog.write_text(yaml.safe_dump(source_catalog), encoding="utf-8")

    second = build_test_index(
        tmp_path,
        index_version=None,
        collection=None,
        attack_input=attack_input,
        source_manifest=candidate_catalog,
    )
    new_chunks = [
        json.loads(line)
        for line in (tmp_path / "attack_chunks.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    new_ids = {chunk["document_id"] for chunk in new_chunks}
    new_sigma_ids = {
        json.loads(line)["document_id"]
        for line in (tmp_path / "sigma_chunks.jsonl").read_text(encoding="utf-8").splitlines()
    }
    active = json.loads(active_path.read_text(encoding="utf-8"))

    assert first["index_version"] != second["index_version"]
    assert first["sources"]["mitre_attack_enterprise"]["source_version"] == "20.0"
    assert second["sources"]["mitre_attack_enterprise"]["source_version"] == "21.0-synthetic"
    assert second["status"] == "active_full"
    assert second["smoke_tests"]["passed"] is True
    assert old_ids <= new_ids
    assert old_sigma_ids <= new_sigma_ids
    assert second["previous"]["index_version"] == first["index_version"]
    assert active["index_version"] == second["index_version"]
    assert (tmp_path / "index" / first["index_version"] / "manifest.json").is_file()

    known = next(chunk for chunk in old_chunks if chunk["document_id"] == "T1059")
    updated = next(chunk for chunk in new_chunks if chunk["document_id"] == "T1059")
    assert known["content"] != updated["content"]

    previous_index = ChromaIndex(
        index_root / first["index_version"] / "chroma",
        first["vector_store"]["collection"],
        index_version=first["index_version"],
        embedding_model="test-hashing-embedder",
        chunk_schema_version="2",
        embedding_dimension=64,
    )
    assert previous_index.count() == first["vector_store"]["count"]
    retained_hit = previous_index.get(known["chunk_id"])
    assert retained_hit is not None
    assert retained_hit.document_id == known["document_id"]
    assert retained_hit.document == known["content"]

    rollback_pointer = index_root / ".ACTIVE.rollback.json"
    rollback_pointer.write_bytes(saved_pointer)
    os.replace(rollback_pointer, active_path)
    restored = json.loads(active_path.read_text(encoding="utf-8"))
    assert restored["index_version"] == first["index_version"]

    active_index = ChromaIndex(
        index_root / restored["index_version"] / "chroma",
        restored["collection"],
        index_version=restored["index_version"],
        embedding_model=first["embedding"]["model_id"],
        chunk_schema_version=first["chunk_schema_version"],
        embedding_dimension=first["embedding"]["dimension"],
    )
    assert active_index.count() == first["vector_store"]["count"]
    restored_hit = active_index.get(known["chunk_id"])
    assert restored_hit is not None
    assert restored_hit.document == known["content"]


def test_dry_run_leaves_the_active_manifest_untouched(tmp_path: Path) -> None:
    build_test_index(tmp_path, index_version="idx-a", collection="collection_a")
    dry = build_test_index(tmp_path, dry_run=True)
    assert dry["status"] == "chunks_only"
    assert dry["vector_store"] is None
    active = json.loads(
        (tmp_path / "index" / "idx-a" / "manifest.json").read_text(encoding="utf-8")
    )
    assert active["index_version"] == "idx-a"
    assert (tmp_path / "index" / f"{dry['index_version']}.chunks_only.json").is_file()


def test_chunk_metadata_flattens_lists_without_losing_provenance() -> None:
    chunks = build_chunks(
        attack_records=normalize_attack_patterns(load_stix_bundle(STIX_FIXTURE), version="20.0"),
        attack_manifest=load_yaml_mapping(SOURCE_MANIFEST),
        sigma_records=normalized_sigma_records(),
        count_tokens=HashingEmbedder().count_tokens,
    )
    child = next(chunk for chunk in chunks if chunk["document_id"] == "T1059.001")
    metadata = chunk_metadata(child)
    assert metadata["source_id"] == "mitre_attack_enterprise"
    assert metadata["parent_technique_id"] == "T1059"
    tactics = json.loads(str(metadata["tactics"]))
    assert tactics == [{"short_name": "execution", "name": "Execution", "attack_id": "TA0002"}]

    sigma = next(chunk for chunk in chunks if chunk["chunk_type"] == "sigma_rule")
    sigma_metadata = chunk_metadata(sigma)
    assert sigma_metadata["content_completeness"] == "full"
    assert sigma_metadata["rule_content_sha256"]
    assert json.loads(str(sigma_metadata["tags"])) == SIGMA_RECORD["tags"]
