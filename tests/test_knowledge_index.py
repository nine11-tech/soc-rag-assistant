"""ChromaDB integration tests with a deterministic, non-semantic embedder."""

from __future__ import annotations

import hashlib
import json
import math
import re
from pathlib import Path
from typing import Any

import pytest
import yaml

pytest.importorskip("chromadb")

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

ROOT = Path(__file__).resolve().parents[1]
STIX_FIXTURE = ROOT / "tests" / "fixtures" / "synthetic_attack_index_stix.json"
SOURCE_MANIFEST = ROOT / "data" / "manifest.yml"
SIGMA_MANIFEST = ROOT / "data" / "sigma" / "manifest.yml"
SIGMA_RULE_ID = "ca2092a1-c273-4878-9b4b-0d60115bf5ea"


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
                "query": "Suspicious Encoded PowerShell Command Line",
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
    index_version: str = "idx-test-1",
    collection: str = "test_collection_1",
    dry_run: bool = False,
) -> dict[str, Any]:
    return build_index(
        attack_input=write_attack_input(tmp_path),
        source_manifest_path=SOURCE_MANIFEST,
        sigma_manifest_path=SIGMA_MANIFEST,
        chunks_output=tmp_path / "chunks.jsonl",
        index_manifest_path=tmp_path / "manifest.json",
        chroma_path=tmp_path / "chroma",
        smoke_queries_path=write_smoke_config(tmp_path),
        embedder=HashingEmbedder(),
        index_version=index_version,
        collection_name=collection,
        dry_run=dry_run,
    )


def test_build_index_writes_chunks_manifest_and_provenance(tmp_path: Path) -> None:
    manifest = build_test_index(tmp_path)
    assert manifest["status"] == "active"
    assert manifest["chunks"]["counts"] == {
        "mitre_technique": 11,
        "sigma_rule": 5,
        "total": 16,
    }
    assert manifest["vector_store"]["count"] == 16
    assert manifest["embedding"]["dimension"] == 64
    assert manifest["embedding"]["distance"] == "cosine"
    assert manifest["smoke_tests"]["passed"] is True
    assert (tmp_path / "chunks.jsonl").is_file()
    assert (tmp_path / "manifest.json").is_file()

    technique_query = next(
        query
        for query in manifest["smoke_tests"]["queries"]
        if query["id"] == "Q-TECHNIQUE"
    )
    assert technique_query["passed"] is True
    top = technique_query["top_results"][0]
    assert top["source_id"] == "mitre_attack_enterprise"
    assert top["source_version"] == "20.0"
    assert top["source_url"].startswith("https://attack.mitre.org/techniques/")
    assert len(top["source_sha256"]) == 64

    index = ChromaIndex(
        tmp_path / "chroma",
        "test_collection_1",
        index_version="idx-test-1",
        embedding_model="test-hashing-embedder",
        chunk_schema_version="1",
        embedding_dimension=64,
    )
    hits = index.query(
        HashingEmbedder().embed(["Suspicious Encoded PowerShell Command Line"])[0],
        limit=3,
        where={"chunk_type": "sigma_rule"},
    )
    assert hits
    assert hits[0].document_id == SIGMA_RULE_ID
    assert hits[0].metadata["source_version"].startswith("commit:")
    assert hits[0].metadata["source_url"].endswith(".yml")
    index.delete()


def test_rebuild_records_the_previous_active_pointer(tmp_path: Path) -> None:
    first = build_test_index(tmp_path, index_version="idx-a", collection="collection_a")
    assert first["previous"] is None
    second = build_test_index(tmp_path, index_version="idx-b", collection="collection_b")
    assert second["previous"] == {
        "index_version": "idx-a",
        "collection": "collection_a",
        "status": "active",
    }


def test_dry_run_leaves_the_active_manifest_untouched(tmp_path: Path) -> None:
    build_test_index(tmp_path, index_version="idx-a", collection="collection_a")
    dry = build_test_index(tmp_path, dry_run=True)
    assert dry["status"] == "chunks_only"
    assert dry["vector_store"] is None
    active = json.loads((tmp_path / "manifest.json").read_text(encoding="utf-8"))
    assert active["index_version"] == "idx-a"
    assert (tmp_path / "manifest.chunks_only.json").is_file()


def test_chunk_metadata_flattens_lists_without_losing_provenance() -> None:
    chunks = build_chunks(
        attack_records=normalize_attack_patterns(
            load_stix_bundle(STIX_FIXTURE), version="20.0"
        ),
        attack_manifest=load_yaml_mapping(SOURCE_MANIFEST),
        sigma_manifest=load_yaml_mapping(SIGMA_MANIFEST),
        count_tokens=HashingEmbedder().count_tokens,
    )
    child = next(chunk for chunk in chunks if chunk["document_id"] == "T1059.001")
    metadata = chunk_metadata(child)
    assert metadata["source_id"] == "mitre_attack_enterprise"
    assert metadata["parent_technique_id"] == "T1059"
    tactics = json.loads(str(metadata["tactics"]))
    assert tactics == [
        {"short_name": "execution", "name": "Execution", "attack_id": "TA0002"}
    ]
