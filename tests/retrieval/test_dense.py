"""S3-01: dense document retrieval over the S2-11 index.

Unit tests use a recording fake index (no ChromaDB, no model download). The
integration tests read the locally built index and are skipped when
data/index/ACTIVE.json is absent, as on a fresh clone or in CI.
"""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from pathlib import Path
from shutil import copy2, copytree
from typing import Any

import pytest

from api.retriever import FakeRetriever, get_retriever
from knowledge_base import paths
from knowledge_base.indexing.store import SearchHit
from retrieval import dense
from retrieval.dense import (
    ActiveIndex,
    DenseRetrievalError,
    DenseRetriever,
    load_active_index,
)

ROOT = Path(__file__).resolve().parents[2]
ACTIVE_INDEX = ROOT / "data" / "index" / "ACTIVE.json"


class StubEmbedder:
    """Deterministic three-dimensional embedder for unit tests."""

    model_id = "test-embedder"
    embedding_function = "tests.retrieval.test_dense.StubEmbedder"
    dimension = 3
    max_tokens = 256
    normalized = True

    def __init__(self) -> None:
        self.texts: list[str] = []

    def embed(self, texts: list[str]) -> list[list[float]]:
        self.texts.extend(texts)
        return [[1.0, 0.0, 0.0] for _ in texts]

    def count_tokens(self, text: str) -> int:
        return len(text.split())


class RecordingIndex:
    """``VectorIndex`` implementation returning prepared hits, nearest first."""

    def __init__(self, hits: list[SearchHit]) -> None:
        self.hits = hits
        self.calls: list[dict[str, Any]] = []

    def count(self) -> int:
        return len(self.hits)

    def add(self, chunks: Any, embeddings: Any) -> None:
        raise NotImplementedError

    def query(
        self,
        embedding: list[float],
        *,
        limit: int = 5,
        where: dict[str, Any] | None = None,
    ) -> list[SearchHit]:
        self.calls.append({"embedding": embedding, "limit": limit, "where": where})
        return self.hits[:limit]

    def get(self, chunk_id: str) -> SearchHit | None:
        return None

    def delete(self) -> None:
        return None


def attack_metadata(
    document_id: str = "T1059.001",
    *,
    title: str = "PowerShell",
    version: str = "20.0",
    tactics: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    return {
        "chunk_type": "mitre_technique",
        "document_id": document_id,
        "source_version": version,
        "source_revision": "v20.0",
        "source_url": f"https://attack.mitre.org/techniques/{document_id.replace('.', '/')}/",
        "source_sha256": "a" * 64,
        "license_identifier": "MITRE-ATTACK-Terms-of-Use-custom",
        "title": title,
        "tactics": json.dumps(
            tactics
            if tactics is not None
            else [{"short_name": "execution", "name": "Execution", "attack_id": "TA0002"}]
        ),
        "chunk_id": f"attack:{version}:{document_id}",
        "content_sha256": "b" * 64,
        "content_completeness": "full",
    }


def sigma_metadata(
    document_id: str = "ca2092a1-c273-4878-9b4b-0d60115bf5ea",
    *,
    title: str = "Suspicious Encoded PowerShell Command Line",
    version: str = "commit:f083329893e4f44869bf7d283c7aa001ad86a0cd",
    verification: str = "verified_candidate_not_executed",
    limitations: list[str] | None = None,
    tags: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "chunk_type": "sigma_rule",
        "document_id": document_id,
        "source_version": version,
        "source_revision": "f083329893e4f44869bf7d283c7aa001ad86a0cd",
        "source_url": "https://github.com/SigmaHQ/sigma/blob/f083329/rules/rule.yml",
        "source_sha256": "c" * 64,
        "license_identifier": "DRL-1.1",
        "title": title,
        "tags": json.dumps(tags if tags is not None else ["attack.execution", "attack.t1059.001"]),
        "verification_status": verification,
        "limitations": json.dumps(
            limitations if limitations is not None else ["Status is test, not stable."]
        ),
        "chunk_id": f"sigma:{document_id}:{'d' * 16}",
        "rule_content_sha256": "e" * 64,
        "content_completeness": "full",
    }


def hit(
    metadata: dict[str, Any],
    distance: float,
    *,
    document: str | None = None,
    chunk_id: str | None = None,
) -> SearchHit:
    return SearchHit(
        chunk_id=chunk_id or str(metadata["chunk_id"]),
        document_id=str(metadata["document_id"]),
        distance=distance,
        metadata=metadata,
        document=document
        or f"[MITRE ATT&CK] {metadata['document_id']} — {metadata['title']}\n"
        f"[DESCRIPTION]\nRetrieved source text for {metadata['title']}.",
    )


def make_retriever(hits: list[SearchHit]) -> tuple[DenseRetriever, RecordingIndex, StubEmbedder]:
    index = RecordingIndex(hits)
    embedder = StubEmbedder()
    retriever = DenseRetriever(
        index,
        embedder,
        index_version="idx-test",
        attack_version="20.0",
    )
    return retriever, index, embedder


# ---------------------------------------------------------------------------
# Ranking, scores and document deduplication
# ---------------------------------------------------------------------------


def test_results_are_ranked_by_similarity_and_parts_are_deduplicated() -> None:
    # The store returns nearest first. T1059.001 has three parts: keep its best one.
    best_part = attack_metadata("T1059.001", title="PowerShell")
    best_part["chunk_id"] = "attack:20.0:T1059.001:part-2-of-3"
    weaker_part = attack_metadata("T1059.001", title="PowerShell")
    weaker_part["chunk_id"] = "attack:20.0:T1059.001:part-1-of-3"
    hits = [
        hit(best_part, 0.20, chunk_id=str(best_part["chunk_id"])),
        hit(attack_metadata("T1003.001", title="LSASS Memory"), 0.30),
        hit(weaker_part, 0.40, chunk_id=str(weaker_part["chunk_id"])),
    ]
    retriever, _, _ = make_retriever(hits)

    found = retriever.search("credential access", 5, ["attack"])

    assert [item.result.id for item in found] == ["T1059.001", "T1003.001"]
    assert [item.result.rank for item in found] == [1, 2]
    assert [item.result.score for item in found] == [0.8, 0.7]
    assert found[0].chunk_id == "attack:20.0:T1059.001:part-2-of-3"


def test_every_source_reference_resolves_to_its_indexed_chunk() -> None:
    hits = [
        hit(attack_metadata(), 0.20),
        hit(sigma_metadata(), 0.35),
    ]
    retriever, _, _ = make_retriever(hits)

    for item in retriever.search("powershell", 5, ["attack", "sigma"]):
        metadata = item.metadata
        assert metadata["document_id"] == item.result.id
        assert metadata["source_version"] == item.result.version
        assert metadata["title"] == item.result.title
        expected_type = "attack" if metadata["chunk_type"] == "mitre_technique" else "sigma"
        assert item.result.type == expected_type


def test_non_positive_scores_are_not_returned() -> None:
    hits = [
        hit(attack_metadata("T1059.001"), 1.00),  # score 0: orthogonal
        hit(attack_metadata("T1003.001"), 1.20),  # score -0.2: opposite
        hit(attack_metadata("T1053.005", title="Scheduled Task"), 0.60),
    ]
    retriever, _, _ = make_retriever(hits)

    found = retriever.search("anything", 5, ["attack"])

    assert [item.result.id for item in found] == ["T1053.005"]


def test_top_k_is_applied_after_deduplication() -> None:
    hits = [
        hit(attack_metadata("T1059.001"), 0.10),
        hit(attack_metadata("T1003.001"), 0.20),
        hit(attack_metadata("T1053.005"), 0.30),
        hit(attack_metadata("T1021", title="Remote Services"), 0.40),
    ]
    retriever, index, _ = make_retriever(hits)

    found = retriever.retrieve("lateral movement", 2, ["attack"])

    assert [item.id for item in found] == ["T1059.001", "T1003.001"]
    assert index.calls[0]["limit"] == 4  # the whole small fake index, capped by count


def test_empty_query_never_touches_the_index() -> None:
    retriever, index, embedder = make_retriever([hit(attack_metadata(), 0.2)])

    assert retriever.retrieve("   ", 5, ["attack"]) == []
    assert index.calls == [] and embedder.texts == []


def test_unknown_source_is_refused() -> None:
    retriever, _, _ = make_retriever([hit(attack_metadata(), 0.2)])

    with pytest.raises(ValueError):
        retriever.retrieve("query", 5, ["unknown"])


# ---------------------------------------------------------------------------
# Source filters and provenance
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("sources", "expected_where"),
    [
        (["attack"], {"chunk_type": "mitre_technique"}),
        (["sigma"], {"chunk_type": "sigma_rule"}),
        (
            ["sigma", "attack"],
            {"chunk_type": {"$in": ["mitre_technique", "sigma_rule"]}},
        ),
    ],
)
def test_sources_are_translated_to_chunk_type_filters(
    sources: list[str], expected_where: dict[str, Any]
) -> None:
    retriever, index, _ = make_retriever([hit(attack_metadata(), 0.2)])

    retriever.retrieve("query", 5, sources)

    assert index.calls[0]["where"] == expected_where


def test_attack_metadata_is_preserved() -> None:
    metadata = attack_metadata(
        "T1059.001",
        title="Command and Scripting Interpreter: PowerShell",
        tactics=[
            {"short_name": "execution", "name": "Execution", "attack_id": "TA0002"},
            {
                "short_name": "privilege-escalation",
                "name": "Privilege Escalation",
                "attack_id": "TA0004",
            },
        ],
    )
    retriever, _, _ = make_retriever([hit(metadata, 0.25)])

    result = retriever.retrieve("powershell", 5, ["attack"])[0]

    assert result.type == "attack"
    assert result.id == "T1059.001"
    assert result.version == "20.0"
    assert result.title == "Command and Scripting Interpreter: PowerShell"
    assert result.tags == ["execution", "privilege-escalation"]
    assert result.link == "https://attack.mitre.org/techniques/T1059/001/"
    assert result.verification_status is None
    assert result.limitations is None
    assert result.snippet.startswith("[MITRE ATT&CK] T1059.001")


def test_sigma_metadata_is_preserved_without_overclaiming() -> None:
    metadata = sigma_metadata(
        verification="verified_candidate_not_executed",
        limitations=["Status is test, not stable.", "Encoded commands can be legitimate."],
    )
    retriever, _, _ = make_retriever([hit(metadata, 0.30)])

    result = retriever.retrieve("encoded powershell", 5, ["sigma"])[0]

    assert result.type == "sigma"
    assert result.id == "ca2092a1-c273-4878-9b4b-0d60115bf5ea"
    assert result.version.startswith("commit:")
    assert result.link is None
    assert result.verification_status == "verified"
    assert result.limitations == (
        "Status is test, not stable.; Encoded commands can be legitimate."
    )
    assert result.tags == ["attack.execution", "attack.t1059.001"]


def test_long_snippets_are_shortened_on_a_word_boundary() -> None:
    metadata = attack_metadata()
    retriever, _, _ = make_retriever([hit(metadata, 0.2, document="word " * 200)])

    snippet = retriever.retrieve("query", 5, ["attack"])[0].snippet

    assert len(snippet) <= 323
    assert snippet.endswith("...")
    assert not snippet.startswith(" ")


# ---------------------------------------------------------------------------
# ACTIVE.json loading and engine selection
# ---------------------------------------------------------------------------


def test_missing_active_index_has_an_actionable_error(tmp_path: Path) -> None:
    with pytest.raises(DenseRetrievalError, match="fetch_sources"):
        load_active_index(tmp_path / "ACTIVE.json")


def test_get_retriever_selects_dense(monkeypatch: pytest.MonkeyPatch) -> None:
    import retrieval.dense as dense_module

    sentinel = object()
    monkeypatch.setattr(dense_module.DenseRetriever, "from_active_index", lambda: sentinel)
    monkeypatch.setenv("RETRIEVER", "dense")

    assert get_retriever() is sentinel


def test_fake_retriever_declares_its_score_scale() -> None:
    assert FakeRetriever().score_semantics == "keyword_fraction"


# ---------------------------------------------------------------------------
# Read path: an existing, complete collection is required
# ---------------------------------------------------------------------------


DEFAULT_CHUNKS: list[tuple[str, list[float], str]] = [
    ("T1059.001", [1.0, 0.0, 0.0], ""),
    ("T1003.001", [0.0, 1.0, 0.0], ""),
]


def write_test_index(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    create: bool = True,
    manifest_collection: str | None = None,
    manifest_count: int | None = None,
    manifest_distance: str = "cosine",
    status: str = "active_full",
    space: str = "cosine",
    collection_metadata: dict[str, Any] | None = None,
    chunk_specs: list[tuple[str, list[float], str]] | None = None,
) -> Path:
    """Create a tiny real Chroma index plus its pointer and manifest."""
    chromadb = pytest.importorskip("chromadb")
    from chromadb.config import Settings

    monkeypatch.setattr(paths, "INDEX", tmp_path)
    index_version = "idx-test"
    collection = "soc_knowledge_test"
    index_dir = tmp_path / index_version
    chroma_dir = index_dir / "chroma"
    chroma_dir.mkdir(parents=True)
    specs = DEFAULT_CHUNKS if chunk_specs is None else chunk_specs
    if create:
        client = chromadb.PersistentClient(
            path=str(chroma_dir),
            settings=Settings(anonymized_telemetry=False),
        )
        metadata = collection_metadata or {
            "index_version": index_version,
            "embedding_model": "test-embedder",
            "chunk_schema_version": "2",
            "embedding_dimension": 3,
            "distance": manifest_distance,
        }
        created = client.get_or_create_collection(
            name=collection,
            embedding_function=None,
            configuration={"hnsw": {"space": space}},
            metadata=metadata,
        )
        ids = [f"attack:20.0:{document_id}{suffix}" for document_id, _, suffix in specs]
        created.add(
            ids=ids,
            embeddings=[embedding for _, embedding, _ in specs],
            documents=[
                f"[MITRE ATT&CK] {document_id} — Technique {document_id}{suffix}"
                for document_id, _, suffix in specs
            ],
            metadatas=[
                {
                    "chunk_id": chunk_id,
                    "chunk_type": "mitre_technique",
                    "document_id": document_id,
                    "source_version": "20.0",
                    "title": f"Technique {document_id}",
                }
                for chunk_id, (document_id, _, _) in zip(ids, specs, strict=True)
            ],
        )
    (index_dir / "manifest.json").write_text(
        json.dumps(
            {
                "index_version": index_version,
                "status": status,
                "chunk_schema_version": "2",
                "embedding": {
                    "model_id": "test-embedder",
                    "dimension": 3,
                    "distance": manifest_distance,
                },
                "sources": {},
                "vector_store": {
                    "backend": "chromadb",
                    "collection": manifest_collection or collection,
                    "count": len(specs) if manifest_count is None else manifest_count,
                    "distance": manifest_distance,
                },
            }
        ),
        encoding="utf-8",
    )
    active = tmp_path / "ACTIVE.json"
    active.write_text(
        json.dumps(
            {
                "index_version": index_version,
                "collection": collection,
                "status": status,
            }
        ),
        encoding="utf-8",
    )
    return active


def test_read_path_opens_an_existing_collection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    active = write_test_index(tmp_path, monkeypatch)

    retriever = DenseRetriever.from_active_index(active, embedder=StubEmbedder())

    assert retriever.corpus_version == "idx-test"
    assert [item.result.id for item in retriever.search("query", 5, ["attack"])] == ["T1059.001"]


def prepare_runtime_copy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path]:
    source_path = write_test_index(tmp_path / "source", monkeypatch)
    monkeypatch.setattr(paths, "ACTIVE_INDEX", source_path)
    source_index = source_path.parent / "idx-test"
    manifest_path = source_index / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    timestamp = "2026-12-01T00:00:00+00:00"
    manifest.update(built_at_utc=timestamp, chunks={"sha256": "a" * 64})
    manifest["vector_store"]["persistence_path"] = str(source_index / "chroma")
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    pointer = json.loads(source_path.read_text(encoding="utf-8"))
    pointer.update(built_at_utc=timestamp, index_dir=str(source_index))
    source_path.write_text(json.dumps(pointer), encoding="utf-8")
    runtime_root = tmp_path / "runtime"
    copytree(source_index, runtime_root / "idx-test")
    copy2(source_path, runtime_root / "ACTIVE.json")
    return source_index, runtime_root


def test_prepared_runtime_copy_opens_a_separate_chroma_database(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source_index, runtime_root = prepare_runtime_copy(tmp_path, monkeypatch)
    source_db = source_index / "chroma" / "chroma.sqlite3"
    runtime_db = runtime_root / "idx-test" / "chroma" / source_db.name
    original = source_db.read_bytes()
    selected: list[Path] = []

    def redirect_pointer_after_validation(active: ActiveIndex) -> None:
        selected.append(active.chroma_dir)
        (runtime_root / "ACTIVE.json").write_text("{}", encoding="utf-8")

    retriever = DenseRetriever.from_active_index(
        index_root=runtime_root,
        embedder=StubEmbedder(),
        validate_active=redirect_pointer_after_validation,
    )

    assert selected == [runtime_db.parent]
    assert not source_db.samefile(runtime_db)
    assert retriever.retrieve("query", 5, ["attack"])[0].id == "T1059.001"
    assert source_db.read_bytes() == original


def test_modified_runtime_documents_and_vectors_are_rejected_before_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    chromadb = pytest.importorskip("chromadb")
    from chromadb.config import Settings

    source_index, runtime_root = prepare_runtime_copy(tmp_path, monkeypatch)
    target = runtime_root / "idx-test"
    source_db = source_index / "chroma" / "chroma.sqlite3"
    original = source_db.read_bytes()
    manifest = (target / "manifest.json").read_bytes()
    client = chromadb.PersistentClient(
        path=str(target / "chroma"), settings=Settings(anonymized_telemetry=False)
    )
    collection = client.get_collection("soc_knowledge_test", embedding_function=None)
    metadata, count = collection.metadata, collection.count()
    collection.update(
        ids=["attack:20.0:T1059.001"],
        documents=["Synthetically modified document"],
        embeddings=[[0.8, 0.6, 0.0]],
    )
    assert collection.metadata == metadata and collection.count() == count
    assert (target / "manifest.json").read_bytes() == manifest

    def unexpected_open(*args: Any, **kwargs: Any) -> None:
        pytest.fail("Chroma was opened before runtime storage integrity was checked")

    monkeypatch.setattr(dense, "ChromaIndex", unexpected_open)
    with pytest.raises(DenseRetrievalError, match="Prepare a fresh copy"):
        DenseRetriever.from_active_index(index_root=runtime_root, embedder=StubEmbedder())
    assert source_db.read_bytes() == original


def test_restart_requires_refresh_after_runtime_storage_changes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source_index, runtime_root = prepare_runtime_copy(tmp_path, monkeypatch)
    first = DenseRetriever.from_active_index(index_root=runtime_root, embedder=StubEmbedder())
    assert first.retrieve("query", 5, ["attack"])[0].id == "T1059.001"

    # Model a benign physical change to the opened store while leaving rows intact.
    database = runtime_root / "idx-test" / "chroma" / "chroma.sqlite3"
    with closing(sqlite3.connect(database)) as connection:
        previous = connection.execute("PRAGMA user_version").fetchone()[0]
        connection.execute(f"PRAGMA user_version = {previous + 1}")

    with pytest.raises(DenseRetrievalError, match="Prepare a fresh copy"):
        DenseRetriever.from_active_index(index_root=runtime_root, embedder=StubEmbedder())

    fresh_root = tmp_path / "fresh-runtime"
    copytree(source_index, fresh_root / "idx-test")
    copy2(source_index.parent / "ACTIVE.json", fresh_root / "ACTIVE.json")
    reopened = DenseRetriever.from_active_index(index_root=fresh_root, embedder=StubEmbedder())
    assert reopened.retrieve("query", 5, ["attack"])[0].id == "T1059.001"


def test_missing_collection_is_refused_and_not_created(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    chromadb = pytest.importorskip("chromadb")
    active = write_test_index(tmp_path, monkeypatch, create=False)

    with pytest.raises(DenseRetrievalError, match="Cannot open active collection"):
        DenseRetriever.from_active_index(active, embedder=StubEmbedder())

    from chromadb.config import Settings

    client = chromadb.PersistentClient(
        path=str(tmp_path / "idx-test" / "chroma"),
        settings=Settings(anonymized_telemetry=False),
    )
    assert [collection.name for collection in client.list_collections()] == []


def test_pointer_collection_must_match_the_manifest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    active = write_test_index(tmp_path, monkeypatch, manifest_collection="other_collection")

    with pytest.raises(DenseRetrievalError, match="does not match the index manifest"):
        DenseRetriever.from_active_index(active, embedder=StubEmbedder())


def test_vector_count_must_match_the_manifest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    active = write_test_index(tmp_path, monkeypatch, manifest_count=3)

    with pytest.raises(DenseRetrievalError, match="has 2 vectors"):
        DenseRetriever.from_active_index(active, embedder=StubEmbedder())


def test_failed_build_status_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    active = write_test_index(tmp_path, monkeypatch, status="failed_smoke")

    with pytest.raises(DenseRetrievalError, match="not an allowed active status"):
        DenseRetriever.from_active_index(active, embedder=StubEmbedder())


def test_collection_distance_space_must_match_the_manifest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Metadata claims cosine, but the actual HNSW index is L2.
    active = write_test_index(tmp_path, monkeypatch, space="l2")

    with pytest.raises(DenseRetrievalError, match="distance space"):
        DenseRetriever.from_active_index(active, embedder=StubEmbedder())


def test_collection_metadata_must_match_the_manifest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    active = write_test_index(
        tmp_path,
        monkeypatch,
        collection_metadata={
            "index_version": "idx-test",
            "embedding_model": "other-model",
            "chunk_schema_version": "2",
            "embedding_dimension": 3,
            "distance": "cosine",
        },
    )

    with pytest.raises(DenseRetrievalError, match="metadata does not match"):
        DenseRetriever.from_active_index(active, embedder=StubEmbedder())


def many_part_hits() -> list[SearchHit]:
    """Three documents: 15 + 15 + 1 chunks, in nearest-first order."""
    hits: list[SearchHit] = []
    for index, document_id in enumerate(("T1059.001", "T1003.001"), start=1):
        for part in range(15):
            hits.append(
                hit(
                    attack_metadata(document_id),
                    0.10 * index + part * 0.001,
                    chunk_id=f"attack:20.0:{document_id}:part-{part}",
                )
            )
    hits.append(
        hit(
            attack_metadata("T1053.005", title="Scheduled Task"),
            0.50,
            chunk_id="attack:20.0:T1053.005",
        )
    )
    return hits


def test_search_expands_until_enough_distinct_documents() -> None:
    retriever, index, _ = make_retriever(many_part_hits())

    found = retriever.search("query", 3, ["attack"])

    assert [item.result.id for item in found] == ["T1059.001", "T1003.001", "T1053.005"]
    # 24 chunks show only two documents (15 + 9); the next window reaches all 31.
    assert [call["limit"] for call in index.calls] == [24, 31]


def test_real_collection_expands_to_distinct_documents(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    specs: list[tuple[str, list[float], str]] = []
    for part in range(15):
        specs.append(("T1059.001", [1.0, part * 0.001, 0.0], f":a{part}"))
    for part in range(15):
        specs.append(("T1003.001", [0.8, 0.6 + part * 0.001, 0.0], f":b{part}"))
    specs.append(("T1053.005", [0.5, 0.866, 0.0], ":c"))
    active = write_test_index(tmp_path, monkeypatch, chunk_specs=specs)

    retriever = DenseRetriever.from_active_index(active, embedder=StubEmbedder())
    found = retriever.search("query", 3, ["attack"])

    assert [item.result.id for item in found] == ["T1059.001", "T1003.001", "T1053.005"]


# ---------------------------------------------------------------------------
# Integration: the locally built index (skipped when absent)
# ---------------------------------------------------------------------------

requires_index = pytest.mark.skipif(
    not ACTIVE_INDEX.is_file(),
    reason="data/index/ACTIVE.json is generated locally and not committed",
)


@requires_index
def test_active_index_returns_ranked_resolvable_documents() -> None:
    retriever = DenseRetriever.from_active_index()

    found = retriever.search(
        "LSASS process memory access for credential dumping",
        5,
        ["attack", "sigma"],
    )

    assert found, "the indexed corpus should answer a supported query"
    assert found[0].result.id == "T1003.001"
    assert found[0].result.type == "attack"
    assert found[0].result.score > 0.7
    assert retriever.corpus_version == load_active_index().index_version
    assert retriever.attack_version == "20.0"
    scores = [item.result.score for item in found]
    assert scores == sorted(scores, reverse=True)
    assert [item.result.rank for item in found] == list(range(1, len(found) + 1))
    for item in found:
        assert item.metadata["document_id"] == item.result.id
        assert item.metadata["source_version"] == item.result.version
        assert item.result.title == item.metadata["title"]
        expected_type = "attack" if item.metadata["chunk_type"] == "mitre_technique" else "sigma"
        assert item.result.type == expected_type


@requires_index
def test_triage_entry_point_with_the_dense_retriever() -> None:
    from api.triage_orchestrator import triage

    alert = {
        "time": "2026-10-20T08:20:00+00:00",
        "event_id": 10,
        "target_image": "C:\\Windows\\System32\\lsass.exe",
        "granted_access": "0x1010",
    }
    retriever = DenseRetriever.from_active_index()

    result = triage(alert, "normalized", retriever, top_k=5)

    # S3-01 still produces ranked, resolvable documents for the production query.
    assert result.query_text
    raw = retriever.search(result.query_text, 5, ["attack", "sigma"])
    assert raw and [item.result.rank for item in raw] == list(range(1, len(raw) + 1))
    for item in raw:
        assert item.metadata["document_id"] == item.result.id

    # S3-06 (feat/s3-06 branch) is conservative: this alert's high score is not a
    # relevant ATT&CK match, so the gated triage result cites nothing.
    assert result.evidence is not None
    assert result.evidence.sufficient is False
    assert result.results == ()
