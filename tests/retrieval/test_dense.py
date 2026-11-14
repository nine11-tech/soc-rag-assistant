"""S3-01: dense document retrieval over the S2-11 index.

Unit tests use a recording fake index (no ChromaDB, no model download). The
integration tests read the locally built index and are skipped when
data/index/ACTIVE.json is absent, as on a fresh clone or in CI.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from api.retriever import FakeRetriever, get_retriever
from knowledge_base import paths
from knowledge_base.indexing.store import ChromaIndex, SearchHit
from retrieval.dense import (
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


def write_test_index(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    create: bool = True,
    manifest_collection: str | None = None,
    manifest_count: int = 2,
) -> Path:
    """Create a tiny real Chroma index plus its pointer and manifest."""
    pytest.importorskip("chromadb")
    monkeypatch.setattr(paths, "INDEX", tmp_path)
    index_version = "idx-test"
    collection = "soc_knowledge_test"
    index_dir = tmp_path / index_version
    chroma_dir = index_dir / "chroma"
    chroma_dir.mkdir(parents=True)
    if create:
        index = ChromaIndex(
            chroma_dir,
            collection,
            index_version=index_version,
            embedding_model="test-embedder",
            chunk_schema_version="2",
            embedding_dimension=3,
        )
        chunks = [
            {
                "chunk_id": f"attack:20.0:{document_id}",
                "chunk_type": "mitre_technique",
                "document_id": document_id,
                "source_version": "20.0",
                "title": f"Technique {document_id}",
                "content": f"[MITRE ATT&CK] {document_id} — Technique {document_id}",
            }
            for document_id in ("T1059.001", "T1003.001")
        ]
        index.add(chunks, [[1.0, 0.0, 0.0], [0.0, 1.0, 0.0]])
    (index_dir / "manifest.json").write_text(
        json.dumps(
            {
                "index_version": index_version,
                "chunk_schema_version": "2",
                "embedding": {"model_id": "test-embedder", "dimension": 3},
                "sources": {},
                "vector_store": {
                    "backend": "chromadb",
                    "collection": manifest_collection or collection,
                    "count": manifest_count,
                },
            }
        ),
        encoding="utf-8",
    )
    active = tmp_path / "ACTIVE.json"
    active.write_text(
        json.dumps({"index_version": index_version, "collection": collection}),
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

    alert = json.loads(
        (ROOT / "tests" / "fixtures" / "alerts" / "valid.json").read_text(encoding="utf-8")
    )
    retriever = DenseRetriever.from_active_index()

    result = triage(alert, "normalized", retriever, top_k=5)

    assert result.query_text
    assert result.results, "a supported PowerShell alert should retrieve documents"
    assert [item.rank for item in result.results] == list(range(1, len(result.results) + 1))
    assert "T1059.001" in [item.id for item in result.results]
    assert all(item.type in {"attack", "sigma"} for item in result.results)
