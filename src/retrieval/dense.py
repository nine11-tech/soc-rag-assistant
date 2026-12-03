"""Dense document retrieval over the active S2-11 knowledge index (S3-01).

The Sprint 2 index stores one vector per chunk. A document (an ATT&CK
technique or a Sigma rule) can have several chunk parts, so retrieval keeps
the best part of each document before ranking documents. The returned
``type`` / ``id`` / ``version`` triple is the same citation contract as
``POST /retrieve`` (``api.schemas.RetrieveResult``) and every result can be
traced back to its indexed chunk metadata (source, revision, URL, checksums).

Score convention, used by S3-06: ``score = 1 - cosine_distance``. ChromaDB
cosine distance is 0 for identical vectors and 2 for opposite ones, so the
score is in [-1, 1] and a higher score is more relevant. Chunks whose score is
0 or negative are not returned: they are orthogonal or opposite to the query.

The query text is untrusted data. It is only embedded and compared; it is
never executed, interpreted as an instruction, or used to build a citation.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from api.retriever import Retriever
from api.schemas import RetrieveResult, attack_link
from knowledge_base import paths
from knowledge_base.indexing.build import ACTIVE_STATUSES
from knowledge_base.indexing.embeddings import Embedder, MiniLmEmbedder
from knowledge_base.indexing.store import ChromaIndex, SearchHit, StoreError, VectorIndex

# API source names -> chunk types stored in the index (S2-10 metadata contract).
SOURCE_CHUNK_TYPES: dict[str, str] = {
    "attack": "mitre_technique",
    "sigma": "sigma_rule",
}
CHUNK_TYPE_SOURCES: dict[str, Literal["attack", "sigma"]] = {
    "mitre_technique": "attack",
    "sigma_rule": "sigma",
}

SNIPPET_CHARS = 320
# A document can have many parts (Sigma rules go up to 15). Start with several
# candidates per requested document, then double the window until enough
# distinct documents are visible or the index is exhausted.
CANDIDATES_PER_RESULT = 8
SCORE_DECIMALS = 4


class DenseRetrievalError(RuntimeError):
    """Raised when the active index or one of its records cannot be used."""


@dataclass(frozen=True)
class ActiveIndex:
    """Locations and build metadata of the index pointed to by ACTIVE.json."""

    index_version: str
    index_dir: Path
    collection: str
    chunk_schema_version: str
    embedding_model: str
    embedding_dimension: int
    vector_count: int
    distance: str
    attack_version: str | None
    attack_sha256: str | None = None
    status: str | None = None
    smoke_passed: object = None
    sigma_content: object = None
    sigma_source: Mapping[str, object] | None = None

    @property
    def chroma_dir(self) -> Path:
        """Directory expected by ``ChromaIndex`` (one collection, local files)."""
        return self.index_dir / "chroma"


@dataclass(frozen=True)
class DenseResult:
    """One ranked document plus the indexed chunk it was read from."""

    result: RetrieveResult
    chunk_id: str
    metadata: Mapping[str, Any]
    distance: float


def _read_json_object(path: Path, label: str) -> dict[str, Any]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise DenseRetrievalError(f"Cannot read {label} {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise DenseRetrievalError(f"Invalid JSON in {label} {path}: {exc}") from exc
    if not isinstance(payload, dict):
        raise DenseRetrievalError(f"{label} {path} must contain a JSON object")
    return payload


def _require_text(payload: Mapping[str, Any], key: str, label: str) -> str:
    value = payload.get(key)
    if not isinstance(value, str) or not value.strip():
        raise DenseRetrievalError(f"{label} has no non-empty {key!r}")
    return value


def load_active_index(active_path: Path = paths.ACTIVE_INDEX) -> ActiveIndex:
    """Read ACTIVE.json and its manifest, without opening the vector store.

    The index directory is derived from the validated ``index_version`` (via
    ``knowledge_base.paths``) instead of trusting a path from the pointer.
    """
    if not active_path.is_file():
        raise DenseRetrievalError(
            f"No active knowledge index at {active_path}. Build it with: "
            "python scripts/fetch_sources.py && python -m knowledge_base && "
            "python -m knowledge_base.sigma && python -m knowledge_base.indexing"
        )
    pointer = _read_json_object(active_path, "active index pointer")
    index_version = _require_text(pointer, "index_version", "active index pointer")
    collection = _require_text(pointer, "collection", "active index pointer")
    try:
        index_dir = paths.index_dir(index_version)
    except ValueError as exc:
        raise DenseRetrievalError(str(exc)) from exc
    if not index_dir.is_dir():
        raise DenseRetrievalError(
            f"Active index directory does not exist: {index_dir}. "
            "Rebuild the index with: python -m knowledge_base.indexing"
        )

    manifest = _read_json_object(index_dir / "manifest.json", "index manifest")
    if manifest.get("index_version") != index_version:
        raise DenseRetrievalError(
            f"Index manifest version {manifest.get('index_version')!r} does not match "
            f"the active pointer {index_version!r}"
        )
    status = manifest.get("status")
    if not isinstance(status, str) or status not in ACTIVE_STATUSES:
        raise DenseRetrievalError(
            f"Index manifest status {status!r} is not an allowed active status "
            f"({', '.join(sorted(ACTIVE_STATUSES))})"
        )
    pointer_status = pointer.get("status")
    if pointer_status is not None and pointer_status != status:
        raise DenseRetrievalError(
            f"Active pointer status {pointer_status!r} does not match the index "
            f"manifest status {status!r}"
        )
    chunk_schema_version = _require_text(manifest, "chunk_schema_version", "index manifest")
    embedding = manifest.get("embedding")
    if not isinstance(embedding, dict):
        raise DenseRetrievalError("Index manifest has no embedding configuration")
    embedding_model = _require_text(embedding, "model_id", "index manifest embedding")

    dimension = embedding.get("dimension")
    if not isinstance(dimension, int) or dimension < 1:
        raise DenseRetrievalError("Index manifest embedding.dimension must be a positive integer")

    vector_store = manifest.get("vector_store")
    if not isinstance(vector_store, dict):
        raise DenseRetrievalError("Index manifest has no vector_store configuration")
    manifest_collection = _require_text(vector_store, "collection", "index manifest vector_store")
    if manifest_collection != collection:
        raise DenseRetrievalError(
            f"Active pointer collection {collection!r} does not match the index "
            f"manifest collection {manifest_collection!r}"
        )
    vector_count = vector_store.get("count")
    if not isinstance(vector_count, int) or isinstance(vector_count, bool) or vector_count < 0:
        raise DenseRetrievalError(
            "Index manifest vector_store.count must be a non-negative integer"
        )
    distance = _require_text(vector_store, "distance", "index manifest vector_store")
    if distance != "cosine":
        raise DenseRetrievalError(
            f"Active index distance {distance!r} is unsupported; retrieval expects cosine"
        )
    embedding_distance = embedding.get("distance")
    if (
        isinstance(embedding_distance, str)
        and embedding_distance
        and embedding_distance != distance
    ):
        raise DenseRetrievalError(
            f"Index manifest embedding.distance {embedding_distance!r} does not match "
            f"vector_store.distance {distance!r}"
        )

    sources = manifest.get("sources")
    attack_source = sources.get("mitre_attack_enterprise") if isinstance(sources, dict) else None
    sigma_source = sources.get("sigmahq_sigma") if isinstance(sources, dict) else None
    if not isinstance(attack_source, dict):
        attack_source = {}
    attack_version = attack_source.get("source_version")
    attack_sha256 = attack_source.get("source_sha256")
    smoke = manifest.get("smoke_tests")
    return ActiveIndex(
        index_version=index_version,
        index_dir=index_dir,
        collection=collection,
        chunk_schema_version=chunk_schema_version,
        embedding_model=embedding_model,
        embedding_dimension=dimension,
        vector_count=vector_count,
        distance=distance,
        attack_version=(attack_version or None) if isinstance(attack_version, str) else None,
        attack_sha256=attack_sha256 if isinstance(attack_sha256, str) else None,
        status=status,
        smoke_passed=smoke.get("passed") if isinstance(smoke, dict) else None,
        sigma_content=manifest.get("sigma_content"),
        sigma_source=sigma_source if isinstance(sigma_source, dict) else None,
    )


def _chunk_type(source: str) -> str:
    try:
        return SOURCE_CHUNK_TYPES[source]
    except KeyError:
        raise ValueError(f"Unknown source: {source!r}") from None


def _source_for_chunk_type(chunk_type: str) -> Literal["attack", "sigma"]:
    try:
        return CHUNK_TYPE_SOURCES[chunk_type]
    except KeyError:
        raise DenseRetrievalError(
            f"Indexed chunk has an unknown chunk_type: {chunk_type!r}"
        ) from None


def _json_list(metadata: Mapping[str, Any], key: str, chunk_id: str) -> list[Any]:
    raw = metadata.get(key, "")
    if raw is None or raw == "":
        return []
    value: Any = raw
    if isinstance(raw, str):
        try:
            value = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise DenseRetrievalError(
                f"Indexed chunk {chunk_id!r} has invalid JSON in metadata {key!r}"
            ) from exc
    if not isinstance(value, list):
        raise DenseRetrievalError(f"Indexed chunk {chunk_id!r} has a non-list metadata {key!r}")
    return value


def _attack_tags(metadata: Mapping[str, Any], chunk_id: str) -> list[str]:
    """All ATT&CK tactic short names, like the fake retriever's ``tags``."""
    tags: list[str] = []
    for item in _json_list(metadata, "tactics", chunk_id):
        if isinstance(item, dict):
            name = item.get("short_name") or item.get("name")
            if isinstance(name, str) and name:
                tags.append(name)
    return tags


def _sigma_tags(metadata: Mapping[str, Any], chunk_id: str) -> list[str]:
    return [str(item) for item in _json_list(metadata, "tags", chunk_id) if str(item)]


def _sigma_verification(metadata: Mapping[str, Any]) -> Literal["verified", "unverified"]:
    """Map the S2-05 verification wording onto the API's two allowed values.

    ``verified_candidate_not_executed`` means the rule, its checksum and its
    YAML were verified but the rule was never evaluated on an alert. The API
    contract only has ``verified`` / ``unverified``; the candidate is verified,
    and ``limitations`` still carries the "not executed" caveat.
    """
    value = str(metadata.get("verification_status") or "").strip().lower()
    return "verified" if value.startswith("verified") else "unverified"


def _sigma_limitations(metadata: Mapping[str, Any], chunk_id: str) -> str | None:
    items = [
        str(item) for item in _json_list(metadata, "limitations", chunk_id) if str(item).strip()
    ]
    return "; ".join(items) if items else None


def _snippet(document: str | None) -> str:
    """Short, verbatim excerpt of the indexed chunk (whitespace normalized)."""
    if not document:
        return ""
    text = " ".join(document.split())
    if len(text) <= SNIPPET_CHARS:
        return text
    cut = text[:SNIPPET_CHARS].rsplit(" ", 1)[0]
    return cut + "..."


def _dense_result(
    hit: SearchHit,
    *,
    rank: int,
    score: float,
    source: Literal["attack", "sigma"],
    document_id: str,
) -> DenseResult:
    metadata = hit.metadata
    title = str(metadata.get("title", "")).strip()
    version = str(metadata.get("source_version", "")).strip()
    if not title:
        raise DenseRetrievalError(f"Indexed chunk {hit.chunk_id!r} has no title")
    if not version:
        raise DenseRetrievalError(f"Indexed chunk {hit.chunk_id!r} has no source_version")

    if source == "attack":
        tags = _attack_tags(metadata, hit.chunk_id)
        link: str | None = attack_link(document_id)
        verification: Literal["verified", "unverified"] | None = None
        limitations: str | None = None
    else:
        tags = _sigma_tags(metadata, hit.chunk_id)
        link = None
        verification = _sigma_verification(metadata)
        limitations = _sigma_limitations(metadata, hit.chunk_id)

    return DenseResult(
        result=RetrieveResult(
            rank=rank,
            type=source,
            id=document_id,
            version=version,
            title=title,
            score=score,
            snippet=_snippet(hit.document),
            tags=tags,
            link=link,
            verification_status=verification,
            limitations=limitations,
        ),
        chunk_id=hit.chunk_id,
        metadata=metadata,
        distance=hit.distance,
    )


def _verify_collection(index: ChromaIndex, active: ActiveIndex) -> None:
    """Reject a collection whose metadata or distance space drifted from the manifest."""
    metadata = index.metadata
    expected = {
        "index_version": active.index_version,
        "embedding_model": active.embedding_model,
        "chunk_schema_version": active.chunk_schema_version,
        "embedding_dimension": active.embedding_dimension,
        "distance": active.distance,
    }
    mismatches = [
        f"{key}: manifest {value!r}, collection {metadata.get(key)!r}"
        for key, value in expected.items()
        if metadata.get(key) != value
    ]
    if mismatches:
        raise DenseRetrievalError(
            "Active collection metadata does not match the index manifest: " + "; ".join(mismatches)
        )
    hnsw = index.configuration.get("hnsw")
    space = hnsw.get("space") if isinstance(hnsw, dict) else None
    if space != active.distance:
        raise DenseRetrievalError(
            f"Active collection distance space {space!r} does not match the index "
            f"manifest distance {active.distance!r}"
        )


class DenseRetriever(Retriever):
    """Ranked document retrieval backed by the active ChromaDB index."""

    score_semantics = "cosine_similarity"

    def __init__(
        self,
        index: VectorIndex,
        embedder: Embedder,
        *,
        index_version: str,
        attack_version: str | None,
    ) -> None:
        self._index = index
        self._embedder = embedder
        self.corpus_version = index_version
        self.attack_version = attack_version

    @classmethod
    def from_active_index(
        cls,
        active_path: Path = paths.ACTIVE_INDEX,
        *,
        embedder: Embedder | None = None,
        validate_active: Callable[[ActiveIndex], None] | None = None,
    ) -> DenseRetriever:
        """Select the index, optionally validate that selection, and open its collection."""
        active = load_active_index(active_path)
        if validate_active is not None:
            validate_active(active)
        model = embedder or MiniLmEmbedder()
        if model.model_id != active.embedding_model:
            raise DenseRetrievalError(
                f"Active index was built with {active.embedding_model!r}, not {model.model_id!r}"
            )
        if model.dimension != active.embedding_dimension:
            raise DenseRetrievalError(
                f"Active index expects {active.embedding_dimension} dimensions, "
                f"not {model.dimension}"
            )
        try:
            index = ChromaIndex(
                active.chroma_dir,
                active.collection,
                index_version=active.index_version,
                embedding_model=active.embedding_model,
                chunk_schema_version=active.chunk_schema_version,
                embedding_dimension=active.embedding_dimension,
                # Retrieval must never create the collection it is supposed to
                # read: a missing collection is a broken active index.
                must_exist=True,
            )
        except StoreError as exc:
            raise DenseRetrievalError(
                f"Cannot open active collection {active.collection!r}: {exc}"
            ) from exc
        actual_count = index.count()
        if actual_count != active.vector_count:
            raise DenseRetrievalError(
                f"Active collection {active.collection!r} has {actual_count} vectors, "
                f"but the index manifest records {active.vector_count}"
            )
        _verify_collection(index, active)
        return cls(
            index,
            model,
            index_version=active.index_version,
            attack_version=active.attack_version,
        )

    def fits_embedding(self, query_text: str) -> bool:
        """Check the token budget with the encoder used for retrieval."""
        return self._embedder.count_tokens(query_text) <= self._embedder.max_tokens

    def search(
        self,
        query_text: str,
        top_k: int,
        sources: Sequence[str],
    ) -> list[DenseResult]:
        """Return ranked documents with their indexed chunk and provenance."""
        if top_k < 1:
            raise ValueError("top_k must be at least 1")
        if not query_text.strip():
            return []
        chunk_types = sorted({_chunk_type(source) for source in sources})
        if not chunk_types:
            return []

        where: dict[str, Any]
        if len(chunk_types) == 1:
            where = {"chunk_type": chunk_types[0]}
        else:
            where = {"chunk_type": {"$in": chunk_types}}

        count = self._index.count()
        if count == 0:
            return []
        embedding = self._embedder.embed([query_text])[0]
        limit = min(max(top_k * CANDIDATES_PER_RESULT, top_k), count)

        # hits are nearest first; keep the best part of each document. Expand
        # the window until enough distinct, positively-scored documents are
        # visible or the index (or the source filter) is exhausted.
        best: dict[tuple[Literal["attack", "sigma"], str], SearchHit] = {}
        while True:
            hits = self._index.query(embedding, limit=limit, where=where)
            for hit in hits:
                metadata = hit.metadata
                chunk_type = str(metadata.get("chunk_type", ""))
                source = _source_for_chunk_type(chunk_type)
                document_id = str(metadata.get("document_id", "")).strip()
                if not document_id:
                    raise DenseRetrievalError(f"Indexed chunk {hit.chunk_id!r} has no document_id")
                best.setdefault((source, document_id), hit)
            usable = sum(1 for hit in best.values() if hit.distance < 1.0)
            if usable >= top_k or limit >= count or len(hits) < limit:
                break
            limit = min(limit * 2, count)

        candidates: list[tuple[float, Literal["attack", "sigma"], str, SearchHit]] = []
        for (source, document_id), hit in best.items():
            score = round(1.0 - hit.distance, SCORE_DECIMALS)
            if score <= 0:
                continue  # orthogonal or opposite vectors are not relevant documents
            candidates.append((score, source, document_id, hit))
        candidates.sort(key=lambda item: (-item[0], item[1], item[2]))

        results: list[DenseResult] = []
        for rank, (score, source, document_id, hit) in enumerate(candidates[:top_k], start=1):
            results.append(
                _dense_result(
                    hit,
                    rank=rank,
                    score=score,
                    source=source,
                    document_id=document_id,
                )
            )
        return results

    def retrieve(self, query_text: str, top_k: int, sources: list[str]) -> list[RetrieveResult]:
        """The ``Retriever`` entry point used by ``POST /retrieve`` and triage."""
        return [item.result for item in self.search(query_text, top_k, sources)]


__all__ = [
    "ActiveIndex",
    "DenseResult",
    "DenseRetrievalError",
    "DenseRetriever",
    "load_active_index",
]
