"""Vector store adapter and provenance-preserving metadata mapping.

ChromaDB is the Sprint 2 decision (see docs/decisions/ADR-002-vector-store.md).
The small ``VectorIndex`` protocol keeps retrieval code independent from the
concrete store so a Qdrant adapter can be added without touching chunking.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol, cast

from .chunks import Chunk

PROVENANCE_FIELDS = (
    "chunk_id",
    "chunk_type",
    "document_id",
    "source_id",
    "source_name",
    "source_version",
    "source_revision",
    "source_url",
    "source_sha256",
    "license_identifier",
    "license_url",
    "title",
    "content_sha256",
    "content_completeness",
    "source_retrieved_at",
    "active",
    "chunk_part",
    "chunk_count",
)

ATTACK_FIELDS = (
    "parent_technique_id",
    "parent_title",
    "is_subtechnique",
    "attack_url",
    "revoked",
    "deprecated",
)

SIGMA_FIELDS = (
    "scenario_id",
    "scenario",
    "rule_status",
    "rule_level",
    "attack_tags_are_evidence",
    "scenario_fit",
    "verification_status",
    "rule_content_sha256",
    "description",
    "author",
    "rule_created",
    "rule_modified",
    "condition",
    "source_path",
    "source_download_url",
)

LIST_FIELDS = (
    "tactics",
    "required_fields",
    "alternative_fields",
    "filter_only_fields",
    "upstream_attack_technique_ids",
    "limitations",
    "references",
    "tags",
    "falsepositives",
    "detected_fields",
    "related",
)

DICT_FIELDS = ("logsource",)


class StoreError(RuntimeError):
    """Raised when the vector store cannot be opened or written."""


@dataclass(frozen=True)
class SearchHit:
    """One retrieval result with its provenance metadata."""

    chunk_id: str
    document_id: str
    distance: float
    metadata: dict[str, Any]
    document: str | None


class VectorIndex(Protocol):
    """Minimal storage contract needed by retrieval and the index builder."""

    def count(self) -> int:
        """Return the number of indexed chunks."""

    def add(self, chunks: list[Chunk], embeddings: list[list[float]]) -> None:
        """Insert chunks and their vectors."""

    def query(
        self,
        embedding: list[float],
        *,
        limit: int = 5,
        where: dict[str, Any] | None = None,
    ) -> list[SearchHit]:
        """Return the nearest chunks, lowest distance first."""

    def get(self, chunk_id: str) -> SearchHit | None:
        """Return one indexed chunk by ID, or ``None``."""

    def delete(self) -> None:
        """Delete this collection (used to clean up a failed build)."""


def _scalar_metadata(key: str, value: Any) -> str | int | float | bool:
    """Chroma metadata accepts scalars only; encode lists/dicts as JSON."""
    if value is None:
        return ""
    if isinstance(value, bool | int | float | str):
        return value
    if key in LIST_FIELDS or key in DICT_FIELDS:
        return json.dumps(value, ensure_ascii=False, sort_keys=True)
    raise StoreError(f"Unsupported metadata value for {key!r}: {type(value).__name__}")


def chunk_metadata(chunk: Chunk) -> dict[str, str | int | float | bool]:
    """Flatten a chunk into Chroma-compatible scalar metadata.

    Singular values stay filterable (source, version, type, scenario); arrays
    and objects are preserved as JSON strings so no provenance is lost.
    """
    metadata: dict[str, str | int | float | bool] = {}
    for field in (*PROVENANCE_FIELDS, *ATTACK_FIELDS, *SIGMA_FIELDS):
        if field in chunk:
            metadata[field] = _scalar_metadata(field, chunk[field])
    for field in (*LIST_FIELDS, *DICT_FIELDS):
        if field in chunk:
            metadata[field] = _scalar_metadata(field, chunk[field])
    return metadata


class ChromaIndex:
    """Persistent ChromaDB collection with precomputed embeddings."""

    def __init__(
        self,
        path: Path,
        collection_name: str,
        *,
        index_version: str,
        embedding_model: str,
        chunk_schema_version: str,
        embedding_dimension: int,
        must_exist: bool = False,
    ) -> None:
        try:
            import chromadb
            from chromadb.config import Settings
        except ImportError as exc:  # pragma: no cover - exercised in minimal installs
            raise StoreError("ChromaDB is required for indexing; install requirements.txt") from exc
        self._path = path
        self._collection_name = collection_name
        try:
            client = chromadb.PersistentClient(
                path=str(path),
                settings=Settings(anonymized_telemetry=False),
            )
            self._client = client
            if must_exist:
                # Read-only path: never create a collection on the fly. A
                # missing collection is a broken pointer/manifest, not an
                # empty index that silently answers every query with no hit.
                self._collection = client.get_collection(
                    name=collection_name,
                    embedding_function=None,
                )
            else:
                self._collection = client.get_or_create_collection(
                    name=collection_name,
                    embedding_function=None,
                    configuration={"hnsw": {"space": "cosine"}},
                    metadata={
                        "index_version": index_version,
                        "embedding_model": embedding_model,
                        "chunk_schema_version": chunk_schema_version,
                        "embedding_dimension": embedding_dimension,
                        "distance": "cosine",
                    },
                )
        except Exception as exc:  # chromadb raises several backend-specific errors
            raise StoreError(
                f"Cannot open ChromaDB collection {collection_name!r} at {path}: {exc}"
            ) from exc

    @property
    def collection_name(self) -> str:
        return self._collection_name

    @property
    def metadata(self) -> dict[str, Any]:
        """Collection metadata written by the build (read-only view)."""
        return dict(self._collection.metadata or {})

    @property
    def configuration(self) -> dict[str, Any]:
        """Collection configuration (HNSW distance space and options)."""
        value = self._collection.configuration
        return dict(value) if isinstance(value, dict) else {}

    def count(self) -> int:
        return int(self._collection.count())

    def add(self, chunks: list[Chunk], embeddings: list[list[float]]) -> None:
        if len(chunks) != len(embeddings):
            raise StoreError(
                f"Chunk/embedding count mismatch: {len(chunks)} chunks, {len(embeddings)} vectors"
            )
        if not chunks:
            return
        ids = [str(chunk["chunk_id"]) for chunk in chunks]
        if len(set(ids)) != len(ids):
            raise StoreError("Cannot add duplicate chunk IDs to one collection")
        documents = [str(chunk["content"]) for chunk in chunks]
        metadatas = [chunk_metadata(chunk) for chunk in chunks]
        batch_size = 100
        for start in range(0, len(chunks), batch_size):
            stop = start + batch_size
            self._collection.add(
                ids=ids[start:stop],
                documents=documents[start:stop],
                embeddings=cast(Any, embeddings[start:stop]),
                metadatas=cast(Any, metadatas[start:stop]),
            )

    def query(
        self,
        embedding: list[float],
        *,
        limit: int = 5,
        where: dict[str, Any] | None = None,
    ) -> list[SearchHit]:
        if limit < 1:
            raise StoreError("limit must be at least 1")
        try:
            result = self._collection.query(
                query_embeddings=cast(Any, [embedding]),
                n_results=limit,
                where=where,
                include=["metadatas", "distances", "documents"],
            )
        except Exception as exc:
            raise StoreError(f"ChromaDB query failed: {exc}") from exc
        ids = _first_result_list(result, "ids")
        distances = _first_result_list(result, "distances")
        metadatas = _first_result_list(result, "metadatas")
        documents = _first_result_list(result, "documents")
        hits: list[SearchHit] = []
        for index, chunk_id in enumerate(ids):
            metadata = dict(metadatas[index] or {})
            document = documents[index] if index < len(documents) else None
            hits.append(
                SearchHit(
                    chunk_id=str(chunk_id),
                    document_id=str(metadata.get("document_id", "")),
                    distance=float(distances[index]),
                    metadata=metadata,
                    document=str(document) if document is not None else None,
                )
            )
        return sorted(hits, key=lambda hit: hit.distance)

    def get(self, chunk_id: str) -> SearchHit | None:
        try:
            result = self._collection.get(ids=[chunk_id], include=["metadatas", "documents"])
        except Exception as exc:
            raise StoreError(f"ChromaDB get failed: {exc}") from exc
        ids = result.get("ids") or []
        if not ids:
            return None
        metadatas = result.get("metadatas") or []
        documents = result.get("documents") or []
        metadata = dict(metadatas[0] or {})
        document = documents[0] if documents else None
        return SearchHit(
            chunk_id=str(ids[0]),
            document_id=str(metadata.get("document_id", "")),
            distance=0.0,
            metadata=metadata,
            document=str(document) if document is not None else None,
        )

    def delete(self) -> None:
        try:
            self._client.delete_collection(self._collection_name)
        except Exception as exc:
            raise StoreError(
                f"Cannot delete ChromaDB collection {self._collection_name!r}: {exc}"
            ) from exc


def _first_result_list(result: Any, key: str) -> list[Any]:
    value = result.get(key) if isinstance(result, dict) else getattr(result, key, None)
    if not isinstance(value, list) or not value:
        raise StoreError(f"ChromaDB query returned no {key}")
    first = value[0]
    if not isinstance(first, list):
        raise StoreError(f"ChromaDB query returned malformed {key}")
    return first
