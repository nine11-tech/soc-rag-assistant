"""Build the canonical chunk set and the ChromaDB knowledge index."""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import sys
import tempfile
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

from .chunks import (
    Chunk,
    ChunkingError,
    attack_source_definition,
    attack_source_provenance,
    build_chunks,
    chunks_sha256,
    load_attack_records,
    load_yaml_mapping,
    sigma_source_provenance,
    write_chunks_atomic,
)
from .embeddings import Embedder, EmbeddingError, MiniLmEmbedder
from .smoke import run_smoke_tests, validate_smoke_config
from .store import ChromaIndex, StoreError

ROOT = Path(__file__).resolve().parents[3]
DEFAULT_SOURCE_MANIFEST = ROOT / "data" / "manifest.yml"
DEFAULT_SIGMA_MANIFEST = ROOT / "data" / "sigma" / "manifest.yml"
DEFAULT_CHUNKS_OUTPUT = ROOT / "data" / "processed" / "knowledge_chunks.jsonl"
DEFAULT_INDEX_MANIFEST = ROOT / "data" / "processed" / "knowledge_index_manifest.json"
DEFAULT_CHROMA_PATH = ROOT / "data" / "processed" / "chroma"
DEFAULT_SMOKE_QUERIES = ROOT / "data" / "indexing" / "smoke_queries.yml"
INDEX_SCHEMA_VERSION = "1"


class BuildError(RuntimeError):
    """Raised when the index cannot be built or does not satisfy the ticket."""


class IndexFactory(Protocol):
    def __call__(
        self,
        path: Path,
        collection_name: str,
        *,
        index_version: str,
        embedding_model: str,
        chunk_schema_version: str,
        embedding_dimension: int,
    ) -> ChromaIndex: ...


def _write_json_atomic(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    temp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            "w",
            encoding="utf-8",
            newline="\n",
            dir=path.parent,
            prefix=f".{path.name}.",
            delete=False,
        ) as temporary:
            temp_path = Path(temporary.name)
            temporary.write(text)
            temporary.flush()
            os.fsync(temporary.fileno())
        os.replace(temp_path, path)
    except OSError as exc:
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)
        raise BuildError(f"Cannot write index manifest {path}: {exc}") from exc


def _read_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise BuildError(f"Cannot read existing index manifest {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise BuildError(f"Invalid JSON in existing index manifest {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise BuildError(f"Existing index manifest {path} must be a JSON object")
    return value


def _repo_relative(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(ROOT))
    except ValueError:
        return str(path)


def _pipeline_attack_path(source_manifest: dict[str, Any]) -> Path:
    pipeline = source_manifest.get("pipeline")
    if not isinstance(pipeline, dict):
        raise BuildError("data/manifest.yml must contain a pipeline object")
    value = pipeline.get("normalized_output_path")
    if not isinstance(value, str) or not value:
        raise BuildError("data/manifest.yml has no pipeline.normalized_output_path")
    path = Path(value)
    return path if path.is_absolute() else ROOT / path


def _previous_pointer(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    manifest = _read_json(path)
    vector_store = manifest.get("vector_store")
    collection = (
        vector_store.get("collection") if isinstance(vector_store, dict) else None
    )
    return {
        "index_version": manifest.get("index_version"),
        "collection": collection,
        "status": manifest.get("status"),
    }


def _source_summary(
    source_manifest: dict[str, Any], sigma_manifest: dict[str, Any]
) -> dict[str, Any]:
    attack = attack_source_provenance(attack_source_definition(source_manifest))
    sigma = sigma_source_provenance(sigma_manifest)
    sigma_source = sigma_manifest.get("source")
    if not isinstance(sigma_source, dict):
        raise BuildError("data/sigma/manifest.yml must contain a source object")
    rules = sigma_manifest.get("rules")
    if not isinstance(rules, list):
        raise BuildError("data/sigma/manifest.yml must contain a rules array")
    return {
        "mitre_attack_enterprise": {
            "source_version": attack["source_version"],
            "source_revision": attack["source_revision"],
            "source_sha256": attack["source_sha256"],
            "license_identifier": attack["license_identifier"],
            "license_url": attack["license_url"],
        },
        "sigmahq_sigma": {
            "source_version": sigma["source_version"],
            "source_revision": sigma["source_revision"],
            "license_identifier": sigma["license_identifier"],
            "license_url": sigma["license_url"],
            "license_sha256": sigma_source.get("license_sha256"),
            "rule_count": len(rules),
        },
    }


def _embedding_summary(embedder: Embedder) -> dict[str, Any]:
    return {
        "model_id": embedder.model_id,
        "embedding_function": embedder.embedding_function,
        "dimension": embedder.dimension,
        "max_content_tokens": embedder.max_tokens,
        "normalized": embedder.normalized,
        "distance": "cosine",
    }


def _counts(chunks: list[Chunk]) -> dict[str, int]:
    counter = Counter(str(chunk["chunk_type"]) for chunk in chunks)
    counts = {key: int(value) for key, value in sorted(counter.items())}
    counts["total"] = len(chunks)
    return counts


def _index_identifier(chunks_digest: str) -> tuple[str, str]:
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    short = chunks_digest[:8]
    return f"idx-{stamp}-{short}", f"soc_knowledge_{stamp}_{short}"


def _batch_embed_and_add(
    index: ChromaIndex,
    chunks: list[Chunk],
    embedder: Embedder,
    *,
    batch_size: int,
) -> None:
    if batch_size < 1:
        raise BuildError("embedding batch size must be at least 1")
    for start in range(0, len(chunks), batch_size):
        batch = chunks[start : start + batch_size]
        vectors = embedder.embed([str(chunk["content"]) for chunk in batch])
        index.add(batch, vectors)


def build_index(
    *,
    attack_input: Path,
    source_manifest_path: Path,
    sigma_manifest_path: Path,
    chunks_output: Path,
    index_manifest_path: Path,
    chroma_path: Path,
    smoke_queries_path: Path,
    embedder: Embedder,
    top_k: int = 10,
    skip_smoke: bool = False,
    dry_run: bool = False,
    index_version: str | None = None,
    collection_name: str | None = None,
    embedding_batch_size: int = 64,
    index_factory: IndexFactory = ChromaIndex,
) -> dict[str, Any]:
    """Build chunks, index them, run smoke tests, and publish the manifest."""
    if embedder.max_tokens < 1 or embedder.dimension < 1:
        raise BuildError("Embedder must declare a positive token window and dimension")
    if not attack_input.is_file():
        raise BuildError(
            f"ATT&CK JSONL not found: {attack_input}. Run S2-06 first: "
            "python -m src.knowledge_base"
        )
    source_manifest = load_yaml_mapping(source_manifest_path)
    sigma_manifest = load_yaml_mapping(sigma_manifest_path)
    records = load_attack_records(attack_input)
    chunks = build_chunks(
        attack_records=records,
        attack_manifest=source_manifest,
        sigma_manifest=sigma_manifest,
        count_tokens=embedder.count_tokens,
        max_tokens=embedder.max_tokens,
    )
    write_chunks_atomic(chunks_output, chunks)
    token_counts = [embedder.count_tokens(str(chunk["content"])) for chunk in chunks]
    digest = chunks_sha256(chunks)
    if index_version is None:
        index_version, default_collection = _index_identifier(digest)
    else:
        default_collection = f"soc_knowledge_{digest[:8]}"
    collection = collection_name or default_collection
    sources = _source_summary(source_manifest, sigma_manifest)
    embedding = _embedding_summary(embedder)

    base_manifest: dict[str, Any] = {
        "index_schema_version": INDEX_SCHEMA_VERSION,
        "index_version": index_version,
        "built_at_utc": datetime.now(UTC).isoformat(timespec="seconds"),
        "chunk_schema_version": "1",
        "chunks": {
            "path": _repo_relative(chunks_output),
            "sha256": digest,
            "counts": _counts(chunks),
            "token_stats": {
                "min": min(token_counts),
                "max": max(token_counts),
                "mean": round(sum(token_counts) / len(token_counts), 2),
            },
        },
        "sources": sources,
        "embedding": embedding,
    }

    if dry_run:
        dry_manifest_path = index_manifest_path.with_name(
            f"{index_manifest_path.stem}.chunks_only{index_manifest_path.suffix}"
        )
        base_manifest["status"] = "chunks_only"
        base_manifest["vector_store"] = None
        base_manifest["smoke_tests"] = None
        base_manifest["previous"] = None
        _write_json_atomic(dry_manifest_path, base_manifest)
        return base_manifest

    previous = _previous_pointer(index_manifest_path)
    index = index_factory(
        chroma_path,
        collection,
        index_version=index_version,
        embedding_model=embedder.model_id,
        chunk_schema_version="1",
        embedding_dimension=embedder.dimension,
    )
    try:
        _batch_embed_and_add(
            index, chunks, embedder, batch_size=embedding_batch_size
        )
        indexed = index.count()
        if indexed != len(chunks):
            raise BuildError(
                f"Indexed vector count {indexed} does not match chunk count {len(chunks)}"
            )
    except Exception:
        _delete_quietly(index)
        raise

    if skip_smoke:
        smoke_report: dict[str, Any] = {
            "passed": None,
            "status": "skipped",
            "top_k": top_k,
            "query_count": 0,
            "queries": [],
        }
        status = "unverified"
    else:
        smoke_config = load_yaml_mapping(smoke_queries_path)
        validate_smoke_config(smoke_config)
        smoke_report = run_smoke_tests(
            index, embedder, smoke_config, default_top_k=top_k
        )
        status = "active" if smoke_report["passed"] else "failed_smoke"

    manifest = dict(base_manifest)
    manifest.update(
        {
            "status": status,
            "vector_store": {
                "backend": "chromadb",
                "collection": collection,
                "persistence_path": _repo_relative(chroma_path),
                "distance": "cosine",
                "count": index.count(),
            },
            "previous": previous,
            "smoke_tests": smoke_report,
        }
    )
    try:
        _write_json_atomic(index_manifest_path, manifest)
    except Exception:
        _delete_quietly(index)
        raise
    if status == "failed_smoke":
        failing = [
            result["id"]
            for result in smoke_report["queries"]
            if not result["passed"]
        ]
        raise BuildError(f"Retrieval smoke tests failed: {', '.join(failing)}")
    return manifest


def _delete_quietly(index: ChromaIndex) -> None:
    with contextlib.suppress(StoreError):
        index.delete()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Build canonical ATT&CK/Sigma chunks and index them in ChromaDB with "
            "provenance-preserving retrieval smoke tests."
        )
    )
    parser.add_argument(
        "--attack-input",
        help="normalized ATT&CK JSONL (default: pipeline.normalized_output_path in the manifest)",
    )
    parser.add_argument(
        "--source-manifest", type=Path, default=DEFAULT_SOURCE_MANIFEST
    )
    parser.add_argument(
        "--sigma-manifest", type=Path, default=DEFAULT_SIGMA_MANIFEST
    )
    parser.add_argument("--chunks-output", type=Path, default=DEFAULT_CHUNKS_OUTPUT)
    parser.add_argument(
        "--index-manifest", type=Path, default=DEFAULT_INDEX_MANIFEST
    )
    parser.add_argument("--chroma-path", type=Path, default=DEFAULT_CHROMA_PATH)
    parser.add_argument(
        "--smoke-queries", type=Path, default=DEFAULT_SMOKE_QUERIES
    )
    parser.add_argument("--top-k", type=int, default=10)
    parser.add_argument(
        "--embedding-batch-size", type=int, default=64, help="texts per embedding call"
    )
    parser.add_argument(
        "--index-version", help="override the generated version (collection stays derived)"
    )
    parser.add_argument("--collection", help="override the generated ChromaDB collection name")
    parser.add_argument(
        "--skip-smoke",
        action="store_true",
        help="build the index without running retrieval tests (status=unverified)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="build and validate chunks only; write a .chunks_only manifest",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        source_manifest = load_yaml_mapping(args.source_manifest)
        attack_input = (
            Path(args.attack_input)
            if args.attack_input
            else _pipeline_attack_path(source_manifest)
        )
        embedder = MiniLmEmbedder()
        manifest = build_index(
            attack_input=attack_input,
            source_manifest_path=args.source_manifest,
            sigma_manifest_path=args.sigma_manifest,
            chunks_output=args.chunks_output,
            index_manifest_path=args.index_manifest,
            chroma_path=args.chroma_path,
            smoke_queries_path=args.smoke_queries,
            embedder=embedder,
            top_k=args.top_k,
            skip_smoke=args.skip_smoke,
            dry_run=args.dry_run,
            index_version=args.index_version,
            collection_name=args.collection,
            embedding_batch_size=args.embedding_batch_size,
        )
        counts = manifest["chunks"]["counts"]
        print(f"Chunks: {counts['total']} ({counts})")
        print(f"Chunks output: {args.chunks_output}")
        print(f"Index version: {manifest['index_version']}")
        if manifest.get("vector_store"):
            print(
                f"Collection: {manifest['vector_store']['collection']} "
                f"({manifest['vector_store']['count']} vectors)"
            )
        smoke = manifest.get("smoke_tests")
        if isinstance(smoke, dict) and smoke.get("status") != "skipped":
            print(
                f"Smoke tests: {sum(1 for q in smoke['queries'] if q['passed'])}"
                f"/{smoke['query_count']} passed"
            )
        if args.dry_run:
            print("Dry run: no vectors were written; active index manifest untouched")
        else:
            print(f"Index manifest: {args.index_manifest}")
        return 0
    except (BuildError, ChunkingError, EmbeddingError, StoreError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:  # pragma: no cover - interactive path
        print("Interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":  # pragma: no cover - exercised as module/CLI
    raise SystemExit(main())
