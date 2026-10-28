"""Build canonical chunks and publish a content-addressed ChromaDB index.

The index version is derived from the chunk digest, source versions/checksums,
chunk schema and embedding configuration. Builds happen in a temporary
directory; only a verified index is published under ``data/index/<version>/``
and pointed to by ``data/index/ACTIVE.json``. The previous version is retained
for rollback.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import re
import shutil
import sys
import tempfile
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

from .. import paths
from ..sigma import SigmaError
from ..sigma import validate_records as validate_sigma_records
from .chunks import (
    CHUNK_SCHEMA_VERSION,
    Chunk,
    ChunkingError,
    attack_source_definition,
    attack_source_provenance,
    build_chunk_sets,
    chunk_sort_key,
    chunks_sha256,
    load_attack_records,
    load_sigma_records,
    load_yaml_mapping,
    sigma_source_provenance,
    write_chunk_sets_atomic,
)
from .embeddings import Embedder, EmbeddingError, MiniLmEmbedder
from .smoke import run_smoke_tests, validate_smoke_config
from .store import ChromaIndex, StoreError

DEFAULT_SOURCE_MANIFEST = paths.SOURCE_CATALOG
DEFAULT_SIGMA_MANIFEST = paths.LEGACY_SIGMA_MANIFEST
DEFAULT_ATTACK_INPUT = paths.NORMALIZED_MITRE
DEFAULT_SIGMA_INPUT = paths.NORMALIZED_SIGMA
DEFAULT_ATTACK_CHUNKS_OUTPUT = paths.ATTACK_CHUNKS
DEFAULT_SIGMA_CHUNKS_OUTPUT = paths.SIGMA_CHUNKS
DEFAULT_INDEX_ROOT = paths.INDEX
DEFAULT_ACTIVE_INDEX = paths.ACTIVE_INDEX
DEFAULT_SMOKE_QUERIES = paths.SMOKE_QUERIES
INDEX_SCHEMA_VERSION = "2"
ACTIVE_STATUSES = frozenset({"active_full", "active_partial", "unverified"})
_INDEX_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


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
        raise BuildError(f"Cannot write JSON file {path}: {exc}") from exc


def _read_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise BuildError(f"Cannot read JSON file {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise BuildError(f"Invalid JSON in {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise BuildError(f"{path} must contain a JSON object")
    return value


def _repo_relative(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(paths.ROOT))
    except ValueError:
        return str(path)


def _active_pointer(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    payload = _read_json(path)
    return {
        "index_version": payload.get("index_version"),
        "index_dir": payload.get("index_dir"),
        "collection": payload.get("collection"),
        "status": payload.get("status"),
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


def _token_stats(chunks: list[Chunk], embedder: Embedder) -> dict[str, Any]:
    counts = [embedder.count_tokens(str(chunk["content"])) for chunk in chunks]
    return {
        "min": min(counts),
        "max": max(counts),
        "mean": round(sum(counts) / len(counts), 2),
    }


def _content_index_version(
    chunks_digest: str,
    embedder: Embedder,
    sources: dict[str, Any],
    *,
    override: str | None,
) -> tuple[str, str]:
    if override is not None:
        if not _INDEX_VERSION_RE.fullmatch(override) or override in {".", ".."}:
            raise BuildError(f"Invalid index version: {override!r}")
        short = hashlib.sha256(override.encode("utf-8")).hexdigest()[:16]
        return override, f"soc_knowledge_{short}"

    payload = {
        "index_schema_version": INDEX_SCHEMA_VERSION,
        "chunk_schema_version": CHUNK_SCHEMA_VERSION,
        "chunks_sha256": chunks_digest,
        "embedding": _embedding_summary(embedder),
        "sources": sources,
    }
    digest = hashlib.sha256(
        json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    short = digest[:16]
    return f"idx-{short}", f"soc_knowledge_{short}"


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


def _write_active_pointer(
    path: Path,
    *,
    manifest: dict[str, Any],
    final_dir: Path,
    collection: str,
) -> None:
    _write_json_atomic(
        path,
        {
            "index_version": manifest["index_version"],
            "index_dir": _repo_relative(final_dir),
            "collection": collection,
            "status": manifest["status"],
            "built_at_utc": manifest["built_at_utc"],
        },
    )


def build_index(
    *,
    attack_input: Path,
    sigma_input: Path,
    source_manifest_path: Path,
    sigma_manifest_path: Path,
    attack_chunks_output: Path,
    sigma_chunks_output: Path,
    index_root: Path,
    active_index_path: Path,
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
    """Build chunks, verify a temporary index, then publish it atomically."""
    if embedder.max_tokens < 1 or embedder.dimension < 1:
        raise BuildError("Embedder must declare a positive token window and dimension")
    for label, path in (
        ("ATT&CK JSONL", attack_input),
        ("Sigma JSONL", sigma_input),
    ):
        if not path.is_file():
            raise BuildError(f"{label} not found: {path}")

    source_manifest = load_yaml_mapping(source_manifest_path)
    sigma_manifest = load_yaml_mapping(sigma_manifest_path)
    attack_records = load_attack_records(attack_input)
    sigma_records = load_sigma_records(sigma_input)
    validate_sigma_records(sigma_records)

    attack_chunks, sigma_chunks = build_chunk_sets(
        attack_records=attack_records,
        attack_manifest=source_manifest,
        sigma_records=sigma_records,
        count_tokens=embedder.count_tokens,
        max_tokens=embedder.max_tokens,
    )
    chunks = sorted([*attack_chunks, *sigma_chunks], key=chunk_sort_key)
    digest = chunks_sha256(chunks)
    attack_digest = chunks_sha256(attack_chunks)
    sigma_digest = chunks_sha256(sigma_chunks)
    sources = _source_summary(source_manifest, sigma_manifest)
    embedding = _embedding_summary(embedder)
    index_version, default_collection = _content_index_version(
        digest,
        embedder,
        sources,
        override=index_version,
    )
    collection = collection_name or default_collection
    full_sigma = sum(1 for record in sigma_records if record.get("content_completeness") == "full")
    base_manifest: dict[str, Any] = {
        "index_schema_version": INDEX_SCHEMA_VERSION,
        "index_version": index_version,
        "built_at_utc": datetime.now(UTC).isoformat(timespec="seconds"),
        "chunk_schema_version": CHUNK_SCHEMA_VERSION,
        "chunks": {
            "files": {
                "attack": {
                    "path": _repo_relative(attack_chunks_output),
                    "sha256": attack_digest,
                    "count": len(attack_chunks),
                },
                "sigma": {
                    "path": _repo_relative(sigma_chunks_output),
                    "sha256": sigma_digest,
                    "count": len(sigma_chunks),
                },
            },
            "sha256": digest,
            "counts": _counts(chunks),
            "token_stats": _token_stats(chunks, embedder),
        },
        "sigma_content": {
            "rule_count": len(sigma_records),
            "full_count": full_sigma,
            "status": "full" if full_sigma == len(sigma_records) else "partial",
        },
        "sources": sources,
        "embedding": embedding,
    }

    if dry_run:
        write_chunk_sets_atomic(
            attack_path=attack_chunks_output,
            sigma_path=sigma_chunks_output,
            attack_chunks=attack_chunks,
            sigma_chunks=sigma_chunks,
        )
        index_root.mkdir(parents=True, exist_ok=True)
        base_manifest["status"] = "chunks_only"
        base_manifest["vector_store"] = None
        base_manifest["smoke_tests"] = None
        base_manifest["previous"] = None
        dry_manifest_path = index_root / f"{index_version}.chunks_only.json"
        _write_json_atomic(dry_manifest_path, base_manifest)
        return base_manifest

    final_dir = index_root / index_version
    if final_dir.exists():
        manifest_path = final_dir / "manifest.json"
        if not manifest_path.is_file():
            raise BuildError(f"Index directory exists without a manifest: {final_dir}")
        existing = _read_json(manifest_path)
        existing_digest = existing.get("chunks", {}).get("sha256")
        if existing_digest != digest or existing.get("status") not in ACTIVE_STATUSES:
            raise BuildError(f"Index directory {final_dir} already exists with different content")
        write_chunk_sets_atomic(
            attack_path=attack_chunks_output,
            sigma_path=sigma_chunks_output,
            attack_chunks=attack_chunks,
            sigma_chunks=sigma_chunks,
        )
        _write_active_pointer(
            active_index_path,
            manifest=existing,
            final_dir=final_dir,
            collection=str(existing.get("vector_store", {}).get("collection", collection)),
        )
        return existing

    previous = _active_pointer(active_index_path)
    index_root.mkdir(parents=True, exist_ok=True)
    temp_dir = Path(tempfile.mkdtemp(prefix=f".tmp-{index_version}-", dir=index_root))
    temp_chroma = temp_dir / "chroma"
    temp_manifest_path = temp_dir / "manifest.json"
    index: ChromaIndex | None = None
    try:
        index = index_factory(
            temp_chroma,
            collection,
            index_version=index_version,
            embedding_model=embedder.model_id,
            chunk_schema_version=CHUNK_SCHEMA_VERSION,
            embedding_dimension=embedder.dimension,
        )
        _batch_embed_and_add(index, chunks, embedder, batch_size=embedding_batch_size)
        indexed = index.count()
        if indexed != len(chunks):
            raise BuildError(
                f"Indexed vector count {indexed} does not match chunk count {len(chunks)}"
            )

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
            smoke_report = run_smoke_tests(index, embedder, smoke_config, default_top_k=top_k)
            if not smoke_report["passed"]:
                failed = [
                    result["id"] for result in smoke_report["queries"] if not result["passed"]
                ]
                status = "failed_smoke"
                failed_manifest = dict(base_manifest)
                failed_manifest.update(
                    {
                        "status": status,
                        "vector_store": {
                            "backend": "chromadb",
                            "collection": collection,
                            "persistence_path": _repo_relative(temp_chroma),
                            "distance": "cosine",
                            "count": index.count(),
                        },
                        "previous": previous,
                        "smoke_tests": smoke_report,
                    }
                )
                _write_json_atomic(index_root / f"{index_version}.failed.json", failed_manifest)
                raise BuildError(f"Retrieval smoke tests failed: {', '.join(failed)}")
            status = "active_full" if full_sigma == len(sigma_records) else "active_partial"

        write_chunk_sets_atomic(
            attack_path=attack_chunks_output,
            sigma_path=sigma_chunks_output,
            attack_chunks=attack_chunks,
            sigma_chunks=sigma_chunks,
        )
        manifest = dict(base_manifest)
        manifest.update(
            {
                "status": status,
                "vector_store": {
                    "backend": "chromadb",
                    "collection": collection,
                    "persistence_path": _repo_relative(final_dir / "chroma"),
                    "distance": "cosine",
                    "count": index.count(),
                },
                "previous": previous,
                "smoke_tests": smoke_report,
            }
        )
        _write_json_atomic(temp_manifest_path, manifest)
        os.replace(temp_dir, final_dir)
        _write_active_pointer(
            active_index_path,
            manifest=manifest,
            final_dir=final_dir,
            collection=collection,
        )
        return manifest
    except Exception:
        if index is not None:
            _delete_quietly(index)
        shutil.rmtree(temp_dir, ignore_errors=True)
        raise


def _delete_quietly(index: ChromaIndex) -> None:
    with contextlib.suppress(StoreError):
        index.delete()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Build canonical ATT&CK/Sigma chunks and publish a content-addressed "
            "ChromaDB index with provenance-preserving smoke tests."
        )
    )
    parser.add_argument(
        "--attack-input",
        type=Path,
        default=DEFAULT_ATTACK_INPUT,
        help="normalized ATT&CK JSONL",
    )
    parser.add_argument(
        "--sigma-input",
        type=Path,
        default=DEFAULT_SIGMA_INPUT,
        help="normalized Sigma JSONL",
    )
    parser.add_argument("--source-manifest", type=Path, default=DEFAULT_SOURCE_MANIFEST)
    parser.add_argument("--sigma-manifest", type=Path, default=DEFAULT_SIGMA_MANIFEST)
    parser.add_argument("--attack-chunks-output", type=Path, default=DEFAULT_ATTACK_CHUNKS_OUTPUT)
    parser.add_argument("--sigma-chunks-output", type=Path, default=DEFAULT_SIGMA_CHUNKS_OUTPUT)
    parser.add_argument("--index-root", type=Path, default=DEFAULT_INDEX_ROOT)
    parser.add_argument("--active-index", type=Path, default=DEFAULT_ACTIVE_INDEX)
    parser.add_argument("--smoke-queries", type=Path, default=DEFAULT_SMOKE_QUERIES)
    parser.add_argument("--top-k", type=int, default=10)
    parser.add_argument(
        "--embedding-batch-size", type=int, default=64, help="texts per embedding call"
    )
    parser.add_argument("--index-version", help="override the generated content-addressed version")
    parser.add_argument("--collection", help="override the generated ChromaDB collection name")
    parser.add_argument(
        "--skip-smoke",
        action="store_true",
        help="build the index without running retrieval tests (status=unverified)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="build and validate chunks only; write a chunks-only manifest",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        embedder = MiniLmEmbedder()
        manifest = build_index(
            attack_input=args.attack_input,
            sigma_input=args.sigma_input,
            source_manifest_path=args.source_manifest,
            sigma_manifest_path=args.sigma_manifest,
            attack_chunks_output=args.attack_chunks_output,
            sigma_chunks_output=args.sigma_chunks_output,
            index_root=args.index_root,
            active_index_path=args.active_index,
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
        print(f"ATT&CK chunks: {args.attack_chunks_output}")
        print(f"Sigma chunks: {args.sigma_chunks_output}")
        print(f"Index version: {manifest['index_version']}")
        print(f"Status: {manifest['status']}")
        if manifest.get("vector_store"):
            print(
                f"Collection: {manifest['vector_store']['collection']} "
                f"({manifest['vector_store']['count']} vectors)"
            )
            print(f"Index directory: {args.index_root / manifest['index_version']}")
        smoke = manifest.get("smoke_tests")
        if isinstance(smoke, dict) and smoke.get("status") != "skipped":
            print(
                f"Smoke tests: {sum(1 for q in smoke['queries'] if q['passed'])}"
                f"/{smoke['query_count']} passed"
            )
        if args.dry_run:
            print("Dry run: no vectors were written; ACTIVE.json untouched")
        return 0
    except (
        BuildError,
        ChunkingError,
        EmbeddingError,
        StoreError,
        SigmaError,
        OSError,
    ) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:  # pragma: no cover - interactive path
        print("Interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":  # pragma: no cover - exercised as module/CLI
    raise SystemExit(main())
