"""Retrieval smoke tests recorded in the index manifest.

The queries are committed in data/indexing/smoke_queries.yml so an evaluator
can see exactly what was run. Results keep the chunk's source and version so a
retrieved technique can always be traced back to the pinned corpus.
"""

from __future__ import annotations

from typing import Any

from .chunks import ChunkingError
from .embeddings import Embedder
from .store import SearchHit, VectorIndex

MATCH_MODES = {"all", "any"}
PROVENANCE_KEYS = (
    "chunk_type",
    "document_id",
    "source_id",
    "source_version",
    "source_revision",
    "source_url",
    "source_sha256",
    "content_sha256",
    "content_completeness",
    "rule_content_sha256",
    "title",
)
REQUIRED_PROVENANCE = (
    "source_id",
    "source_version",
    "source_url",
    "source_sha256",
    "content_sha256",
)


def _require_str(mapping: dict[str, Any], key: str, context: str) -> str:
    value = mapping.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ChunkingError(f"{context}.{key} must be a non-empty string")
    return value


def validate_smoke_config(config: dict[str, Any]) -> None:
    if config.get("schema_version") != 1:
        raise ChunkingError("smoke_queries.schema_version must be 1")
    top_k = config.get("top_k", 10)
    if not isinstance(top_k, int) or top_k < 1:
        raise ChunkingError("smoke_queries.top_k must be a positive integer")
    queries = config.get("queries")
    if not isinstance(queries, list) or not queries:
        raise ChunkingError("smoke_queries.queries must be a non-empty array")
    seen_ids: set[str] = set()
    for index, raw_query in enumerate(queries):
        if not isinstance(raw_query, dict):
            raise ChunkingError(f"smoke_queries.queries[{index}] must be an object")
        query_id = _require_str(raw_query, "id", f"smoke_queries.queries[{index}]")
        if query_id in seen_ids:
            raise ChunkingError(f"duplicate smoke query id {query_id}")
        seen_ids.add(query_id)
        _require_str(raw_query, "query", query_id)
        expected = raw_query.get("expected_document_ids")
        if not isinstance(expected, list) or not all(
            isinstance(item, str) and item for item in expected
        ):
            raise ChunkingError(f"{query_id}.expected_document_ids must be an array of strings")
        match_mode = raw_query.get("match_mode", "all")
        if match_mode not in MATCH_MODES:
            raise ChunkingError(f"{query_id}.match_mode must be one of {sorted(MATCH_MODES)}")
        expect_no_match = raw_query.get("expect_no_match", False)
        if not isinstance(expect_no_match, bool):
            raise ChunkingError(f"{query_id}.expect_no_match must be a boolean")
        content_terms = raw_query.get("expect_content_contains")
        if content_terms is not None and (
            not isinstance(content_terms, list)
            or not all(isinstance(item, str) and item.strip() for item in content_terms)
        ):
            raise ChunkingError(f"{query_id}.expect_content_contains must be an array of strings")
        completeness = raw_query.get("require_content_completeness")
        if completeness is not None and completeness not in {"full", "metadata_only"}:
            raise ChunkingError(
                f"{query_id}.require_content_completeness must be 'full' or 'metadata_only'"
            )
        require_rule_sha = raw_query.get("require_rule_content_sha256", False)
        if not isinstance(require_rule_sha, bool):
            raise ChunkingError(f"{query_id}.require_rule_content_sha256 must be a boolean")
        if expect_no_match:
            if expected:
                raise ChunkingError(
                    f"{query_id}: expect_no_match queries cannot declare expected documents"
                )
            if content_terms or completeness is not None or require_rule_sha:
                raise ChunkingError(
                    f"{query_id}: negative queries cannot require content assertions"
                )
            threshold = raw_query.get("max_top_distance")
            if not isinstance(threshold, int | float) or not 0.0 <= float(threshold) <= 2.0:
                raise ChunkingError(
                    f"{query_id}.max_top_distance must be a distance between 0 and 2"
                )
        elif not expected:
            raise ChunkingError(f"{query_id}: expected_document_ids must not be empty")


def _provenance(hit: SearchHit) -> dict[str, Any]:
    record: dict[str, Any] = {"chunk_id": hit.chunk_id, "distance": round(hit.distance, 6)}
    for key in PROVENANCE_KEYS:
        record[key] = hit.metadata.get(key, "")
    return record


def _has_complete_provenance(hit: SearchHit) -> bool:
    return all(bool(hit.metadata.get(key)) for key in REQUIRED_PROVENANCE)


def run_smoke_tests(
    index: VectorIndex,
    embedder: Embedder,
    config: dict[str, Any],
    *,
    default_top_k: int = 10,
) -> dict[str, Any]:
    """Run every configured query and return a JSON-serializable report."""
    validate_smoke_config(config)
    top_k = int(config.get("top_k", default_top_k))
    results: list[dict[str, Any]] = []
    for raw_query in config["queries"]:
        query = dict(raw_query)
        query_id = str(query["id"])
        text = str(query["query"])
        expected = [str(item) for item in query["expected_document_ids"]]
        hits = index.query(embedder.embed([text])[0], limit=top_k)
        found = [hit.document_id for hit in hits]
        expect_no_match = bool(query.get("expect_no_match", False))
        content_terms = [str(item) for item in query.get("expect_content_contains", [])]
        required_completeness = query.get("require_content_completeness")
        require_rule_sha = bool(query.get("require_rule_content_sha256", False))
        if expect_no_match:
            closest = min((hit.distance for hit in hits), default=2.0)
            passed = closest >= float(query["max_top_distance"])
            match_mode = "none"
            provenance_complete: bool | None = None
            content_ok = True
            completeness_ok = True
            rule_sha_ok = True
        else:
            match_mode = str(query.get("match_mode", "all"))
            matched_hits = [hit for hit in hits if hit.document_id in expected]
            provenance_complete = (
                all(_has_complete_provenance(hit) for hit in matched_hits)
                if matched_hits
                else False
            )
            matched_ids = {hit.document_id for hit in matched_hits}
            content_ok = (
                any(
                    all(term in (hit.document or "") for term in content_terms)
                    for hit in matched_hits
                )
                if content_terms
                else True
            )
            completeness_ok = (
                all(
                    str(hit.metadata.get("content_completeness", "")) == required_completeness
                    for hit in matched_hits
                )
                if required_completeness
                else True
            )
            rule_sha_ok = (
                all(bool(hit.metadata.get("rule_content_sha256")) for hit in matched_hits)
                if require_rule_sha
                else True
            )
            passed = (
                (
                    len([doc for doc in expected if doc in matched_ids]) == len(expected)
                    if match_mode == "all"
                    else bool(matched_ids)
                )
                and provenance_complete
                and content_ok
                and completeness_ok
                and rule_sha_ok
            )
        results.append(
            {
                "id": query_id,
                "scenario_id": query.get("scenario_id"),
                "kind": query.get("kind", ""),
                "query": text,
                "expected_document_ids": expected,
                "match_mode": match_mode,
                "expect_no_match": expect_no_match,
                "expect_content_contains": content_terms,
                "require_content_completeness": required_completeness,
                "require_rule_content_sha256": require_rule_sha,
                "found_document_ids": found,
                "provenance_complete": provenance_complete,
                "content_ok": content_ok,
                "completeness_ok": completeness_ok,
                "rule_content_sha256_ok": rule_sha_ok,
                "passed": passed,
                "top_results": [_provenance(hit) for hit in hits],
            }
        )
    return {
        "passed": all(result["passed"] for result in results),
        "top_k": top_k,
        "query_count": len(results),
        "queries": results,
    }
