"""S3-02 regression tests for the experimental exact-id lookup (no index needed)."""

from __future__ import annotations

import yaml

from scripts.retrieval_baseline import QUERY_FILE, Chunk, Source, build_id_queries, exact_lookup

SIGMA_ID = "ca2092a1-c273-4878-9b4b-0d60115bf5ea"


def chunk(document_id: str, source: Source) -> Chunk:
    return Chunk(
        chunk_id=f"{source}:{document_id}",
        document_id=document_id,
        source=source,
        title=f"Document {document_id}",
        content="",
        tokens=(),
    )


CORPUS = [chunk("T1059.001", "attack"), chunk(SIGMA_ID, "sigma")]


def ids(query: str) -> list[str]:
    return [document.document_id for document in exact_lookup(query, CORPUS)]


def test_first_identifier_by_position_sigma_uuid() -> None:
    assert ids(f"see {SIGMA_ID} then T1059.001") == [SIGMA_ID]


def test_first_identifier_by_position_attack_id() -> None:
    assert ids(f"T1059.001 then {SIGMA_ID}") == ["T1059.001"]


def test_only_the_first_identifier_is_looked_up() -> None:
    assert len(ids(f"{SIGMA_ID} and T1059.001")) == 1


def test_lookup_is_case_insensitive() -> None:
    assert ids("t1059.001") == ["T1059.001"]


def test_query_without_an_identifier_returns_nothing() -> None:
    assert ids("powershell encoded command") == []


def test_id_arm_has_16_queries_over_11_distinct_ids() -> None:
    queries = yaml.safe_load(QUERY_FILE.read_text(encoding="utf-8"))["queries"]
    id_queries = build_id_queries(queries)

    assert len(id_queries) == 16
    assert len({query["query"] for query in id_queries}) == 11
    # Five Sigma rules are queried by title and by detection; T05 has two ids.
    assert len(id_queries) - len({query["query"] for query in id_queries}) == 5
