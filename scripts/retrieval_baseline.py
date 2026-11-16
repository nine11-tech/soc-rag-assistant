"""S3-02 baseline: exact-id, lexical, dense and hybrid retrieval.

This script is the reproducible experiment behind
``docs/evaluation/retrieval-baseline.md``. It reads the frozen smoke-query set
(``data/indexing/smoke_queries.yml``) and the chunks of the active S2-11
index, then ranks documents with four methods on the same corpus and cases:

- exact: the query contains an ATT&CK id or a Sigma UUID; match it exactly;
- lexical: Okapi BM25 over the indexed chunk text;
- dense: the S3-01 MiniLM/ChromaDB retriever (``retrieval.dense``);
- hybrid: reciprocal-rank fusion of the lexical and dense rankings, with the
  dense ranking weighted twice (``hybrid_equal`` reports the unweighted RRF).

Three arms are reported separately because they express the same needs in
different query forms:

- natural language: the committed smoke queries;
- id lookup: each expected document id used as the query;
- scenario alerts: the S3-04 query built from the five Sysmon fixtures, which
  is what the normal normalized-alert entry point actually searches.

Run from the repository root, after building the local index:

    python scripts/retrieval_baseline.py
    python scripts/retrieval_baseline.py --json reports/retrieval-baseline.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import yaml

from ingestion.query_builder import build_retrieval_query
from ingestion.sysmon import parse_sysmon_event
from knowledge_base import paths
from retrieval.dense import DenseRetriever

ROOT = Path(__file__).resolve().parents[1]
QUERY_FILE = paths.SMOKE_QUERIES
SYSMON_FIXTURES = ROOT / "tests" / "fixtures" / "sysmon"
SCENARIO_CASES: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("SC-01", "powershell.json", ("T1059.001",)),
    ("SC-02", "lsass_access.json", ("T1003.001",)),
    ("SC-03", "scheduled_task.json", ("T1053.005",)),
    ("SC-04", "remote_service.json", ("T1021",)),
    ("SC-05", "defense_impairment.json", ()),
)
TOP_K = 10
RRF_K = 60
BM25_K1 = 1.5
BM25_B = 0.75
TOKEN_RE = re.compile(r"[a-z0-9]+")
ATTACK_ID_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.IGNORECASE)
SIGMA_ID_RE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
    re.IGNORECASE,
)
STOPWORDS = frozenset(
    [
        "a",
        "about",
        "after",
        "again",
        "against",
        "all",
        "am",
        "an",
        "and",
        "any",
        "are",
        "as",
        "at",
        "be",
        "because",
        "been",
        "before",
        "being",
        "below",
        "between",
        "both",
        "but",
        "by",
        "can",
        "could",
        "did",
        "do",
        "does",
        "doing",
        "down",
        "during",
        "each",
        "few",
        "for",
        "from",
        "further",
        "had",
        "has",
        "have",
        "having",
        "he",
        "her",
        "here",
        "hers",
        "herself",
        "him",
        "himself",
        "his",
        "how",
        "i",
        "if",
        "in",
        "into",
        "is",
        "it",
        "its",
        "itself",
        "just",
        "me",
        "more",
        "most",
        "my",
        "myself",
        "no",
        "nor",
        "not",
        "now",
        "of",
        "off",
        "on",
        "once",
        "only",
        "or",
        "other",
        "our",
        "ours",
        "ourselves",
        "out",
        "over",
        "own",
        "same",
        "she",
        "should",
        "so",
        "some",
        "such",
        "than",
        "that",
        "the",
        "their",
        "theirs",
        "them",
        "themselves",
        "then",
        "there",
        "these",
        "they",
        "this",
        "those",
        "through",
        "to",
        "too",
        "under",
        "until",
        "up",
        "very",
        "was",
        "we",
        "were",
        "what",
        "when",
        "where",
        "which",
        "while",
        "who",
        "whom",
        "why",
        "will",
        "with",
        "you",
        "your",
        "yours",
        "yourself",
        "yourselves",
    ]
)

Source = Literal["attack", "sigma"]


@dataclass(frozen=True)
class Chunk:
    chunk_id: str
    document_id: str
    source: Source
    title: str
    content: str
    tokens: tuple[str, ...]


@dataclass(frozen=True)
class RankedDocument:
    document_id: str
    source: Source
    score: float


def tokens(text: str) -> tuple[str, ...]:
    return tuple(token for token in TOKEN_RE.findall(text.lower()) if token not in STOPWORDS)


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_corpus(index_dir: Path) -> tuple[list[Chunk], dict[str, Any]]:
    """Load the chunks of one index version and verify their recorded hashes."""
    manifest = json.loads((index_dir / "manifest.json").read_text(encoding="utf-8"))
    files = manifest["chunks"]["files"]
    chunks: list[Chunk] = []
    for name, path in (("attack", paths.ATTACK_CHUNKS), ("sigma", paths.SIGMA_CHUNKS)):
        expected = str(files[name]["sha256"])
        if sha256_file(path) != expected:
            raise SystemExit(f"{path} does not match the hash in {index_dir}/manifest.json")
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            record = json.loads(line)
            chunk_type = str(record["chunk_type"])
            source: Source = "attack" if chunk_type == "mitre_technique" else "sigma"
            content = str(record["content"])
            chunks.append(
                Chunk(
                    chunk_id=str(record["chunk_id"]),
                    document_id=str(record["document_id"]),
                    source=source,
                    title=str(record["title"]),
                    content=content,
                    tokens=tokens(content),
                )
            )
    return chunks, manifest


class Bm25:
    """Okapi BM25 over chunk text, then best chunk per document."""

    def __init__(self, chunks: list[Chunk]) -> None:
        self._chunks = chunks
        self._frequencies: list[Counter[str]] = []
        document_frequency: Counter[str] = Counter()
        total_length = 0
        for chunk in chunks:
            frequency = Counter(chunk.tokens)
            self._frequencies.append(frequency)
            document_frequency.update(frequency.keys())
            total_length += len(chunk.tokens)
        count = len(chunks)
        self._average_length = total_length / count if count else 0.0
        self._idf = {
            term: math.log(1.0 + (count - frequency + 0.5) / (frequency + 0.5))
            for term, frequency in document_frequency.items()
        }

    @property
    def chunks(self) -> list[Chunk]:
        return self._chunks

    def _chunk_score(self, frequencies: Counter[str], length: int, terms: set[str]) -> float:
        score = 0.0
        for term in terms:
            frequency = frequencies.get(term, 0)
            if not frequency:
                continue
            denominator = frequency + BM25_K1 * (
                1.0 - BM25_B + BM25_B * length / self._average_length
            )
            score += self._idf.get(term, 0.0) * frequency * (BM25_K1 + 1.0) / denominator
        return score

    def search(self, query: str, limit: int = TOP_K) -> list[RankedDocument]:
        terms = set(tokens(query))
        if not terms:
            return []
        best: dict[tuple[Source, str], RankedDocument] = {}
        for chunk, frequencies in zip(self._chunks, self._frequencies, strict=True):
            score = self._chunk_score(frequencies, len(chunk.tokens), terms)
            if score <= 0:
                continue
            key = (chunk.source, chunk.document_id)
            current = best.get(key)
            if current is None or score > current.score:
                best[key] = RankedDocument(chunk.document_id, chunk.source, score)
        ranked = sorted(
            best.values(), key=lambda item: (-item.score, item.source, item.document_id)
        )
        return ranked[:limit]


def exact_lookup(query: str, chunks: list[Chunk], limit: int = TOP_K) -> list[RankedDocument]:
    """Match the first ATT&CK id or Sigma UUID in the query, by position.

    Neither identifier type has priority: ``see <uuid> then T1059.001`` looks
    up the UUID, and the reverse order looks up the ATT&CK id.
    """
    matches = [
        match
        for match in (ATTACK_ID_RE.search(query), SIGMA_ID_RE.search(query))
        if match is not None
    ]
    match = min(matches, key=lambda item: item.start()) if matches else None
    if match is None:
        return []
    target = match.group(0).casefold()
    found: dict[tuple[Source, str], RankedDocument] = {}
    for chunk in chunks:
        if chunk.document_id.casefold() == target:
            found[(chunk.source, chunk.document_id)] = RankedDocument(
                chunk.document_id, chunk.source, 1.0
            )
    ranked = sorted(found.values(), key=lambda item: (item.source, item.document_id))
    return ranked[:limit]


def dense_lookup(retriever: DenseRetriever, query: str, limit: int = TOP_K) -> list[RankedDocument]:
    return [
        RankedDocument(item.result.id, item.result.type, item.result.score)
        for item in retriever.search(query, limit, ["attack", "sigma"])
    ]


def hybrid_lookup(
    lexical: list[RankedDocument],
    dense: list[RankedDocument],
    limit: int = TOP_K,
    *,
    dense_weight: float = 2.0,
    lexical_weight: float = 1.0,
) -> list[RankedDocument]:
    """Weighted reciprocal-rank fusion: no score-scale conversion needed."""
    fused: dict[tuple[Source, str], RankedDocument] = {}
    scores: defaultdict[tuple[Source, str], float] = defaultdict(float)
    for weight, ranking in ((lexical_weight, lexical), (dense_weight, dense)):
        for rank, document in enumerate(ranking, start=1):
            key = (document.source, document.document_id)
            fused.setdefault(key, document)
            scores[key] += weight / (RRF_K + rank)
    result = [
        RankedDocument(document.document_id, document.source, round(scores[key], 6))
        for key, document in fused.items()
    ]
    result.sort(key=lambda item: (-item.score, item.source, item.document_id))
    return result[:limit]


def metrics(ranked: list[RankedDocument], expected: set[str]) -> dict[str, Any]:
    ids = [item.document_id for item in ranked]
    mrr = 0.0
    for rank, document_id in enumerate(ids[:TOP_K], start=1):
        if document_id in expected:
            mrr = 1.0 / rank
            break
    return {
        "top1": bool(ids and ids[0] in expected),
        "hit5": bool(expected.intersection(ids[:5])),
        "recall5": len(expected.intersection(ids[:5])) / len(expected) if expected else None,
        "mrr10": round(mrr, 4),
        "ranked": ids,
    }


def summary(rows: list[dict[str, Any]]) -> dict[str, Any]:
    judged = [row for row in rows if row["expected"]]
    return {
        "queries": len(judged),
        "top1": round(sum(row["top1"] for row in judged) / len(judged), 4),
        "hit5": round(sum(row["hit5"] for row in judged) / len(judged), 4),
        "recall5": round(sum(float(row["recall5"]) for row in judged) / len(judged), 4),
        "mrr10": round(sum(float(row["mrr10"]) for row in judged) / len(judged), 4),
    }


METHODS = ("exact", "lexical", "dense", "hybrid", "hybrid_equal")


def run_arm(
    queries: list[dict[str, Any]],
    bm25: Bm25,
    retriever: DenseRetriever,
    *,
    query_field: str,
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for query in queries:
        if query.get("expect_no_match"):
            continue
        text = str(query[query_field])
        expected = {str(item) for item in query["expected_document_ids"]}
        lexical = bm25.search(text)
        dense = dense_lookup(retriever, text)
        rankings = {
            "exact": exact_lookup(text, bm25.chunks),
            "lexical": lexical,
            "dense": dense,
            "hybrid": hybrid_lookup(lexical, dense),
            "hybrid_equal": hybrid_lookup(lexical, dense, dense_weight=1.0, lexical_weight=1.0),
        }
        rows.append(
            {
                "id": query["id"],
                "kind": query.get("kind"),
                "scenario_id": query.get("scenario_id"),
                "query": text,
                "expected": sorted(expected),
                "methods": {name: metrics(ranked, expected) for name, ranked in rankings.items()},
            }
        )
    return rows


def scenario_queries() -> list[dict[str, Any]]:
    """The S3-04 query built from each Sysmon fixture, as the API searches it."""
    queries: list[dict[str, Any]] = []
    for scenario_id, filename, expected in SCENARIO_CASES:
        payload = json.loads((SYSMON_FIXTURES / filename).read_text(encoding="utf-8"))
        alert = parse_sysmon_event(payload).alert
        retrieval_query = build_retrieval_query(alert)
        queries.append(
            {
                "id": f"ALERT-{scenario_id}",
                "kind": "scenario_alert",
                "scenario_id": scenario_id,
                "query": retrieval_query.text,
                "expected_document_ids": list(expected),
                "expect_no_match": not expected,
            }
        )
    return queries


def negative_row(query: dict[str, Any], bm25: Bm25, retriever: DenseRetriever) -> dict[str, Any]:
    text = str(query["query"])
    lexical = bm25.search(text)
    dense = dense_lookup(retriever, text)
    return {
        "id": query["id"],
        "query": text,
        "lexical_results": len(lexical),
        "lexical_top": lexical[0].document_id if lexical else None,
        "dense_top": dense[0].document_id if dense else None,
        "dense_top_score": dense[0].score if dense else None,
    }


def markdown_table(rows: list[dict[str, Any]]) -> str:
    headers = ["Query", "Expected", *METHODS]
    lines = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join("---" for _ in headers) + " |",
    ]
    for row in rows:
        cells = []
        for method in METHODS:
            result = row["methods"][method]
            cells.append(
                f"{'T' if result['top1'] else 'F'}/{float(result['recall5']):.2f}/"
                f"{float(result['mrr10']):.2f}"
            )
        expected = ", ".join(row["expected"]) or "(none)"
        lines.append(f"| `{row['id']}` | {expected} | " + " | ".join(cells) + " |")
    lines.append("")
    lines.append("Cells are top-1 / recall@5 / MRR@10.")
    return "\n".join(lines)


def id_query_counts(id_rows: list[dict[str, Any]]) -> tuple[int, int, int]:
    """Return (queries, distinct ids, repeated ids) for the exact-id arm."""
    counts = Counter(row["expected"][0] for row in id_rows if row["expected"])
    repeated = sum(1 for count in counts.values() if count > 1)
    return len(id_rows), len(counts), repeated


def render(
    natural: list[dict[str, Any]],
    id_rows: list[dict[str, Any]],
    scenarios: list[dict[str, Any]],
    scenario_negative: dict[str, Any],
    negative: dict[str, Any],
    manifest: dict[str, Any],
) -> str:
    id_queries, distinct_ids, repeated_ids = id_query_counts(id_rows)
    lines = [
        "# S3-02 retrieval baseline",
        "",
        f"- Index version: `{manifest['index_version']}` (built {manifest['built_at_utc']})",
        f"- Chunks: {manifest['chunks']['counts']['total']} "
        f"({manifest['chunks']['counts']['mitre_technique']} ATT&CK, "
        f"{manifest['chunks']['counts']['sigma_rule']} Sigma)",
        f"- Queries: `{QUERY_FILE.relative_to(ROOT)}`",
        f"- ID query form: {id_queries} queries over {distinct_ids} distinct document "
        f"ids ({repeated_ids} ids repeated: title and detection queries for the same rule)",
        f"- Dense model: `{manifest['embedding']['model_id']}`, "
        f"{manifest['embedding']['dimension']} dimensions, cosine distance",
        "",
        "## Natural-language queries (smoke-query wording)",
        "",
    ]
    for method in METHODS:
        values = summary([{**row, **row["methods"][method]} for row in natural])
        lines.append(
            f"- {method}: top-1 {values['top1']:.2f}, hit@5 {values['hit5']:.2f}, "
            f"recall@5 {values['recall5']:.2f}, MRR@10 {values['mrr10']:.2f}"
        )
    lines += ["", markdown_table(natural), "", "## Exact-id query form", ""]
    for method in METHODS:
        values = summary([{**row, **row["methods"][method]} for row in id_rows])
        lines.append(
            f"- {method}: top-1 {values['top1']:.2f}, hit@5 {values['hit5']:.2f}, "
            f"recall@5 {values['recall5']:.2f}, MRR@10 {values['mrr10']:.2f}"
        )
    lines += [
        "",
        markdown_table(id_rows),
        "",
        f"The {id_queries} ID queries cover {distinct_ids} distinct documents. The same "
        f"Sigma UUID appears in both its title query and its detection query, so "
        f"{repeated_ids} ids are looked up twice; `SM-T05` contributes two distinct ids.",
        "",
        "## Scenario alerts (S3-04 query)",
        "",
    ]
    for method in METHODS:
        values = summary([{**row, **row["methods"][method]} for row in scenarios])
        lines.append(
            f"- {method}: top-1 {values['top1']:.2f}, hit@5 {values['hit5']:.2f}, "
            f"recall@5 {values['recall5']:.2f}, MRR@10 {values['mrr10']:.2f}"
        )
    lines += [
        "",
        markdown_table(scenarios),
        "",
        "SC-05 (`defense_impairment.json`) has no expected document: the scenario "
        "is ambiguous and the assistant must abstain, not invent a technique.",
        f"- SC-05 lexical results: {scenario_negative['lexical_results']}",
        f"- SC-05 dense top: `{scenario_negative['dense_top']}` with score "
        f"{scenario_negative['dense_top_score']}",
        "",
        "## Negative control",
        "",
    ]
    lines.append(f"- Query: `{negative['query']}`")
    lines.append(f"- Lexical: {negative['lexical_results']} results")
    lines.append(f"- Dense: top `{negative['dense_top']}` with score {negative['dense_top_score']}")
    return "\n".join(lines) + "\n"


def manifest_summary(manifest: dict[str, Any]) -> dict[str, Any]:
    """Compact, deterministic fingerprint of the index used by the experiment.

    The full manifest embeds every S2-11 smoke-test record; the summary keeps
    the fields that make a rerun comparable: version, chunk hashes/counts,
    embedding configuration and vector-store configuration.
    """
    return {
        "index_version": manifest.get("index_version"),
        "built_at_utc": manifest.get("built_at_utc"),
        "status": manifest.get("status"),
        "chunk_schema_version": manifest.get("chunk_schema_version"),
        "chunks": manifest.get("chunks"),
        "embedding": manifest.get("embedding"),
        "vector_store": manifest.get("vector_store"),
        "sources": manifest.get("sources"),
    }


def build_id_queries(queries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One ID lookup per expected id; repeats are intentional (same case coverage)."""
    return [
        {
            "id": f"{query['id']}-ID-{document_id}",
            "kind": "id_lookup",
            "scenario_id": query.get("scenario_id"),
            "query": document_id,
            "expected_document_ids": [document_id],
        }
        for query in queries
        for document_id in query.get("expected_document_ids", [])
    ]


def build_payload() -> dict[str, Any]:
    active = json.loads((paths.ACTIVE_INDEX).read_text(encoding="utf-8"))
    index_dir = paths.index_dir(str(active["index_version"]))
    chunks, manifest = load_corpus(index_dir)
    bm25 = Bm25(chunks)
    retriever = DenseRetriever.from_active_index()
    config = yaml.safe_load(QUERY_FILE.read_text(encoding="utf-8"))
    queries = list(config["queries"])
    natural = run_arm(queries, bm25, retriever, query_field="query")

    id_queries = build_id_queries(queries)
    id_rows = run_arm(id_queries, bm25, retriever, query_field="query")
    scenario_queries_list = scenario_queries()
    scenarios = run_arm(scenario_queries_list, bm25, retriever, query_field="query")
    negative = next(query for query in queries if query.get("expect_no_match"))
    scenario_negative = next(
        query for query in scenario_queries_list if query.get("expect_no_match")
    )
    return {
        "manifest": manifest_summary(manifest),
        "natural": natural,
        "id_lookup": id_rows,
        "scenarios": scenarios,
        "negative": negative_row(negative, bm25, retriever),
        "scenario_negative": negative_row(scenario_negative, bm25, retriever),
        "summaries": {
            "natural": {
                name: summary([{**row, **row["methods"][name]} for row in natural])
                for name in METHODS
            },
            "id_lookup": {
                name: summary([{**row, **row["methods"][name]} for row in id_rows])
                for name in METHODS
            },
            "scenarios": {
                name: summary([{**row, **row["methods"][name]} for row in scenarios])
                for name in METHODS
            },
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--json", type=Path, help="write the raw results to this JSON file")
    args = parser.parse_args(argv)

    if not paths.ACTIVE_INDEX.is_file():
        raise SystemExit(
            "No active index. Build it first: python -m knowledge_base.indexing "
            "(and the fetch/normalize steps in data/README.md)."
        )
    payload = build_payload()
    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        text = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
        args.json.write_text(text, encoding="utf-8")
        print(f"Wrote {args.json} (sha256 {hashlib.sha256(text.encode()).hexdigest()})")
    report = render(
        payload["natural"],
        payload["id_lookup"],
        payload["scenarios"],
        payload["scenario_negative"],
        payload["negative"],
        payload["manifest"],
    )
    sys.stdout.write(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
