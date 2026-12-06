"""Knowledge search engines for POST /retrieve (S3-07).

The API only talks to the `Retriever` interface. The default FakeRetriever
does keyword matching on the small fixed corpus of fake_corpus.py, with no
vector DB. The real dense retriever of the data team (S3-01,
src/retrieval/dense.py) implements the same `retrieve()` method and is selected
with `RETRIEVER=dense`; the API does not change.

Safety: the query (or the alert) is untrusted data. It is only lowercased
and searched for keywords; it is never executed or followed as instructions.
"""

import os
from typing import Any

from . import fake_corpus
from .schemas import RetrieveResult, attack_link
from .settings import get_settings

# Flat Sysmon / free JSON alert fields used to build the search text, in this
# order. Only plain values are used, never nested objects. A normalized alert
# (S2-03) does not use this: it goes through triage_orchestrator.py and the
# S3-04 query builder (src/ingestion/query_builder.py).
QUERY_FIELDS = [
    "Image",
    "CommandLine",
    "ParentImage",
    "ParentCommandLine",
    "SourceImage",
    "TargetImage",
    "GrantedAccess",
    "CallTrace",
    "DestinationIp",
    "DestinationPort",
    "DestinationHostname",
]


def flat_query_fields(alert: dict[str, Any]) -> list[tuple[str, str]]:
    """Select flat scalar search fields in the established public query order."""
    return [(name, text) for name, _, text in flat_query_fields_with_paths(alert)]


def flat_query_fields_with_paths(alert: dict[str, Any]) -> list[tuple[str, str, str]]:
    """Return each selected field's query label, original alert path, and query value."""
    # case-insensitive, like the pipeline
    fields_by_name = {str(key).lower(): (key, value) for key, value in alert.items()}
    parts = []
    for name in QUERY_FIELDS:
        field = fields_by_name.get(name.lower())
        if field is None:
            continue
        path, value = field
        if isinstance(value, bool) or not isinstance(value, (str, int, float)):
            continue  # missing, null, list, object...: not searched
        text = str(value).strip()
        if text:
            parts.append((name, path, text))
    return parts


def build_query_from_alert(alert: dict[str, Any]) -> str:
    parts = (f"{name}: {value}" for name, value in flat_query_fields(alert))
    return " | ".join(parts)[: get_settings().max_query_chars]


def _spellings(keyword: fake_corpus.Keyword) -> tuple[str, ...]:
    return keyword if isinstance(keyword, tuple) else (keyword,)


class Retriever:
    """Interface every retriever must follow."""

    corpus_version: str
    attack_version: str | None
    # Name of the scoring scale, used by S3-06 to choose a relevance threshold.
    # "unknown" means the scores have no documented/calibrated scale yet.
    score_semantics: str = "unknown"

    def retrieve(self, query_text: str, top_k: int, sources: list[str]) -> list[RetrieveResult]:
        """The best `top_k` documents of the given `sources`, best first (rank 1)."""
        raise NotImplementedError


class FakeRetriever(Retriever):
    """Mock retriever: deterministic keyword scoring on fake_corpus.py.

    score = weight of the document's keywords found in the text
            / weight of all its keywords          (0 to 1, 2 decimals)

    Documents with score 0 (no keyword at all) are not returned. Ties are
    sorted by type, then id, so the same input always gives the same results.
    """

    corpus_version = fake_corpus.CORPUS_VERSION
    attack_version = fake_corpus.ATTACK_VERSION
    score_semantics = "keyword_fraction"

    def __init__(self) -> None:
        # ATT&CK only: the fake corpus has no Sigma rule, so a "sigma" search finds nothing.
        self.documents: list[dict[str, Any]] = [
            {
                **t,
                "type": "attack",
                "version": self.corpus_version,
                "link": attack_link(t["id"]),
                "verification_status": None,
                "limitations": None,
            }
            for t in fake_corpus.ATTACK_TECHNIQUES
        ]

    @staticmethod
    def score(text: str, keywords: dict[fake_corpus.Keyword, int]) -> float:
        found = sum(
            weight
            for keyword, weight in keywords.items()
            if any(spelling in text for spelling in _spellings(keyword))
        )
        return round(found / sum(keywords.values()), 2)

    def retrieve(self, query_text: str, top_k: int, sources: list[str]) -> list[RetrieveResult]:
        text = query_text.lower()
        scored = [
            (self.score(text, doc["keywords"]), doc)
            for doc in self.documents
            if doc["type"] in sources
        ]
        scored = [(score, doc) for score, doc in scored if score > 0]
        scored.sort(key=lambda item: (-item[0], item[1]["type"], item[1]["id"]))
        return [
            RetrieveResult(
                rank=rank,
                score=score,
                **{
                    key: doc[key]
                    for key in (
                        "type",
                        "id",
                        "version",
                        "title",
                        "snippet",
                        "tags",
                        "link",
                        "verification_status",
                        "limitations",
                    )
                },
            )
            for rank, (score, doc) in enumerate(scored[:top_k], start=1)
        ]


def get_retriever() -> Retriever:
    """Pick the retriever from the RETRIEVER environment variable (default: fake).

    "dense" opens the local index pointed to by data/index/ACTIVE.json. It is
    imported lazily so the fake engine does not load ChromaDB or the model.
    """
    name = os.getenv("RETRIEVER", "fake").strip().lower()
    if name == "fake":
        return FakeRetriever()
    if name == "dense":
        from retrieval.dense import DenseRetriever

        return DenseRetriever.from_active_index()
    raise ValueError(f"Unknown RETRIEVER value: {name!r} (available: 'fake', 'dense')")
