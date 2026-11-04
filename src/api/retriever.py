"""Knowledge search engines for POST /retrieve (S3-07).

The API only talks to the `Retriever` interface. Today we use FakeRetriever:
keyword matching on the small fixed corpus of fake_corpus.py, no vector DB.
Later, the real retriever of the data team (S3-01, src/retrieval/dense.py)
will implement the same `retrieve()` method and the API will not change.

Safety: the query (or the alert) is untrusted data. It is only lowercased
and searched for keywords; it is never executed or followed as instructions.
"""

import os
from typing import Any

from . import fake_corpus, normalized
from .schemas import RetrieveResult, attack_link
from .settings import get_settings

# Alert fields used to build the search text, in this order (fake version of
# the S3-04 query builder). Only plain values are used, never nested objects.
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
# The same idea for a normalized alert (S2-03), with its own field names.
NORMALIZED_QUERY_FIELDS = [
    "image",
    "command_line",
    "parent_image",
    "network.destination_ip",
    "network.destination_port",
    "network.destination_hostname",
]


def build_query_from_alert(alert: dict[str, Any], source: str = "sysmon") -> str:
    """'Field: value | Field: value' from the alert, cut at MAX_QUERY_CHARS.

    Explainable on purpose: query_used shows exactly what was searched, with
    the field names the alert really used. A missing field is skipped (never
    invented); an alert with none of these fields gives an empty text, so
    nothing is searched.
    """
    if source == "normalized":
        values = dict(normalized.present_fields(alert))
        names = NORMALIZED_QUERY_FIELDS
    else:
        values = {
            str(key).lower(): value for key, value in alert.items()
        }  # case-insensitive, like the pipeline
        names = QUERY_FIELDS

    parts = []
    for name in names:
        value = values.get(name if source == "normalized" else name.lower())
        if isinstance(value, bool) or not isinstance(value, (str, int, float)):
            continue  # missing, null, list, object...: not searched
        text = str(value).strip()
        if text:
            parts.append(f"{name}: {text}")
    return " | ".join(parts)[: get_settings().max_query_chars]


def _spellings(keyword: fake_corpus.Keyword) -> tuple[str, ...]:
    return keyword if isinstance(keyword, tuple) else (keyword,)


class Retriever:
    """Interface every retriever must follow."""

    corpus_version: str
    attack_version: str | None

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
    """Pick the retriever from the RETRIEVER environment variable (default: fake)."""
    name = os.getenv("RETRIEVER", "fake").strip().lower()
    if name == "fake":
        return FakeRetriever()
    raise ValueError(f"Unknown RETRIEVER value: {name!r} (only 'fake' is available)")
