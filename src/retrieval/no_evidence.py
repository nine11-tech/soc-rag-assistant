"""Controlled response when retrieval has no sufficient source (S3-06).

S3-01 defines the dense score as ``score = 1 - cosine_distance`` (higher is
better, in [-1, 1]). This module turns that score into an explicit decision:

- ``none``: nothing was retrieved, or the best score is below the weak floor;
- ``weak``: the best score is between the weak floor and the support threshold;
- ``supported``: the best score reaches the support threshold.

Only ``supported`` may cite documents. ``weak`` and ``none`` return no
citation at all, so an ambiguous alert gets a controlled response instead of
a fabricated reference. In a supported answer, only results at or above the
citation floor are cited; the tail of weak matches is dropped.

Thresholds are calibrated on the S3-02 baseline and on representative alerts
(2026-11-12, index ``idx-aad2587e22047acd``):

| Case | Dense top score |
| --- | --- |
| Off-domain query (`weather forecast…`) | 0.13 |
| Benign `powershell.exe -Command Get-Process` alert | 0.45 |
| Ambiguous SC-05 (`sc.exe query`) | 0.47 |
| Supported SC-01 alert (encoded PowerShell) | 0.43 (weak: conservative) |
| Supported SC-03 alert (scheduled task) | 0.51 |
| Supported LSASS alert (`target_image` + `granted_access`) | 0.54 |
| Supported query (`LSASS process memory access…`) | 0.76 |

``0.50`` sits between the highest ambiguous/benign alert (0.47) and the lowest
supported alert (0.51). The margin is small, so these values are provisional
and must be re-tuned when the 20-case benchmark has independent relevance
judgments (the baseline's stated blocker). The gate is applied only to
retrievers that declare a calibrated score scale; the fake retriever's
keyword-fraction scores are not calibrated and keep their previous behaviour.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum

from api.schemas import BilingualText, RetrieveResult

# Score semantics for which the thresholds below are meaningful.
CALIBRATED_SEMANTICS = frozenset({"cosine_similarity"})

DEFAULT_WEAK_SCORE = 0.30
DEFAULT_SUPPORTED_SCORE = 0.50
DEFAULT_CITATION_SCORE = 0.35


class EvidenceStatus(StrEnum):
    """Outcome of the evidence gate."""

    SUPPORTED = "supported"
    WEAK = "weak"
    NONE = "none"


NO_SOURCE_REASON = BilingualText(
    fr="Aucune source n'a été récupérée pour cette requête ; aucune référence n'est citée.",
    en="No source was retrieved for this query; no reference is cited.",
)
LOW_SCORE_REASON = BilingualText(
    fr="Le meilleur score est inférieur au seuil minimal ; aucune source n'est citée.",
    en="The best score is below the minimum threshold; no source is cited.",
)
WEAK_RESULTS_REASON = BilingualText(
    fr=(
        "Les meilleurs résultats sont trop faibles pour être cités ; "
        "aucune référence n'est renvoyée."
    ),
    en="The best matches are too weak to cite; no reference is returned.",
)


@dataclass(frozen=True)
class EvidenceDecision:
    """Whether the retrieved documents may be used as citations."""

    status: EvidenceStatus
    sufficient: bool
    top_score: float | None
    weak_score: float
    supported_score: float
    reason: BilingualText | None


def _validate_thresholds(
    weak_score: float,
    supported_score: float,
    citation_score: float,
) -> None:
    if not 0.0 < weak_score < supported_score <= 1.0:
        raise ValueError("thresholds must satisfy 0 < weak_score < supported_score <= 1")
    if not 0.0 < citation_score <= supported_score:
        raise ValueError("citation_score must satisfy 0 < citation_score <= supported_score")


def assess_evidence(
    results: Sequence[RetrieveResult],
    *,
    weak_score: float = DEFAULT_WEAK_SCORE,
    supported_score: float = DEFAULT_SUPPORTED_SCORE,
    citation_score: float = DEFAULT_CITATION_SCORE,
) -> EvidenceDecision:
    """Classify retrieval results and decide whether citations are allowed.

    The decision is based only on scores, never on the alert content: a weak
    score can never become confident because the alert "sounds" malicious.
    """
    _validate_thresholds(weak_score, supported_score, citation_score)
    top_score = max((float(result.score) for result in results), default=None)
    if not results or top_score is None:
        return EvidenceDecision(
            status=EvidenceStatus.NONE,
            sufficient=False,
            top_score=None,
            weak_score=weak_score,
            supported_score=supported_score,
            reason=NO_SOURCE_REASON,
        )
    if top_score < weak_score:
        return EvidenceDecision(
            status=EvidenceStatus.NONE,
            sufficient=False,
            top_score=top_score,
            weak_score=weak_score,
            supported_score=supported_score,
            reason=LOW_SCORE_REASON,
        )
    if top_score < supported_score:
        return EvidenceDecision(
            status=EvidenceStatus.WEAK,
            sufficient=False,
            top_score=top_score,
            weak_score=weak_score,
            supported_score=supported_score,
            reason=WEAK_RESULTS_REASON,
        )
    return EvidenceDecision(
        status=EvidenceStatus.SUPPORTED,
        sufficient=True,
        top_score=top_score,
        weak_score=weak_score,
        supported_score=supported_score,
        reason=None,
    )


def select_citations(
    results: Sequence[RetrieveResult],
    decision: EvidenceDecision,
    *,
    citation_score: float = DEFAULT_CITATION_SCORE,
) -> list[RetrieveResult]:
    """The results a supported answer may cite, preserving the ranking.

    A non-supported decision always returns an empty list, even when some
    low-scoring results were retrieved. This is what prevents fabricated or
    unfounded citations on ambiguous alerts.
    """
    if not decision.sufficient:
        return []
    return [result for result in results if float(result.score) >= citation_score]


def apply_evidence_gate(
    results: Sequence[RetrieveResult],
    score_semantics: str,
    *,
    weak_score: float = DEFAULT_WEAK_SCORE,
    supported_score: float = DEFAULT_SUPPORTED_SCORE,
    citation_score: float = DEFAULT_CITATION_SCORE,
) -> tuple[list[RetrieveResult], EvidenceDecision | None]:
    """Gate results for a calibrated retriever; leave other scales untouched.

    ``None`` means "not assessed", which is the case for the fake retriever:
    its keyword-fraction scores are a mock scale, not a calibrated similarity.
    """
    if score_semantics not in CALIBRATED_SEMANTICS:
        return list(results), None
    decision = assess_evidence(
        results,
        weak_score=weak_score,
        supported_score=supported_score,
        citation_score=citation_score,
    )
    return select_citations(results, decision, citation_score=citation_score), decision


__all__ = [
    "CALIBRATED_SEMANTICS",
    "DEFAULT_CITATION_SCORE",
    "DEFAULT_SUPPORTED_SCORE",
    "DEFAULT_WEAK_SCORE",
    "LOW_SCORE_REASON",
    "NO_SOURCE_REASON",
    "WEAK_RESULTS_REASON",
    "EvidenceDecision",
    "EvidenceStatus",
    "apply_evidence_gate",
    "assess_evidence",
    "select_citations",
]
