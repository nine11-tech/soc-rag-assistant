"""Triage orchestrator (S3-08): alert -> artifacts -> query -> ranked references. No LLM.

Steps:
1. normalize: a Windows Event JSON (parse_sysmon_event) or a normalized alert
   (NormalizedAlert, S2-03) becomes one NormalizedAlert;
2. build the explainable query with Khalid's S3-04 builder (build_retrieval_query);
3. keep it under MAX_QUERY_CHARS by adding WHOLE artifacts only, in his order,
   and list the field names that did not fit (a value is never cut);
4. search with the Retriever interface and keep the ranked results.

The alert is untrusted data: it is only parsed, rendered as JSON literals and
searched. Results are related references, never proof: nothing here says that
a technique happened or that a Sigma rule fired.
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal

from ingestion.models import NormalizedAlert
from ingestion.query_builder import ArtifactKind, QueryArtifact, build_retrieval_query
from ingestion.query_builder import _render as render_artifact
from ingestion.sysmon import parse_sysmon_event
from retrieval.no_evidence import EvidenceDecision, apply_evidence_gate

from . import normalized
from .retriever import Retriever
from .schemas import ALL_SOURCES, DEFAULT_TOP_K, RetrieveResult
from .settings import get_settings

# "windows_event" is internal only for now: the API does not accept it yet.
TriageSource = Literal["normalized", "windows_event"]

QUERY_SEPARATOR = " | "  # same separator as build_retrieval_query

NOTICE = (
    "These references come from a keyword search on the alert artifacts. They are "
    "candidates for an analyst to review, not proof that an ATT&CK technique occurred "
    "or that a detection rule fired."
)
SIGMA_LIMITATION = "Sigma rule evaluation is not available yet: no Sigma rule is cited."
SCORE_LIMITATION = (
    "Scores only rank references for this query; they are not probabilities. "
    "A relevance threshold is applied only when the retriever declares a "
    "calibrated score scale."
)
EVIDENCE_LIMITATION = (
    "Retrieval evidence was insufficient: weak or no source reached the citation "
    "threshold, so no source is cited."
)
OMITTED_LIMITATION = (
    "Some artifacts did not fit in the query (MAX_QUERY_CHARS) and were not searched."
)


@dataclass(frozen=True)
class CandidateTechnique:
    """One ATT&CK technique returned by the search (a candidate, not a conclusion)."""

    mitre_id: str
    mitre_name: str
    score: float
    description: str  # the corpus snippet of the technique, not an alert-specific reason


@dataclass(frozen=True)
class SigmaCandidate:
    """Placeholder: filled through link_sigma_hit with the real retriever (never a match)."""

    rule_id: str
    title: str
    detection_status: str


@dataclass(frozen=True)
class TriageResult:
    observed_artifacts: tuple[QueryArtifact, ...]  # every artifact of the alert
    query_text: str  # what was really searched
    omitted_artifacts: tuple[str, ...]  # field names left out of the query, never values
    results: tuple[RetrieveResult, ...]  # ranked search results, as /retrieve returns them
    candidate_techniques: tuple[CandidateTechnique, ...]
    sigma_candidates: tuple[SigmaCandidate, ...]
    missing_evidence: tuple[str, ...]  # applicable fields absent from the alert
    limitations: tuple[str, ...]
    notice: str
    # None means the retriever's score scale is not calibrated (fake engine).
    evidence: EvidenceDecision | None = None


def to_normalized_alert(payload: Mapping[str, Any], source: TriageSource) -> NormalizedAlert:
    """Raises SysmonParseError or ValueError (fixed messages, no alert content)."""
    if source == "windows_event":
        return parse_sysmon_event(payload).alert
    return normalized.validate_normalized(dict(payload))


def fit_query(artifacts: Sequence[QueryArtifact], max_chars: int) -> tuple[str, tuple[str, ...]]:
    """Keep whole artifacts in order; skip each misfit and try later artifacts."""
    parts: list[str] = []
    omitted: list[str] = []
    length = 0
    for artifact in artifacts:
        rendered = render_artifact(artifact)
        added = len(rendered) + (len(QUERY_SEPARATOR) if parts else 0)
        if length + added > max_chars:
            omitted.append(artifact.field)
            continue
        parts.append(rendered)
        length += added
    return QUERY_SEPARATOR.join(parts), tuple(omitted)


# Only behavior-bearing artifacts may authorize an ATT&CK citation. Host/user
# identity, event id and hostname fields are excluded so a hostname cannot
# match prose or a document title by accident.
EVIDENCE_KINDS = frozenset(
    {
        ArtifactKind.PROCESS,
        ArtifactKind.COMMAND,
        ArtifactKind.ACCESS,
        ArtifactKind.NETWORK,
    }
)


def behavior_evidence_text(artifacts: Sequence[QueryArtifact]) -> str:
    """Rendered behavior artifacts used by the S3-06 relevance check."""
    return QUERY_SEPARATOR.join(
        render_artifact(artifact)
        for artifact in artifacts
        if artifact.kind in EVIDENCE_KINDS and not artifact.field.endswith("hostname")
    )


def triage(
    payload: Mapping[str, Any],
    source: TriageSource,
    retriever: Retriever,
    *,
    top_k: int = DEFAULT_TOP_K,
    sources: Sequence[str] = ALL_SOURCES,
) -> TriageResult:
    alert = to_normalized_alert(payload, source)
    query = build_retrieval_query(alert)
    query_text, omitted = fit_query(query.artifacts, get_settings().max_query_chars)

    retrieved = list(retriever.retrieve(query_text, top_k, list(sources))) if query_text else []
    results, evidence = apply_evidence_gate(
        retrieved,
        retriever.score_semantics,
        evidence_text=behavior_evidence_text(query.artifacts),
    )
    techniques = tuple(
        CandidateTechnique(mitre_id=r.id, mitre_name=r.title, score=r.score, description=r.snippet)
        for r in results
        if r.type == "attack"
    )

    limitations = [SIGMA_LIMITATION, SCORE_LIMITATION]
    if evidence is not None and not evidence.sufficient:
        limitations.append(EVIDENCE_LIMITATION)
    if omitted:
        limitations.append(OMITTED_LIMITATION)

    return TriageResult(
        observed_artifacts=query.artifacts,
        query_text=query_text,
        omitted_artifacts=omitted,
        results=tuple(results),
        candidate_techniques=techniques,
        sigma_candidates=(),
        missing_evidence=query.missing_fields,
        limitations=tuple(limitations),
        notice=NOTICE,
        evidence=evidence,
    )
