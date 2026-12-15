"""Pydantic models for the API: what the client sends and what we return.

These models are the "contract" between the API and its users (UI, tests,
other teams). The real RAG pipeline must keep returning this same shape.
"""

import re
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .normalized import validate_normalized
from .settings import get_settings

# Alert formats: flat Sysmon fields, any JSON, or the normalized schema of S2-03.
AlertSource = Literal["sysmon", "json", "normalized"]

# Size, nesting depth and content type of the request body are checked
# before parsing, by the middleware in limits.py (see settings.py for the values).

# A MITRE ATT&CK technique id: "T" + 4 digits, optionally "." + 3 digits.
# Examples: T1059 (technique) or T1059.001 (sub-technique).
MITRE_ID_PATTERN = r"^T\d{4}(\.\d{3})?$"


def attack_link(mitre_id: str) -> str:
    """Official page of a technique: sub-techniques use a slash.

    T1059      -> https://attack.mitre.org/techniques/T1059/
    T1059.001  -> https://attack.mitre.org/techniques/T1059/001/
    """
    return "https://attack.mitre.org/techniques/" + mitre_id.replace(".", "/") + "/"


# ---------------------------------------------------------------------------
# Request
# ---------------------------------------------------------------------------


class AnalyzeRequest(BaseModel):
    """Body of POST /analyze.

    source "sysmon" / "json": `alert` is free JSON (flat Sysmon fields).
    source "normalized": `alert` must match the S2-03 schema
    (src/ingestion/models.py), otherwise the request is refused (422).
    """

    source: AlertSource
    language: Literal["fr", "en", "both"] = "both"
    alert: dict[str, Any]

    @model_validator(mode="after")
    def check_normalized_alert(self) -> "AnalyzeRequest":
        if self.source == "normalized":
            validate_normalized(self.alert)
        return self


# ---------------------------------------------------------------------------
# Report contract v0.2 (described in docs/contracts/triage-api.md)
# ---------------------------------------------------------------------------


class BilingualText(BaseModel):
    """The same text in French and English."""

    fr: str
    en: str


class ObservedFact(BaseModel):
    """A fact copied from the alert (not an interpretation)."""

    field: str
    value: str


class Hypothesis(BaseModel):
    """A possible MITRE ATT&CK technique, with its justification."""

    mitre_id: str = Field(pattern=MITRE_ID_PATTERN)
    mitre_name: str
    confidence: Literal["low", "medium", "high"]
    justification: BilingualText
    evidence: list[str]  # observed facts that support this hypothesis


class Recommendation(BaseModel):
    """A suggested action. Never executed automatically."""

    action: BilingualText
    priority: Literal["low", "medium", "high"]
    # Literal[True] means the only accepted value is True: a human analyst
    # must always approve an action before anyone carries it out.
    requires_analyst_approval: Literal[True] = True


class Source(BaseModel):
    """A knowledge-base document used to build the report."""

    type: Literal["attack", "sigma"]
    id: str
    version: str


class PipelineVersion(BaseModel):
    """Which model, prompt and corpus produced the report (for traceability)."""

    model: str
    prompt_version: str
    corpus_version: str


class RealPipelineVersion(BaseModel):
    """Configured runtime and validated corpus for real API activation."""

    analysis_mode: Literal["real"] = "real"
    model_alias: str
    prompt_version: str
    corpus_version: str
    index_version: str
    index_status: Literal["active_full", "active_partial"]
    retrieval_backend: Literal["fake", "dense"]
    chat_mode: Literal["deterministic"] = "deterministic"
    sigma_coverage: BilingualText | None = None


class IncidentReport(BaseModel):
    """Structured incident report returned by POST /analyze (contract v0.2)."""

    report_id: str
    created_at: datetime
    input_hash: str  # SHA-256 of the alert, to link the report to its input
    summary: BilingualText
    observed_facts: list[ObservedFact]
    hypotheses: list[Hypothesis]
    potential_impact: BilingualText
    recommendations: list[Recommendation]
    # Contract v0.2: these two lists are bilingual like the other text fields
    # (they were plain English strings in v0).
    missing_evidence: list[BilingualText]
    benign_alternatives: list[BilingualText]
    sources: list[Source]
    abstained: bool  # True when evidence is too weak to conclude
    # Bilingual too (it was one "FR / EN" string before). None when not abstained.
    abstention_reason: BilingualText | None = None
    pipeline_version: PipelineVersion


# ---------------------------------------------------------------------------
# Chat about a report (POST /chat)
# ---------------------------------------------------------------------------

# Limits for chat requests. Questions and history are untrusted data.
# The question length limit is MAX_QUESTION_CHARS in settings.py.
MAX_HISTORY_TURNS = 10
MAX_TURN_CHARS = 2000


class ChatTurn(BaseModel):
    """One earlier message of the conversation (short text only)."""

    role: Literal["analyst", "assistant"]
    text: str = Field(max_length=MAX_TURN_CHARS)


class ChatRequest(BaseModel):
    """Body of POST /chat: a follow-up question about one report.

    The API stores nothing, so the client sends the whole report back with
    each question. It is validated with the same rules as /analyze output.
    """

    conversation_id: str = Field(pattern=r"^[A-Za-z0-9-]{1,64}$")
    report: IncidentReport
    question: str = Field(min_length=1)
    language: Literal["fr", "en", "both"] = "both"
    history: list[ChatTurn] = Field(default_factory=list, max_length=MAX_HISTORY_TURNS)

    @field_validator("question")
    @classmethod
    def check_question(cls, question: str) -> str:
        if not question.strip():
            raise ValueError("question is empty")
        if len(question) > get_settings().max_question_chars:
            raise ValueError("question is too long")
        return question


class ChatResponse(BaseModel):
    """Answer to a chat question, in both languages, with its sources.

    `topic` says which part of the report the answer is about; the UI uses
    it to suggest sensible next questions. "other" is for future engines.
    """

    answer: BilingualText
    sources: list[Source]
    topic: Literal[
        "summary",
        "hypotheses",
        "missing",
        "verify",
        "confidence",
        "benign",
        "recommendations",
        "impact",
        "other",
    ] = "other"


# ---------------------------------------------------------------------------
# Knowledge search (POST /retrieve, S3-07)
# ---------------------------------------------------------------------------

MAX_TOP_K = 20
DEFAULT_TOP_K = 5
ALL_SOURCES: list[Literal["attack", "sigma"]] = ["attack", "sigma"]
EvidenceStatus = Literal["supported", "weak", "none"]


class RetrieveRequest(BaseModel):
    """Body of POST /retrieve: search the knowledge base for a text OR an alert.

    Unknown fields are refused (a typo like "topK" must not be silently
    ignored). The query and the alert are untrusted data: they are only
    used as search text, never executed.
    """

    model_config = ConfigDict(extra="forbid")

    query: str | None = None
    alert: dict[str, Any] | None = None
    # Format of `alert`, same values as /analyze. Not used with `query`.
    source: AlertSource = "sysmon"
    # strict: "5", 1.5 or true are refused instead of being converted.
    top_k: int = Field(default=DEFAULT_TOP_K, ge=1, le=MAX_TOP_K, strict=True)
    sources: list[Literal["attack", "sigma"]] = Field(
        default_factory=lambda: list(ALL_SOURCES), min_length=1
    )

    @field_validator("query")
    @classmethod
    def check_query(cls, query: str | None) -> str | None:
        if query is None:
            return None
        if not query.strip():
            raise ValueError("query is empty")
        if len(query) > get_settings().max_query_chars:
            raise ValueError("query is too long")
        return query

    @field_validator("sources")
    @classmethod
    def unique_sources(cls, sources: list[str]) -> list[str]:
        return list(dict.fromkeys(sources))  # ["attack", "attack"] -> ["attack"]

    @model_validator(mode="after")
    def query_or_alert(self) -> "RetrieveRequest":
        if (self.query is None) == (self.alert is None):
            raise ValueError("send exactly one of 'query' or 'alert'")
        if self.alert is not None and self.source == "normalized":
            validate_normalized(self.alert)
        return self


class RetrieveResult(BaseModel):
    """One document found by the search.

    type / id / version are the same fields as Source, so a result can be
    cited in report.sources as it is (see as_source()).
    """

    rank: int = Field(ge=1)
    type: Literal["attack", "sigma"]
    id: str
    version: str
    title: str
    score: (
        float  # higher = more relevant; the scale depends on the retriever (no fixed threshold yet)
    )
    snippet: str
    tags: list[str]
    link: str | None = None
    verification_status: Literal["verified", "unverified"] | None = None  # Sigma only
    limitations: str | None = None  # Sigma only

    @model_validator(mode="after")
    def check_by_type(self) -> "RetrieveResult":
        if self.type == "attack":
            if not re.fullmatch(MITRE_ID_PATTERN, self.id):
                raise ValueError("ATT&CK result needs a MITRE id")
            if self.link is not None and self.link != attack_link(self.id):
                raise ValueError("ATT&CK link must be the official attack.mitre.org page")
            if self.verification_status is not None or self.limitations is not None:
                raise ValueError("verification_status and limitations are for Sigma rules only")
        else:
            if self.verification_status is None:
                raise ValueError("Sigma result needs a verification_status")
            if self.link is not None:
                raise ValueError(
                    "Sigma links are not enabled yet: no rule has been evaluated (S2-05)"
                )
        return self

    def as_source(self) -> Source:
        """This result as a report citation."""
        return Source(type=self.type, id=self.id, version=self.version)


class RetrieveResponse(BaseModel):
    """Answer of POST /retrieve: ranked results, best first."""

    query_used: str  # the text really searched (explainable query)
    corpus_version: str
    # ATT&CK version of the indexed corpus ("20.0" for the S2-06 export); None for the fake corpus.
    attack_version: str | None = None
    results: list[RetrieveResult]
    omitted_artifacts: list[str] = Field(
        default_factory=list,
        description=(
            "Normalized alert fields omitted by whole-artifact query fitting (names only). "
            "Empty for text queries and sysmon/json alerts; does not report their truncation."
        ),
    )
    # Set only by a retriever with a calibrated score scale (S3-06). Omitted
    # from the HTTP response when None, so the fake retriever's format is unchanged.
    evidence_status: EvidenceStatus | None = Field(
        default=None,
        description=(
            "Evidence gate outcome: 'supported' citations are allowed; 'weak' and "
            "'none' return no results and an abstention_reason. None = not assessed."
        ),
    )
    abstention_reason: BilingualText | None = Field(
        default=None,
        description="Bilingual explanation when evidence_status is 'weak' or 'none'.",
    )

    @model_validator(mode="after")
    def controlled_evidence(self) -> "RetrieveResponse":
        """A weak/none answer can never carry citations; a supported one must."""
        if self.evidence_status in ("weak", "none"):
            if self.results:
                raise ValueError("weak or none evidence must not return citations")
            if self.abstention_reason is None:
                raise ValueError("weak or none evidence needs an abstention_reason")
        elif self.evidence_status == "supported":
            if not self.results:
                raise ValueError("supported evidence must return at least one citation")
            if self.abstention_reason is not None:
                raise ValueError("supported evidence has no abstention_reason")
        return self

    @model_validator(mode="after")
    def ranked_best_first(self) -> "RetrieveResponse":
        if [r.rank for r in self.results] != list(range(1, len(self.results) + 1)):
            raise ValueError("ranks must be 1, 2, 3...")
        scores = [r.score for r in self.results]
        if scores != sorted(scores, reverse=True):
            raise ValueError("results must be sorted best first")
        return self
