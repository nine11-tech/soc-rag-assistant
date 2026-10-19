"""Pydantic models for the API: what the client sends and what we return.

These models are the "contract" between the API and its users (UI, tests,
other teams). The real RAG pipeline must keep returning this same shape.
"""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

from .settings import get_settings

# Size, nesting depth and content type of the request body are checked
# before parsing, by the middleware in limits.py (see settings.py for the values).

# A MITRE ATT&CK technique id: "T" + 4 digits, optionally "." + 3 digits.
# Examples: T1059 (technique) or T1059.001 (sub-technique).
MITRE_ID_PATTERN = r"^T\d{4}(\.\d{3})?$"


# ---------------------------------------------------------------------------
# Request
# ---------------------------------------------------------------------------


class AnalyzeRequest(BaseModel):
    """Body of POST /analyze."""

    source: Literal["sysmon", "json"]
    language: Literal["fr", "en", "both"] = "both"
    alert: dict[str, Any]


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
        "summary", "hypotheses", "missing", "verify", "confidence",
        "benign", "recommendations", "impact", "other",
    ] = "other"
