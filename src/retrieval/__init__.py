"""Retrieval engines used behind the API ``Retriever`` interface (Sprint 3)."""

from .dense import (
    ActiveIndex,
    DenseResult,
    DenseRetrievalError,
    DenseRetriever,
    load_active_index,
)
from .no_evidence import (
    EvidenceDecision,
    EvidenceStatus,
    apply_evidence_gate,
    assess_evidence,
    select_citations,
)

__all__ = [
    "ActiveIndex",
    "DenseResult",
    "DenseRetrievalError",
    "DenseRetriever",
    "EvidenceDecision",
    "EvidenceStatus",
    "apply_evidence_gate",
    "assess_evidence",
    "load_active_index",
    "select_citations",
]
