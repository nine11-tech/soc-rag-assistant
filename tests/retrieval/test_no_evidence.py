"""S3-06: controlled response when retrieval has no sufficient source.

Threshold tests are deterministic. Integration tests use the locally built
index and are skipped on a fresh clone/CI, like the S3-01 tests.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from api import main
from api.fake_corpus import ATTACK_TECHNIQUES
from api.retriever import FakeRetriever, Retriever
from api.schemas import BilingualText, RetrieveResponse, RetrieveResult
from api.triage_orchestrator import EVIDENCE_LIMITATION, behavior_evidence_text, triage
from ingestion.query_builder import ArtifactKind, QueryArtifact
from retrieval.dense import DenseRetriever
from retrieval.no_evidence import (
    DEFAULT_CITATION_SCORE,
    DEFAULT_SUPPORTED_SCORE,
    DEFAULT_WEAK_SCORE,
    LOW_SCORE_REASON,
    NO_SOURCE_REASON,
    UNSUPPORTED_RESULTS_REASON,
    WEAK_RESULTS_REASON,
    EvidenceStatus,
    apply_evidence_gate,
    assess_evidence,
    evidence_tokens,
    is_supporting_document,
    select_citations,
)

ROOT = Path(__file__).resolve().parents[2]
ACTIVE_INDEX = ROOT / "data" / "index" / "ACTIVE.json"
requires_index = pytest.mark.skipif(
    not ACTIVE_INDEX.is_file(),
    reason="data/index/ACTIVE.json is generated locally and not committed",
)


def test_evidence_reason_round_trips_in_capture_json() -> None:
    decision = assess_evidence([])
    captured = json.loads(json.dumps(decision.as_json()))
    assert captured["status"] == decision.status
    assert captured["sufficient"] is False
    assert BilingualText.model_validate(captured["reason"]) == decision.reason


LSASS_ALERT: dict[str, Any] = {
    "time": "2026-10-20T08:20:00+00:00",
    "event_id": 10,
    "target_image": "C:\\Windows\\System32\\lsass.exe",
    "granted_access": "0x1010",
}
MAY_HOST_ALERT: dict[str, Any] = {
    **LSASS_ALERT,
    "image": "C:\\Temp\\tool.exe",
    "host": "MAY-LAB-01",
}
SC05_ALERT: dict[str, Any] = {
    "time": "2026-10-20T08:10:00+00:00",
    "event_id": 1,
    "host": "SOC-LAB-01",
    "user": "LAB\\analyst",
    "image": "C:\\Windows\\System32\\sc.exe",
    "parent_image": "C:\\Windows\\System32\\cmd.exe",
    "command_line": "sc.exe query SyntheticLabService",
}
MULTI_PATH_COMMAND = "powershell.exe -File C:\\Temp 2015\\tool.exe -Out C:\\Logs\\out.txt"
URL_LSASS_COMMAND = "https://example.com/report LSASS memory access"
URL_INJECTION_COMMAND = "https://example.com/Injection/2015"
ENCODED_PS_ALERT: dict[str, Any] = {
    "time": "2026-10-20T08:10:00+00:00",
    "event_id": 1,
    "image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "command_line": "powershell.exe -NoProfile -EncodedCommand SQBFAFgA",
}


def attack_result(
    rank: int,
    document_id: str,
    score: float,
    *,
    title: str | None = None,
    snippet: str = "indexed source text",
) -> RetrieveResult:
    return RetrieveResult(
        rank=rank,
        type="attack",
        id=document_id,
        version="20.0",
        title=title or f"Technique {document_id}",
        score=score,
        snippet=snippet,
        tags=[],
        link=None,
    )


def sigma_result(rank: int, rule_id: str, score: float, title: str) -> RetrieveResult:
    return RetrieveResult(
        rank=rank,
        type="sigma",
        id=rule_id,
        version="commit:f083329893e4f44869bf7d283c7aa001ad86a0cd",
        title=title,
        score=score,
        snippet="rule detection text",
        tags=["attack.execution"],
        link=None,
        verification_status="verified",
        limitations="Status is test, not stable.",
    )


def results(*scores: float) -> list[RetrieveResult]:
    return [
        attack_result(rank, f"T{1000 + rank:04d}", score)
        for rank, score in enumerate(scores, start=1)
    ]


class StubCalibratedRetriever(Retriever):
    """Deterministic calibrated retriever for API-level evidence tests."""

    corpus_version = "stub-1"
    attack_version = "20.0"
    score_semantics = "cosine_similarity"

    def __init__(self, retrieved: list[RetrieveResult]) -> None:
        self._retrieved = retrieved

    def retrieve(self, query_text: str, top_k: int, sources: list[str]) -> list[RetrieveResult]:
        return self._retrieved[:top_k]


def api_with(retrieved: list[RetrieveResult], monkeypatch: pytest.MonkeyPatch) -> TestClient:
    monkeypatch.setattr(main, "retriever", StubCalibratedRetriever(retrieved))
    return TestClient(main.app)


# ---------------------------------------------------------------------------
# Thresholds and statuses
# ---------------------------------------------------------------------------


def test_empty_retrieval_is_none_with_a_bilingual_reason() -> None:
    decision = assess_evidence([])

    assert decision.status is EvidenceStatus.NONE
    assert decision.sufficient is False
    assert decision.top_score is None
    assert decision.reason is not None
    assert decision.reason == NO_SOURCE_REASON
    assert decision.reason.fr.strip() and decision.reason.en.strip()
    assert select_citations([], decision) == []


def test_below_the_weak_floor_is_none() -> None:
    decision = assess_evidence(results(0.29))

    assert decision.status is EvidenceStatus.NONE
    assert decision.reason == LOW_SCORE_REASON
    assert select_citations(results(0.29), decision) == []


def test_weak_band_returns_no_citation() -> None:
    found = results(0.49)
    decision = assess_evidence(found)

    assert decision.status is EvidenceStatus.WEAK
    assert decision.sufficient is False
    assert decision.reason == WEAK_RESULTS_REASON
    assert select_citations(found, decision) == []


def test_boundaries_are_inclusive() -> None:
    assert assess_evidence(results(DEFAULT_WEAK_SCORE)).status is EvidenceStatus.WEAK
    supported = assess_evidence(
        results(DEFAULT_SUPPORTED_SCORE),
        evidence_text="T1001",
        allow_attack_identifiers=True,
    )
    assert supported.status is EvidenceStatus.SUPPORTED


def test_supported_answer_drops_the_weak_tail() -> None:
    found = results(0.60, 0.40, 0.34, DEFAULT_CITATION_SCORE)
    evidence = "T1001 T1002 T1004"
    decision = assess_evidence(found, evidence_text=evidence, allow_attack_identifiers=True)
    cited = select_citations(found, decision, evidence_text=evidence, allow_attack_identifiers=True)

    assert decision.status is EvidenceStatus.SUPPORTED
    assert decision.sufficient is True and decision.reason is None
    assert [item.score for item in cited] == [0.60, 0.40, DEFAULT_CITATION_SCORE]
    assert [item.rank for item in cited] == [1, 2, 3]  # filtered citations are re-ranked


def test_high_score_without_a_relevant_attack_document_is_weak() -> None:
    """A high-scoring but unrelated ATT&CK hit is a candidate, never a citation."""
    unrelated = attack_result(
        1,
        "T1546.012",
        0.60,
        title="Image File Execution Options Injection",
        snippet="Adversaries may execute malicious content through debuggers.",
    )
    evidence = 'target_image="C:\\Windows\\System32\\lsass.exe" | granted_access="0x1010"'

    decision = assess_evidence([unrelated], evidence_text=evidence)

    assert decision.status is EvidenceStatus.WEAK
    assert decision.sufficient is False
    assert decision.top_score == 0.60
    assert decision.reason == UNSUPPORTED_RESULTS_REASON
    assert select_citations([unrelated], decision, evidence_text=evidence) == []


def test_hostname_and_path_tokens_do_not_authorize_evidence() -> None:
    """MAY-LAB-01 / tool.exe must not match "may" or "tools" in prose."""
    unrelated = attack_result(
        1,
        "T1546.012",
        0.60,
        title="Image File Execution Options Injection",
        snippet="Adversaries may use tools and debuggers to load content.",
    )
    evidence = 'host="MAY-LAB-01" | image="C:\\Users\\Public\\upd.exe" | event_id=10'

    decision = assess_evidence([unrelated], evidence_text=evidence)

    assert decision.status is EvidenceStatus.WEAK
    assert decision.reason == UNSUPPORTED_RESULTS_REASON
    assert select_citations([unrelated], decision, evidence_text=evidence) == []


def test_path_segments_and_file_names_do_not_authorize_evidence() -> None:
    """A path containing Injection/2015 must not match title/prose text."""
    unrelated = attack_result(
        1,
        "T1546.012",
        0.60,
        title="Image File Execution Options Injection",
        snippet="Published in 2015; adversaries may use tools.",
    )
    evidence = 'image="C:\\Injection\\2015\\run.exe"'

    decision = assess_evidence([unrelated], evidence_text=evidence)

    assert decision.status is EvidenceStatus.WEAK
    assert decision.reason == UNSUPPORTED_RESULTS_REASON
    assert select_citations([unrelated], decision, evidence_text=evidence) == []


def test_paths_with_spaces_and_forward_slashes_do_not_authorize() -> None:
    unrelated = attack_result(
        1,
        "T1546.012",
        0.60,
        title="Image File Execution Options Injection",
        snippet="Published in 2015; adversaries may use tools.",
    )

    for evidence in (
        'image="C:\\Temp 2015\\tool.exe"',
        'image="C:/Injection/2015/run.exe"',
    ):
        decision = assess_evidence([unrelated], evidence_text=evidence)
        assert decision.status is EvidenceStatus.WEAK
        assert select_citations([unrelated], decision, evidence_text=evidence) == []


def test_relative_backslash_paths_do_not_authorize() -> None:
    unrelated = attack_result(
        1,
        "T1546.012",
        0.60,
        title="Image File Execution Options Injection",
        snippet="Adversaries may use tools.",
    )

    for evidence in (
        'image="Injection\\run.exe"',
        'image="Injection\\2015\\tool.exe"',
        'image=".\\Injection\\payload.exe"',
    ):
        decision = assess_evidence([unrelated], evidence_text=evidence)
        assert decision.status is EvidenceStatus.WEAK
        assert select_citations([unrelated], decision, evidence_text=evidence) == []


def test_relative_paths_with_spaces_do_not_authorize() -> None:
    unrelated = attack_result(
        1,
        "T1546.012",
        0.60,
        title="Image File Execution Options Injection",
        snippet="Adversaries may use tools.",
    )

    for evidence in (
        'image="Injection Folder/tool.exe"',
        'image="Injection Folder/2015/run.exe"',
    ):
        decision = assess_evidence([unrelated], evidence_text=evidence)
        assert decision.status is EvidenceStatus.WEAK
        assert select_citations([unrelated], decision, evidence_text=evidence) == []


def test_executable_looking_directory_is_not_evidence() -> None:
    powershell = attack_result(1, "T1059.001", 0.60, title="PowerShell")
    evidence = 'image="C:\\powershell.exe\\tool.exe"'

    assert "powershell" not in evidence_tokens(evidence)
    decision = assess_evidence([powershell], evidence_text=evidence)
    assert decision.status is EvidenceStatus.WEAK
    assert select_citations([powershell], decision, evidence_text=evidence) == []


def test_attack_id_in_alert_telemetry_does_not_authorize() -> None:
    related = attack_result(
        1,
        "T1003.001",
        0.60,
        title="LSASS Memory",
        snippet="[MITRE ATT&CK] T1003.001 — LSASS Memory",
    )
    evidence = 'command_line="C:\\Temp\\tool.exe --technique T1003.001"'

    assert "t1003_001" not in evidence_tokens(evidence)
    decision = assess_evidence([related], evidence_text=evidence)
    assert decision.status is EvidenceStatus.WEAK
    assert select_citations([related], decision, evidence_text=evidence) == []

    # An explicit analyst query may still use the id as a lookup.
    explicit = assess_evidence([related], evidence_text="T1003.001", allow_attack_identifiers=True)
    assert explicit.status is EvidenceStatus.SUPPORTED


def test_absolute_powershell_path_still_authorizes() -> None:
    powershell = attack_result(1, "T1059.001", 0.60, title="PowerShell")
    evidence = 'image="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"'

    decision = assess_evidence([powershell], evidence_text=evidence)

    assert decision.status is EvidenceStatus.SUPPORTED


def test_multiple_paths_preserve_the_powershell_observable() -> None:
    powershell = attack_result(1, "T1059.001", 0.60, title="PowerShell")
    evidence = 'command_line="powershell.exe -File C:\\Temp 2015\\tool.exe -Out C:\\Logs\\out.txt"'

    decision = assess_evidence([powershell], evidence_text=evidence)

    assert decision.status is EvidenceStatus.SUPPORTED


def test_url_removal_preserves_following_lsass_text() -> None:
    lsass = attack_result(1, "T1003.001", 0.60, title="LSASS Memory")
    evidence = 'command_line="https://example.com/report LSASS memory access"'

    assert evidence_tokens(evidence) == {"lsass", "memory"}
    decision = assess_evidence([lsass], evidence_text=evidence)
    assert decision.status is EvidenceStatus.SUPPORTED


def test_url_path_fragments_do_not_authorize() -> None:
    unrelated = attack_result(
        1,
        "T1546.012",
        0.60,
        title="Image File Execution Options Injection",
        snippet="Adversaries may use tools.",
    )
    evidence = 'command_line="https://example.com/Injection/2015"'

    decision = assess_evidence([unrelated], evidence_text=evidence)

    assert decision.status is EvidenceStatus.WEAK
    assert select_citations([unrelated], decision, evidence_text=evidence) == []


def test_generic_numbers_do_not_authorize_evidence() -> None:
    unrelated = attack_result(
        1,
        "T1546.012",
        0.60,
        title="Technique 2015",
        snippet="Published in 2015.",
    )

    decision = assess_evidence([unrelated], evidence_text='command_line="2015"')

    assert evidence_tokens("2015") == set()
    assert decision.status is EvidenceStatus.WEAK
    assert select_citations([unrelated], decision, evidence_text="2015") == []


def test_meaningful_executable_paths_still_authorize_evidence() -> None:
    lsass = attack_result(1, "T1003.001", 0.60, title="LSASS Memory")
    powershell = attack_result(1, "T1059.001", 0.60, title="PowerShell")

    lsass_decision = assess_evidence(
        [lsass], evidence_text='target_image="C:\\Windows\\System32\\lsass.exe"'
    )
    powershell_decision = assess_evidence(
        [powershell],
        evidence_text='image="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"',
    )

    assert lsass_decision.status is EvidenceStatus.SUPPORTED
    assert powershell_decision.status is EvidenceStatus.SUPPORTED


def test_attack_id_suffixes_are_not_confused() -> None:
    wrong = attack_result(
        1,
        "T1003.006",
        0.60,
        title="DCSync",
        snippet="[MITRE ATT&CK] T1003.006 — DCSync",
    )
    right = attack_result(
        2,
        "T1003.001",
        0.60,
        title="LSASS Memory",
        snippet="[MITRE ATT&CK] T1003.001 — LSASS Memory",
    )

    assert evidence_tokens("T1003.001") == set()  # telemetry is scrubbed
    assert evidence_tokens("T1003.001", allow_attack_identifiers=True) == {"t1003_001"}
    assert evidence_tokens("T1003.006", allow_attack_identifiers=True) == {"t1003_006"}
    assert is_supporting_document(right, "T1003.001", allow_attack_identifiers=True)
    assert not is_supporting_document(wrong, "T1003.001", allow_attack_identifiers=True)

    decision = assess_evidence([wrong], evidence_text="T1003.001", allow_attack_identifiers=True)
    assert decision.status is EvidenceStatus.WEAK
    assert (
        select_citations(
            [wrong],
            decision,
            evidence_text="T1003.001",
            allow_attack_identifiers=True,
        )
        == []
    )


def test_specific_observable_still_authorizes_evidence() -> None:
    related = attack_result(1, "T1003.001", 0.60, title="LSASS Memory")
    evidence = 'command_line="lsass memory read"'

    decision = assess_evidence([related], evidence_text=evidence)

    assert decision.status is EvidenceStatus.SUPPORTED
    assert [item.id for item in select_citations([related], decision, evidence_text=evidence)] == [
        "T1003.001"
    ]


def test_identifier_token_in_the_document_still_authorizes_evidence() -> None:
    related = attack_result(
        1,
        "T1003.001",
        0.60,
        title="LSASS Memory",
        snippet="Access mask 0x1010 is discussed in this source.",
    )
    evidence = 'granted_access="0x1010"'

    decision = assess_evidence([related], evidence_text=evidence)

    assert decision.status is EvidenceStatus.SUPPORTED


def test_identity_and_event_artifacts_are_excluded_from_evidence() -> None:
    artifacts = (
        QueryArtifact("host", ArtifactKind.IDENTITY, "MAY-LAB-01"),
        QueryArtifact("user", ArtifactKind.IDENTITY, "CORP\\analyst"),
        QueryArtifact("event_id", ArtifactKind.EVENT, 10),
        QueryArtifact("target_image", ArtifactKind.PROCESS, "C:\\Windows\\System32\\lsass.exe"),
    )

    text = behavior_evidence_text(artifacts)

    assert "MAY-LAB-01" not in text and "event_id" not in text
    assert "lsass" in text


def test_destination_hostname_is_excluded_from_normalized_evidence() -> None:
    artifacts = (
        QueryArtifact(
            "network.destination_hostname",
            ArtifactKind.NETWORK,
            "INJECTION-2015",
        ),
    )

    assert behavior_evidence_text(artifacts) == ""


def test_sigma_never_supports_a_decision_or_gets_cited() -> None:
    sigma = sigma_result(
        1, "ca2092a1-c273-4878-9b4b-0d60115bf5ea", 0.90, "Suspicious Encoded PowerShell"
    )
    attack = attack_result(2, "T1059.001", 0.60, title="PowerShell")
    evidence = "powershell encoded command"

    sigma_only = assess_evidence([sigma], evidence_text=evidence)
    assert sigma_only.status is EvidenceStatus.WEAK
    assert sigma_only.reason == UNSUPPORTED_RESULTS_REASON
    assert select_citations([sigma], sigma_only, evidence_text=evidence) == []

    mixed = assess_evidence([sigma, attack], evidence_text=evidence)
    assert mixed.status is EvidenceStatus.SUPPORTED
    cited = select_citations([sigma, attack], mixed, evidence_text=evidence)
    assert [item.id for item in cited] == ["T1059.001"]
    assert [item.rank for item in cited] == [1]


def test_fake_keyword_scores_are_not_gated() -> None:
    found = results(0.09)
    gated, decision = apply_evidence_gate(found, "keyword_fraction")

    assert gated == found and decision is None


def test_sigma_first_does_not_veto_independently_supported_synthetic_reference() -> None:
    found = [
        sigma_result(1, "synthetic-rule", 0.55, "Synthetic marker detection"),
        attack_result(2, "T9999", 0.51, title="SyntheticMarker"),
    ]
    citations, decision = apply_evidence_gate(
        found, "cosine_similarity", evidence_text="SyntheticMarker"
    )
    assert decision is not None and decision.sufficient
    assert [item.id for item in citations] == ["T9999"]


def test_calibrated_scores_are_gated() -> None:
    gated, decision = apply_evidence_gate(results(0.49), "cosine_similarity")

    assert gated == [] and decision is not None
    assert decision.status is EvidenceStatus.WEAK


def test_invalid_thresholds_are_refused() -> None:
    with pytest.raises(ValueError):
        assess_evidence(results(0.5), weak_score=0.6, supported_score=0.5)
    with pytest.raises(ValueError):
        assess_evidence(results(0.5), supported_score=1.5)
    with pytest.raises(ValueError):
        assess_evidence(results(0.5), citation_score=0.9)


@pytest.mark.parametrize("lookup_kind", ["title", "identifier"])
def test_explicit_schtasks_lookup_preserves_relevance(
    monkeypatch: pytest.MonkeyPatch, lookup_kind: str
) -> None:
    reference = next(item for item in ATTACK_TECHNIQUES if "schtasks" in item["keywords"])
    hit = attack_result(
        1,
        reference["id"],
        0.80,
        title=reference["title"],
        snippet=f"Independent lookup reference {reference['id']}",
    )
    client = api_with([hit], monkeypatch)
    query = "Scheduled Task schtasks" if lookup_kind == "title" else f"schtasks {reference['id']}"

    response = client.post("/retrieve", json={"query": query, "top_k": 5})

    assert response.status_code == 200
    body = response.json()
    assert body["evidence_status"] == "supported"
    assert [item["id"] for item in body["results"]] == [reference["id"]]


# ---------------------------------------------------------------------------
# Contract-level guarantee: no citation without support
# ---------------------------------------------------------------------------


def test_response_refuses_citations_on_weak_evidence() -> None:
    with pytest.raises(ValidationError):
        RetrieveResponse(
            query_used="q",
            corpus_version="idx",
            results=[attack_result(1, "T1059.001", 0.4)],
            evidence_status="weak",
            abstention_reason=WEAK_RESULTS_REASON,
        )


def test_response_refuses_weak_evidence_without_a_reason() -> None:
    with pytest.raises(ValidationError):
        RetrieveResponse(
            query_used="q",
            corpus_version="idx",
            results=[],
            evidence_status="none",
        )


def test_response_refuses_supported_evidence_without_a_citation() -> None:
    with pytest.raises(ValidationError):
        RetrieveResponse(
            query_used="q",
            corpus_version="idx",
            results=[],
            evidence_status="supported",
        )


# ---------------------------------------------------------------------------
# Integration through triage and HTTP (needs the local index)
# ---------------------------------------------------------------------------


@requires_index
def test_ambiguous_alert_gets_a_controlled_response() -> None:
    retriever = DenseRetriever.from_active_index()

    result = triage(SC05_ALERT, "normalized", retriever)

    assert result.evidence is not None
    assert result.evidence.status is EvidenceStatus.WEAK
    assert result.evidence.sufficient is False
    assert result.results == () and result.candidate_techniques == ()
    assert EVIDENCE_LIMITATION in result.limitations
    assert result.evidence.reason is not None and result.evidence.reason.en


@requires_index
def test_supported_query_still_returns_grounded_sources() -> None:
    retriever = DenseRetriever.from_active_index()
    query = "LSASS process memory access for credential dumping"

    found = retriever.retrieve(query, 5, ["attack", "sigma"])
    gated, decision = apply_evidence_gate(found, retriever.score_semantics, evidence_text=query)

    assert decision is not None
    assert decision.status is EvidenceStatus.SUPPORTED
    assert gated
    assert all(item.type == "attack" for item in gated)
    assert all(item.score >= DEFAULT_CITATION_SCORE for item in gated)
    assert "T1003.001" in {item.id for item in gated}
    assert {item.id for item in gated} <= {item.id for item in found}


@requires_index
def test_high_scoring_but_irrelevant_attack_abstains() -> None:
    """The LSASS alert's top hit is a high-scoring unrelated ATT&CK technique."""
    retriever = DenseRetriever.from_active_index()

    result = triage(LSASS_ALERT, "normalized", retriever)

    assert result.evidence is not None
    assert result.evidence.top_score is not None
    assert result.evidence.top_score >= DEFAULT_SUPPORTED_SCORE
    assert result.evidence.status is EvidenceStatus.WEAK
    assert result.evidence.reason == UNSUPPORTED_RESULTS_REASON
    assert result.results == () and result.candidate_techniques == ()


@requires_index
def test_high_scoring_unrelated_attack_with_hostname_abstains() -> None:
    """Regression: MAY-LAB-01 alone must not turn an unrelated hit into support."""
    retriever = DenseRetriever.from_active_index()

    result = triage(MAY_HOST_ALERT, "normalized", retriever)

    assert result.evidence is not None
    assert result.evidence.top_score is not None
    assert result.evidence.top_score >= DEFAULT_SUPPORTED_SCORE
    assert result.evidence.status is EvidenceStatus.WEAK
    assert result.evidence.reason == UNSUPPORTED_RESULTS_REASON
    assert result.results == () and result.candidate_techniques == ()


@requires_index
def test_high_scoring_sigma_alert_abstains() -> None:
    """An encoded-PowerShell alert raises a Sigma rule above 0.50, not evidence."""
    retriever = DenseRetriever.from_active_index()

    result = triage(ENCODED_PS_ALERT, "normalized", retriever)

    assert result.evidence is not None
    assert result.evidence.top_score is not None
    assert result.evidence.top_score >= DEFAULT_SUPPORTED_SCORE
    assert result.evidence.status is EvidenceStatus.WEAK
    assert result.evidence.reason == UNSUPPORTED_RESULTS_REASON
    assert result.results == () and result.candidate_techniques == ()


@requires_index
def test_off_domain_query_is_none_and_cites_nothing() -> None:
    retriever = DenseRetriever.from_active_index()
    query = "weather forecast for tomorrow in Paris"

    found = retriever.retrieve(query, 5, ["attack", "sigma"])
    gated, decision = apply_evidence_gate(found, retriever.score_semantics, evidence_text=query)

    assert decision is not None and decision.status is EvidenceStatus.NONE
    assert gated == []


@requires_index
def test_http_none_and_weak_have_no_citations(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(main, "retriever", DenseRetriever.from_active_index())
    client = TestClient(main.app)

    none = client.post("/retrieve", json={"query": "weather forecast for tomorrow in Paris"})
    assert none.status_code == 200
    body = none.json()
    assert body["evidence_status"] == "none"
    assert body["results"] == []
    assert body["abstention_reason"]["fr"] and body["abstention_reason"]["en"]

    ambiguous = client.post(
        "/retrieve",
        json={"source": "normalized", "alert": SC05_ALERT, "top_k": 5},
    )
    assert ambiguous.status_code == 200
    weak = ambiguous.json()
    assert weak["evidence_status"] == "weak"
    assert weak["results"] == []
    assert weak["abstention_reason"]["en"]


@requires_index
def test_http_high_scoring_unsupported_alerts_abstain(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(main, "retriever", DenseRetriever.from_active_index())
    client = TestClient(main.app)

    for alert in (LSASS_ALERT, MAY_HOST_ALERT, ENCODED_PS_ALERT):
        response = client.post(
            "/retrieve",
            json={"source": "normalized", "alert": alert, "top_k": 5},
        )
        assert response.status_code == 200
        body = response.json()
        assert body["evidence_status"] == "weak"
        assert body["results"] == []
        assert body["abstention_reason"]["en"]


@requires_index
def test_http_supported_query_returns_valid_citations(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(main, "retriever", DenseRetriever.from_active_index())
    client = TestClient(main.app)

    response = client.post(
        "/retrieve",
        json={"query": "LSASS process memory access for credential dumping", "top_k": 5},
    )

    assert response.status_code == 200
    body = response.json()
    assert body["evidence_status"] == "supported"
    assert "abstention_reason" not in body
    assert body["results"]
    assert all(item["type"] == "attack" for item in body["results"])
    assert all(item["score"] >= DEFAULT_CITATION_SCORE for item in body["results"])
    assert [item["rank"] for item in body["results"]] == list(range(1, len(body["results"]) + 1))


def test_http_windows_path_cannot_authorize_unrelated_attack(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    unrelated = attack_result(
        1,
        "T1546.012",
        0.60,
        title="Image File Execution Options Injection",
        snippet="Published in 2015; adversaries may use tools.",
    )
    client = api_with([unrelated], monkeypatch)

    response = client.post(
        "/retrieve",
        json={
            "source": "normalized",
            "alert": {
                "time": "2026-10-20T08:10:00+00:00",
                "event_id": 1,
                "image": "C:\\Injection\\2015\\run.exe",
            },
        },
    )

    body = response.json()
    assert body["evidence_status"] == "weak"
    assert body["results"] == []
    assert body["abstention_reason"]["en"]


@pytest.mark.parametrize(
    ("source", "alert"),
    [
        (
            "normalized",
            {
                "time": "2026-10-20T08:10:00+00:00",
                "event_id": 3,
                "network": {"destination_hostname": "INJECTION-2015"},
            },
        ),
        (
            "sysmon",
            {
                "EventID": 3,
                "DestinationHostname": "INJECTION-2015",
                "Image": "C:\\Windows\\System32\\svchost.exe",
            },
        ),
        (
            "json",
            {
                "EventID": 3,
                "DestinationHostname": "INJECTION-2015",
                "Image": "C:\\Windows\\System32\\svchost.exe",
            },
        ),
    ],
)
def test_http_destination_hostname_cannot_authorize(
    source: str, alert: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    unrelated = attack_result(
        1,
        "T1546.012",
        0.60,
        title="Image File Execution Options Injection",
        snippet="Adversaries may abuse hostnames such as injection-2015.",
    )
    client = api_with([unrelated], monkeypatch)

    response = client.post(
        "/retrieve",
        json={"source": source, "alert": alert},
    )

    body = response.json()
    assert body["evidence_status"] == "weak"
    assert body["results"] == []
    assert body["abstention_reason"]["en"]


def test_http_explicit_query_attack_id_is_not_confused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    wrong = attack_result(
        1,
        "T1003.006",
        0.60,
        title="DCSync",
        snippet="[MITRE ATT&CK] T1003.006 — DCSync",
    )
    client = api_with([wrong], monkeypatch)

    body = client.post("/retrieve", json={"query": "T1003.001"}).json()

    assert body["evidence_status"] == "weak"
    assert body["results"] == []


def test_http_explicit_query_attack_id_lookup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    right = attack_result(
        1,
        "T1003.001",
        0.60,
        title="LSASS Memory",
        snippet="[MITRE ATT&CK] T1003.001 — LSASS Memory",
    )
    client = api_with([right], monkeypatch)

    body = client.post("/retrieve", json={"query": "T1003.001"}).json()

    assert body["evidence_status"] == "supported"
    assert [item["id"] for item in body["results"]] == ["T1003.001"]


@pytest.mark.parametrize(
    ("source", "alert"),
    [
        (
            "normalized",
            {
                "time": "2026-10-20T08:10:00+00:00",
                "event_id": 1,
                "image": "Injection\\2015\\tool.exe",
            },
        ),
        ("sysmon", {"EventID": 1, "Image": "Injection\\run.exe"}),
        ("json", {"EventID": 1, "Image": ".\\Injection\\payload.exe"}),
    ],
)
def test_http_relative_paths_do_not_authorize(
    source: str, alert: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    unrelated = attack_result(
        1,
        "T1546.012",
        0.60,
        title="Image File Execution Options Injection",
        snippet="Adversaries may use tools.",
    )
    client = api_with([unrelated], monkeypatch)

    body = client.post("/retrieve", json={"source": source, "alert": alert}).json()

    assert body["evidence_status"] == "weak"
    assert body["results"] == []


@pytest.mark.parametrize(
    ("source", "alert"),
    [
        (
            "normalized",
            {
                "time": "2026-10-20T08:10:00+00:00",
                "event_id": 1,
                "image": "Injection Folder/tool.exe",
            },
        ),
        ("sysmon", {"EventID": 1, "Image": "Injection Folder/tool.exe"}),
        ("json", {"EventID": 1, "Image": "Injection Folder/tool.exe"}),
    ],
)
def test_http_relative_path_with_spaces_does_not_authorize(
    source: str, alert: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    unrelated = attack_result(
        1,
        "T1546.012",
        0.60,
        title="Image File Execution Options Injection",
        snippet="Adversaries may use tools.",
    )
    client = api_with([unrelated], monkeypatch)

    body = client.post("/retrieve", json={"source": source, "alert": alert}).json()

    assert body["evidence_status"] == "weak"
    assert body["results"] == []


@pytest.mark.parametrize(
    ("source", "alert"),
    [
        (
            "normalized",
            {
                "time": "2026-10-20T08:10:00+00:00",
                "event_id": 1,
                "image": "C:\\powershell.exe\\tool.exe",
            },
        ),
        ("sysmon", {"EventID": 1, "Image": "C:\\powershell.exe\\tool.exe"}),
        ("json", {"EventID": 1, "Image": "C:\\powershell.exe\\tool.exe"}),
    ],
)
def test_http_executable_looking_directory_does_not_authorize(
    source: str, alert: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    powershell = attack_result(1, "T1059.001", 0.60, title="PowerShell")
    client = api_with([powershell], monkeypatch)

    body = client.post("/retrieve", json={"source": source, "alert": alert}).json()

    assert body["evidence_status"] == "weak"
    assert body["results"] == []


@pytest.mark.parametrize(
    ("source", "alert"),
    [
        (
            "normalized",
            {
                "time": "2026-10-20T08:10:00+00:00",
                "event_id": 1,
                "image": "C:\\Windows\\System32\\cmd.exe",
                "command_line": "cmd.exe /c echo T1003.001",
            },
        ),
        (
            "sysmon",
            {
                "EventID": 1,
                "Image": "C:\\Windows\\System32\\cmd.exe",
                "CommandLine": "cmd.exe /c echo T1003.001",
            },
        ),
        (
            "json",
            {
                "EventID": 1,
                "Image": "C:\\Windows\\System32\\cmd.exe",
                "CommandLine": "cmd.exe /c echo T1003.001",
            },
        ),
    ],
)
def test_http_attack_id_in_alert_telemetry_does_not_authorize(
    source: str, alert: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    related = attack_result(
        1,
        "T1003.001",
        0.60,
        title="LSASS Memory",
        snippet="[MITRE ATT&CK] T1003.001 — LSASS Memory",
    )
    client = api_with([related], monkeypatch)

    body = client.post("/retrieve", json={"source": source, "alert": alert}).json()

    assert body["evidence_status"] == "weak"
    assert body["results"] == []


@pytest.mark.parametrize(
    ("source", "alert"),
    [
        (
            "normalized",
            {
                "time": "2026-10-20T08:10:00+00:00",
                "event_id": 1,
                "command_line": MULTI_PATH_COMMAND,
            },
        ),
        ("sysmon", {"EventID": 1, "CommandLine": MULTI_PATH_COMMAND}),
        ("json", {"EventID": 1, "CommandLine": MULTI_PATH_COMMAND}),
    ],
)
def test_http_multiple_paths_preserve_powershell(
    source: str, alert: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    related = attack_result(1, "T1059.001", 0.60, title="PowerShell")
    client = api_with([related], monkeypatch)

    body = client.post("/retrieve", json={"source": source, "alert": alert}).json()

    assert body["evidence_status"] == "supported"
    assert [item["id"] for item in body["results"]] == ["T1059.001"]


@pytest.mark.parametrize(
    ("source", "alert"),
    [
        (
            "normalized",
            {
                "time": "2026-10-20T08:10:00+00:00",
                "event_id": 1,
                "command_line": URL_LSASS_COMMAND,
            },
        ),
        ("sysmon", {"EventID": 1, "CommandLine": URL_LSASS_COMMAND}),
        ("json", {"EventID": 1, "CommandLine": URL_LSASS_COMMAND}),
    ],
)
def test_http_url_preserves_following_lsass_text(
    source: str, alert: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    related = attack_result(1, "T1003.001", 0.60, title="LSASS Memory")
    client = api_with([related], monkeypatch)

    body = client.post("/retrieve", json={"source": source, "alert": alert}).json()

    assert body["evidence_status"] == "supported"
    assert [item["id"] for item in body["results"]] == ["T1003.001"]


@pytest.mark.parametrize(
    ("source", "alert"),
    [
        (
            "normalized",
            {
                "time": "2026-10-20T08:10:00+00:00",
                "event_id": 1,
                "command_line": URL_INJECTION_COMMAND,
            },
        ),
        ("sysmon", {"EventID": 1, "CommandLine": URL_INJECTION_COMMAND}),
        ("json", {"EventID": 1, "CommandLine": URL_INJECTION_COMMAND}),
    ],
)
def test_http_url_path_fragments_do_not_authorize(
    source: str, alert: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    unrelated = attack_result(
        1,
        "T1546.012",
        0.60,
        title="Image File Execution Options Injection",
        snippet="Adversaries may use tools.",
    )
    client = api_with([unrelated], monkeypatch)

    body = client.post("/retrieve", json={"source": source, "alert": alert}).json()

    assert body["evidence_status"] == "weak"
    assert body["results"] == []


@pytest.mark.parametrize(
    ("source", "alert"),
    [
        (
            "normalized",
            {
                "time": "2026-10-20T08:10:00+00:00",
                "event_id": 1,
                "image": "C:\\Temp 2015\\tool.exe",
            },
        ),
        (
            "sysmon",
            {"EventID": 1, "Image": "C:/Injection/2015/run.exe"},
        ),
        (
            "json",
            {"EventID": 1, "Image": "C:/Injection/2015/run.exe"},
        ),
    ],
)
def test_http_path_fragments_do_not_authorize(
    source: str, alert: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    unrelated = attack_result(
        1,
        "T1546.012",
        0.60,
        title="Image File Execution Options Injection",
        snippet="Published in 2015; adversaries may use tools.",
    )
    client = api_with([unrelated], monkeypatch)

    body = client.post("/retrieve", json={"source": source, "alert": alert}).json()

    assert body["evidence_status"] == "weak"
    assert body["results"] == []


@pytest.mark.parametrize(
    ("source", "alert"),
    [
        (
            "normalized",
            {
                "time": "2026-10-20T08:20:00+00:00",
                "event_id": 10,
                "target_image": "C:\\Windows\\System32\\lsass.exe",
            },
        ),
        (
            "sysmon",
            {"EventID": 10, "TargetImage": "C:\\Windows\\System32\\lsass.exe"},
        ),
        (
            "json",
            {"EventID": 10, "TargetImage": "C:\\Windows\\System32\\lsass.exe"},
        ),
    ],
)
def test_http_lsass_path_still_authorizes(
    source: str, alert: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    related = attack_result(
        1,
        "T1003.001",
        0.60,
        title="LSASS Memory",
        snippet="[MITRE ATT&CK] T1003.001 — LSASS Memory",
    )
    client = api_with([related], monkeypatch)

    body = client.post("/retrieve", json={"source": source, "alert": alert}).json()

    assert body["evidence_status"] == "supported"
    assert [item["id"] for item in body["results"]] == ["T1003.001"]


@pytest.mark.parametrize(
    ("source", "alert"),
    [
        (
            "normalized",
            {
                "time": "2026-10-20T08:10:00+00:00",
                "event_id": 1,
                "image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            },
        ),
        (
            "sysmon",
            {
                "EventID": 1,
                "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            },
        ),
        (
            "json",
            {
                "EventID": 1,
                "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            },
        ),
    ],
)
def test_http_powershell_path_still_authorizes(
    source: str, alert: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    related = attack_result(
        1,
        "T1059.001",
        0.60,
        title="PowerShell",
        snippet="[MITRE ATT&CK] T1059.001 — PowerShell",
    )
    client = api_with([related], monkeypatch)

    body = client.post("/retrieve", json={"source": source, "alert": alert}).json()

    assert body["evidence_status"] == "supported"
    assert [item["id"] for item in body["results"]] == ["T1059.001"]


@pytest.mark.parametrize(
    ("source", "alert"),
    [
        (
            "normalized",
            {
                "time": "2026-10-20T08:10:00+00:00",
                "event_id": 1,
                "command_line": "2015",
            },
        ),
        ("sysmon", {"EventID": 1, "CommandLine": "2015"}),
        ("json", {"EventID": 1, "CommandLine": "2015"}),
    ],
)
def test_http_generic_number_does_not_authorize(
    source: str, alert: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    unrelated = attack_result(
        1,
        "T1546.012",
        0.60,
        title="Technique 2015",
        snippet="Published in 2015.",
    )
    client = api_with([unrelated], monkeypatch)

    body = client.post("/retrieve", json={"source": source, "alert": alert}).json()

    assert body["evidence_status"] == "weak"
    assert body["results"] == []


def test_fake_retriever_response_keeps_its_contract(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(main, "retriever", FakeRetriever())
    client = TestClient(main.app)

    body = client.post("/retrieve", json={"query": "powershell"}).json()

    assert "evidence_status" not in body and "abstention_reason" not in body
    assert body["results"]
