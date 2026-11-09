"""Sysmon evidence across parser, analysis, retrieval, bilingual chat and version."""

from collections.abc import Iterable
from datetime import datetime
from typing import Any

from fastapi.testclient import TestClient

from api.schemas import ChatResponse, IncidentReport, PipelineVersion, RetrieveResponse, Source
from ingestion.sysmon import ParsedSysmonEvent


def _citations(sources: Iterable[Source]) -> set[tuple[str, str, str]]:
    return {(source.type, source.id, source.version) for source in sources}


def _analyze(client: TestClient, alert: dict[str, Any]) -> IncidentReport:
    response = client.post(
        "/analyze", json={"source": "normalized", "language": "both", "alert": alert}
    )
    assert response.status_code == 200, response.text
    return IncidentReport.model_validate(response.json())


def _retrieve(client: TestClient, alert: dict[str, Any]) -> RetrieveResponse:
    response = client.post("/retrieve", json={"source": "normalized", "alert": alert, "top_k": 20})
    assert response.status_code == 200, response.text
    return RetrieveResponse.model_validate(response.json())


def _ask(client: TestClient, report: IncidentReport, question: str, language: str) -> ChatResponse:
    response = client.post(
        "/chat",
        json={
            "conversation_id": "s3-09-contract-flow",
            "report": report.model_dump(mode="json"),
            "question": question,
            "language": language,
            "history": [],
        },
    )
    assert response.status_code == 200, response.text
    return ChatResponse.model_validate(response.json())


def _assert_missing_chat(client: TestClient, report: IncidentReport) -> None:
    assert report.missing_evidence
    for language, question in (
        ("fr", "Quelles preuves manquent ?"),
        ("en", "What evidence is missing?"),
    ):
        chat = _ask(client, report, question, language)
        assert chat.topic == "missing"
        assert _citations(chat.sources) == _citations(report.sources)
        for item in report.missing_evidence:
            assert item.fr and item.fr in chat.answer.fr
            assert item.en and item.en in chat.answer.en


def test_powershell_evidence_remains_consistent_across_endpoints(
    integration_client: TestClient,
    raw_sysmon_events: dict[str, dict[str, Any]],
    parsed_sysmon_events: dict[str, ParsedSysmonEvent],
    normalized_sysmon_alerts: dict[str, dict[str, Any]],
) -> None:
    raw = raw_sysmon_events["powershell"]["Event"]
    parsed = parsed_sysmon_events["powershell"]
    alert = normalized_sysmon_alerts["powershell"]
    # Follow the original observable values all the way into the report.
    expected = {
        "event_id": raw["System"]["EventID"],
        "host": raw["System"]["Computer"],
        "user": raw["EventData"]["User"],
        "image": raw["EventData"]["Image"],
        "parent_image": raw["EventData"]["ParentImage"],
        "command_line": raw["EventData"]["CommandLine"],
    }
    assert expected.items() <= alert.items()
    assert datetime.fromisoformat(alert["time"]) == datetime.fromisoformat(
        raw["System"]["TimeCreated"]["@SystemTime"]
    )
    assert parsed.alert.missing_fields == ("parent_command_line",)
    assert {"missing_fields", "completeness", "parent_command_line"}.isdisjoint(alert)

    report = _analyze(integration_client, alert)
    assert {fact.field: fact.value for fact in report.observed_facts} == {
        field: str(value) for field, value in alert.items()
    }
    assert report.abstained is False and report.abstention_reason is None
    assert [(h.mitre_id, h.confidence) for h in report.hypotheses] == [("T1059.001", "low")]
    assert report.recommendations
    assert all(item.requires_analyst_approval is True for item in report.recommendations)
    assert any(
        "parent_command_line" in item.fr and "parent_command_line" in item.en
        for item in report.missing_evidence
    )
    for summary in (report.summary.fr, report.summary.en):
        assert "inventory.ps1" in summary and "explorer.exe" in summary

    retrieval = _retrieve(integration_client, alert)
    assert retrieval.query_used
    report_sources = _citations(report.sources)
    retrieved_sources = _citations(result.as_source() for result in retrieval.results)
    assert report_sources and report_sources <= retrieved_sources
    assert any(source.type == "attack" and source.id == "T1059.001" for source in report.sources)
    assert report.pipeline_version.corpus_version == retrieval.corpus_version

    _assert_missing_chat(integration_client, report)
    attack_sources = _citations(source for source in report.sources if source.type == "attack")
    hypothesis = report.hypotheses[0]
    for topic, questions in (
        ("hypotheses", (("fr", "Pourquoi cette technique MITRE ?"), ("en", "Why this technique?"))),
        (
            "confidence",
            (
                ("fr", "Qu'est-ce qui change la confiance ?"),
                ("en", "What would change the confidence?"),
            ),
        ),
    ):
        for language, question in questions:
            chat = _ask(integration_client, report, question, language)
            assert chat.topic == topic
            assert _citations(chat.sources) == attack_sources
            assert hypothesis.mitre_id in chat.answer.fr and hypothesis.mitre_id in chat.answer.en
            assert "faible" in chat.answer.fr and "low" in chat.answer.en
            if topic == "hypotheses":
                assert hypothesis.justification.fr in chat.answer.fr
                assert hypothesis.justification.en in chat.answer.en
                for label in hypothesis.evidence:
                    assert label in chat.answer.fr and label in chat.answer.en
            else:
                assert report.missing_evidence[0].fr in chat.answer.fr
                assert report.missing_evidence[0].en in chat.answer.en

    response = integration_client.get("/version")
    assert response.status_code == 200, response.text
    assert report.pipeline_version == PipelineVersion.model_validate(response.json())


def test_incomplete_sysmon_keeps_abstention_and_missing_evidence_consistent(
    integration_client: TestClient,
    raw_sysmon_events: dict[str, dict[str, Any]],
    parsed_sysmon_events: dict[str, ParsedSysmonEvent],
    normalized_sysmon_alerts: dict[str, dict[str, Any]],
) -> None:
    raw = raw_sysmon_events["incomplete"]["Event"]
    parsed = parsed_sysmon_events["incomplete"]
    alert = normalized_sysmon_alerts["incomplete"]
    assert alert["event_id"] == raw["System"]["EventID"] == 13
    assert parsed.alert.missing_fields == ("user",)
    assert "user" not in alert
    assert parsed.source_event_data["TargetObject"] == raw["EventData"]["TargetObject"]
    assert "TargetObject" not in alert and "target_object" not in alert
    assert {"missing_fields", "completeness"}.isdisjoint(alert)

    report = _analyze(integration_client, alert)
    assert report.abstained is True
    assert report.abstention_reason is not None
    assert report.abstention_reason.fr and report.abstention_reason.en
    assert report.hypotheses == [] and report.sources == []
    assert {fact.field: fact.value for fact in report.observed_facts} == {
        field: str(value) for field, value in alert.items()
    }
    assert any("user" in item.fr and "user" in item.en for item in report.missing_evidence)
    assert "Preuves insuffisantes" in report.summary.fr
    assert "Not enough evidence" in report.summary.en

    retrieval = _retrieve(integration_client, alert)
    assert retrieval.query_used == 'event_id=13 | host="SOC-LAB-01"'
    assert retrieval.results == []
    assert _citations(report.sources) <= _citations(
        result.as_source() for result in retrieval.results
    )
    assert report.pipeline_version.corpus_version == retrieval.corpus_version
    _assert_missing_chat(integration_client, report)
