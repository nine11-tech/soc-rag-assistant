"""Exercise real API entry points, including sensitive backend failures."""

import asyncio
import json
import logging

import pytest
from fastapi.testclient import TestClient
from starlette.requests import Request

from api import main
from api.errors import ApiTimeoutError, _on_unexpected_error
from generation.provider import ProviderError
from observability.monitoring import summarize
from observability.tracing import fingerprint
from tests.api.test_analyze import OfflineAnalysis, activate_real
from tests.generation.test_report import ALERT


def test_fallback_error_handler_never_logs_exception_or_path(
    caplog: pytest.LogCaptureFixture,
) -> None:
    request = Request({"type": "http", "method": "GET", "path": "/SECRET"})
    response = asyncio.run(_on_unexpected_error(request, RuntimeError("SECRET")))
    assert response.status_code == 500
    assert "SECRET" not in caplog.text
    assert all(row.exc_info is None for row in caplog.records)


def test_analyze_success(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO, logger="soc_assistant.trace")
    with TestClient(main.app) as client:
        response = client.post(
            "/analyze",
            json={
                "source": "sysmon",
                "alert": {
                    "Image": "powershell.exe",
                    "CommandLine": "powershell -enc SECRET",
                    "User": "user@example.com",
                },
            },
        )
    assert response.status_code == 200
    events = [
        json.loads(row.message) for row in caplog.records if row.name == "soc_assistant.trace"
    ]
    assert events[-1]["stage"] == "analyze"
    assert events[-1]["status"] == "ok"
    assert events[-1]["references"]
    assert "SECRET" not in caplog.text
    assert "user@example.com" not in caplog.text


def test_retrieve_trace_success(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO, logger="soc_assistant.trace")
    with TestClient(main.app) as client:
        response = client.post("/retrieve", json={"query": "powershell SECRET user@example.com"})
    assert response.status_code == 200
    events = [
        json.loads(row.message) for row in caplog.records if row.name == "soc_assistant.trace"
    ]
    assert [event["stage"] for event in events] == ["query_build", "retrieval"]
    assert events[1]["references"]
    assert events[0]["correlation_id"] == events[1]["correlation_id"]
    assert "SECRET" not in caplog.text
    assert "user@example.com" not in caplog.text


def test_retrieval_failure(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail(*args: object) -> None:
        raise RuntimeError("SECRET")

    monkeypatch.setattr(main.retriever, "retrieve", fail)
    caplog.set_level(logging.INFO, logger="soc_assistant.trace")
    with TestClient(main.app, raise_server_exceptions=False) as client:
        response = client.post("/retrieve", json={"query": "SECRET"})
    assert response.status_code == 500
    events = [
        json.loads(row.message) for row in caplog.records if row.name == "soc_assistant.trace"
    ]
    assert events[-1]["stage"] == "retrieval"
    assert events[-1]["status"] == "error"
    assert events[-1]["references"] == []
    assert "SECRET" not in caplog.text


@pytest.mark.parametrize("timeout", [False, True])
def test_analyze_failure_privacy(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch, timeout: bool
) -> None:
    def fail(*args: object) -> None:
        if timeout:
            raise ApiTimeoutError()
        raise RuntimeError("SECRET user@example.com Bearer TOKEN")

    monkeypatch.setattr(main.pipeline, "analyze", fail)
    caplog.set_level(logging.INFO, logger="soc_assistant.trace")
    with TestClient(main.app, raise_server_exceptions=False) as client:
        response = client.post(
            "/analyze", json={"source": "sysmon", "alert": {"CommandLine": "SECRET"}}
        )
    assert response.status_code == (504 if timeout else 500)
    events = [
        json.loads(row.message) for row in caplog.records if row.name == "soc_assistant.trace"
    ]
    assert events[-1]["status"] == "error"
    assert events[-1]["error_code"] == ("timeout" if timeout else "execution_error")
    summary = summarize(row.message for row in caplog.records if row.name == "soc_assistant.trace")
    assert summary["errors"]["timeout" if timeout else "execution_error"] == 1
    assert "SECRET" not in caplog.text
    assert "user@example.com" not in caplog.text
    assert all(row.exc_info is None for row in caplog.records)


@pytest.mark.parametrize("weak", [False, True])
def test_real_trace_uses_execution_metadata_and_only_accepted_citations(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch, weak: bool
) -> None:
    deps = OfflineAnalysis()
    deps.provider.output["summary"]["en"] = "private completion"
    activate_real(monkeypatch, deps)
    caplog.set_level(logging.INFO, logger="soc_assistant.trace")
    alert = {"DestinationHostname": "powershell"} if weak else {**ALERT, "user": "private alert"}
    with TestClient(main.app) as client:
        assert client.get("/version").json()["model_alias"] == "configured-model"
        response = client.post("/analyze", json={"source": "json", "alert": alert})
    assert response.status_code == 200
    report = response.json()
    model = "none-deterministic" if weak else deps.provider.model
    assert report["pipeline_version"]["model"] == model
    event = next(
        json.loads(row.message) for row in caplog.records if row.name == "soc_assistant.trace"
    )
    assert event["versions"] == {
        "analysis_mode": fingerprint("real"),
        "index_version": fingerprint("test-index"),
        **{key: fingerprint(value) for key, value in report["pipeline_version"].items()},
    }
    assert event["references"] == [
        {**source, "version": fingerprint(source["version"])} for source in report["sources"]
    ]
    for secret in ("private completion", "private alert", "configured-model", ALERT["CommandLine"]):
        assert secret not in caplog.text


def test_real_trace_sanitizes_backend_failure_and_subsequent_unavailability(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    deps = OfflineAnalysis()
    deps.provider.output = RuntimeError("private backend token and completion")
    activate_real(monkeypatch, deps)
    caplog.set_level(logging.INFO, logger="soc_assistant.trace")
    with TestClient(main.app) as client:
        payload = {"source": "json", "alert": ALERT}
        first = client.post("/analyze", json=payload)
        second = client.post("/analyze", json=payload)
    assert first.status_code == 500 and second.status_code == 503
    events = [
        json.loads(row.message) for row in caplog.records if row.name == "soc_assistant.trace"
    ]
    assert [event["error_code"] for event in events] == ["execution_error", "analysis_unavailable"]
    summary = summarize(row.message for row in caplog.records if row.name == "soc_assistant.trace")
    assert summary["errors"]["execution_error"] == 1
    assert summary["errors"]["analysis_unavailable"] == 1
    assert all("model" not in event["versions"] and not event["references"] for event in events)
    assert "private backend token and completion" not in caplog.text + first.text + second.text
    assert all(row.exc_info is None for row in caplog.records)


def test_context_budget_trace_has_only_sanitized_attribution(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    deps = OfflineAnalysis()
    deps.provider.output = ProviderError("context_budget_exceeded")
    activate_real(monkeypatch, deps)
    caplog.set_level(logging.INFO, logger="soc_assistant.trace")
    with TestClient(main.app) as client:
        alert = {**ALERT, "private": "private alert evidence"}
        response = client.post("/analyze", json={"source": "json", "alert": alert})
    assert response.status_code == 413
    event = next(
        json.loads(row.message) for row in caplog.records if row.name == "soc_assistant.trace"
    )
    assert event["error_code"] == "context_budget_exceeded"
    summary = summarize(row.message for row in caplog.records if row.name == "soc_assistant.trace")
    assert summary["errors"]["context_budget_exceeded"] == 1
    assert not event["references"] and "model" not in event["versions"]
    assert "private alert evidence" not in caplog.text + response.text


def test_busy_api_error_reaches_monitoring(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    deps = OfflineAnalysis()
    activate_real(monkeypatch, deps)
    monkeypatch.setattr(deps.service.slots, "locked", lambda: True)
    caplog.set_level(logging.INFO, logger="soc_assistant.trace")
    with TestClient(main.app) as client:
        response = client.post("/analyze", json={"source": "json", "alert": ALERT})
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "analysis_busy"
    summary = summarize(row.message for row in caplog.records if row.name == "soc_assistant.trace")
    assert summary["errors"]["analysis_busy"] == 1
