"""Exercise real API entry points, including sensitive backend failures."""

import asyncio
import json
import logging

import pytest
from fastapi.testclient import TestClient
from starlette.requests import Request

from api import main
from api.errors import ApiTimeoutError, _on_unexpected_error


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
    assert "SECRET" not in caplog.text
    assert "user@example.com" not in caplog.text
    assert all(row.exc_info is None for row in caplog.records)
