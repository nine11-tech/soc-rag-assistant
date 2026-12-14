"""Offline monitoring tests: only synthetic events and in-process API calls."""

from __future__ import annotations

import json
import logging

import pytest
from fastapi.testclient import TestClient

from api import main
from observability.monitoring import demo_lines, summarize
from observability.tracing import Trace, fingerprint


def test_demo_is_bounded_and_reports_synthetic_counts() -> None:
    summary = summarize(demo_lines())
    assert summary["counts"]["analysis_events"] == 3
    assert summary["counts"]["ok"] == 2
    assert summary["errors"]["timeout"] == 1
    assert summary["duration_ms"]["ok"] == {"n": 2, "mean": 10.0}
    assert summary["abstention"]["rate"] == 0.5
    assert summary["versions"]["corpus_version"]["state"] == "single"
    assert summary["feedback"]["status"] == "unavailable"


def test_missing_null_invalid_and_empty_denominators_are_distinct() -> None:
    events = [
        {"stage": "analyze", "status": "ok", "versions": {"corpus_version": None}},
        {"stage": "analyze", "status": "ok", "abstained": None, "duration_ms": None},
        {
            "stage": "analyze",
            "status": "ok",
            "abstained": "SECRET",
            "duration_ms": -1,
            "versions": {"corpus_version": "SECRET"},
        },
    ]
    result = summarize(json.dumps(row) for row in events)
    assert result["abstention"] == {
        "yes": 0,
        "no": 0,
        "missing": 1,
        "null": 1,
        "invalid": 1,
        "known_denominator": 0,
        "rate": None,
    }
    assert result["counts"]["duration_missing"] == 1
    assert result["counts"]["duration_null"] == 1
    assert result["counts"]["duration_invalid"] == 1
    assert result["versions"]["corpus_version"]["missing"] == 1
    assert result["versions"]["corpus_version"]["null"] == 1
    assert result["versions"]["corpus_version"]["invalid"] == 1
    assert result["duration_ms"]["ok"]["mean"] is None
    assert "SECRET" not in json.dumps(result)


def test_untrusted_input_and_mixed_versions_are_not_echoed() -> None:
    events = [
        {
            "stage": "analyze",
            "status": "error",
            "error_code": "SECRET user@example.com",
            "duration_ms": 2,
            "versions": {"index_version": fingerprint("v1")},
            "references": ["private"],
            "prompt": "SECRET",
            "response": "private",
        },
        {
            "stage": "analyze",
            "status": "error",
            "error_code": "analysis_busy",
            "duration_ms": 5,
            "versions": {"index_version": fingerprint("v2")},
        },
        {"stage": "retrieval", "status": "ok", "prompt": "SECRET"},
    ]
    result = summarize([*(json.dumps(row) for row in events), "SECRET not JSON"])
    assert result["errors"]["other"] == 1
    assert result["errors"]["analysis_busy"] == 1
    assert result["versions"]["index_version"]["state"] == "mixed"
    assert result["versions"]["index_version"]["fingerprint"] is None
    assert result["counts"]["other_lines"] == 1
    assert result["counts"]["unrecognized_lines"] == 1
    for secret in ("SECRET", "user@example.com", "private"):
        assert secret not in json.dumps(result)


def test_unknown_exception_with_spoofed_code_is_safe_end_to_end(
    caplog: pytest.LogCaptureFixture,
) -> None:
    class UnknownError(Exception):
        code = "analysis_busy"

    caplog.set_level(logging.INFO, logger="soc_assistant.trace")
    with pytest.raises(UnknownError), Trace({}).stage("analyze"):
        raise UnknownError("SECRET user@example.com")
    lines = [row.message for row in caplog.records if row.name == "soc_assistant.trace"]
    assert json.loads(lines[0])["error_code"] == "execution_error"
    summary = summarize(lines)
    assert summary["errors"]["execution_error"] == 1
    assert summary["errors"]["analysis_busy"] == 0
    assert "SECRET" not in caplog.text + json.dumps(summary)
    assert "user@example.com" not in caplog.text + json.dumps(summary)


def test_unknown_trace_code_is_counted_as_other() -> None:
    summary = summarize(
        [json.dumps({"stage": "analyze", "status": "error", "error_code": "SECRET"})]
    )
    assert summary["errors"]["other"] == 1
    assert "SECRET" not in json.dumps(summary)


def test_analyze_trace_records_only_abstention_and_revision_fingerprint(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    revision = "a" * 40
    monkeypatch.setenv("SOC_CODE_REVISION", revision)
    caplog.set_level(logging.INFO, logger="soc_assistant.trace")
    with TestClient(main.app) as client:
        response = client.post(
            "/analyze",
            json={"source": "sysmon", "alert": {"CommandLine": "private SECRET user@example.com"}},
        )
    assert response.status_code == 200
    timing = response.headers["server-timing"]
    assert timing.startswith("soc_pipeline;dur=")
    assert float(timing.removeprefix("soc_pipeline;dur=")) >= 0
    event = next(
        json.loads(record.message)
        for record in caplog.records
        if record.name == "soc_assistant.trace"
    )
    assert event["abstained"] is response.json()["abstained"]
    assert event["versions"]["code_revision"] == fingerprint(revision)
    assert revision not in caplog.text
    assert "SECRET" not in caplog.text
    assert "user@example.com" not in caplog.text


def test_invalid_code_revision_is_not_logged(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SOC_CODE_REVISION", "SECRET")
    caplog.set_level(logging.INFO, logger="soc_assistant.trace")
    with TestClient(main.app) as client:
        assert client.post("/analyze", json={"source": "sysmon", "alert": {}}).status_code == 200
    event = next(
        json.loads(record.message)
        for record in caplog.records
        if record.name == "soc_assistant.trace"
    )
    assert "code_revision" not in event["versions"]
    assert "SECRET" not in caplog.text


def test_duration_overflow_is_not_reported_or_crashed() -> None:
    entries = [
        {"stage": "analyze", "status": "ok", "duration_ms": 10**400, "abstained": False},
        {"stage": "analyze", "status": "ok", "duration_ms": 1e308, "abstained": False},
        {"stage": "analyze", "status": "ok", "duration_ms": 1e308, "abstained": False},
    ]
    result = summarize(json.dumps(entry) for entry in entries)
    assert result["counts"]["duration_invalid"] == 2
    assert result["duration_ms"]["ok"]["n"] == 1
    assert json.dumps(result, allow_nan=False)


def test_demo_command_marks_synthetic(capsys: pytest.CaptureFixture[str]) -> None:
    from observability.monitoring import main as monitor_main

    assert monitor_main(["--demo"]) == 0
    assert json.loads(capsys.readouterr().out)["input_kind"] == "synthetic_demo"


def test_summary_does_not_echo_attacker_supplied_hex_value() -> None:
    secret = "a" * 64
    event = {
        "stage": "analyze",
        "status": "ok",
        "duration_ms": 1,
        "abstained": True,
        "versions": {"corpus_version": secret},
    }
    result = summarize([json.dumps(event)])
    assert secret not in json.dumps(result)
    assert result["versions"]["corpus_version"]["fingerprint"] == fingerprint(secret)


def test_null_and_invalid_version_container_are_not_missing() -> None:
    rows = [
        {"stage": "analyze", "status": "ok", "versions": None},
        {"stage": "analyze", "status": "ok", "versions": "not a mapping"},
        {"stage": "analyze", "status": "ok"},
    ]
    item = summarize(json.dumps(row) for row in rows)["versions"]["code_revision"]
    assert (item["null"], item["invalid"], item["missing"]) == (1, 1, 1)
