"""HTTP measurement tests use the real API contract with offline transport."""

import asyncio
import json
import sys
from collections.abc import Coroutine
from pathlib import Path
from typing import Any, cast

import httpx
import pytest
from httpx import ASGITransport, AsyncClient

from api import main
from api.main import app
from api.pipeline import FakePipeline
from observability.latency_http import measure_http
from scripts import latency_http
from tests.api.test_analyze import OfflineAnalysis


def event() -> dict[str, Any]:
    path = Path(__file__).resolve().parents[1] / "data/benchmark/alerts/BM-001.json"
    return cast(dict[str, Any], json.loads(path.read_text(encoding="utf-8"))[0])


def run(coro: Coroutine[Any, Any, dict[str, Any]]) -> dict[str, Any]:
    return asyncio.run(coro)


def test_real_api_contract_http_is_separate_from_pipeline() -> None:
    async def check() -> dict[str, Any]:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            return await measure_http(client, [event()], timeout_seconds=5)

    result = run(check())
    assert result["status"] == "ok"
    assert result["http_ms"] >= 0
    assert 0 <= result["pipeline_ms"] <= result["http_ms"] + 0.01
    assert result["runtime_identity"] == "unverified"
    assert result["observed_version_fingerprints"]


def test_grounded_analysis_is_measured_through_http(monkeypatch: pytest.MonkeyPatch) -> None:
    service = OfflineAnalysis()
    service.search.rows = []
    monkeypatch.setattr(main, "get_analysis_service", lambda: service.service)

    async def check() -> dict[str, Any]:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            return await measure_http(client, [event()], timeout_seconds=5)

    result = run(check())
    assert result["status"] == "ok"
    assert result["pipeline_ms"] is not None
    assert service.search.queries


def test_multi_event_is_blocked_without_dropping_or_calling_endpoint() -> None:
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200)

    async def check() -> dict[str, Any]:
        async with AsyncClient(
            transport=httpx.MockTransport(handler), base_url="http://test"
        ) as client:
            return await measure_http(client, [event(), event()], timeout_seconds=5)

    result = run(check())
    assert result["status"] == "blocked"
    assert result["event_count"] == 2 and result["attempted_events"] == 0
    assert result["error_code"] == "multi_event_policy_required" and not calls


@pytest.mark.parametrize("case_id", ["BM-005", "BM-013", "BM-017"])
def test_all_selected_multi_event_cases_are_blocked(case_id: str) -> None:
    path = Path(__file__).resolve().parents[1] / f"data/benchmark/alerts/{case_id}.json"
    events = json.loads(path.read_text(encoding="utf-8"))
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200)

    async def check() -> dict[str, Any]:
        async with AsyncClient(
            transport=httpx.MockTransport(handler), base_url="http://test"
        ) as client:
            return await measure_http(client, events, timeout_seconds=5)

    result = run(check())
    assert result["event_count"] == len(events) == 2
    assert result["attempted_events"] == 0 and not calls
    assert result["error_code"] == "multi_event_policy_required"


@pytest.mark.parametrize("header", [None, "soc_pipeline;dur=nan", "soc_pipeline;dur=99999999"])
def test_missing_or_invalid_server_timing_is_incomplete(header: str | None) -> None:
    report = FakePipeline().analyze({"Image": "powershell.exe"}, "both", "json")
    headers = {"server-timing": header} if header is not None else {}

    async def check() -> dict[str, Any]:
        transport = httpx.MockTransport(
            lambda request: httpx.Response(200, content=report.model_dump_json(), headers=headers)
        )
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            return await measure_http(client, [event()], timeout_seconds=5)

    result = run(check())
    assert result["status"] == "incomplete"
    assert result["pipeline_ms"] is None


@pytest.mark.parametrize(
    ("response", "status", "code"),
    [
        (httpx.Response(504), "timeout", "timeout"),
        (
            httpx.Response(500, json={"error": {"code": "internal_error"}}),
            "error",
            "pipeline_error",
        ),
        (httpx.Response(422), "error", "http_error"),
        (httpx.Response(200, json={}), "error", "invalid_output"),
    ],
)
def test_http_failures_are_not_success(response: httpx.Response, status: str, code: str) -> None:
    async def check() -> dict[str, Any]:
        async with AsyncClient(
            transport=httpx.MockTransport(lambda request: response), base_url="http://test"
        ) as client:
            return await measure_http(client, [event()], timeout_seconds=5)

    result = run(check())
    assert (result["status"], result["error_code"]) == (status, code)
    assert result["pipeline_ms"] is None


def test_transport_and_deadline_errors() -> None:
    async def check(handler: Any, timeout: float) -> dict[str, Any]:
        async with AsyncClient(
            transport=httpx.MockTransport(handler), base_url="http://test"
        ) as client:
            return await measure_http(client, [event()], timeout_seconds=timeout)

    def fail(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("private", request=request)

    async def wait(request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(1)
        return httpx.Response(200)

    assert run(check(fail, 1))["error_code"] == "transport_error"
    assert run(check(wait, 0.001))["error_code"] == "timeout"


def test_cli_preserves_existing_outputs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = Path(__file__).resolve().parents[1] / "data/benchmark/alerts/BM-005.json"
    output = tmp_path / "run"
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "latency_http",
            "--input",
            str(path),
            "--url",
            "http://127.0.0.1:8000",
            "--output",
            str(output),
        ],
    )
    assert latency_http.main() == 2
    before = (output / "attempt.json").read_bytes()
    result = json.loads(before)
    assert result["event_count"] == 2 and result["attempted_events"] == 0
    assert result["observed_runtime_configuration"] is None
    with pytest.raises(FileExistsError):
        latency_http.main()
    assert (output / "attempt.json").read_bytes() == before
