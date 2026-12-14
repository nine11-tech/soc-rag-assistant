"""Phase 1 wiring with real prompts, evidence gate and generator, and offline dependencies."""

import asyncio
import copy
import hashlib
import json
import threading
from collections.abc import Callable, Mapping, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any
from unittest.mock import Mock

import httpx
import pytest
from fastapi.testclient import TestClient
from httpx import ASGITransport, AsyncClient
from starlette.types import Message

from api import fake_corpus, main
from api.analyze import GroundedAnalysis, SearchContext
from api.errors import ApiError, ApiTimeoutError, error_body
from api.pipeline import hash_alert
from api.real_runtime import RealRuntime
from api.retriever import Retriever
from api.schemas import AlertSource, AnalyzeRequest, IncidentReport, RetrieveResult
from api.settings import ReportGeneration, Settings
from generation import provider as generation_provider
from generation.provider import (
    GenerationResult,
    LlamaCppProvider,
    OutputT,
    ProviderError,
    ProviderSettings,
)
from generation.report import ReportGenerationError
from observability import e2e_capture
from tests.generation.test_compact import compact_output
from tests.generation.test_report import (
    ALERT,
    ATTACK_REFERENCE,
    FakeCorpus,
    FakeProvider,
    supported_output,
)

SENSITIVE_ALERT = {**ALERT, "UserContext": "private-marker-alert"}
SYNTHETIC_TASK_COMMAND = (
    'schtasks /create /tn "Synthetic Review Task" /tr "C:\\Lab\\review-job.exe" /sc daily'
)


@pytest.mark.parametrize("matching_input", [True, False])
def test_locally_armed_zero_provider_control_rejects_supported_gate_before_generation(
    offline: "OfflineAnalysis",
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    matching_input: bool,
) -> None:
    monkeypatch.setattr(e2e_capture, "ROOT", tmp_path)
    key = "f" * 32
    directory = tmp_path / f"soc-e2e-{key}"
    directory.mkdir(mode=0o700)
    (directory / "armed").touch()
    (directory / "provider-forbidden.json").write_text(
        json.dumps(
            {
                "input_hash": hash_alert(ALERT) if matching_input else "0" * 64,
            }
        )
    )
    request = AnalyzeRequest(source="sysmon", language="both", alert=ALERT)
    with e2e_capture.capture(key), pytest.raises(ApiError):
        asyncio.run(offline.service.analyze(request, real=True))
    assert offline.provider.calls == []
    trace = json.loads((directory / "trace.json").read_text())
    assert trace["control_rejected"] is True
    assert trace["token_count_attempted"] is False
    assert trace["generation_attempted"] is False


def test_matching_zero_provider_control_allows_deterministic_abstention(
    offline: "OfflineAnalysis", tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(e2e_capture, "ROOT", tmp_path)
    offline.search.rows = []
    key = "b" * 32
    directory = tmp_path / f"soc-e2e-{key}"
    directory.mkdir(mode=0o700)
    (directory / "armed").touch()
    (directory / "provider-forbidden.json").write_text(
        json.dumps({"input_hash": hash_alert(ALERT)})
    )
    request = AnalyzeRequest(source="sysmon", language="both", alert=ALERT)
    with e2e_capture.capture(key):
        report = asyncio.run(offline.service.analyze(request, real=True))
    assert report.abstained and report.hypotheses == [] and report.sources == []
    assert offline.provider.calls == []


# Reuse the established repository corpus mapping rather than benchmark gold.
SCHEDULED_TASK_REFERENCE = next(
    item for item in fake_corpus.ATTACK_TECHNIQUES if "schtasks" in item["keywords"]
)


def assert_diagnostics(caplog: pytest.LogCaptureFixture, *categories: str) -> None:
    assert [
        (record.levelname, record.getMessage())
        for record in caplog.records
        if record.name == "uvicorn.error"
    ] == [("ERROR", f"Real analysis rejected: {category}") for category in categories]
    assert "private-marker-" not in caplog.text
    assert all(not record.exc_info and not record.stack_info for record in caplog.records)


class Search(Retriever):
    score_semantics = "cosine_similarity"
    corpus_version = "test-index"
    attack_version = "20.0"

    def __init__(self) -> None:
        self.rows = [RetrieveResult(**ATTACK_REFERENCE, score=0.9, rank=1, tags=[])]
        self.queries: list[str] = []

    def retrieve(self, query_text: str, top_k: int, sources: list[str]) -> list[RetrieveResult]:
        self.queries.append(query_text)
        return self.rows


class CompactFixtureProvider(FakeProvider):
    async def generate(
        self, *, system_prompt: str, data: Mapping[str, Any], output_model: type[OutputT]
    ) -> GenerationResult[OutputT]:
        result = await super().generate(
            system_prompt=system_prompt, data=data, output_model=output_model
        )
        return replace(result, output=output_model.model_validate(result.output, strict=True))


class OfflineAnalysis:
    def __init__(
        self,
        fits: Callable[[str], bool] = bool,
        timeout: float = 2,
        provider: FakeProvider | None = None,
        report_generation: ReportGeneration = "full",
    ) -> None:
        self.provider = provider or FakeProvider(supported_output())
        self.search = Search()
        self.checked: list[tuple[Mapping[str, Any], Sequence[RetrieveResult]]] = []
        self.findings: tuple[str, ...] = ()
        self.service = GroundedAnalysis(
            retriever=self.search,
            provider=self.provider,
            corpus=FakeCorpus(),
            check_provenance=self.check,
            fits_embedding=fits,
            timeout_seconds=timeout,
            report_generation=report_generation,
        )

    def check(
        self,
        report: IncidentReport,
        *,
        alert: Mapping[str, Any],
        references: Sequence[RetrieveResult],
    ) -> Sequence[object]:
        self.checked.append((alert, references))
        return self.findings


@pytest.fixture
def offline(monkeypatch: pytest.MonkeyPatch) -> OfflineAnalysis:
    deps = OfflineAnalysis()
    monkeypatch.setattr(main, "get_analysis_service", lambda: deps.service)
    return deps


def expected_input_hash(alert: dict[str, Any]) -> str:
    canonical = json.dumps(alert, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@pytest.mark.parametrize("source", ["normalized", "sysmon"])
@pytest.mark.parametrize(
    ("image", "command", "score", "fits", "supported"),
    [
        pytest.param(None, SYNTHETIC_TASK_COMMAND, 0.51, True, True, id="create"),
        pytest.param(
            None,
            r'"C:\Windows\System32\schtasks.exe" /CREATE /TN SyntheticJob /TR job.exe /SC daily',
            0.51,
            True,
            True,
            id="quoted-executable",
        ),
        pytest.param(None, 'schtasks /query "/create"', 0.51, True, False, id="query"),
        pytest.param(
            None,
            'schtasks /query /tn "Synthetic Review Task" /tr job.exe',
            0.51,
            True,
            False,
            id="query-with-title-overlap",
        ),
        pytest.param(None, "schtasks /create", 0.51, True, False, id="bare-prefix"),
        pytest.param(
            None,
            "schtasks /create /tn SyntheticJob /tr",
            0.51,
            True,
            False,
            id="truncated-action",
        ),
        pytest.param(None, "schtasks /create /tr job.exe", 0.51, True, False, id="missing-name"),
        pytest.param(
            None, 'schtasks /create /tn "" /tr job.exe', 0.51, True, False, id="empty-name"
        ),
        pytest.param(
            None,
            'schtasks /create /tn SyntheticJob /tr ""',
            0.51,
            True,
            False,
            id="empty-action",
        ),
        pytest.param(
            None,
            'schtasks /create /tn SyntheticJob /tr "job.exe',
            0.51,
            True,
            False,
            id="unclosed-quote",
        ),
        pytest.param(
            None, "schtasks /create /tn /tr job.exe", 0.51, True, False, id="switch-as-name"
        ),
        pytest.param(
            None,
            "schtasks /create /tn First /tn Second /tr job.exe",
            0.51,
            True,
            False,
            id="duplicate-name",
        ),
        pytest.param(None, "schtasks /createx", 0.51, True, False, id="different-switch"),
        pytest.param(None, "echo schtasks /create", 0.51, True, False, id="embedded-text"),
        pytest.param(
            r"C:\Temp\schtasks.exe", SYNTHETIC_TASK_COMMAND, 0.51, True, False, id="lookalike"
        ),
        pytest.param(None, SYNTHETIC_TASK_COMMAND, 0.49, True, False, id="below-threshold"),
        pytest.param(None, SYNTHETIC_TASK_COMMAND, 0.51, False, False, id="command-omitted"),
    ],
)
def test_scheduled_task_reference_requires_fitted_creation_evidence(
    source: AlertSource,
    image: str | None,
    command: str,
    score: float,
    fits: bool,
    supported: bool,
) -> None:
    offline = OfflineAnalysis(fits=lambda query: fits or "command" not in query.lower())
    offline.search.rows = [
        RetrieveResult(
            rank=1,
            type="sigma",
            id="scheduled-task-reference",
            version="test",
            title="Scheduled Task Creation Via Schtasks.EXE",
            score=0.55,
            snippet="Indexed detection description.",
            tags=[],
            verification_status="verified",
        ),
        RetrieveResult(
            rank=2,
            type="attack",
            id=SCHEDULED_TASK_REFERENCE["id"],
            version="20.0",
            title=SCHEDULED_TASK_REFERENCE["title"],
            score=score,
            snippet=SCHEDULED_TASK_REFERENCE["snippet"],
            tags=[],
        ),
    ]
    image = image or r"C:\Windows\System32\schtasks.exe"
    alert = (
        {
            "time": "2025-06-19T09:42:11Z",
            "event_id": 1,
            "image": image,
            "command_line": command,
        }
        if source == "normalized"
        else {"EventID": "1", "Image": image, "CommandLine": command}
    )
    context = offline.service._search(AnalyzeRequest(source=source, alert=alert))

    assert context.decision is not None and context.decision.sufficient is supported
    assert [hit.id for hit in context.references] == (
        [SCHEDULED_TASK_REFERENCE["id"]] if supported else []
    )


@pytest.mark.parametrize("source", ["normalized", "sysmon"])
@pytest.mark.parametrize("omitted_field", ["image", "command"])
@pytest.mark.parametrize("score", [0.50, 0.51])
def test_creation_reference_requires_both_fitted_fields(
    source: AlertSource, omitted_field: str, score: float
) -> None:
    offline = OfflineAnalysis(fits=lambda query: omitted_field not in query.lower())
    offline.search.rows = [
        RetrieveResult(
            rank=1,
            type="attack",
            id=SCHEDULED_TASK_REFERENCE["id"],
            version="20.0",
            title=SCHEDULED_TASK_REFERENCE["title"],
            score=score,
            snippet=SCHEDULED_TASK_REFERENCE["snippet"],
            tags=[],
        )
    ]
    alert = (
        {
            "time": "2025-06-19T09:42:11Z",
            "event_id": 1,
            "image": r"C:\Windows\System32\schtasks.exe",
            "command_line": SYNTHETIC_TASK_COMMAND,
        }
        if source == "normalized"
        else {
            "EventID": 1,
            "Image": r"C:\Windows\System32\schtasks.exe",
            "CommandLine": SYNTHETIC_TASK_COMMAND,
        }
    )
    context = offline.service._search(AnalyzeRequest(source=source, alert=alert))
    assert any(omitted_field in field.lower() for field in context.omitted)
    assert any(
        ("command" if omitted_field == "image" else "image") in field.lower()
        for field in context.fitted_evidence_fields
    )
    assert context.decision is not None and not context.decision.sufficient
    assert not context.references
    assert not offline.provider.calls


@pytest.mark.parametrize("source", ["sysmon", "json"])
@pytest.mark.parametrize("language", ["fr", "en"])
def test_supported_request(offline: OfflineAnalysis, source: str, language: str) -> None:
    original = {**ALERT, "UserContext": {"values": [False, 0, None]}}
    unrelated = offline.search.rows[0].model_copy(update={"id": "T1027", "score": 0.1})
    offline.search.rows.append(unrelated)
    response = TestClient(main.app).post(
        "/analyze", json={"source": source, "alert": original, "language": language}
    )
    assert response.status_code == 200
    report = response.json()
    assert report["input_hash"] == expected_input_hash(original)
    payload = offline.provider.calls[0]["data"]
    assert payload["observed_facts"] == original == offline.checked[0][0]
    assert [r.id for r in offline.checked[0][1]] == ["T1059.001"]
    assert [ref["id"] for ref in payload["retrieved_references"]] == ["T1059.001"]
    assert report["pipeline_version"]["model"] == "fake-model"
    assert report["sources"] == [{"id": "T1059.001", "type": "attack", "version": "20.0"}]
    assert all(r["requires_analyst_approval"] for r in report["recommendations"])
    assert all(report["summary"][lang] for lang in ("fr", "en"))


def test_supported_normalized_request(offline: OfflineAnalysis) -> None:
    original = {
        "time": "2026-11-01T01:00:00+01:00",
        "host": "poste-équipe",
        "event_id": 1,
        "command_line": ALERT["CommandLine"],
        "image": ALERT["Image"],
        "user": None,
    }
    output = supported_output()
    facts = [
        {"field": field, "value": original[field]}
        for field in ("command_line", "image", "time", "host")
    ]
    output["observed_facts"] = facts
    output["hypotheses"][0]["evidence"] = ["command_line"]
    offline.provider.output = output
    unrelated = offline.search.rows[0].model_copy(update={"id": "T1027", "score": 0.1, "rank": 2})
    offline.search.rows.append(unrelated)

    response = TestClient(main.app).post(
        "/analyze", json={"source": "normalized", "alert": original, "language": "both"}
    )

    assert response.status_code == 200
    report = response.json()
    assert report["abstained"] is False
    assert report["observed_facts"] == facts
    assert report["input_hash"] == expected_input_hash(original)
    assert report["sources"] == [{"id": "T1059.001", "type": "attack", "version": "20.0"}]
    assert report["summary"] == output["summary"]
    assert report["hypotheses"] == output["hypotheses"]
    assert report["recommendations"] == output["recommendations"]
    assert len(offline.provider.calls) == 1
    payload = offline.provider.calls[0]["data"]
    assert payload["observed_facts"] == original
    assert [ref["id"] for ref in payload["retrieved_references"]] == ["T1059.001"]
    assert offline.checked == [(original, (offline.search.rows[0],))]


@pytest.mark.parametrize(
    ("source", "fields", "searched_value"),
    [
        pytest.param("json", {"CommandLine": "T1059.001"}, "T1059.001", id="bare-attack-id"),
        pytest.param("sysmon", {"DestinationHostname": "powershell"}, "powershell", id="hostname"),
        pytest.param(
            "normalized",
            {
                "event_id": 3,
                "time": "2026-11-01T01:00:00+01:00",
                "network": {"destination_hostname": "powershell"},
            },
            "powershell",
            id="normalized-hostname",
        ),
    ],
)
def test_high_score_without_behavior_abstains(
    offline: OfflineAnalysis, source: str, fields: dict[str, Any], searched_value: str
) -> None:
    reference = offline.search.rows[0]
    offline.search.rows[0] = reference.model_copy(
        update={"score": 1.0, "title": f"{reference.id} {reference.title}"}
    )

    response = TestClient(main.app).post(
        "/analyze", json={"source": source, "alert": fields, "language": "en"}
    )

    assert response.status_code == 200
    report = response.json()
    assert len(offline.search.queries) == 1
    assert searched_value in offline.search.queries[0]
    assert report["abstained"] is True
    assert report["sources"] == []
    assert report["hypotheses"] == []
    assert offline.provider.calls == []


@pytest.mark.parametrize("normalized", [True, False])
@pytest.mark.parametrize("token_limit", [True, False])
def test_omitted_artifact_cannot_authorize_citation(normalized: bool, token_limit: bool) -> None:
    # Simulate an encoder that cannot fit the command even under the character limit.
    deps = OfflineAnalysis(fits=(lambda query: "powershell" not in query) if token_limit else bool)
    cmd = "powershell.exe" + ("" if token_limit else "x" * 1100)
    if normalized:
        key = "command_line"
        alert = {"event_id": 1, "time": "2026-11-01T01:00:00+01:00", key: cmd, "image": "abc"}
    else:
        key = "CommandLine"
        alert = {key: cmd, "Image": "abc", "DestinationHostname": "x | powershell.exe"}
    original = copy.deepcopy(alert)
    request = AnalyzeRequest.model_validate(
        {"source": "normalized" if normalized else "json", "alert": alert, "language": "en"}
    )
    report = asyncio.run(deps.service.analyze(request))
    assert len(deps.search.queries) == 1 and cmd not in deps.search.queries[0]
    assert report.abstained and report.sources == [] and not deps.provider.calls
    assert report.input_hash == expected_input_hash(original) and alert == original
    assert any(f.field == key and f.value == cmd for f in report.observed_facts)
    assert any(
        key in gap.en and "omitted" in gap.en and "exclus" in gap.fr
        for gap in report.missing_evidence
    )
    assert all(gap.en != f"Unavailable field: {key}." for gap in report.missing_evidence)
    if normalized:
        assert any(gap.en == "Unavailable field: host." for gap in report.missing_evidence)
    assert report.pipeline_version.model == "none-deterministic"


def test_empty_flat_query_preserves_nested_input(offline: OfflineAnalysis) -> None:
    alert = {"Event": {"System": {"EventID": 1}, "EventData": {"Image": "powershell.exe"}}}
    report = asyncio.run(
        offline.service.analyze(
            AnalyzeRequest.model_validate({"source": "sysmon", "alert": alert, "language": "fr"})
        )
    )
    assert report.abstained and report.input_hash == expected_input_hash(alert)
    assert not offline.search.queries and not offline.provider.calls
    assert len(offline.checked) == 1


@pytest.mark.parametrize(
    "failure", ["unassessed", "provenance", "citation", "malformed", "unavailable", "deadline"]
)
def test_rejected_reports_use_existing_envelope(
    offline: OfflineAnalysis, caplog: pytest.LogCaptureFixture, failure: str
) -> None:
    if failure == "unassessed":
        offline.search.score_semantics = "keyword_fraction"
    elif failure == "provenance":
        offline.findings = ("sensitive finding",)
    elif failure == "citation":
        offline.provider.output["sources"][0]["version"] = "sensitive version"
    elif failure == "malformed":
        offline.provider.output = {"sensitive": "output"}
    else:
        offline.provider.output = ProviderError(
            "timeout" if failure == "deadline" else "unavailable"
        )
    response = TestClient(main.app).post(
        "/analyze", json={"source": "json", "language": "en", "alert": ALERT}
    )
    assert response.status_code == (504 if failure == "deadline" else 500)
    assert set(response.json()["error"]["message"]) == {"fr", "en"}
    assert "sensitive" not in response.text and ALERT["CommandLine"] not in response.text
    assert_diagnostics(caplog)
    assert "sensitive" not in caplog.text and ALERT["CommandLine"] not in caplog.text
    if failure == "unassessed":
        assert not offline.provider.calls


def test_busy_and_expired_worker_retains_capacity(monkeypatch: pytest.MonkeyPatch) -> None:
    async def run() -> None:
        deps = OfflineAnalysis(timeout=0.15)
        started, finish = threading.Event(), threading.Event()
        retrieve = deps.search.retrieve

        def block(query_text: str, top_k: int, sources: list[str]) -> list[RetrieveResult]:
            started.set()
            assert finish.wait(3)
            return retrieve(query_text, top_k, sources)

        monkeypatch.setattr(deps.search, "retrieve", block)
        request = AnalyzeRequest.model_validate(
            {"alert": ALERT, "language": "en", "source": "json"}
        )
        first = asyncio.create_task(deps.service.analyze(request))
        try:
            assert await asyncio.to_thread(started.wait, 1)
            with pytest.raises(ApiTimeoutError):
                await deps.service.analyze(request)
            with pytest.raises(TimeoutError):
                await first
            with pytest.raises(ApiTimeoutError):
                await deps.service.analyze(request)
        finally:
            finish.set()
        async with asyncio.timeout(1):
            while deps.service.slots.locked():
                await asyncio.sleep(0.001)
        assert deps.provider.calls == [] and len(deps.search.queries) == 1
        assert not (await deps.service.analyze(request)).abstained

    asyncio.run(run())


async def disconnect_analysis(entered: asyncio.Event) -> None:
    body = json.dumps({"source": "sysmon", "language": "en", "alert": ALERT}).encode()
    messages: list[Message] = [{"type": "http.request", "body": body}]
    sent: list[Message] = []

    async def receive() -> Message:
        if messages:
            return messages.pop()
        await entered.wait()
        return {"type": "http.disconnect"}

    async def send(message: Message) -> None:
        sent.append(message)

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "method": "POST",
        "path": "/analyze",
        "scheme": "http",
        "query_string": b"",
        "headers": [(b"content-type", b"application/json")],
    }
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(main.app(scope, receive, send), 2)
    assert not sent


def test_asgi_disconnect_cancels_provider(monkeypatch: pytest.MonkeyPatch) -> None:
    async def run() -> None:
        entered, stopped = asyncio.Event(), asyncio.Event()

        class WaitingProvider(FakeProvider):
            async def generate(
                self, *, system_prompt: str, data: Mapping[str, Any], output_model: type[OutputT]
            ) -> GenerationResult[OutputT]:
                entered.set()
                try:
                    await asyncio.Event().wait()
                    raise AssertionError("unexpected wakeup")
                finally:
                    stopped.set()

        deps = OfflineAnalysis(provider=WaitingProvider(None))
        monkeypatch.setattr(main, "get_analysis_service", lambda: deps.service)
        await disconnect_analysis(entered)
        assert stopped.is_set() and not deps.service.slots.locked()
        assert not deps.checked

    asyncio.run(run())


def test_asgi_disconnect_during_retrieval_retains_capacity(
    offline: OfflineAnalysis, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def run() -> None:
        entered, finish = asyncio.Event(), threading.Event()
        loop = asyncio.get_running_loop()
        retrieve = offline.search.retrieve

        def block(query_text: str, top_k: int, sources: list[str]) -> list[RetrieveResult]:
            rows = retrieve(query_text, top_k, sources)
            loop.call_soon_threadsafe(entered.set)
            assert finish.wait(5)
            return rows

        monkeypatch.setattr(offline.search, "retrieve", block)
        request = {"source": "sysmon", "language": "en", "alert": ALERT}
        async with AsyncClient(
            transport=ASGITransport(app=main.app), base_url="http://test"
        ) as client:
            try:
                await disconnect_analysis(entered)
                assert entered.is_set() and offline.service.slots.locked()
                busy = await asyncio.wait_for(client.post("/analyze", json=request), 2)
                assert busy.status_code == 504
                assert busy.json()["error"]["code"] == "timeout"
                assert len(offline.search.queries) == 1
            finally:
                finish.set()

            async with asyncio.timeout(2):
                while offline.service.slots.locked():
                    await asyncio.sleep(0.001)
            assert offline.provider.calls == []
            assert offline.checked == []

            recovered = await client.post("/analyze", json=request)
            assert recovered.status_code == 200
            assert recovered.json()["abstained"] is False
            assert len(offline.search.queries) == 2
            assert len(offline.provider.calls) == 1

    asyncio.run(run())


def activate_real(monkeypatch: pytest.MonkeyPatch, deps: OfflineAnalysis) -> None:
    monkeypatch.setattr(main, "get_settings", lambda: Settings(analysis_mode="real"))
    monkeypatch.setenv("RETRIEVER", "dense")

    async def start(_: Settings) -> RealRuntime:
        return RealRuntime(deps.service, "configured-model")

    monkeypatch.setattr(main, "initialize_real_runtime", start)


@pytest.mark.parametrize(
    ("code", "status", "public_code", "unresolved"),
    [
        ("output_truncated", 500, "internal_error", False),
        ("invalid_output", 500, "internal_error", False),
        ("invalid_response", 500, "internal_error", True),
        ("unavailable", 503, "analysis_unavailable", True),
        ("preflight_unavailable", 503, "analysis_unavailable", False),
        ("context_budget_exceeded", 413, "context_budget_exceeded", False),
        ("timeout", 504, "timeout", True),
    ],
)
def test_real_provider_diagnostics(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    code: str,
    status: int,
    public_code: str,
    unresolved: bool,
) -> None:
    calls: list[str] = []
    count_path = "/v1/chat/completions/input_tokens"
    chat_path = "/v1/chat/completions"

    def respond(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.path)
        if request.url.path == count_path:
            if code == "preflight_unavailable":
                return httpx.Response(503, text="private-marker-preflight-body")
            return httpx.Response(
                200, json={"input_tokens": 8192 if code == "context_budget_exceeded" else 80}
            )
        assert request.url.path == chat_path
        if code == "unavailable":
            return httpx.Response(503, text="private-marker-unavailable-body")
        if code == "timeout":
            raise httpx.ReadTimeout("private-marker-provider-exception", request=request)
        if code == "invalid_response":
            return httpx.Response(200, text="private-marker-invalid-envelope")
        return httpx.Response(
            200,
            json={
                "model": "test-model",
                "usage": {"prompt_tokens": 80, "completion_tokens": 40},
                "choices": [
                    {
                        "finish_reason": "length" if code == "output_truncated" else "stop",
                        "message": {"role": "assistant", "content": "private-marker-model-output"},
                    }
                ],
            },
        )

    deps = OfflineAnalysis()
    deps.service = GroundedAnalysis(
        retriever=deps.search,
        provider=LlamaCppProvider(
            ProviderSettings(provider="llama_cpp", model="test-model"),
            context_tokens=8192,
            transport=httpx.MockTransport(respond),
        ),
        corpus=FakeCorpus(),
        check_provenance=deps.check,
        fits_embedding=bool,
        timeout_seconds=2,
    )
    activate_real(monkeypatch, deps)
    payload = {"source": "sysmon", "alert": SENSITIVE_ALERT}
    with TestClient(main.app) as client:
        response = client.post("/analyze", json=payload)
        assert (response.status_code, response.json()) == (status, error_body(public_code))
        assert "private-marker-" not in response.text
        assert deps.service._real_provider.unresolved is unresolved
        assert not deps.service.slots.locked()
        if unresolved:
            blocked = client.post("/analyze", json=payload)
            assert (blocked.status_code, blocked.json()) == (
                503,
                error_body("analysis_unavailable"),
            )
            assert "private-marker-" not in blocked.text

    expected_calls = [count_path]
    if code not in {"preflight_unavailable", "context_budget_exceeded"}:
        expected_calls.append(chat_path)
    assert calls == expected_calls
    assert_diagnostics(caplog, f"stage=provider code={code}")


@pytest.mark.parametrize(
    ("failure", "status", "public_code", "category"),
    [
        ("facts", 500, "internal_error", "stage=report_validation code=invalid_observed_facts"),
        ("input", 422, "invalid_alert", "stage=report_validation code=invalid_input"),
        ("provenance", 500, "internal_error", "stage=provenance code=provenance_rejected"),
        ("unexpected", 500, "internal_error", "stage=analysis code=unexpected_error"),
        ("retrieval", 503, "analysis_unavailable", "stage=analysis code=unexpected_error"),
        ("missing", 500, "internal_error", "stage=analysis code=missing_evidence_decision"),
        ("unknown", 500, "internal_error", "stage=provider code=unknown_error_code"),
        ("malformed", 500, "internal_error", "stage=provider code=unknown_error_code"),
        (
            "malformed_report",
            500,
            "internal_error",
            "stage=report_validation code=unknown_error_code",
        ),
    ],
)
def test_real_analysis_diagnostics(
    offline: OfflineAnalysis,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    failure: str,
    status: int,
    public_code: str,
    category: str,
) -> None:
    def broken_search(request: AnalyzeRequest) -> SearchContext:
        raise RuntimeError("private-marker-retrieval-exception")

    if failure == "facts":
        offline.provider.output["observed_facts"][0]["value"] = "private-marker-observed-fact"
    elif failure == "input":
        offline.provider.output = ReportGenerationError("invalid_input")
    elif failure == "provenance":
        offline.findings = ("private-marker-provenance-finding",)
    elif failure == "unexpected":
        offline.provider.output = RuntimeError("private-marker-exception-message")
    elif failure == "retrieval":
        monkeypatch.setattr(offline.service, "_search", broken_search)
    elif failure == "missing":
        monkeypatch.setattr(offline.service, "_search", lambda _: SearchContext((), None, (), ()))
    elif failure == "malformed_report":
        offline.provider.output = ReportGenerationError("invalid_model_output")
        monkeypatch.setattr(offline.provider.output, "code", ["private-marker-report-code"])
    else:
        offline.provider.output = ProviderError("invalid_output")
        code = "private-marker-provider-code"
        monkeypatch.setattr(
            offline.provider.output, "code", code if failure == "unknown" else [code]
        )

    activate_real(monkeypatch, offline)
    payload = {"source": "sysmon", "alert": SENSITIVE_ALERT}
    with TestClient(main.app) as client:
        response = client.post("/analyze", json=payload)
        if failure in {"unknown", "malformed"}:
            assert offline.service._real_provider.unresolved
            blocked = client.post("/analyze", json=payload)
            assert blocked.status_code == 503
            assert blocked.json() == error_body("analysis_unavailable")
            assert "private-marker-" not in blocked.text
            assert len(offline.provider.calls) == 1

    assert (response.status_code, response.json()) == (status, error_body(public_code))
    assert "private-marker-" not in response.text
    assert not offline.service.slots.locked()
    assert_diagnostics(caplog, category)


@pytest.mark.parametrize(
    ("field", "value", "reason"),
    [
        ("evidence", [], "missing_evidence"),
        ("evidence", ["private-marker-ungrounded-evidence"], "ungrounded_evidence"),
        ("sources", [], "missing_attack_citation"),
        ("malformed_reason", ["private-marker-invalid-reason"], None),
    ],
)
def test_real_unsupported_hypothesis_diagnostic(
    offline: OfflineAnalysis,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    field: str,
    value: list[str],
    reason: str | None,
) -> None:
    output = offline.provider.output
    if field == "evidence":
        output["hypotheses"][0]["evidence"] = value
    elif field == "sources":
        output["sources"] = value
    else:
        error = ReportGenerationError("unsupported_hypothesis")
        monkeypatch.setattr(error, "hypothesis_reason", value)
        monkeypatch.setattr("generation.report._validate_generated", Mock(side_effect=error))

    activate_real(monkeypatch, offline)
    with TestClient(main.app) as client:
        response = client.post("/analyze", json={"source": "sysmon", "alert": SENSITIVE_ALERT})

    assert (response.status_code, response.json()) == (500, error_body("internal_error"))
    assert not offline.service._real_provider.unresolved
    assert not offline.service.slots.locked()
    category = "stage=report_validation code=unsupported_hypothesis"
    assert_diagnostics(caplog, f"{category} reason={reason}" if reason else category)


@pytest.mark.parametrize(
    "code",
    [
        pytest.param("private-marker-native-code", id="unknown-string"),
        pytest.param(["private-marker-native-code"], id="malformed-list"),
    ],
)
@pytest.mark.parametrize("phase", ["preflight", "generation"])
def test_unknown_native_provider_code_latches_only_after_possible_submission(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    code: object,
    phase: str,
) -> None:
    error = ProviderError("invalid_output")
    monkeypatch.setattr(error, "code", code)
    error.args = ("private-marker-native-exception",)
    calls: list[str] = []
    count_path = "/v1/chat/completions/input_tokens"
    chat_path = "/v1/chat/completions"

    count_input_tokens = generation_provider._count_input_tokens

    async def inject_preflight_failure(
        client: httpx.AsyncClient, settings: ProviderSettings, body: bytes
    ) -> int:
        count = await count_input_tokens(client, settings, body)
        if calls == [count_path]:
            raise error
        return count

    if phase == "preflight":
        # Inject after native token counting has completed, before generation can be sent.
        monkeypatch.setattr(generation_provider, "_count_input_tokens", inject_preflight_failure)

    def respond(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.path)
        if request.url.path == count_path:
            return httpx.Response(200, json={"input_tokens": 80})
        assert request.url.path == chat_path
        if phase == "generation":
            raise error
        return httpx.Response(
            200,
            json={
                "model": "test-model",
                "usage": {"prompt_tokens": 80, "completion_tokens": 40},
                "choices": [
                    {
                        "finish_reason": "stop",
                        "message": {"role": "assistant", "content": json.dumps(supported_output())},
                    }
                ],
            },
        )

    deps = OfflineAnalysis()
    deps.service = GroundedAnalysis(
        retriever=deps.search,
        provider=LlamaCppProvider(
            ProviderSettings(provider="llama_cpp", model="test-model"),
            context_tokens=8192,
            transport=httpx.MockTransport(respond),
        ),
        corpus=FakeCorpus(),
        check_provenance=deps.check,
        fits_embedding=bool,
        timeout_seconds=2,
    )
    activate_real(monkeypatch, deps)
    payload = {"source": "sysmon", "alert": SENSITIVE_ALERT}

    with TestClient(main.app) as client:
        response = client.post("/analyze", json=payload)
        assert (response.status_code, response.json()) == (500, error_body("internal_error"))
        assert "private-marker-" not in response.text
        assert not deps.service.slots.locked()
        assert deps.service._real_provider.unresolved is (phase == "generation")

        follow_up = client.post("/analyze", json=payload)
        if phase == "generation":
            assert follow_up.status_code == 503
            assert follow_up.json() == error_body("analysis_unavailable")
            assert "private-marker-" not in follow_up.text
            assert calls == [count_path, chat_path]
        else:
            assert follow_up.status_code == 200
            assert follow_up.json()["abstained"] is False
            assert calls == [count_path, count_path, chat_path]
        assert not deps.service.slots.locked()

    assert_diagnostics(caplog, "stage=provider code=unknown_error_code")


def test_real_success_and_abstention_do_not_log_rejections(
    offline: OfflineAnalysis, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    activate_real(monkeypatch, offline)
    with TestClient(main.app) as client:
        for alert, abstained in ((SENSITIVE_ALERT, False), ({}, True)):
            response = client.post("/analyze", json={"source": "sysmon", "alert": alert})
            assert response.status_code == 200
            assert response.json()["abstained"] is abstained
            assert response.json()["input_hash"] == expected_input_hash(alert)
    assert len(offline.provider.calls) == 1
    assert_diagnostics(caplog)


@pytest.mark.parametrize("backend", ["fake", "dense"])
def test_retrieve_without_lifespan_respects_backend_selection(
    monkeypatch: pytest.MonkeyPatch, backend: str
) -> None:
    monkeypatch.setattr(main, "get_settings", Settings)
    monkeypatch.setenv("RETRIEVER", backend)

    def unexpected_open() -> Retriever:
        pytest.fail("a request without lifespan tried to initialize a retriever")

    monkeypatch.setattr(main, "get_retriever", unexpected_open)

    async def run() -> None:
        async with AsyncClient(
            transport=ASGITransport(app=main.app), base_url="http://test"
        ) as client:
            response = await client.post("/retrieve", json={"query": "powershell"})
        if backend == "dense":
            assert response.status_code == 503
            assert response.json() == error_body("analysis_unavailable")
        else:
            assert response.status_code == 200
            assert response.json()["corpus_version"] == main.retriever.corpus_version

    asyncio.run(run())


@pytest.mark.parametrize("disconnect", [False, True])
@pytest.mark.parametrize("report_generation", ["full", "compact"])
def test_real_retrieval_retains_shared_capacity_without_late_generation(
    monkeypatch: pytest.MonkeyPatch, disconnect: bool, report_generation: ReportGeneration
) -> None:
    async def run() -> None:
        deps = OfflineAnalysis(
            timeout=0.2 if not disconnect else 5,
            provider=(
                CompactFixtureProvider(compact_output()) if report_generation == "compact" else None
            ),
            report_generation=report_generation,
        )
        activate_real(monkeypatch, deps)
        entered, finish = asyncio.Event(), threading.Event()
        loop = asyncio.get_running_loop()
        retrieve = deps.search.retrieve

        def block(query_text: str, top_k: int, sources: list[str]) -> list[RetrieveResult]:
            loop.call_soon_threadsafe(entered.set)
            assert finish.wait(3)
            return retrieve(query_text, top_k, sources)

        monkeypatch.setattr(deps.search, "retrieve", block)
        payload = {"source": "sysmon", "alert": ALERT}
        async with (
            main.app.router.lifespan_context(main.app),
            AsyncClient(transport=ASGITransport(app=main.app), base_url="http://test") as client,
        ):
            first = asyncio.create_task(
                disconnect_analysis(entered)
                if disconnect
                else client.post("/analyze", json=payload)
            )
            try:
                await asyncio.wait_for(entered.wait(), 1)
                response = await client.post("/retrieve", json={"query": "powershell"})
                assert response.status_code == 503
                assert response.json() == error_body("analysis_busy")
                expired = await asyncio.wait_for(first, 2)
                if expired is not None:
                    assert expired.status_code == 504
                    assert expired.json() == error_body("timeout")
                response = await client.post("/analyze", json=payload)
                assert response.status_code == 503
                assert response.json() == error_body("analysis_busy")
            finally:
                finish.set()
            async with asyncio.timeout(1):
                while deps.service.slots.locked():
                    await asyncio.sleep(0.001)
            assert not deps.provider.calls
            assert (await client.post("/analyze", json=payload)).status_code == 200
            assert len(deps.provider.calls) == 1

    asyncio.run(run())


@pytest.mark.parametrize("disconnect", [True, False])
def test_ambiguous_real_generation_blocks_even_if_admission_is_delayed(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, disconnect: bool
) -> None:
    async def run() -> None:
        sent, cancelled = asyncio.Event(), asyncio.Event()
        admit, active = asyncio.Event(), asyncio.Event()
        admissions: list[asyncio.Task[None]] = []

        async def delayed_admission() -> None:
            await admit.wait()
            active.set()

        class DelayedProvider(FakeProvider):
            async def generate(
                self, *, system_prompt: str, data: Mapping[str, Any], output_model: type[OutputT]
            ) -> GenerationResult[OutputT]:
                admissions.append(asyncio.create_task(delayed_admission()))
                sent.set()
                try:
                    await asyncio.Event().wait()
                    raise AssertionError("unexpected wakeup")
                finally:
                    cancelled.set()

        deps = OfflineAnalysis(provider=DelayedProvider(None), timeout=2 if disconnect else 0.35)
        activate_real(monkeypatch, deps)
        payload = {"source": "sysmon", "alert": ALERT}
        async with (
            main.app.router.lifespan_context(main.app),
            AsyncClient(transport=ASGITransport(app=main.app), base_url="http://test") as client,
        ):
            try:
                if disconnect:
                    await disconnect_analysis(sent)
                else:
                    waiting = asyncio.create_task(client.post("/analyze", json=payload))
                    await asyncio.wait_for(sent.wait(), 1)
                    busy = await client.post("/retrieve", json={"query": "powershell"})
                    assert busy.status_code == 503 and busy.json() == error_body("analysis_busy")
                    expired = await asyncio.wait_for(waiting, 2)
                    assert expired.status_code == 504 and expired.json() == error_body("timeout")
                assert cancelled.is_set() and not deps.service.slots.locked()
                for _ in range(2):
                    assert not active.is_set()
                    assert (await client.get("/health")).json() == {"status": "ok"}
                response = await client.post("/analyze", json=payload)
                assert response.status_code == 503
                assert response.json() == error_body("analysis_unavailable")
                admit.set()
                await asyncio.wait_for(active.wait(), 1)
                response = await client.post("/analyze", json=payload)
                assert response.status_code == 503
                assert response.json() == error_body("analysis_unavailable")
                assert len(admissions) == 1
            finally:
                admit.set()
                await asyncio.gather(*admissions)

    asyncio.run(run())
    if disconnect:
        assert_diagnostics(caplog)
    else:
        assert_diagnostics(caplog, "stage=analysis code=timeout")


@pytest.mark.parametrize("phase", ["preflight", "generation"])
@pytest.mark.parametrize("disconnect", [False, True])
@pytest.mark.parametrize("report_generation", ["full", "compact"])
def test_native_preflight_recovery_depends_on_generation_transmission(
    monkeypatch: pytest.MonkeyPatch,
    phase: str,
    disconnect: bool,
    report_generation: ReportGeneration,
) -> None:
    async def run() -> None:
        entered, cancelled = asyncio.Event(), asyncio.Event()
        calls: list[str] = []
        output = compact_output() if report_generation == "compact" else supported_output()
        count_path = "/v1/chat/completions/input_tokens"
        chat_path = "/v1/chat/completions"
        stalled_path = count_path if phase == "preflight" else chat_path

        async def respond(request: httpx.Request) -> httpx.Response:
            path = request.url.path
            calls.append(path)
            if path == stalled_path and not entered.is_set():
                entered.set()
                try:
                    await asyncio.Event().wait()
                finally:
                    cancelled.set()
            if path == count_path:
                return httpx.Response(200, json={"input_tokens": 80})
            return httpx.Response(
                200,
                json={
                    "model": "test-model",
                    "usage": {"prompt_tokens": 80, "completion_tokens": 40},
                    "choices": [
                        {
                            "finish_reason": "stop",
                            "message": {
                                "role": "assistant",
                                "content": json.dumps(output),
                            },
                        }
                    ],
                },
            )

        deps = OfflineAnalysis()
        deps.service = GroundedAnalysis(
            retriever=deps.search,
            provider=LlamaCppProvider(
                ProviderSettings(
                    provider="llama_cpp",
                    model="test-model",
                    timeout_seconds=1 if disconnect else 0.2,
                ),
                context_tokens=8192,
                transport=httpx.MockTransport(respond),
            ),
            corpus=FakeCorpus(),
            check_provenance=deps.check,
            fits_embedding=bool,
            timeout_seconds=2,
            report_generation=report_generation,
        )
        activate_real(monkeypatch, deps)
        payload = {"source": "sysmon", "alert": ALERT}
        async with (
            main.app.router.lifespan_context(main.app),
            AsyncClient(transport=ASGITransport(app=main.app), base_url="http://test") as client,
        ):
            if disconnect:
                await disconnect_analysis(entered)
            else:
                expired = await client.post("/analyze", json=payload)
                assert expired.status_code == 504 and expired.json() == error_body("timeout")
            assert cancelled.is_set()
            response = await client.post("/analyze", json=payload)
            if phase == "preflight":
                assert response.status_code == 200
                assert calls == [count_path, count_path, chat_path]
            else:
                assert response.status_code == 503
                assert response.json() == error_body("analysis_unavailable")
                assert calls == [count_path, chat_path]

    asyncio.run(run())


def test_dense_retrieve_holds_the_same_real_admission_slot(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def run() -> None:
        deps = OfflineAnalysis()
        activate_real(monkeypatch, deps)
        entered, finish = asyncio.Event(), threading.Event()
        loop = asyncio.get_running_loop()
        retrieve = deps.search.retrieve

        def block(query_text: str, top_k: int, sources: list[str]) -> list[RetrieveResult]:
            loop.call_soon_threadsafe(entered.set)
            assert finish.wait(3)
            return retrieve(query_text, top_k, sources)

        monkeypatch.setattr(deps.search, "retrieve", block)
        async with (
            main.app.router.lifespan_context(main.app),
            AsyncClient(transport=ASGITransport(app=main.app), base_url="http://test") as client,
        ):
            search = asyncio.create_task(client.post("/retrieve", json={"query": "powershell"}))
            try:
                await asyncio.wait_for(entered.wait(), 1)
                busy = await client.post("/analyze", json={"source": "json", "alert": ALERT})
                assert busy.status_code == 503
                assert busy.json() == {
                    "error": {
                        "code": "analysis_busy",
                        "message": {
                            "fr": "Une autre requête utilise la capacité d'analyse.",
                            "en": "Another request is using the analysis capacity.",
                        },
                    }
                }
                assert not deps.provider.calls
            finally:
                finish.set()
            assert (await asyncio.wait_for(search, 2)).status_code == 200

    asyncio.run(run())
