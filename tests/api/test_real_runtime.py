"""Offline startup regressions for the opt-in analysis runtime."""

import asyncio
import json
from base64 import b64decode
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from shutil import copytree
from typing import Any
from unittest.mock import Mock

import httpx
import numpy as np
import pytest
import yaml
from chromadb.utils.embedding_functions import ONNXMiniLM_L6_V2
from fastapi.testclient import TestClient
from tokenizers import Tokenizer
from tokenizers.models import WordLevel

from api import main, real_runtime
from api.analyze import GroundedAnalysis, SearchContext
from api.errors import error_body
from api.real_runtime import RealRuntimeError, check_provider_readiness, initialize_real_runtime
from api.schemas import AnalyzeRequest
from api.settings import ReportGeneration, Settings, load_settings
from generation.compact import COMPACT_VERSION
from generation.prompts import PROMPT_VERSION
from generation.provider import LlamaCppProvider, ProviderError
from guardrails.mitre_ids import TechniqueValidator
from guardrails.provenance import check_report_provenance
from knowledge_base import paths
from knowledge_base.indexing.embeddings import EmbeddingError, MiniLmEmbedder
from knowledge_base.sources import sha256_file
from observability import e2e_capture
from retrieval.dense import DenseRetrievalError, load_active_index
from tests.api.test_analysis_wiring import OfflineWiring, RecordingEmbedder
from tests.api.test_analyze import Search, assert_diagnostics, expected_input_hash
from tests.generation.test_compact import StubProvider, compact_output
from tests.generation.test_report import ALERT, FakeCorpus, FakeProvider, supported_output

TOKEN_PATH = "/v1/chat/completions/input_tokens"
CHAT_PATH = "/v1/chat/completions"
PROPS = {"default_generation_settings": {"n_ctx": 8192}, "total_slots": 1}


def real_env(root: Path) -> dict[str, str]:
    return {
        "ANALYSIS_MODE": "real",
        "REAL_INDEX_ROOT": str(root / "runtime"),
        "REAL_EMBEDDING_CACHE": str(root / "cache"),
        "LLM_MODEL": "test-model",
    }


def test_default_fake_ignores_real_settings() -> None:
    assert load_settings({}) == Settings()
    assert (
        load_settings(
            {
                "PIPELINE": "real",
                "REAL_INDEX_ROOT": "",
                "LLM_TIMEOUT_SECONDS": "nan",
                "REAL_REPORT_GENERATION": "compact",
                "REAL_E2E_CAPTURE": "1",
            }
        )
        == Settings()
    )
    with pytest.raises(RealRuntimeError, match="invalid_configuration"):
        asyncio.run(initialize_real_runtime(Settings()))


def test_fake_analyze_ignores_locally_armed_capture(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(e2e_capture, "ROOT", tmp_path)
    monkeypatch.setattr(main, "get_settings", lambda: load_settings({"REAL_E2E_CAPTURE": "1"}))
    key = "a" * 32
    directory = tmp_path / f"soc-e2e-{key}"
    directory.mkdir(mode=0o700)
    (directory / "armed").touch()
    with TestClient(main.app) as client:
        result = client.post(
            "/analyze", json={"source": "sysmon", "alert": ALERT}, headers={e2e_capture.HEADER: key}
        )
    assert result.status_code == 200
    assert {path.name for path in directory.iterdir()} == {"armed"}


def test_explicit_real_configuration_preserves_legacy_limits(tmp_path: Path) -> None:
    loaded = load_settings({**real_env(tmp_path), "PIPELINE": "fake"})
    assert loaded.analysis_mode == "real"
    assert loaded.analyze_timeout_seconds == 30
    real = loaded.real_analysis
    assert real is not None
    assert real.e2e_capture_enabled is False
    assert real.index_root == tmp_path / "runtime"
    assert real.corpus_manifest == paths.MITRE_SOURCE_MANIFEST
    assert real.embedding_cache == tmp_path / "cache"
    assert real.timeout_seconds == 330 and real.readiness_timeout_seconds == 5
    assert real.context_tokens == 8192 and real.provider.max_output_tokens == 2048
    assert real.provider.provider == "llama_cpp" and real.provider.timeout_seconds == 300
    assert real.report_generation == "full"


@pytest.mark.parametrize(
    ("override", "cap"), [({}, 1200), ({"LLM_MAX_OUTPUT_TOKENS": "1350"}, 1350)]
)
def test_compact_selection_sets_effective_output_budget(
    tmp_path: Path, override: dict[str, str], cap: int
) -> None:
    settings = load_settings(
        {**real_env(tmp_path), "REAL_REPORT_GENERATION": "compact", **override}
    )
    assert settings.real_analysis is not None
    assert settings.real_analysis.report_generation == "compact"
    assert settings.real_analysis.provider.max_output_tokens == cap


@pytest.mark.parametrize(
    "override",
    [
        {"ANALYSIS_MODE": "auto"},
        {"REAL_INDEX_ROOT": ""},
        {"REAL_EMBEDDING_CACHE": ""},
        {"REAL_CORPUS_MANIFEST": " "},
        {"REAL_ANALYZE_TIMEOUT_SECONDS": "nan"},
        {"REAL_ANALYZE_TIMEOUT_SECONDS": "inf"},
        {"REAL_ANALYZE_TIMEOUT_SECONDS": "300"},
        {"REAL_READINESS_TIMEOUT_SECONDS": "inf"},
        {"REAL_READINESS_TIMEOUT_SECONDS": "0"},
        {"REAL_READINESS_TIMEOUT_SECONDS": "331"},
        {"REAL_CONTEXT_TOKENS": "2048"},
        {"REAL_CONTEXT_TOKENS": "8192.1"},
        {"REAL_REPORT_GENERATION": "sensitive-unknown-strategy"},
        {"LLM_PROVIDER": "disabled"},
        {"LLM_TIMEOUT_SECONDS": "301"},
        {"LLM_TIMEOUT_SECONDS": "nan"},
        {"LLM_MAX_OUTPUT_TOKENS": "8192"},
        {"LLM_BASE_URL": "http://sensitive:credential@127.0.0.1/v1"},
    ],
)
def test_invalid_real_settings(tmp_path: Path, override: dict[str, str]) -> None:
    with pytest.raises(ValueError) as failure:
        load_settings({**real_env(tmp_path), **override})
    assert "sensitive" not in str(failure.value)


def readiness_response(request: httpx.Request, model: str = "test-model") -> httpx.Response:
    if request.url.path == TOKEN_PATH:
        assert request.method == "POST"
        body = json.loads(request.content)
        assert json.loads(body["messages"][1]["content"]) == {"synthetic": True}
        return httpx.Response(200, json={"input_tokens": 78})
    assert request.method == "GET"
    if request.url.path == "/health":
        return httpx.Response(200, json={"status": "ok"})
    if request.url.path == "/props":
        return httpx.Response(200, json=PROPS)
    assert request.url.path == "/v1/models"
    return httpx.Response(200, json={"data": [{"id": model}]})


def provider_transport(model: str = "test-model") -> httpx.MockTransport:
    return httpx.MockTransport(lambda request: readiness_response(request, model))


class RuntimeFixture:
    def __init__(self, root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        canonical = root / "canonical"
        canonical.mkdir()
        self.wiring = OfflineWiring(canonical, monkeypatch)
        manifest = self.wiring.manifest
        manifest["built_at_utc"] = "2026-11-01T00:00:00+00:00"
        manifest["chunks"] = {"sha256": "a" * 64}
        manifest["vector_store"].update(
            backend="chromadb", persistence_path=str(self.wiring.index_dir / "chroma")
        )
        self.wiring.write_index_manifest()
        pointer = {
            "index_version": "selected",
            "collection": "collection",
            "status": manifest["status"],
            "built_at_utc": manifest["built_at_utc"],
            "index_dir": str(self.wiring.index_dir),
        }
        self.wiring.active_path.write_text(json.dumps(pointer), encoding="utf-8")
        chroma = self.wiring.index_dir / "chroma"
        chroma.mkdir()
        (chroma / "chroma.sqlite3").write_bytes(b"test stub")
        self.runtime = root / "runtime"
        self.runtime.mkdir()
        copytree(self.wiring.index_dir, self.runtime / "selected")
        self.active_path = self.runtime / "ACTIVE.json"
        self.active_path.write_text(json.dumps(pointer), encoding="utf-8")
        self.manifest_path = self.runtime / "selected" / "manifest.json"
        self.settings = load_settings(
            {**real_env(root), "REAL_CORPUS_MANIFEST": str(self.wiring.corpus_manifest)}
        )
        monkeypatch.setattr(paths, "INDEX", canonical)
        monkeypatch.setattr(paths, "ACTIVE_INDEX", self.wiring.active_path)

    def change_manifest(self, transform: Callable[[dict[str, Any]], None]) -> None:
        manifest = json.loads(self.manifest_path.read_text(encoding="utf-8"))
        transform(manifest)
        self.manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    def change_pointer(self, **updates: str) -> None:
        pointer = json.loads(self.active_path.read_text(encoding="utf-8"))
        self.active_path.write_text(json.dumps({**pointer, **updates}), encoding="utf-8")

    def configure_build_status(self, status: str, smoke: bool) -> None:
        self.change_manifest(
            lambda manifest: manifest.update(status=status, smoke_tests={"passed": smoke})
        )
        self.change_pointer(status=status)
        self.wiring.manifest_path.write_bytes(self.manifest_path.read_bytes())
        self.wiring.active_path.write_bytes(self.active_path.read_bytes())


@pytest.fixture
def prepared(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> RuntimeFixture:
    return RuntimeFixture(tmp_path, monkeypatch)


def test_runtime_reuses_initialized_dependencies(
    prepared: RuntimeFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A prepared copy may retain the builder's location labels or relocate them.
    prepared.change_pointer(index_dir="selected")
    prepared.change_manifest(
        lambda manifest: manifest["vector_store"].update(persistence_path="selected/chroma")
    )
    calls: list[Path] = []

    def embedder(*, offline_cache: Path) -> RecordingEmbedder:
        calls.append(offline_cache)
        return prepared.wiring.embedder

    monkeypatch.setattr(real_runtime, "MiniLmEmbedder", embedder)
    runtime = asyncio.run(
        initialize_real_runtime(prepared.settings, transport=provider_transport())
    )
    real = prepared.settings.real_analysis
    assert real is not None
    assert calls == [real.embedding_cache]
    assert prepared.wiring.opened == [(prepared.runtime / "selected" / "chroma", "collection")]
    assert isinstance(runtime.analysis.corpus, TechniqueValidator)
    assert runtime.analysis.check_provenance is check_report_provenance
    assert isinstance(runtime.analysis.provider, LlamaCppProvider)
    assert runtime.analysis.provider.settings is real.provider
    assert runtime.analysis.timeout_seconds == real.timeout_seconds
    assert runtime.model_alias == "test-model"
    assert runtime.analysis.fits_embedding("powershell")
    rows = runtime.analysis.retriever.retrieve("powershell", 1, ["attack"])
    assert rows[0].id == "T1059.001"
    assert prepared.wiring.embedder.texts == prepared.wiring.embedder.measured == ["powershell"]


def test_api_lifespan_initializes_once_and_reuses_real_dependencies(
    prepared: RuntimeFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    prepared.configure_build_status("active_partial", True)
    prepared.change_manifest(
        lambda manifest: manifest["sigma_content"].update(status="partial", full_count=2)
    )
    prepared.wiring.manifest_path.write_bytes(prepared.manifest_path.read_bytes())
    monkeypatch.setattr(main, "get_settings", lambda: prepared.settings)
    monkeypatch.setenv("RETRIEVER", "dense")
    monkeypatch.setattr(real_runtime, "MiniLmEmbedder", lambda **_: prepared.wiring.embedder)
    probes: list[str] = []
    completions: list[dict[str, Any]] = []

    def respond(request: httpx.Request) -> httpx.Response:
        probes.append(request.url.path)
        if request.url.path == TOKEN_PATH and probes.count(TOKEN_PATH) == 2:
            return httpx.Response(200, json={"input_tokens": 1452})
        if request.url.path != CHAT_PATH:
            return readiness_response(request)
        assert request.method == "POST"
        completions.append(json.loads(request.content))
        return httpx.Response(
            200,
            json={
                "model": "test-model",
                "usage": {"prompt_tokens": 1452, "completion_tokens": 100},
                "choices": [
                    {
                        "finish_reason": "stop",
                        "message": {
                            "role": "assistant",
                            "content": json.dumps(prepared.wiring.provider.output),
                        },
                    }
                ],
            },
        )

    async def start(settings: Settings) -> real_runtime.RealRuntime:
        return await initialize_real_runtime(settings, transport=httpx.MockTransport(respond))

    monkeypatch.setattr(main, "initialize_real_runtime", start)
    with TestClient(main.app) as client:
        assert client.get("/health").json() == {"status": "ok"}
        assert client.get("/version").json() == {
            "analysis_mode": "real",
            "model_alias": "test-model",
            "prompt_version": PROMPT_VERSION,
            "corpus_version": "20.0",
            "index_version": "selected",
            "index_status": "active_partial",
            "retrieval_backend": "dense",
            "chat_mode": "deterministic",
            "sigma_coverage": {
                "fr": "Couverture Sigma partielle. L'index contient le contenu complet de "
                "2 règles sur 5.",
                "en": "Partial Sigma coverage. The index contains complete content for "
                "2 of 5 rules.",
            },
        }
        refs = client.post("/retrieve", json={"query": "powershell"})
        assert refs.status_code == 200 and refs.json()["corpus_version"] == "selected"
        response = client.post("/analyze", json={"source": "json", "alert": ALERT})
        assert response.status_code == 200
        report = response.json()
        assert report["input_hash"] == expected_input_hash(ALERT)
        assert report["pipeline_version"] == {
            "model": "test-model",
            "prompt_version": PROMPT_VERSION,
            "corpus_version": "20.0",
        }
        assert report["sources"][0]["id"] == "T1059.001"
        assert all(item["requires_analyst_approval"] for item in report["recommendations"])
        for alert in ({}, {"DestinationHostname": "powershell"}):
            weak = client.post("/analyze", json={"source": "json", "alert": alert})
            assert weak.status_code == 200
            assert weak.json()["abstained"] and weak.json()["sources"] == []
            assert weak.json()["pipeline_version"]["model"] == "none-deterministic"
            assert weak.json()["pipeline_version"]["prompt_version"] == PROMPT_VERSION
        question = {
            "conversation_id": "test",
            "report": report,
            "question": "Quel est le résumé ?",
            "language": "fr",
        }
        chat = client.post("/chat", json=question)
        assert chat.status_code == 200
        assert client.post("/chat", json=question).json() == chat.json()
    assert probes == ["/health", "/v1/models", "/props", TOKEN_PATH, TOKEN_PATH, CHAT_PATH]
    assert len(completions) == 1
    assert len(prepared.wiring.opened) == 1
    assert not hasattr(main.app.state, "real_runtime")


@pytest.mark.parametrize(
    ("mode", "evidence_field", "empty_scope", "diagnostic"),
    [
        pytest.param("full", "CommandLine", False, "report", id="full-omitted"),
        pytest.param("full", "Image", False, None, id="full-retained"),
        pytest.param("full", "Image", True, "report", id="full-empty"),
        pytest.param("compact", "CommandLine", False, "provider", id="compact-omitted"),
        pytest.param("compact", "Image", False, None, id="compact-retained"),
    ],
)
def test_real_analysis_authorizes_only_fitted_hypothesis_evidence(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    mode: ReportGeneration,
    evidence_field: str,
    empty_scope: bool,
    diagnostic: str | None,
) -> None:
    alert = {
        "EventID": 1,
        "Image": "powershell.exe",
        "CommandLine": "powershell.exe -EncodedCommand " + "A" * 1100,
    }
    original_facts = {field: str(value) for field, value in alert.items()}
    if mode == "compact":
        output = compact_output()
        output["hypotheses"][0]["evidence"] = ["f1" if evidence_field == "Image" else "f2"]
        provider: FakeProvider | StubProvider = StubProvider(output)
    else:
        output = supported_output()
        output["observed_facts"] = [
            {"field": field, "value": value} for field, value in original_facts.items()
        ]
        output["hypotheses"][0]["evidence"] = [evidence_field]
        provider = FakeProvider(output)

    search = Search()
    provenance = Mock(wraps=check_report_provenance)
    analysis = GroundedAnalysis(
        retriever=search,
        provider=provider,
        corpus=FakeCorpus(),
        check_provenance=provenance,
        fits_embedding=bool,
        timeout_seconds=5,
        report_generation=mode,
    )
    fit_search = analysis._search

    def fitted_context(request: AnalyzeRequest) -> SearchContext:
        context = fit_search(request)
        assert context.decision is not None and context.decision.sufficient
        assert context.fitted_evidence_fields == ("Image",)
        assert context.omitted == ("CommandLine",)
        # Exercise an explicitly empty allowlist after an otherwise sufficient search.
        return replace(context, fitted_evidence_fields=()) if empty_scope else context

    monkeypatch.setattr(analysis, "_search", fitted_context)
    runtime = real_runtime.RealRuntime(analysis, model_alias="test-model")
    monkeypatch.setattr(main, "get_real_runtime", lambda _: runtime)

    async def post_alert() -> httpx.Response:
        transport = httpx.ASGITransport(app=main.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            return await client.post("/analyze", json={"source": "json", "alert": alert})

    response = asyncio.run(post_alert())

    assert search.queries == ["Image: powershell.exe"]
    assert len(provider.calls) == 1
    model_data = provider.calls[0]["data"]
    if mode == "compact":
        assert model_data["facts"] == {"f1": {"field": "Image", "value": alert["Image"]}}
    else:
        assert model_data["observed_facts"] == alert

    if diagnostic is not None:
        assert response.status_code == 500
        assert response.json() == error_body("internal_error")
        provenance.assert_not_called()
        expected = (
            "stage=report_validation code=unsupported_hypothesis reason=ungrounded_evidence"
            if diagnostic == "report"
            else "stage=provider code=invalid_output"
        )
        assert_diagnostics(caplog, expected)
        return

    assert response.status_code == 200
    report = response.json()
    assert report["abstained"] is False
    assert report["hypotheses"][0]["evidence"] == ["Image"]
    assert {fact["field"]: fact["value"] for fact in report["observed_facts"]} == original_facts
    assert report["input_hash"] == expected_input_hash(alert)
    assert {
        "fr": "Champs présents exclus de la recherche : CommandLine.",
        "en": "Present fields omitted from the search query: CommandLine.",
    } in report["missing_evidence"]
    provenance.assert_called_once()
    assert provenance.call_args.kwargs["alert"] == alert


def test_version_reads_prompt_version_from_initialized_runtime(
    prepared: RuntimeFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(main, "get_settings", lambda: prepared.settings)

    async def start(_: Settings) -> real_runtime.RealRuntime:
        return real_runtime.RealRuntime(
            prepared.wiring.build(), "test-model", prompt_version="test-runtime-prompt"
        )

    monkeypatch.setattr(main, "initialize_real_runtime", start)
    with TestClient(main.app) as client:
        result = client.get("/version")

    assert result.status_code == 200
    assert result.json()["prompt_version"] == "test-runtime-prompt"


def test_real_api_startup_fails_closed_without_exposing_details(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setattr(main, "get_settings", lambda: Settings(analysis_mode="real"))

    async def fail(_: Settings) -> real_runtime.RealRuntime:
        raise RuntimeError("sensitive backend credentials")

    monkeypatch.setattr(main, "initialize_real_runtime", fail)
    with (
        pytest.raises(RuntimeError, match=r"^Cannot initialize the API runtime$") as failure,
        TestClient(main.app),
    ):
        pytest.fail("real startup unexpectedly succeeded")
    assert failure.value.__suppress_context__
    assert "sensitive backend credentials" not in caplog.text
    response = TestClient(main.app).post("/analyze", json={"source": "json", "alert": ALERT})
    assert response.status_code == 503
    assert response.json() == error_body("analysis_unavailable")


@pytest.mark.parametrize(
    ("failure", "status", "code", "blocked"),
    [
        ("inactive", 500, "internal_error", False),
        ("provenance", 500, "internal_error", False),
        ("truncated", 500, "internal_error", False),
        ("invalid_request", 500, "internal_error", False),
        ("request_too_large", 500, "internal_error", False),
        ("transport", 503, "analysis_unavailable", True),
        ("timeout", 504, "timeout", True),
    ],
)
def test_real_route_rejects_invalid_or_ambiguous_results(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    failure: str,
    status: int,
    code: str,
    blocked: bool,
) -> None:
    wiring = OfflineWiring(tmp_path, monkeypatch)
    valid = wiring.provider.output
    if failure == "inactive":
        valid["hypotheses"][0]["mitre_id"] = "T1105"
    elif failure == "provenance":
        valid["observed_facts"].append(valid["observed_facts"][0])
    elif failure == "truncated":
        wiring.provider.output = ProviderError("output_truncated")
    elif failure == "invalid_request":
        wiring.provider.output = ProviderError("invalid_request")
    elif failure == "request_too_large":
        wiring.provider.output = ProviderError("request_too_large")
    elif failure == "transport":
        wiring.provider.output = ProviderError("unavailable")
    else:
        wiring.provider.output = ProviderError("timeout")
    service = wiring.build()
    monkeypatch.setenv("RETRIEVER", "fake")
    monkeypatch.setattr(main, "get_settings", lambda: Settings(analysis_mode="real"))

    async def start(_: Settings) -> real_runtime.RealRuntime:
        return real_runtime.RealRuntime(service, "configured-alias")

    monkeypatch.setattr(main, "initialize_real_runtime", start)
    payload = {"source": "json", "alert": ALERT}
    with TestClient(main.app) as client:
        assert client.get("/version").json()["retrieval_backend"] == "fake"
        response = client.post("/analyze", json=payload)
        assert response.status_code == status
        assert response.json() == error_body(code)
        if blocked:
            assert client.get("/health").status_code == 200
            response = client.post("/analyze", json=payload)
            assert response.status_code == 503
            assert response.json() == error_body("analysis_unavailable")
        assert len(wiring.provider.calls) == 1
        if failure in {"invalid_request", "request_too_large", "truncated"}:
            wiring.provider.output = valid
            assert client.post("/analyze", json=payload).status_code == 200
            assert len(wiring.provider.calls) == 2


def test_provider_http_rejection_blocks_subsequent_real_generation(
    prepared: RuntimeFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(main, "get_settings", lambda: prepared.settings)
    monkeypatch.setenv("RETRIEVER", "fake")
    monkeypatch.setattr(real_runtime, "MiniLmEmbedder", lambda **_: prepared.wiring.embedder)
    requests: list[tuple[str, str]] = []

    def respond(request: httpx.Request) -> httpx.Response:
        requests.append((request.method, request.url.path))
        if request.url.path == TOKEN_PATH and requests.count(("POST", TOKEN_PATH)) == 2:
            return httpx.Response(200, json={"input_tokens": 1452})
        if request.url.path != CHAT_PATH:
            return readiness_response(request)
        return httpx.Response(400, json={"error": "private backend details"})

    async def start(settings: Settings) -> real_runtime.RealRuntime:
        return await initialize_real_runtime(settings, transport=httpx.MockTransport(respond))

    monkeypatch.setattr(main, "initialize_real_runtime", start)
    with TestClient(main.app) as client:
        payload = {"source": "json", "alert": ALERT}
        first = client.post("/analyze", json=payload)
        assert first.status_code == 500
        assert first.json() == error_body("internal_error")
        second = client.post("/analyze", json=payload)
        assert second.status_code == 503
        assert second.json() == error_body("analysis_unavailable")
    assert requests == [
        ("GET", "/health"),
        ("GET", "/v1/models"),
        ("GET", "/props"),
        ("POST", TOKEN_PATH),
        ("POST", TOKEN_PATH),
        ("POST", CHAT_PATH),
    ]


@pytest.mark.parametrize("failure", ["budget", "missing", "malformed", "transport"])
def test_real_preflight_failure_does_not_send_generation_or_block_next_analysis(
    prepared: RuntimeFixture, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    monkeypatch.setattr(main, "get_settings", lambda: prepared.settings)
    monkeypatch.setattr(real_runtime, "MiniLmEmbedder", lambda **_: prepared.wiring.embedder)
    probes: list[bytes] = []
    completions: list[bytes] = []

    def respond(request: httpx.Request) -> httpx.Response:
        if request.url.path == TOKEN_PATH:
            probes.append(request.content)
            if len(probes) == 1:
                return readiness_response(request)
            if len(probes) == 2:
                if failure == "budget":
                    return httpx.Response(200, json={"input_tokens": 6145})
                if failure == "missing":
                    return httpx.Response(404)
                if failure == "malformed":
                    return httpx.Response(200, json={"input_tokens": True})
                raise httpx.ConnectError("private backend details", request=request)
            return httpx.Response(200, json={"input_tokens": 1452})
        if request.url.path != CHAT_PATH:
            return readiness_response(request)
        completions.append(request.content)
        return httpx.Response(
            200,
            json={
                "model": "test-model",
                "usage": {"prompt_tokens": 1452, "completion_tokens": 100},
                "choices": [
                    {
                        "finish_reason": "stop",
                        "message": {
                            "role": "assistant",
                            "content": json.dumps(prepared.wiring.provider.output),
                        },
                    }
                ],
            },
        )

    async def start(settings: Settings) -> real_runtime.RealRuntime:
        return await initialize_real_runtime(settings, transport=httpx.MockTransport(respond))

    monkeypatch.setattr(main, "initialize_real_runtime", start)
    with TestClient(main.app) as client:
        payload = {"source": "json", "alert": ALERT}
        first = client.post("/analyze", json=payload)
        if failure == "budget":
            assert first.status_code == 413
            assert first.json() == {
                "error": {
                    "code": "context_budget_exceeded",
                    "message": {
                        "fr": "Le contexte de l'analyse dépasse la capacité du modèle.",
                        "en": "The analysis context exceeds the model's capacity.",
                    },
                },
            }
        else:
            assert first.status_code == 503
            assert first.json() == error_body("analysis_unavailable")
        assert not completions
        assert client.post("/analyze", json=payload).status_code == 200
    assert len(probes) == 3 and completions == [probes[-1]]


@pytest.mark.parametrize(
    ("path", "status", "payload"),
    [
        ("/props", 200, {"default_generation_settings": {"n_ctx": 4096}, "total_slots": 1}),
        ("/props", 200, {"default_generation_settings": {"n_ctx": 8192}, "total_slots": 2}),
        ("/props", 200, {"default_generation_settings": {"n_ctx": 8192}, "total_slots": True}),
        ("/props", 200, {}),
        ("/props", 404, {}),
        (TOKEN_PATH, 404, {}),
        (TOKEN_PATH, 200, {"input_tokens": "78"}),
    ],
)
def test_readiness_requires_context_one_slot_and_native_counting(
    tmp_path: Path, path: str, status: int, payload: dict[str, Any]
) -> None:
    real = load_settings(real_env(tmp_path)).real_analysis
    assert real is not None
    paths: list[str] = []

    def respond(request: httpx.Request) -> httpx.Response:
        paths.append(request.url.path)
        if request.url.path == path:
            return httpx.Response(status, json=payload)
        return readiness_response(request)

    with pytest.raises(RealRuntimeError, match=r"^provider_incompatible$"):
        asyncio.run(check_provider_readiness(real, transport=httpx.MockTransport(respond)))
    assert paths[-1] == path
    assert CHAT_PATH not in paths


@pytest.mark.parametrize(
    "entry", ["version", "index", "pointer", "manifest", "chroma", "sqlite", "hardlink"]
)
def test_escaping_or_shared_runtime_assets_rejected(prepared: RuntimeFixture, entry: str) -> None:
    runtime_index = prepared.runtime / "selected"
    canonical = prepared.wiring.index_dir
    if entry == "version":
        prepared.change_pointer(index_version="../canonical/selected")
    elif entry == "pointer":
        prepared.active_path.unlink()
        prepared.active_path.symlink_to(prepared.wiring.active_path)
    elif entry == "manifest":
        prepared.manifest_path.unlink()
        prepared.manifest_path.symlink_to(prepared.wiring.manifest_path)
    elif entry == "index":
        runtime_index.rename(prepared.runtime / "unused")
        runtime_index.symlink_to(canonical, target_is_directory=True)
    elif entry == "chroma":
        runtime_chroma = runtime_index / "chroma"
        runtime_chroma.rename(runtime_index / "unused")
        runtime_chroma.symlink_to(canonical / "chroma", target_is_directory=True)
    else:
        database = runtime_index / "chroma" / "chroma.sqlite3"
        database.unlink()
        source = canonical / "chroma" / database.name
        if entry == "sqlite":
            database.symlink_to(source)
        else:
            database.hardlink_to(source)
    with pytest.raises(DenseRetrievalError):
        load_active_index(prepared.active_path, index_root=prepared.runtime)
    assert not prepared.wiring.opened


@pytest.mark.parametrize("failure", ["location", "timestamp", "persistence", "chunks", "corpus"])
def test_runtime_provenance_mismatch_is_rejected(
    prepared: RuntimeFixture, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    if failure == "location":
        prepared.change_pointer(index_dir="../other/selected")
    elif failure == "timestamp":
        prepared.change_pointer(built_at_utc="different build")
    elif failure == "persistence":
        prepared.change_manifest(
            lambda manifest: manifest["vector_store"].update(persistence_path="/outside/chroma")
        )
    elif failure == "chunks":
        prepared.change_manifest(lambda manifest: manifest["chunks"].update(sha256="b" * 64))
    else:
        prepared.change_manifest(
            lambda manifest: manifest["sources"]["mitre_attack_enterprise"].update(
                source_sha256="c" * 64
            )
        )
        prepared.wiring.manifest_path.write_bytes(prepared.manifest_path.read_bytes())
    monkeypatch.setattr(real_runtime, "MiniLmEmbedder", lambda **_: prepared.wiring.embedder)
    with pytest.raises(RealRuntimeError, match=r"^grounded_analysis_unavailable$"):
        asyncio.run(initialize_real_runtime(prepared.settings, transport=provider_transport()))
    assert not prepared.wiring.opened


@pytest.mark.parametrize(
    ("status", "smoke"), [("failed_smoke", False), ("unverified", True), ("active_full", False)]
)
def test_real_runtime_rejects_unverified_builds_before_opening(
    prepared: RuntimeFixture, monkeypatch: pytest.MonkeyPatch, status: str, smoke: bool
) -> None:
    prepared.configure_build_status(status, smoke)
    monkeypatch.setattr(real_runtime, "MiniLmEmbedder", lambda **_: prepared.wiring.embedder)
    with pytest.raises(RealRuntimeError, match=r"^grounded_analysis_unavailable$"):
        asyncio.run(initialize_real_runtime(prepared.settings, transport=provider_transport()))
    assert not prepared.wiring.opened


def test_runtime_cannot_open_canonical_root(prepared: RuntimeFixture) -> None:
    with pytest.raises(DenseRetrievalError, match="separate"):
        load_active_index(prepared.wiring.active_path, index_root=paths.INDEX)


@pytest.mark.parametrize(
    ("status", "body", "headers", "code"),
    [
        (500, b"private backend details", {}, "provider_unavailable"),
        (302, b"{}", {}, "provider_incompatible"),
        (200, b'{"data":[{"id":"unexpected alias"}]}', {}, "provider_incompatible"),
        (200, b'{"data":[{"id":"test-model"},{"id":"test-model"}]}', {}, "provider_incompatible"),
        (200, b'{"data":[{"id":123}]}', {}, "provider_incompatible"),
        (200, b"{invalid JSON", {}, "provider_incompatible"),
        (200, b"", {"Content-Encoding": "gzip"}, "provider_incompatible"),
    ],
)
def test_provider_readiness_rejects_bad_responses(
    tmp_path: Path, status: int, body: bytes, headers: dict[str, str], code: str
) -> None:
    real = load_settings(real_env(tmp_path)).real_analysis
    assert real is not None
    probes: list[str] = []

    def respond(request: httpx.Request) -> httpx.Response:
        probes.append(request.url.path)
        if request.url.path == "/health":
            return httpx.Response(200, json={"status": "ok"})
        return httpx.Response(status, content=body, headers=headers)

    with pytest.raises(RealRuntimeError) as failure:
        asyncio.run(check_provider_readiness(real, transport=httpx.MockTransport(respond)))
    assert failure.value.code == code
    assert str(failure.value) == code
    assert probes == ["/health", "/v1/models"]


def test_provider_readiness_retries_connection_refusal_and_loading(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(real_runtime, "_READINESS_RETRY_SECONDS", 0)
    real = load_settings(real_env(tmp_path)).real_analysis
    assert real is not None
    requested: list[str] = []

    def respond(request: httpx.Request) -> httpx.Response:
        requested.append(request.url.path)
        if len(requested) == 1:
            raise httpx.ConnectError("private connection failure", request=request)
        if len(requested) in (2, 4):
            return httpx.Response(503, json={"error": "private backend detail"})
        return readiness_response(request)

    asyncio.run(check_provider_readiness(real, transport=httpx.MockTransport(respond)))
    assert requested == [
        "/health",
        "/health",
        "/health",
        "/v1/models",
        "/health",
        "/v1/models",
        "/props",
        TOKEN_PATH,
    ]


@pytest.mark.parametrize("startup_failure", ["refused", "loading"])
def test_persistently_unavailable_provider_expires_the_overall_deadline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, startup_failure: str
) -> None:
    monkeypatch.setattr(real_runtime, "_READINESS_RETRY_SECONDS", 0.01)
    real = load_settings(
        {**real_env(tmp_path), "REAL_READINESS_TIMEOUT_SECONDS": "0.1"}
    ).real_analysis
    assert real is not None
    requested: list[str] = []

    def respond(request: httpx.Request) -> httpx.Response:
        requested.append(request.url.path)
        if startup_failure == "refused":
            raise httpx.ConnectError("private connection failure", request=request)
        return httpx.Response(503, json={"error": "private backend detail"})

    async def run() -> None:
        with pytest.raises(RealRuntimeError, match=r"^provider_timeout$"):
            await asyncio.wait_for(
                check_provider_readiness(real, transport=httpx.MockTransport(respond)), 1
            )

    asyncio.run(run())
    assert len(requested) >= 2
    assert set(requested) == {"/health"}


def test_readiness_cancellation_propagates_during_polling(tmp_path: Path) -> None:
    real = load_settings(real_env(tmp_path)).real_analysis
    assert real is not None

    async def run() -> None:
        started = asyncio.Event()

        def respond(_: httpx.Request) -> httpx.Response:
            started.set()
            return httpx.Response(503)

        task = asyncio.create_task(
            check_provider_readiness(real, transport=httpx.MockTransport(respond))
        )
        await started.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(run())


@pytest.mark.parametrize("wait_on", ["/v1/models", TOKEN_PATH])
def test_provider_readiness_timeout_cancels_request(tmp_path: Path, wait_on: str) -> None:
    real = load_settings(
        {**real_env(tmp_path), "REAL_READINESS_TIMEOUT_SECONDS": "0.02"}
    ).real_analysis
    assert real is not None
    cancelled = False

    async def stalled(request: httpx.Request) -> httpx.Response:
        nonlocal cancelled
        if request.url.path != wait_on:
            return readiness_response(request)
        try:
            await asyncio.sleep(60)
        finally:
            cancelled = True
        raise AssertionError("the readiness call must expire")

    with pytest.raises(RealRuntimeError, match=r"^provider_timeout$"):
        asyncio.run(check_provider_readiness(real, transport=httpx.MockTransport(stalled)))
    assert cancelled


def test_provider_readiness_respects_the_response_byte_limit(tmp_path: Path) -> None:
    real = load_settings({**real_env(tmp_path), "LLM_MAX_RESPONSE_BYTES": "8"}).real_analysis
    assert real is not None
    with pytest.raises(RealRuntimeError, match=r"^provider_incompatible$"):
        asyncio.run(check_provider_readiness(real, transport=provider_transport()))


def test_startup_failure_suppresses_backend_details_and_never_falls_back(
    prepared: RuntimeFixture, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    def fail(**_: Any) -> RecordingEmbedder:
        raise RuntimeError("private backend exception")

    monkeypatch.setattr(real_runtime, "MiniLmEmbedder", fail)
    with pytest.raises(RealRuntimeError, match=r"^embedding_unavailable$") as failure:
        asyncio.run(initialize_real_runtime(prepared.settings, transport=provider_transport()))
    assert failure.value.__suppress_context__
    assert "private backend exception" not in caplog.text
    assert not prepared.wiring.opened


@pytest.fixture
def cache(tmp_path: Path) -> Path:
    folder = tmp_path / "onnx"
    folder.mkdir()
    for asset in ("config.json", "special_tokens_map.json", "tokenizer_config.json"):
        (folder / asset).write_text("{}", encoding="utf-8")
    (folder / "model.onnx").write_bytes(b"invalid ONNX graph")
    (folder / "vocab.txt").write_text("[UNK]\n", encoding="utf-8")
    Tokenizer(WordLevel({"[UNK]": 0}, unk_token="[UNK]")).save(str(folder / "tokenizer.json"))
    return tmp_path


@pytest.fixture
def download_attempts(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    attempts: list[str] = []

    def download(self: ONNXMiniLM_L6_V2, **_: Any) -> None:
        attempts.append(self.MODEL_DOWNLOAD_URL)
        raise AssertionError("a download must never be attempted")

    monkeypatch.setattr(ONNXMiniLM_L6_V2, "_download", download)
    return attempts


@pytest.mark.parametrize(
    "problem", ["missing-cache", "incomplete", "empty", "invalid-json", "onnx"]
)
def test_offline_cache_errors_never_attempt_download(
    cache: Path, download_attempts: list[str], problem: str
) -> None:
    if problem == "missing-cache":
        cache /= "missing"
    elif problem == "incomplete":
        (cache / "onnx" / "vocab.txt").unlink()
    elif problem == "empty":
        (cache / "onnx" / "model.onnx").write_bytes(b"")
    elif problem == "invalid-json":
        (cache / "onnx" / "tokenizer.json").write_text("invalid", encoding="utf-8")
    with pytest.raises(EmbeddingError, match="offline MiniLM assets"):
        MiniLmEmbedder(offline_cache=cache)
    assert not download_attempts


def test_offline_encoder_uses_pinned_forward_path_without_download_hook(
    cache: Path, download_attempts: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def forward(self: ONNXMiniLM_L6_V2, documents: list[str]) -> Any:
        assert cache == self.DOWNLOAD_PATH
        return np.ones((len(documents), MiniLmEmbedder.dimension), dtype=np.float32)

    monkeypatch.setattr(ONNXMiniLM_L6_V2, "_forward", forward)
    offline = MiniLmEmbedder(offline_cache=cache)
    (cache / "onnx" / "vocab.txt").unlink()
    assert len(offline.embed(["text"])[0]) == MiniLmEmbedder.dimension
    assert offline.count_tokens("text") == 1
    assert not download_attempts


def test_default_encoder_keeps_chromas_cache_hook(
    cache: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    checks: list[Path] = []

    def cache_hook(encoder: ONNXMiniLM_L6_V2) -> None:
        checks.append(encoder.DOWNLOAD_PATH)

    monkeypatch.setattr(ONNXMiniLM_L6_V2, "DOWNLOAD_PATH", cache)
    monkeypatch.setattr(ONNXMiniLM_L6_V2, "_download_model_if_not_exists", cache_hook)
    monkeypatch.setattr(
        ONNXMiniLM_L6_V2, "_forward", lambda *_: np.ones((1, MiniLmEmbedder.dimension))
    )
    embedder = MiniLmEmbedder()
    assert len(embedder.embed(["text"])[0]) == MiniLmEmbedder.dimension
    assert checks == [cache, cache]


@pytest.mark.parametrize(
    ("outcome", "status", "code"),
    [
        ("success", 200, None),
        ("over-budget", 413, "context_budget_exceeded"),
        ("preflight-unavailable", 503, "analysis_unavailable"),
        ("truncated", 500, "internal_error"),
        ("transport", 503, "analysis_unavailable"),
        ("provenance", 500, "internal_error"),
    ],
)
def test_compact_selected_runtime_preserves_native_boundaries(
    prepared: RuntimeFixture,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    outcome: str,
    status: int,
    code: str | None,
) -> None:
    # Give the synthetic pinned corpus an official title that can authorize the
    # fixture's telemetry. Keep validation of the actual corpus and index intact.
    corpus = prepared.wiring.corpus
    corpus.write_bytes(corpus.read_bytes().replace(b"Synthetic Child Technique", b"PowerShell"))
    checksum = sha256_file(corpus)
    corpus_manifest = prepared.wiring.corpus_manifest
    source_manifest = yaml.safe_load(corpus_manifest.read_text(encoding="utf-8"))
    source_manifest["artifacts"][0].update(sha256=checksum, size_bytes=corpus.stat().st_size)
    corpus_manifest.write_text(yaml.safe_dump(source_manifest), encoding="utf-8")
    prepared.change_manifest(
        lambda manifest: manifest["sources"]["mitre_attack_enterprise"].update(
            source_sha256=checksum
        )
    )
    prepared.wiring.manifest_path.write_bytes(prepared.manifest_path.read_bytes())
    config = load_settings(
        {
            **real_env(prepared.runtime.parent),
            "REAL_CORPUS_MANIFEST": str(corpus_manifest),
            "REAL_REPORT_GENERATION": "compact",
            "REAL_E2E_CAPTURE": "1",
        }
    )
    monkeypatch.setattr(main, "get_settings", lambda: config)
    capture_root = prepared.runtime.parent
    monkeypatch.setattr(e2e_capture, "ROOT", capture_root)
    monkeypatch.setenv("RETRIEVER", "dense")
    monkeypatch.setattr(real_runtime, "MiniLmEmbedder", lambda **_: prepared.wiring.embedder)
    preflights: list[bytes] = []
    completions: list[bytes] = []

    def respond(request: httpx.Request) -> httpx.Response:
        if request.url.path == TOKEN_PATH:
            body = json.loads(request.content)
            if json.loads(body["messages"][1]["content"]) == {"synthetic": True}:
                return readiness_response(request)
            preflights.append(request.content)
            if len(preflights) == 1:
                if outcome == "over-budget":
                    return httpx.Response(200, json={"input_tokens": 6993})
                if outcome == "preflight-unavailable":
                    return httpx.Response(404)
            return httpx.Response(200, json={"input_tokens": 6992})
        if request.url.path != CHAT_PATH:
            return readiness_response(request)
        completions.append(request.content)
        if outcome == "transport":
            raise httpx.ConnectError("private-marker-network", request=request)
        body = json.loads(request.content)
        assert body["max_tokens"] == 1200
        payload = json.loads(body["messages"][1]["content"])
        assert {fact["field"] for fact in payload["facts"].values()} == {"IMAGE", "CommandLine"}
        assert payload["references"][0]["id"] == "T1059.001"
        assert payload["references"][0]["supporting_facts"]
        output = compact_output()
        output["hypotheses"][0]["evidence"] = payload["references"][0]["supporting_facts"]
        return httpx.Response(
            200,
            json={
                "model": "test-model",
                "usage": {"prompt_tokens": 6992, "completion_tokens": 100},
                "choices": [
                    {
                        "finish_reason": "length" if outcome == "truncated" else "stop",
                        "message": {"role": "assistant", "content": json.dumps(output)},
                    }
                ],
            },
        )

    async def start(settings: Settings) -> real_runtime.RealRuntime:
        runtime = await initialize_real_runtime(settings, transport=httpx.MockTransport(respond))
        if outcome == "provenance":
            runtime.analysis.check_provenance = lambda *_, **__: ["private-marker-provenance"]
        return runtime

    monkeypatch.setattr(main, "initialize_real_runtime", start)
    alert = {
        "EventID": 1,
        "IMAGE": ALERT["Image"],
        "CommandLine": ALERT["CommandLine"],
        "ParentImage": "private-marker-omitted" * 100,
    }
    payload = {"source": "json", "alert": alert}
    with TestClient(main.app) as client:
        assert client.get("/version").json()["prompt_version"] == COMPACT_VERSION
        # An unrecognized missing field label (network) needs an explicit FR/EN
        # pair for the deterministic branch of the corrected compact contract.
        if outcome == "success":
            weak_payload = {
                "source": "normalized",
                "alert": {
                    "event_id": 3,
                    "time": "2026-12-05T15:10:00Z",
                },
            }
            unarmed = "b" * 32
            weak = client.post("/analyze", json=weak_payload, headers={e2e_capture.HEADER: unarmed})
            assert not (capture_root / f"soc-e2e-{unarmed}").exists()
            assert weak.status_code == 200
            weak_report = weak.json()
            assert weak_report["abstained"] and weak_report["sources"] == []
            assert weak_report["pipeline_version"]["model"] == "none-deterministic"
            assert weak_report["pipeline_version"]["prompt_version"] == COMPACT_VERSION
            assert (
                weak_report["missing_evidence"].count(
                    {
                        "fr": "Champ indisponible : network.",
                        "en": "Unavailable field: network.",
                    }
                )
                == 1
            )
            assert not preflights and not completions
            for key in ("c" * 31, "d" * 32):
                ignored = capture_root / f"soc-e2e-{key}"
                ignored.mkdir(mode=0o700)
                (ignored / "armed").touch()
                if len(key) == 32:
                    assert config.real_analysis is not None
                    monkeypatch.setattr(
                        main,
                        "get_settings",
                        lambda: replace(
                            config,
                            real_analysis=replace(config.real_analysis, e2e_capture_enabled=False),
                        ),
                    )
                response = client.post(
                    "/analyze", json=weak_payload, headers={e2e_capture.HEADER: key}
                )
                assert response.status_code == 200
                assert {path.name for path in ignored.iterdir()} == {"armed"}
            monkeypatch.setattr(main, "get_settings", lambda: config)
        key = "e" * 32
        directory = capture_root / f"soc-e2e-{key}"
        directory.mkdir(mode=0o700)
        (directory / "armed").touch()
        result = client.post("/analyze", json=payload, headers={e2e_capture.HEADER: key})
        assert result.status_code == status
        capture = json.loads((directory / "trace.json").read_bytes())
        assert capture["query"]
        assert capture["retrieval"]
        assert capture["gate"]["sufficient"] is True
        assert any(ref["id"] == "T1059.001" for ref in capture["selected_references"])
        assert {"embedding", "retrieval"} <= capture["timings"].keys()
        assert capture["token_count_attempted"] is True
        if outcome == "success":
            timing = result.headers["Server-Timing"]
            assert timing.startswith("soc_pipeline;dur=")
            assert float(timing.split("=", 1)[1]) >= 0
            assert {"generation", "validation"} <= capture["timings"].keys()
            assert capture["model_response_complete"] is True
            completion = json.loads(b64decode(capture["raw_model_response_base64"]))
            assert completion["model"] == "test-model"
        if outcome == "truncated":
            assert capture["server_rejection"] == {"stage": "provider", "code": "output_truncated"}
        if code is not None:
            assert result.json() == error_body(code)
        if outcome in {"over-budget", "preflight-unavailable"}:
            assert len(preflights) == 1 and not completions
            result = client.post("/analyze", json=payload)
        if outcome in {"success", "over-budget", "preflight-unavailable"}:
            assert result.status_code == 200
            report = result.json()
            assert report["pipeline_version"]["prompt_version"] == COMPACT_VERSION
            assert report["pipeline_version"]["model"] == "test-model"
            assert report["input_hash"] == expected_input_hash(alert)
            assert report["hypotheses"][0]["mitre_name"] == "PowerShell"
            assert set(report["hypotheses"][0]["evidence"]) == {"IMAGE", "CommandLine"}
            assert any(fact["field"] == "ParentImage" for fact in report["observed_facts"])
        if outcome == "transport":
            blocked = client.post("/analyze", json=payload)
            assert blocked.status_code == 503
            assert blocked.json() == error_body("analysis_unavailable")
        assert completions == [preflights[-1]]
        assert "private-marker-network" not in caplog.text
        assert "private-marker-provenance" not in caplog.text
        assert "private-marker-omitted" not in caplog.text
