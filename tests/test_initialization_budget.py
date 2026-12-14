"""Offline HTTP/resource budgets and cleanup; never starts Docker or a server."""

import asyncio
import json
import subprocess
from contextlib import nullcontext
from pathlib import Path
from typing import Any

import httpx
import pytest

from api import real_runtime
from api.settings import load_settings
from observability import initialization
from scripts import bounded_e2e as bounded


@pytest.mark.parametrize("role", ["api", "ui", "ingress"])
def test_health_budget_never_sends_http_after_exhaustion(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, role: str
) -> None:
    monkeypatch.setenv("SOC_INITIALIZATION_BOUNDED", "1")
    calls = []

    def healthy(url: str, **kwargs: Any) -> Any:
        calls.append(url)
        return nullcontext()

    monkeypatch.setattr(initialization, "urlopen", healthy)
    for _ in range(initialization.LIMITS[role]):
        assert initialization.probe(role, tmp_path)
    before = len(calls)
    assert not initialization.probe(role, tmp_path)
    assert len(calls) == before == initialization.LIMITS[role] * len(initialization.ENDPOINTS[role])
    (tmp_path / "complete").touch()
    assert initialization.probe(role, tmp_path)
    assert len(calls) == before + len(initialization.ENDPOINTS[role])


@pytest.mark.parametrize(
    ("role", "expected"),
    [
        ("api", ["http://127.0.0.1:8000/health", "http://127.0.0.1:8080/health"]),
        ("ui", ["http://127.0.0.1:8501/_stcore/health"]),
        ("ingress", ["http://127.0.0.1:8000/health", "http://127.0.0.1:8501/_stcore/health"]),
    ],
)
@pytest.mark.parametrize("phase", ["ordinary", "bounded", "exhausted", "completed"])
def test_health_probe_preserves_native_service_routes(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    role: str,
    expected: list[str],
    phase: str,
) -> None:
    monkeypatch.setenv("SOC_INITIALIZATION_BOUNDED", "0" if phase == "ordinary" else "1")
    monkeypatch.setitem(initialization.LIMITS, role, 1)
    if phase == "exhausted":
        (tmp_path / "0").touch()
    if phase == "completed":
        (tmp_path / "complete").touch()
    requested: list[str] = []

    def native_health(url: str, **kwargs: Any) -> Any:
        assert url in expected, f"Not the native {role} health endpoint: {url}"
        requested.append(url)
        return nullcontext()

    monkeypatch.setattr(initialization, "urlopen", native_health)
    assert initialization.probe(role, tmp_path) is (phase != "exhausted")
    assert requested == ([] if phase == "exhausted" else expected)


def test_failed_healthchecks_consume_budget(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("SOC_INITIALIZATION_BOUNDED", "1")
    monkeypatch.setitem(initialization.LIMITS, "api", 2)
    calls = []

    def fail(*args: Any, **kwargs: Any) -> None:
        calls.append(1)
        raise OSError("unavailable")

    monkeypatch.setattr(initialization, "urlopen", fail)
    assert not initialization.probe("api", tmp_path)
    assert not initialization.probe("api", tmp_path)
    assert not initialization.probe("api", tmp_path)
    assert len(calls) == 2


def test_readiness_attempt_cap(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(real_runtime, "MAX_READINESS_ATTEMPTS", 3)
    monkeypatch.setattr(real_runtime, "_READINESS_RETRY_SECONDS", 0)
    settings = load_settings(
        {
            "ANALYSIS_MODE": "real",
            "RETRIEVER": "dense",
            "REAL_INDEX_ROOT": str(tmp_path),
            "REAL_EMBEDDING_CACHE": str(tmp_path),
            "REAL_READINESS_TIMEOUT_SECONDS": "120",
        }
    ).real_analysis
    assert settings is not None
    calls = []

    def respond(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.path)
        return httpx.Response(503, json={"status": "loading"})

    with pytest.raises(real_runtime.RealRuntimeError, match="provider_timeout"):
        asyncio.run(
            real_runtime.check_provider_readiness(settings, transport=httpx.MockTransport(respond))
        )
    assert calls == ["/health"] * 3


@pytest.mark.parametrize("cause", ["memory", "swap", "llm", "oom", "okay"])
def test_resource_stop_boundaries(cause: str) -> None:
    base = {"available": 2 * bounded.GIB, "swap_used": bounded.GIB, "groups": {}}
    row: dict[str, Any] = {**base, "groups": {}}
    if cause == "memory":
        row["available"] = bounded.GIB - 1
    if cause == "swap":
        row["swap_used"] += bounded.GIB // 4 + 1
    if cause == "llm":
        row["groups"] = {"llm": {"memory_current": 19 * bounded.GIB // 4, "events": {}}}
    if cause == "oom":
        row["groups"] = {"api": {"memory_current": 1, "events": {"oom_kill": "1"}}}
    assert bool(bounded.stop_reason(row, base)) is (cause != "okay")


@pytest.mark.parametrize("failure", [False, True])
def test_supervisor_shutdown_even_after_startup_preflight_failure(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, failure: bool
) -> None:
    approval = tmp_path / "approval.json"
    approval.write_text(
        json.dumps(
            {
                "approved_by": ["Abdelhak", "Khalid"],
                "resource_policy": bounded.RESOURCE_POLICY,
                "initialization_policy": bounded.INITIALIZATION_POLICY,
            }
        )
    )
    monkeypatch.setattr(bounded, "containers", lambda **_: [])
    monkeypatch.setattr(
        bounded, "sample", lambda: {"available": 2 * bounded.GIB, "swap_used": 0, "groups": {}}
    )
    monkeypatch.setattr(bounded.Supervisor, "watch", lambda self: self.finished.wait())
    shutdown = []

    def fake_run(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        shutdown.append(args[0])
        return subprocess.CompletedProcess(args[0], 0, "removed", "")

    def campaign(*args: Any, **kwargs: Any) -> int:
        if failure:
            raise ValueError("fingerprint mismatch after startup")
        return 0

    monkeypatch.setattr(bounded.subprocess, "run", fake_run)
    monkeypatch.setattr(bounded.runner, "live_run", campaign)
    output = tmp_path / "evidence"
    if failure:
        with pytest.raises(ValueError, match="fingerprint mismatch"):
            bounded.controlled_run(tmp_path, approval, output)
    else:
        assert bounded.controlled_run(tmp_path, approval, output) == 0
    assert shutdown == [["bash", "scripts/real_runtime.sh", "shutdown"]]
    assert json.loads((output / "cleanup.json").read_text())["returncode"] == 0
    assert (output / "SHA256SUMS").is_file()


def test_unapproved_budget_stops_before_docker(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    approval = tmp_path / "approval.json"
    approval.write_text("{}")
    monkeypatch.setattr(bounded, "containers", lambda **_: pytest.fail("must not probe Docker"))
    with pytest.raises(ValueError, match="policies required"):
        bounded.controlled_run(tmp_path, approval, tmp_path / "never-created")
    assert not (tmp_path / "never-created").exists()


def test_missing_resource_observation_fails_closed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    baseline = {"available": 2 * bounded.GIB, "swap_used": 0, "groups": {}}
    monkeypatch.setattr(bounded, "sample", lambda: baseline)
    supervisor = bounded.Supervisor(tmp_path)

    def missing() -> dict[str, Any]:
        raise OSError("counter unavailable")

    monkeypatch.setattr(bounded, "sample", missing)
    monkeypatch.setattr(bounded, "containers", lambda **_: [])
    supervisor.watch()
    assert supervisor.failed.is_set()
    assert supervisor.reason == "resource_observer_unavailable"


def test_regular_health_polling_is_not_limited(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delenv("SOC_INITIALIZATION_BOUNDED", raising=False)
    monkeypatch.setitem(initialization.LIMITS, "ui", 1)
    monkeypatch.setattr(initialization, "urlopen", lambda *_, **__: nullcontext())
    for _ in range(3):
        assert initialization.probe("ui", tmp_path)


def test_dispatch_guard_records_initialization_then_refuses_resource_stop(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(
        bounded, "sample", lambda: {"available": 2 * bounded.GIB, "swap_used": 0, "groups": {}}
    )
    supervisor = bounded.Supervisor(tmp_path)
    monkeypatch.setattr(supervisor.thread, "is_alive", lambda: True)
    items = [
        {
            "Id": role,
            "Config": {
                "Labels": {"com.docker.compose.service": role},
                "Env": ["SOC_INITIALIZATION_BOUNDED=1"],
            },
        }
        for role in ("api", "ui", "ingress")
    ]
    monkeypatch.setattr(bounded, "containers", lambda **_: items)
    calls = []

    def mark(*args: str) -> str:
        calls.append(args)
        return '{"reserved_checks": 2}'

    monkeypatch.setattr(bounded, "docker", mark)
    supervisor.guard()
    supervisor.guard()
    assert len(calls) == 3
    assert set(json.loads((tmp_path / "initialization-counts.json").read_text())) == {
        "api",
        "ui",
        "ingress",
    }
    supervisor.failed.set()
    supervisor.reason = "oom"
    with pytest.raises(RuntimeError, match="Resource stop: oom"):
        supervisor.guard()
