"""Offline HTTP/resource budgets and cleanup; never starts Docker or a server."""

import asyncio
import json
import subprocess
import sys
from contextlib import nullcontext
from pathlib import Path
from typing import Any

import httpx
import pytest

from api import real_runtime
from api.settings import load_settings
from observability import initialization
from scripts import bounded_e2e as bounded
from scripts.run_ownership import RunLease

pytestmark = pytest.mark.skipif(
    sys.platform != "linux", reason="Linux lifecycle/cgroup-v2 supervisor"
)


@pytest.fixture(autouse=True)
def isolated_lease_and_docker(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(bounded, "RunLease", lambda: RunLease(tmp_path / "lease"))
    monkeypatch.setattr(bounded, "docker", lambda *args: "")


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
    assert not initialization.probe(role, tmp_path)
    assert len(calls) == before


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
        return json.dumps({"reserved_checks": 2, "limit": initialization.LIMITS[args[-1]]})

    monkeypatch.setattr(bounded, "docker", mark)
    supervisor.guard()
    supervisor.guard()
    assert len(calls) == 6
    records = (tmp_path / "health-budget-snapshots.jsonl").read_text().splitlines()
    assert set(json.loads(records[0])) == {
        "api",
        "ui",
        "ingress",
    }
    supervisor.failed.set()
    supervisor.reason = "oom"
    with pytest.raises(RuntimeError, match="Resource stop: oom"):
        supervisor.guard()


def test_competing_start_cannot_acquire_owner_or_touch_docker(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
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
    monkeypatch.setattr(
        bounded, "containers", lambda **_: pytest.fail("Losing start reached Docker")
    )
    with RunLease(tmp_path / "lease"), pytest.raises(BlockingIOError):
        bounded.controlled_run(tmp_path, approval, tmp_path / "never-created")
    assert not (tmp_path / "never-created").exists()


def test_stop_record_is_durable_before_only_owned_containers_stop(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(
        bounded, "sample", lambda: {"available": 2 * bounded.GIB, "swap_used": 0, "groups": {}}
    )
    supervisor = bounded.Supervisor(tmp_path, "owned")
    items = [
        {"Id": name, "Config": {"Labels": {"soc.assistant.run": name}}}
        for name in ("owned", "foreign")
    ]
    monkeypatch.setattr(bounded, "containers", lambda **_: items)
    stopped = []

    def stop(*args: str) -> str:
        assert json.loads((tmp_path / "stop.json").read_text())["reason"] == "oom"
        stopped.append(args)
        return ""

    monkeypatch.setattr(bounded, "docker", stop)
    supervisor.fail("oom")
    assert stopped == [("stop", "--time", "1", "owned")]


@pytest.mark.parametrize("cancel", [False, True])
def test_startup_process_group_is_cancelled_on_timeout_or_host_interrupt(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, cancel: bool
) -> None:
    monkeypatch.setattr(
        bounded, "sample", lambda: {"available": 2 * bounded.GIB, "swap_used": 0, "groups": {}}
    )
    supervisor = bounded.Supervisor(tmp_path, "owned", 51)
    supervisor.observer_ready.set()
    monkeypatch.setattr(supervisor.thread, "is_alive", lambda: True)
    signals = []
    monkeypatch.setattr(bounded.os, "killpg", lambda *args: signals.append(args))

    class Process:
        pid = 12345
        calls = 0
        done = False

        def poll(self) -> int | None:
            return 0 if self.done else None

        def wait(self, timeout: float) -> int:
            self.calls += 1
            if self.calls == 1:
                if cancel:
                    raise KeyboardInterrupt()
                raise subprocess.TimeoutExpired("startup", timeout)
            self.done = True
            return 0

    process = Process()

    def start(*args: Any, **kwargs: Any) -> Any:
        assert kwargs["start_new_session"] and kwargs["pass_fds"] == (51,)
        return process

    monkeypatch.setattr(bounded.subprocess, "Popen", start)
    expected = KeyboardInterrupt if cancel else subprocess.TimeoutExpired
    with (tmp_path / "startup.log").open("w") as log, pytest.raises(expected):
        supervisor.start(log)
    assert signals == [(12345, bounded.signal.SIGTERM)]
    assert process.done


def test_exhausted_health_quota_is_recorded_and_blocks_dispatch(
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
    monkeypatch.setattr(
        bounded,
        "docker",
        lambda *args: json.dumps(
            {
                "reserved_checks": initialization.LIMITS[args[-1]],
                "limit": initialization.LIMITS[args[-1]],
            }
        ),
    )
    with pytest.raises(RuntimeError, match="Health quota exhausted"):
        supervisor.guard()
    assert len((tmp_path / "health-budget-snapshots.jsonl").read_text().splitlines()) == 1


def test_host_signals_enter_cleanup_once_and_restore_handlers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    handlers: dict[Any, Any] = {}
    monkeypatch.setattr(bounded.signal, "getsignal", lambda _: bounded.signal.SIG_DFL)
    monkeypatch.setattr(
        bounded.signal, "signal", lambda key, value: handlers.__setitem__(key, value)
    )
    with bounded.cancellation_signals() as requested:
        with pytest.raises(KeyboardInterrupt, match="cancelled by signal"):
            handlers[bounded.signal.SIGTERM](bounded.signal.SIGTERM, None)
        assert requested.is_set()
        handlers[bounded.signal.SIGHUP](bounded.signal.SIGHUP, None)
    assert all(value == bounded.signal.SIG_DFL for value in handlers.values())
