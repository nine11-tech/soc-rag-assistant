"""Capture the actual one-shot hook in process, with fake Docker and HTTP."""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import httpx
import pytest

from observability import e2e_capture
from scripts import benchmark_capture
from scripts import run_benchmark as runner
from tests.test_run_benchmark import _report

DEPLOYED = "a" * 40
RUNNER = "b" * 40
ORIGIN = "http://127.0.0.1:8000"
ELIGIBLE = 13
BLOCKED = 7


@pytest.fixture
def platform_guard_patched(monkeypatch: pytest.MonkeyPatch) -> None:
    """Capture mode is Linux only. These tests drive it through a Python fake that
    uses no POSIX-only API, so only the platform guard is bypassed to run them on
    every platform. test_capture_refused_outside_linux keeps the guard real."""
    monkeypatch.setattr(runner, "require_supported_platform", lambda: None)


@pytest.fixture
def benchmark(monkeypatch: pytest.MonkeyPatch) -> runner.Benchmark:
    def git(root: Path, *args: str, failure: str) -> bytes:
        if args[0] == "rev-parse":
            return runner.BASELINE_REF.encode()
        return (root / args[2].split(":", 1)[1]).read_bytes()

    monkeypatch.setattr(runner, "_git", git)
    monkeypatch.setattr(
        runner, "_runner_git", lambda root, *args: RUNNER if "HEAD^{commit}" in args else ""
    )
    return runner.load_cases(runner.ROOT)


class FakeState:
    """The API container's /tmp, shared by the fake Docker side and the real hook."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.armed: dict[str, str] = {}
        self.arm_calls = 0
        self.fail_arm: set[int] = set()
        self.interrupt_arm: int | None = None
        self.lock_owners: list[str] = []

    @property
    def lock(self) -> Path:
        return self.root / "soc-benchmark-capture.lock"

    def directories(self) -> list[Path]:
        return sorted(self.root.glob("soc-e2e-*"))


@pytest.fixture
def capture(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, platform_guard_patched: None
) -> FakeState:
    container_tmp = tmp_path / "container-tmp"
    container_tmp.mkdir()
    state = FakeState(container_tmp)

    class FakeCapture:
        """Python twin of the shell scripts in scripts/benchmark_capture.py."""

        deployed_commit = DEPLOYED

        def __init__(self, origin: str) -> None:
            assert origin == ORIGIN

        def lock(self, owner: str) -> None:
            try:
                with state.lock.open("x", encoding="utf-8") as handle:
                    handle.write(owner)
            except FileExistsError:
                raise ValueError("another capture run holds the lock") from None
            state.lock_owners.append(owner)

        def unlock(self, owner: str) -> bool:
            if state.lock.exists() and state.lock.read_text(encoding="utf-8") == owner:
                state.lock.unlink()
                return True
            return False

        def arm(self, case_id: str) -> str:
            state.arm_calls += 1
            if state.arm_calls == state.interrupt_arm:
                raise KeyboardInterrupt
            if state.arm_calls in state.fail_arm:
                raise OSError("fake Docker failure")
            if state.directories():
                raise benchmark_capture.ArmRefused("stale_capture_present")
            key = uuid4().hex
            state.armed[key] = case_id
            directory = container_tmp / f"soc-e2e-{key}"
            directory.mkdir(mode=0o700)
            (directory / "armed").write_text(case_id, encoding="utf-8")
            return key

        def claim(self, key: str, case_id: str) -> tuple[str, str]:
            directory = container_tmp / f"soc-e2e-{key}"
            if (directory / "read-error").exists():
                raise OSError("fake Docker failure")
            if len(state.directories()) != 1:
                return "unexpected_trace_count", ""
            if (directory / "consumed").exists():
                return "duplicate_claim", ""
            if not (directory / "trace.json").exists():
                return "trace_missing", ""
            if (directory / "claimed").read_text(encoding="utf-8") != case_id:
                return "wrong_case", ""
            (directory / "consumed").mkdir()
            return "trace", (directory / "trace.json").read_text(encoding="utf-8")

        def release(self, key: str) -> None:
            shutil.rmtree(container_tmp / f"soc-e2e-{key}", ignore_errors=True)

    monkeypatch.setattr(runner, "LocalCapture", FakeCapture)
    monkeypatch.setattr(e2e_capture, "ROOT", container_tmp)
    return state


def trace(
    key: str,
    *,
    sufficient: bool = True,
    retrieval: list[dict[str, Any]] | None = None,
    selected: list[dict[str, str]] | None = None,
) -> None:
    """Run the real server hook for this key and fill its evidence."""
    with e2e_capture.capture(key):
        evidence = e2e_capture.current.get()
        assert evidence is not None
        evidence.update(
            gate={
                "sufficient": sufficient,
                "reason": None
                if sufficient
                else {"fr": "Preuve insuffisante", "en": "Insufficient evidence"},
            },
            retrieval=[
                {"rank": 1, "id": "T1059", "score": 0.85, "type": "attack"},
                {"rank": 2, "id": "test-sigma", "score": 0.63, "type": "sigma"},
            ]
            if retrieval is None
            else retrieval,
            selected_references=[{"id": "T1059"}] if selected is None else selected,
        )


def run(
    benchmark: runner.Benchmark,
    tmp_path: Path,
    transport: httpx.MockTransport,
    capture_retrieval: bool = True,
) -> dict[str, Any]:
    return runner.run_benchmark(
        benchmark,
        runner.HttpAdapter(ORIGIN, transport=transport),
        run_dir=tmp_path / "run",
        timeout_s=2,
        adapter_name="http_endpoint",
        inputs_are_synthetic=True,
        case_artifacts=True,
        capture_retrieval=capture_retrieval,
    )


def records(tmp_path: Path) -> list[dict[str, Any]]:
    return [
        json.loads(line)
        for line in (tmp_path / "run" / "executions.jsonl").read_text(encoding="utf-8").splitlines()
    ]


def captured(tmp_path: Path, case_id: str) -> dict[str, Any]:
    path = tmp_path / "run" / "retrieval" / case_id / "retrieval.json"
    result: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return result


def ok_run(benchmark: runner.Benchmark, tmp_path: Path) -> dict[str, Any]:
    def respond(request: httpx.Request) -> httpx.Response:
        trace(request.headers[e2e_capture.HEADER])
        return httpx.Response(200, text=_report())

    return run(benchmark, tmp_path, httpx.MockTransport(respond))


def test_capture_outcomes(benchmark: runner.Benchmark, capture: FakeState, tmp_path: Path) -> None:
    calls: list[str] = []

    def respond(request: httpx.Request) -> httpx.Response:
        key = request.headers[e2e_capture.HEADER]
        assert request.url.path == "/analyze"
        calls.append(capture.armed[key])
        attempt = len(calls)
        directory = capture.root / f"soc-e2e-{key}"
        if attempt == 7:
            (directory / "read-error").touch()
        elif attempt == 8:
            trace(key, retrieval=[], selected=[])  # captured, really empty
        elif attempt != 3:
            trace(key, sufficient=attempt != 2, selected=[] if attempt == 2 else None)
            if attempt == 4:
                (directory / "claimed").write_text("BM-wrong", encoding="utf-8")
            if attempt == 5:
                (directory / "consumed").mkdir()
            if attempt == 6:
                (directory / "trace.json").write_text('{"gate": 1}', encoding="utf-8")
            # A repeated header cannot claim the same server capture.
            with e2e_capture.capture(key):
                assert e2e_capture.current.get() is None
        return httpx.Response(200, text=_report(abstained=attempt == 2))

    summary = run(benchmark, tmp_path, httpx.MockTransport(respond))
    assert summary["execution_successful"]
    assert len(calls) == len(set(calls)) == len(capture.armed) == ELIGIBLE
    assert summary["retrieval_capture_counts"] == {
        "captured": 8,
        "missing": 1,
        "invalid": 3,
        "error": 1,
        "arming_failed": 0,
        "not_enabled": 0,
        "not_attempted": BLOCKED,
    }
    blocked = summary["retrieval_capture_not_attempted_case_ids"]["blocked"]
    assert set(blocked) == runner.CASE_IDS - set(calls)
    written = {path.parent.name for path in (tmp_path / "run").glob("retrieval/*/retrieval.json")}
    assert written == set(calls)
    assert not capture.directories()  # every case directory released
    assert not capture.lock.exists()
    outcomes = [captured(tmp_path, case_id) for case_id in calls]
    assert outcomes[0] == {
        "case_id": calls[0],
        "run_id": "run",
        "deployed_commit": DEPLOYED,
        "runner_commit": RUNNER,
        "attribution": "exclusive_access",
        "capture_status": "captured",
        "reason": None,
        "gate": {"sufficient": True, "reason": None},
        "references": [
            {"rank": 1, "id": "T1059", "score": 0.85, "type": "attack"},
            {"rank": 2, "id": "test-sigma", "score": 0.63, "type": "sigma"},
        ],
        "selected_reference_ids": ["T1059"],
    }
    # Abstained but captured: the real lists are kept.
    assert outcomes[1]["capture_status"] == "captured"
    assert outcomes[1]["gate"]["sufficient"] is False
    assert len(outcomes[1]["references"]) == 2
    assert outcomes[1]["selected_reference_ids"] == []
    assert [(row["capture_status"], row["reason"]) for row in outcomes[2:7]] == [
        ("missing", "trace_missing"),
        ("invalid", "wrong_case"),
        ("invalid", "duplicate_claim"),
        ("invalid", "invalid_trace"),
        ("error", "capture_read_failed"),
    ]
    # Captured and really empty: [] is reserved for this.
    assert outcomes[7]["capture_status"] == "captured"
    assert outcomes[7]["references"] == outcomes[7]["selected_reference_ids"] == []


# Point 3: unavailable is null, never an empty list.


@pytest.mark.parametrize(
    ("position", "status"),
    [
        (1, "arming_failed"),
        (2, "missing"),
        (3, "invalid"),
        (4, "invalid"),
        (5, "error"),
        (6, "invalid"),
    ],
    ids=["arming_failed", "missing", "wrong_case", "duplicate", "error", "invalid_trace"],
)
def test_unavailable_capture_is_null_not_empty(
    position: int, status: str, benchmark: runner.Benchmark, capture: FakeState, tmp_path: Path
) -> None:
    calls: list[str] = []
    if position == 1:
        capture.fail_arm = {1}

    def respond(request: httpx.Request) -> httpx.Response:
        key = request.headers[e2e_capture.HEADER]
        calls.append(capture.armed[key])
        directory = capture.root / f"soc-e2e-{key}"
        if len(calls) != position or position == 1:
            trace(key)
        elif position == 3:
            trace(key)
            (directory / "claimed").write_text("BM-wrong", encoding="utf-8")
        elif position == 4:
            trace(key)
            (directory / "consumed").mkdir()
        elif position == 5:
            (directory / "read-error").touch()
        elif position == 6:
            trace(key)
            (directory / "trace.json").write_text("not json", encoding="utf-8")
        return httpx.Response(200, text=_report())

    run(benchmark, tmp_path, httpx.MockTransport(respond))
    rows = [
        row
        for row in records(tmp_path)
        if row["case_state"] != "blocked" and row["retrieval_capture"] != "captured"
    ]
    assert len(rows) == 1
    record = captured(tmp_path, rows[0]["case_id"])
    assert record["capture_status"] == status
    assert record["gate"] is None
    assert record["references"] is None
    assert record["selected_reference_ids"] is None
    assert rows[0]["retrieved_references"] is None


# Point 1: the capture bytes are bound to the receipt and the export.


@pytest.mark.parametrize("change", ["gate", "selected_id"])
def test_verify_fails_on_changed_capture_byte(
    change: str, benchmark: runner.Benchmark, capture: FakeState, tmp_path: Path
) -> None:
    summary = ok_run(benchmark, tmp_path)
    run_dir = tmp_path / "run"
    assert runner.verify_receipt(run_dir) == []
    name = next(iter(summary["retrieval_capture_files"].values()))["path"]
    path = run_dir / name
    content = path.read_bytes()
    if change == "gate":
        old, new = b'"sufficient": true', b'"sufficient": fals'
    else:
        old, new = b'"T1059"\n', b'"T1058"\n'
    assert content.count(old) == 1
    path.write_bytes(content.replace(old, new))
    assert f"{name} does not match its digest" in runner.verify_receipt(run_dir)
    # Even with a regenerated SHA256SUMS, metrics.json still binds the original bytes.
    runner.write_receipt(run_dir)
    assert runner.verify_receipt(run_dir) == [f"capture file {name} does not match metrics.json"]


def test_verify_fails_on_missing_capture_file(
    benchmark: runner.Benchmark, capture: FakeState, tmp_path: Path
) -> None:
    summary = ok_run(benchmark, tmp_path)
    run_dir = tmp_path / "run"
    name = next(iter(summary["retrieval_capture_files"].values()))["path"]
    (run_dir / name).unlink()
    problems = runner.verify_receipt(run_dir)
    assert f"{name} is listed but missing" in problems
    assert f"capture file {name} is missing" in problems


def test_verify_fails_on_extra_capture_file(
    benchmark: runner.Benchmark, capture: FakeState, tmp_path: Path
) -> None:
    ok_run(benchmark, tmp_path)
    run_dir = tmp_path / "run"
    extra = run_dir / "retrieval" / "BM-999" / "retrieval.json"
    extra.parent.mkdir()
    extra.write_text("{}\n", encoding="utf-8")
    assert "retrieval/BM-999/retrieval.json is not listed in SHA256SUMS" in (
        runner.verify_receipt(run_dir)
    )
    runner.write_receipt(run_dir)
    assert runner.verify_receipt(run_dir) == [
        "capture file retrieval/BM-999/retrieval.json is not bound in metrics.json"
    ]


def test_export_copies_every_capture_file(
    benchmark: runner.Benchmark, capture: FakeState, tmp_path: Path
) -> None:
    summary = ok_run(benchmark, tmp_path)
    destination = runner.export_run(tmp_path / "run", tmp_path / "export")
    files = summary["retrieval_capture_files"]
    assert len(files) == ELIGIBLE
    for entry in files.values():
        source = (tmp_path / "run" / entry["path"]).read_bytes()
        assert (destination / entry["path"]).read_bytes() == source
    exported = sorted(
        path.relative_to(destination).as_posix()
        for path in (destination / "retrieval").rglob("*")
        if path.is_file()
    )
    assert exported == sorted(entry["path"] for entry in files.values())
    assert runner.verify_receipt(destination) == []


def test_export_refuses_tampered_capture(
    benchmark: runner.Benchmark, capture: FakeState, tmp_path: Path
) -> None:
    summary = ok_run(benchmark, tmp_path)
    name = next(iter(summary["retrieval_capture_files"].values()))["path"]
    path = tmp_path / "run" / name
    path.write_bytes(path.read_bytes().replace(b"0.85", b"0.95"))
    with pytest.raises(runner.BenchmarkError, match="does not verify"):
        runner.export_run(tmp_path / "run", tmp_path / "export")
    assert not (tmp_path / "export" / "run").exists()


# Point 2: arming failures, adapter attempts and HTTP states are separate.


def test_arming_failure_is_not_an_attempt(
    benchmark: runner.Benchmark, capture: FakeState, tmp_path: Path
) -> None:
    capture.fail_arm = set(range(1, ELIGIBLE + 1))
    requests: list[httpx.Request] = []

    def respond(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, text=_report())

    summary = run(benchmark, tmp_path, httpx.MockTransport(respond))
    assert requests == []
    assert summary["attempted_cases"] == 0
    assert summary["counters"]["client_request_started"] == 0
    assert summary["case_states"] == {
        "blocked": BLOCKED,
        "arming_failed": ELIGIBLE,
        "adapter_attempted": 0,
        "not_reached_interrupted": 0,
    }
    assert summary["status_counts"]["arming_failed"] == ELIGIBLE
    assert summary["status_counts"]["execution_error"] == 0
    assert len(summary["not_attempted_case_ids"]["arming_failed"]) == ELIGIBLE
    assert len(summary["not_attempted_case_ids"]["blocked"]) == BLOCKED
    assert summary["retrieval_capture_counts"]["arming_failed"] == ELIGIBLE
    for row in records(tmp_path):
        assert row["http_state"] is None
        if row["case_state"] == "arming_failed":
            assert row["error"] == {"code": "arming_failed", "reason": "capture_arm_failed"}
            assert row["dispatch"] == "not_started"
    assert runner.verify_receipt(tmp_path / "run") == []


def test_interrupted_run_lists_cases_not_reached(
    benchmark: runner.Benchmark, capture: FakeState, tmp_path: Path
) -> None:
    reached = 4
    capture.interrupt_arm = reached + 1  # interrupted while arming the next case

    def respond(request: httpx.Request) -> httpx.Response:
        trace(request.headers[e2e_capture.HEADER])
        return httpx.Response(200, text=_report())

    summary = run(benchmark, tmp_path, httpx.MockTransport(respond))
    assert summary["interrupted"]
    assert summary["attempted_cases"] == reached
    not_reached = summary["not_attempted_case_ids"]["not_reached_interrupted"]
    assert len(not_reached) == ELIGIBLE - reached
    assert summary["retrieval_capture_not_attempted_case_ids"]["not_reached_interrupted"] == (
        not_reached
    )
    states = summary["case_states"]
    assert states["not_reached_interrupted"] == ELIGIBLE - reached
    assert states["blocked"] == BLOCKED
    assert sum(states.values()) == 20
    assert summary["retrieval_capture_counts"]["captured"] == reached
    assert summary["retrieval_capture_counts"]["not_attempted"] == BLOCKED + ELIGIBLE - reached
    assert not capture.lock.exists()  # lock released after the interruption
    assert runner.verify_receipt(tmp_path / "run") == []


def test_mixed_states_are_counted_once(
    benchmark: runner.Benchmark, capture: FakeState, tmp_path: Path
) -> None:
    capture.fail_arm = {1}
    calls = 0

    def respond(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        trace(request.headers[e2e_capture.HEADER])
        if calls == 1:
            raise httpx.ReadTimeout("fake timeout", request=request)
        if calls == 2:
            return httpx.Response(500, text="fake failure")
        return httpx.Response(200, text=_report())

    summary = run(benchmark, tmp_path, httpx.MockTransport(respond))
    assert calls == ELIGIBLE - 1
    assert summary["case_states"] == {
        "blocked": BLOCKED,
        "arming_failed": 1,
        "adapter_attempted": ELIGIBLE - 1,
        "not_reached_interrupted": 0,
    }
    assert sum(summary["case_states"].values()) == 20
    assert summary["http_states"] == {
        "http_response": ELIGIBLE - 2,
        "http_timeout": 1,
        "http_connection_error": 0,
        "http_no_response": 0,
        "http_not_started": 0,
        "http_interrupted": 0,
    }
    assert summary["attempted_cases"] == ELIGIBLE - 1
    statuses = summary["status_counts"]
    assert (statuses["arming_failed"], statuses["timeout"], statuses["http_error"]) == (1, 1, 1)
    assert statuses["ok"] == ELIGIBLE - 3
    assert sum(statuses.values()) == 20


# Point 4: exclusive access to the capture area for the whole run.


def test_second_runner_refused_while_lock_held(
    benchmark: runner.Benchmark, capture: FakeState, tmp_path: Path
) -> None:
    capture.lock.write_text("other-run 1", encoding="utf-8")

    def respond(request: httpx.Request) -> httpx.Response:
        pytest.fail("unexpected HTTP request")

    with pytest.raises(runner.BenchmarkError, match="holds the lock"):
        run(benchmark, tmp_path, httpx.MockTransport(respond))
    assert not (tmp_path / "run").exists()
    assert capture.lock.read_text(encoding="utf-8") == "other-run 1"  # not removed


def test_lock_held_during_run_and_released_after(
    benchmark: runner.Benchmark, capture: FakeState, tmp_path: Path
) -> None:
    seen: list[bool] = []

    def respond(request: httpx.Request) -> httpx.Response:
        seen.append(capture.lock.exists())
        trace(request.headers[e2e_capture.HEADER])
        return httpx.Response(200, text=_report())

    run(benchmark, tmp_path, httpx.MockTransport(respond))
    assert seen == [True] * ELIGIBLE
    assert capture.lock_owners[0].startswith("run ")
    assert not capture.lock.exists()


def test_stale_trace_before_arming_is_refused(
    benchmark: runner.Benchmark, capture: FakeState, tmp_path: Path
) -> None:
    stale = capture.root / f"soc-e2e-{uuid4().hex}"
    stale.mkdir()
    (stale / "trace.json").write_text("{}", encoding="utf-8")

    def respond(request: httpx.Request) -> httpx.Response:
        pytest.fail("no request may be sent while a stale capture is present")

    summary = run(benchmark, tmp_path, httpx.MockTransport(respond))
    assert summary["attempted_cases"] == 0
    assert summary["retrieval_capture_counts"]["captured"] == 0
    assert summary["case_states"]["arming_failed"] == ELIGIBLE
    for row in records(tmp_path):
        if row["case_state"] == "arming_failed":
            record = captured(tmp_path, row["case_id"])
            assert (record["capture_status"], record["reason"]) == (
                "arming_failed",
                "stale_capture_present",
            )


def test_two_traces_after_one_request_are_invalid(
    benchmark: runner.Benchmark, capture: FakeState, tmp_path: Path
) -> None:
    calls = 0

    def respond(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        trace(request.headers[e2e_capture.HEADER])
        if calls == 1:
            # Another client armed and used a capture during our request.
            other = capture.root / f"soc-e2e-{uuid4().hex}"
            other.mkdir(mode=0o700)
            (other / "armed").write_text("x", encoding="utf-8")
            trace(other.name.removeprefix("soc-e2e-"))
        return httpx.Response(200, text=_report())

    summary = run(benchmark, tmp_path, httpx.MockTransport(respond))
    first = next(row for row in records(tmp_path) if row["case_state"] != "blocked")
    record = captured(tmp_path, first["case_id"])
    assert (record["capture_status"], record["reason"]) == ("invalid", "unexpected_trace_count")
    assert record["references"] is None
    # The foreign directory stays, so every later case refuses to arm instead of guessing.
    assert calls == 1
    assert summary["case_states"]["arming_failed"] == ELIGIBLE - 1


# Platform and setup refusals.


def test_capture_refused_outside_linux(
    benchmark: runner.Benchmark, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The real guard is used. Off Linux nothing is patched; on Linux only the
    # platform name the guard module reads is replaced (not the global sys).
    if sys.platform.startswith("linux"):
        monkeypatch.setattr(benchmark_capture, "sys", SimpleNamespace(platform="win32"))

    def docker(*args: str) -> str:
        pytest.fail(f"unexpected Docker command: {args}")

    def respond(request: httpx.Request) -> httpx.Response:
        pytest.fail("unexpected HTTP request")

    monkeypatch.setattr(benchmark_capture, "docker", docker)
    with pytest.raises(runner.BenchmarkError, match="supported on Linux only"):
        run(benchmark, tmp_path, httpx.MockTransport(respond))
    assert not (tmp_path / "run").exists()


@pytest.mark.parametrize("label", ["", "not-a-commit"], ids=["missing", "malformed"])
def test_local_capture_rejects_invalid_revision_before_dispatch(
    label: str,
    benchmark: runner.Benchmark,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    platform_guard_patched: None,
) -> None:
    api = "1" * 64
    ingress = "2" * 64
    commands = []

    def docker(*args: str) -> str:
        commands.append(args[0])
        if args[0] == "ps":
            return {
                "label=com.docker.compose.service=api": api,
                "label=com.docker.compose.service=ingress": ingress,
            }[args[-1]]
        if args == ("port", ingress, "8000/tcp"):
            return "127.0.0.1:8000\n"
        if args == (
            "inspect",
            "--format",
            '{{index .Config.Labels "org.opencontainers.image.revision"}}',
            api,
        ):
            return f"{label}\n"
        pytest.fail(f"unexpected Docker command: {args}")

    def respond(request: httpx.Request) -> httpx.Response:
        pytest.fail("unexpected HTTP request")

    monkeypatch.setattr(benchmark_capture, "docker", docker)
    with pytest.raises(
        runner.BenchmarkError, match=r"capture setup failed: .*lacks a valid deployed commit label"
    ):
        run(benchmark, tmp_path, httpx.MockTransport(respond))

    assert commands == ["ps", "ps", "port", "inspect"]  # no lock taken, nothing armed
    assert not (tmp_path / "run").exists()


def test_capture_is_opt_in(benchmark: runner.Benchmark, capture: FakeState, tmp_path: Path) -> None:
    def respond(request: httpx.Request) -> httpx.Response:
        assert e2e_capture.HEADER not in request.headers
        return httpx.Response(503)

    summary = run(benchmark, tmp_path, httpx.MockTransport(respond), capture_retrieval=False)
    assert summary["retrieval_capture_counts"]["not_enabled"] == ELIGIBLE
    assert summary["retrieval_capture_files"] is None
    assert not capture.armed
    assert not (tmp_path / "run" / "retrieval").exists()
    for row in records(tmp_path):
        if row["status"] != "blocked":
            assert row["retrieval_capture"] == "not_enabled"
            assert row["case_state"] == "adapter_attempted"
            assert row["http_state"] == "http_response"
        assert row["retrieved_references"] is None
        assert row["retrieved_references_reason"] == "actual_retrieval_capture_deferred"


def test_capture_flag_requires_endpoint(capsys: pytest.CaptureFixture[str]) -> None:
    assert runner.main(["--validate-only", "--capture-retrieval"]) == 1
    assert "--capture-retrieval requires loopback endpoint mode" in capsys.readouterr().err
