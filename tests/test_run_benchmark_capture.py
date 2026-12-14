"""Capture the actual one-shot hook in process, with fake Docker and HTTP."""

from __future__ import annotations

import json
from pathlib import Path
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


@pytest.fixture
def capture(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> dict[str, str]:
    armed: dict[str, str] = {}

    class FakeCapture:
        deployed_commit = DEPLOYED

        def __init__(self, origin: str) -> None:
            assert origin == ORIGIN

        def arm(self, case_id: str) -> str:
            key = uuid4().hex
            armed[key] = case_id
            directory = tmp_path / f"soc-e2e-{key}"
            directory.mkdir(mode=0o700)
            (directory / "armed").write_text(case_id, encoding="utf-8")
            return key

        def claim(self, key: str, case_id: str) -> tuple[str, str]:
            directory = tmp_path / f"soc-e2e-{key}"
            path = directory / "trace.json"
            if (directory / "read-error").exists():
                raise OSError("fake Docker failure")
            if (directory / "consumed").exists():
                return "duplicate_claim", ""
            if not path.exists():
                return "trace_missing", ""
            assert (directory / "claimed").read_text(encoding="utf-8") == case_id
            (directory / "consumed").mkdir()
            return "trace", path.read_text(encoding="utf-8")

    monkeypatch.setattr(runner, "LocalCapture", FakeCapture)
    monkeypatch.setattr(e2e_capture, "ROOT", tmp_path)
    return armed


def run(
    benchmark: runner.Benchmark,
    tmp_path: Path,
    transport: httpx.MockTransport,
    capture_dir: Path | None,
) -> dict[str, Any]:
    return runner.run_benchmark(
        benchmark,
        runner.HttpAdapter(ORIGIN, transport=transport),
        run_dir=tmp_path / "run",
        timeout_s=2,
        adapter_name="http_endpoint",
        inputs_are_synthetic=True,
        case_artifacts=True,
        capture_dir=capture_dir,
    )


def records(tmp_path: Path) -> list[dict[str, Any]]:
    return [
        json.loads(line)
        for line in (tmp_path / "run" / "executions.jsonl").read_text(encoding="utf-8").splitlines()
    ]


def test_capture_outcomes(
    benchmark: runner.Benchmark, capture: dict[str, str], tmp_path: Path
) -> None:
    output = tmp_path / "capture"
    calls: list[str] = []

    def respond(request: httpx.Request) -> httpx.Response:
        key = request.headers[e2e_capture.HEADER]
        assert request.url.path == "/analyze"
        case_id = capture[key]
        calls.append(case_id)
        attempt = len(calls)
        if attempt == 7:
            (tmp_path / f"soc-e2e-{key}" / "read-error").touch()
        elif attempt != 3:
            with e2e_capture.capture(key):
                trace = e2e_capture.current.get()
                assert trace is not None
                trace.update(
                    gate={
                        "sufficient": attempt != 2,
                        "reason": {"fr": "Preuve insuffisante", "en": "Insufficient evidence"}
                        if attempt == 2
                        else None,
                    },
                    retrieval=[
                        {"rank": 1, "id": "T1059", "score": 0.85, "type": "attack"},
                        {"rank": 2, "id": "test-sigma", "score": 0.63, "type": "sigma"},
                    ],
                    selected_references=[] if attempt == 2 else [{"id": "T1059"}],
                )
                if attempt == 4:
                    trace["case_id"] = "BM-wrong"
                if attempt == 5:
                    (tmp_path / f"soc-e2e-{key}" / "consumed").mkdir()
                if attempt == 6:
                    trace["retrieval"][0]["score"] = "invalid"
            # A repeated header cannot claim the same server capture.
            with e2e_capture.capture(key):
                assert e2e_capture.current.get() is None
        return httpx.Response(200, text=_report(abstained=attempt == 2))

    summary = run(benchmark, tmp_path, httpx.MockTransport(respond), output)
    assert summary["execution_successful"]
    assert len(calls) == len(set(calls)) == len(capture) == 13
    assert summary["retrieval_capture_counts"] == {
        "captured": 8,
        "missing": 1,
        "invalid": 3,
        "error": 1,
        "not_enabled": 0,
        "not_attempted": 7,
    }
    blocked = summary["retrieval_capture_not_attempted_case_ids"]
    assert len(blocked) == 7
    assert set(blocked) == runner.CASE_IDS - set(calls)
    assert {
        row["case_id"] for row in records(tmp_path) if row["retrieval_capture"] == "not_attempted"
    } == set(blocked)
    assert {path.parent.name for path in output.glob("*/retrieval.json")} == set(calls)
    outcomes = [
        json.loads((output / case_id / "retrieval.json").read_text(encoding="utf-8"))
        for case_id in calls
    ]
    assert outcomes[0] == {
        "case_id": calls[0],
        "run_id": "run",
        "deployed_commit": DEPLOYED,
        "runner_commit": RUNNER,
        "capture_status": "captured",
        "reason": None,
        "gate": {"sufficient": True, "reason": None},
        "references": [
            {"rank": 1, "id": "T1059", "score": 0.85, "type": "attack"},
            {"rank": 2, "id": "test-sigma", "score": 0.63, "type": "sigma"},
        ],
        "selected_reference_ids": ["T1059"],
    }
    assert outcomes[1]["capture_status"] == "captured"
    assert outcomes[1]["gate"]["sufficient"] is False
    assert outcomes[1]["selected_reference_ids"] == []
    assert [(row["capture_status"], row["reason"]) for row in outcomes[2:7]] == [
        ("missing", "trace_missing"),
        ("invalid", "invalid_trace"),
        ("invalid", "duplicate_claim"),
        ("invalid", "invalid_trace"),
        ("error", "capture_read_failed"),
    ]


@pytest.mark.parametrize("kind", ["symlink", "nonempty", "shared"])
def test_refuses_unsafe_directory(
    kind: str, benchmark: runner.Benchmark, capture: dict[str, str], tmp_path: Path
) -> None:
    output = tmp_path / "capture"
    if kind == "symlink":
        target = tmp_path / "target"
        target.mkdir(mode=0o700)
        output.symlink_to(target, target_is_directory=True)
    else:
        output.mkdir(mode=0o700)
        if kind == "shared":
            output.chmod(0o770)
        else:
            (output / "file").touch()

    def respond(request: httpx.Request) -> httpx.Response:
        pytest.fail("unexpected HTTP request")

    with pytest.raises(runner.BenchmarkError, match="capture directory"):
        run(benchmark, tmp_path, httpx.MockTransport(respond), output)
    assert not capture


@pytest.mark.parametrize("label", ["", "not-a-commit"], ids=["missing", "malformed"])
def test_local_capture_rejects_invalid_revision_before_dispatch(
    label: str, benchmark: runner.Benchmark, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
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
    output = tmp_path / "capture"
    with pytest.raises(
        runner.BenchmarkError, match=r"capture setup failed: .*lacks a valid deployed commit label"
    ):
        run(benchmark, tmp_path, httpx.MockTransport(respond), output)

    assert commands == ["ps", "ps", "port", "inspect"]
    assert not (tmp_path / "run").exists()
    assert list(output.iterdir()) == [output / ".benchmark-capture"]


def test_capture_is_opt_in(
    benchmark: runner.Benchmark, capture: dict[str, str], tmp_path: Path
) -> None:
    def respond(request: httpx.Request) -> httpx.Response:
        assert e2e_capture.HEADER not in request.headers
        return httpx.Response(503)

    summary = run(benchmark, tmp_path, httpx.MockTransport(respond), None)
    assert summary["retrieval_capture_counts"]["not_enabled"] == 13
    assert not capture
    for row in records(tmp_path):
        if row["status"] != "blocked":
            assert row["retrieval_capture"] == "not_enabled"
        assert row["retrieved_references"] is None
        assert row["retrieved_references_reason"] == "actual_retrieval_capture_deferred"


def test_capture_flag_requires_endpoint(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert runner.main(["--validate-only", "--capture-dir", str(tmp_path)]) == 1
    assert "--capture-dir requires loopback endpoint mode" in capsys.readouterr().err
