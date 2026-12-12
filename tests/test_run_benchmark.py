"""Offline S5-09 benchmark validation, execution, and artifact checks."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from scripts import run_benchmark as runner

BASELINE_SHA = "85f081ba8e5312ad15a48e24eded7a6c115d2ec0"
RUNNER_SHA = "1234567890abcdef1234567890abcdef12345678"
REAL_RUNNER_GIT = runner._runner_git
CASE_ONE = runner.BENCHMARK_DIR / "alerts/BM-001.json"
SECRET = "private alert or response text"
SOURCES = [
    {"type": "sigma", "id": "fixture-rule", "version": "pinned-fixture"},
    {"type": "attack", "id": "T1059", "version": "pinned-fixture"},
]


def _report(*, abstained: bool = False) -> str:
    text = {"fr": "Rapport de test", "en": "Fixture report"}
    return json.dumps(
        {
            "report_id": "fixture-report",
            "created_at": "2026-01-01T00:00:00Z",
            "input_hash": "0" * 64,
            "summary": text,
            "observed_facts": [],
            "hypotheses": [],
            "potential_impact": text,
            "recommendations": [],
            "missing_evidence": [],
            "benign_alternatives": [],
            "sources": [] if abstained else SOURCES,
            "abstained": abstained,
            "abstention_reason": (
                {"fr": "Preuves insuffisantes", "en": "Insufficient evidence"}
                if abstained
                else None
            ),
            "pipeline_version": {
                "model": "fixture",
                "prompt_version": "fixture",
                "corpus_version": "fixture",
            },
        },
        indent=2,
    )


@pytest.fixture(autouse=True)
def runner_git(monkeypatch: pytest.MonkeyPatch) -> dict[str, str | None]:
    """Fake the runner provenance Git calls: no test starts a real subprocess."""
    outputs: dict[str, str | None] = {"rev-parse": f"{RUNNER_SHA}\n", "status": ""}

    def fake(root: Path, *args: str) -> str | None:
        assert root == runner.ROOT
        return outputs[args[0]]

    monkeypatch.setattr(runner, "_runner_git", fake)
    return outputs


@pytest.fixture
def baseline_blobs() -> dict[str, bytes]:
    """Supply synthetic committed bytes independently of the checkout on disk."""
    blobs = {}
    rows = ["id,alert_file,context_file,reference_file"]
    for number in range(1, 21):
        case_id = f"BM-{number:03d}"
        alert = f"data/benchmark/alerts/{case_id}.json"
        context = f"data/benchmark/context/{case_id}.json"
        reference = f"data/benchmark/reference/{case_id}.md"
        rows.append(f"{case_id},{alert},{context},{reference}")
        events = [{"event": f"{case_id}-first"}]
        if number == 1:
            events.append({"event": f"{case_id}-second"})
        blobs[alert] = json.dumps(events, indent=2).encode() + b"\n"
        analyst_context = {"case_id": case_id, "provided_context": ["synthetic analyst context"]}
        blobs[context] = json.dumps(analyst_context).encode() + b"\n"
        blobs[reference] = b"synthetic gold annotation\n"
    blobs["data/benchmark/manifest.csv"] = ("\n".join(rows) + "\n").encode()
    return blobs


@pytest.fixture
def checkout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, baseline_blobs: dict[str, bytes]
) -> Path:
    root = tmp_path / "checkout"
    for relative, content in baseline_blobs.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)

    def read_baseline(repo: Path, *args: str, failure: str) -> bytes:
        assert repo == root.resolve()
        if args[:3] == ("rev-parse", "--verify", "--end-of-options"):
            if args[3] == f"{BASELINE_SHA}^{{commit}}":
                return f"{BASELINE_SHA}\n".encode("ascii")
            raise runner.BenchmarkError(failure)
        assert args[:2] == ("cat-file", "blob")
        commit, relative = args[2].split(":", 1)
        assert commit == BASELINE_SHA
        if relative not in baseline_blobs:
            raise runner.BenchmarkError(failure)
        return baseline_blobs[relative]

    monkeypatch.setattr(runner, "_git", read_baseline)
    return root


@pytest.fixture
def benchmark(checkout: Path) -> runner.Benchmark:
    return runner.load_cases(checkout)


def _records(run_dir: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in (run_dir / "executions.jsonl").read_bytes().splitlines()]


def _fixture_file(tmp_path: Path, *, first: str | None = None) -> Path:
    path = tmp_path / "fixture.json"
    responses = dict.fromkeys(sorted(runner.CASE_IDS), _report())
    if first is not None:
        responses["BM-001"] = first
    path.write_text(json.dumps(responses), encoding="utf-8")
    return path


def test_baseline_preserves_all_events_and_has_61_verified_inputs(
    benchmark: runner.Benchmark, baseline_blobs: dict[str, bytes]
) -> None:
    assert benchmark.baseline_sha == BASELINE_SHA
    assert [case.case_id for case in benchmark.cases] == sorted(runner.CASE_IDS)
    manifest = baseline_blobs[str(runner.MANIFEST_PATH)]
    assert benchmark.manifest_sha256 == hashlib.sha256(manifest).hexdigest()
    assert sum(len(case.input_sha256) for case in benchmark.cases) == 60
    multi_event_cases = 0
    for case in benchmark.cases:
        path = runner.BENCHMARK_DIR / "alerts" / f"{case.case_id}.json"
        assert case.events == json.loads(baseline_blobs[str(path)])
        assert case.analyst_context["case_id"] == case.case_id
        multi_event_cases += len(case.events) > 1
    assert multi_event_cases > 0


def test_baseline_must_resolve_locally(checkout: Path) -> None:
    with pytest.raises(runner.BenchmarkError, match="pinned Git baseline is unavailable locally"):
        runner.load_cases(checkout, baseline_ref="f" * 40)


def test_case_file_must_exist_at_baseline(checkout: Path, baseline_blobs: dict[str, bytes]) -> None:
    del baseline_blobs[str(CASE_ONE)]
    with pytest.raises(runner.BenchmarkError, match="BM-001 alert_file is unavailable"):
        runner.load_cases(checkout)


def test_crlf_checkout_matches_lf_baseline(checkout: Path, benchmark: runner.Benchmark) -> None:
    for relative in (runner.MANIFEST_PATH, CASE_ONE):
        path = checkout / relative
        path.write_bytes(path.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))
    assert runner.load_cases(checkout) == benchmark


@pytest.mark.parametrize(
    ("target", "label"),
    [
        ("manifest.csv", "manifest.csv"),
        ("alerts/BM-001.json", "BM-001 alert_file"),
        ("context/BM-001.json", "BM-001 context_file"),
        ("reference/BM-001.md", "BM-001 reference_file"),
    ],
)
def test_changed_working_input_fails_its_pinned_hash(
    checkout: Path, target: str, label: str
) -> None:
    path = checkout / runner.BENCHMARK_DIR / target
    original = path.read_bytes()
    if target == "manifest.csv":
        changed = original.replace(b"alerts/BM-001.json", b"alerts/BM-002.json", 1)
    else:
        changed = original + b"\n"
    path.write_bytes(changed)
    with pytest.raises(runner.BenchmarkError, match=f"{label} does not match"):
        runner.load_cases(checkout)


def test_missing_case_file_fails_validation(checkout: Path) -> None:
    (checkout / CASE_ONE).unlink()
    with pytest.raises(runner.BenchmarkError, match="BM-001 alert_file is missing"):
        runner.load_cases(checkout)


@pytest.mark.parametrize("change", ["missing", "duplicate", "escaping_path"])
def test_manifest_semantics(checkout: Path, baseline_blobs: dict[str, bytes], change: str) -> None:
    relative = str(runner.MANIFEST_PATH)
    content = (checkout / relative).read_bytes()
    if change == "missing":
        content = b"".join(content.splitlines(keepends=True)[:-1])
    elif change == "duplicate":
        content = content.replace(b"BM-020,", b"BM-001,", 1)
    else:
        content = content.replace(
            b"data/benchmark/alerts/BM-001.json", b"data/benchmark/../outside.json", 1
        )
    baseline_blobs[relative] = content
    (checkout / relative).write_bytes(content)
    error = "outside the benchmark directory" if change == "escaping_path" else "each ID"
    with pytest.raises(runner.BenchmarkError, match=error):
        runner.load_cases(checkout)


@pytest.mark.parametrize(
    ("path", "content", "error"),
    [
        ("alerts/BM-001.json", b'[{"nested":{"a":1,"a":2}}]', "unique keys"),
        (
            "context/BM-001.json",
            b'{"case_id":"BM-001","provided_context":[],"provided_context":[]}',
            "unique keys",
        ),
        ("alerts/BM-001.json", b"[]", "nonempty array of objects"),
        ("alerts/BM-001.json", b"[{},null]", "nonempty array of objects"),
        (
            "context/BM-001.json",
            b'{"case_id":"BM-002","provided_context":[]}',
            "invalid analyst context",
        ),
    ],
)
def test_input_json_validation(
    checkout: Path, baseline_blobs: dict[str, bytes], path: str, content: bytes, error: str
) -> None:
    relative = runner.BENCHMARK_DIR / path
    baseline_blobs[str(relative)] = content
    (checkout / relative).write_bytes(content)
    with pytest.raises(runner.BenchmarkError, match=error):
        runner.load_cases(checkout)


def test_sequential_execution_and_statuses(
    benchmark: runner.Benchmark, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[str] = []
    raw = _report()
    duplicate = raw.replace('"fr": "Rapport de test",', '"fr": "first", "fr": "second",', 1)
    now = datetime(2026, 1, 1, tzinfo=UTC).isoformat()
    clock = iter(range(0, len(benchmark.cases) * 2_000_000, 1_000_000))
    monkeypatch.setattr(runner, "perf_counter_ns", lambda: next(clock))
    monkeypatch.setattr(runner, "_utc_timestamp", lambda: now)

    def adapter(request: runner.ExecutionInput, *, timeout_s: float) -> str:
        case = benchmark.cases[len(calls)]
        assert asdict(request) == {"case_id": case.case_id, "events": case.events}
        assert timeout_s == 2.5
        calls.append(request.case_id)
        request.events[0]["adapter_local"] = SECRET
        if request.case_id == "BM-002":
            raise TimeoutError(SECRET)
        if request.case_id == "BM-003":
            raise ValueError(SECRET)
        return {
            "BM-004": " \n",
            "BM-005": SECRET,
            "BM-006": "{}",
            "BM-007": duplicate,
        }.get(request.case_id, raw)

    run_dir = tmp_path / "run"
    summary = runner.run_benchmark(
        benchmark,
        adapter,
        run_dir=run_dir,
        timeout_s=2.5,
        adapter_name="test_adapter",
        inputs_are_synthetic=True,
    )
    assert calls == [case.case_id for case in benchmark.cases]
    assert all("adapter_local" not in case.events[0] for case in benchmark.cases)
    records = _records(run_dir)
    assert [record["case_id"] for record in records] == calls
    assert [record["status"] for record in records[:7]] == [
        "ok",
        "timeout",
        "execution_error",
        "empty_output",
        "invalid_output",
        "invalid_output",
        "invalid_output",
    ]
    assert records[0]["raw_response"] == raw
    assert records[0]["response_sha256"] == hashlib.sha256(raw.encode()).hexdigest()
    assert records[0]["started_at_utc"] == records[0]["finished_at_utc"] == now
    assert records[0]["report_citations"] == SOURCES
    for record in records:
        assert record["duration_ms"] == 1.0
        assert record["retrieved_references"] is None
        assert record["retrieved_references_reason"]
    assert records[1]["error"] == {"code": "timeout"}
    assert records[2]["error"] == {"code": "execution_error"}
    assert records[1]["raw_response"] is records[2]["raw_response"] is None
    assert records[3]["raw_response"] == " \n"
    assert records[4]["raw_response"] == SECRET
    assert records[6]["raw_response"] == duplicate
    assert records[6]["report_citations"] is None
    assert summary["execution_completed"] is True
    assert summary["execution_successful"] is False
    assert summary["unattempted_case_ids"] == []
    assert summary["latency"] == {
        "n": 14,
        "failed": 6,
        "median_ms": 1.0,
        "p95_ms": 1.0,
        "p95_method": "nearest_rank",
        "timeout_s": 2.5,
    }
    assert all(value is None for value in summary["quality_metrics"].values())
    assert summary["quality_metrics"].keys() == summary["quality_metric_reasons"].keys()
    assert all(summary["quality_metric_reasons"].values())


def test_valid_abstention_counts_as_technical_success(
    benchmark: runner.Benchmark, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    raw = _report(abstained=True)
    fixture = _fixture_file(tmp_path, first=raw)
    adapter = runner.FixtureAdapter.load(fixture)
    clock = iter(range(0, len(benchmark.cases) * 2_000_000, 1_000_000))
    monkeypatch.setattr(runner, "perf_counter_ns", lambda: next(clock))
    run_dir = tmp_path / "run"

    summary = runner.run_benchmark(
        benchmark,
        adapter,
        run_dir=run_dir,
        timeout_s=2.5,
        adapter_name="offline_fixture",
        inputs_are_synthetic=True,
    )

    record = _records(run_dir)[0]
    assert record["case_id"] == "BM-001"
    assert record["status"] == "ok"
    assert record["error"] is None
    assert record["raw_response"] == raw
    assert record["report_citations"] == []
    assert record["retrieved_references"] is None
    assert summary["execution_completed"] is summary["execution_successful"] is True
    assert summary["status_counts"] == dict.fromkeys(runner.STATUSES, 0) | {"ok": 20}
    assert summary["latency"] == {
        "n": 20,
        "failed": 0,
        "median_ms": 1.0,
        "p95_ms": 1.0,
        "p95_method": "nearest_rank",
        "timeout_s": 2.5,
    }
    assert summary["quality_metrics"]["abstention_quality"] is None
    assert summary["quality_metric_reasons"]["abstention_quality"]


@pytest.mark.parametrize("timeout", [float("nan"), float("inf"), float("-inf"), 0.0, -1.0])
def test_timeout_rejected_before_adapter_or_artifacts(
    benchmark: runner.Benchmark, tmp_path: Path, capsys: pytest.CaptureFixture[str], timeout: float
) -> None:
    def adapter(request: runner.ExecutionInput, *, timeout_s: float) -> str:
        pytest.fail("invalid timeout reached adapter")

    run_dir = tmp_path / "never-created"
    with pytest.raises(runner.BenchmarkError, match="finite and greater than zero"):
        runner.run_benchmark(
            benchmark,
            adapter,
            run_dir=run_dir,
            timeout_s=timeout,
            adapter_name="test",
            inputs_are_synthetic=True,
        )
    with pytest.raises(runner.BenchmarkError, match="finite and greater than zero"):
        runner.execute_case(benchmark.cases[0], adapter, timeout_s=timeout)
    assert not run_dir.exists()
    assert runner.main(["--validate-only", f"--timeout={timeout}"]) == 1
    assert "finite and greater than zero" in capsys.readouterr().err


def test_cli_creates_unique_default_runs_and_supports_read_only_validation(
    checkout: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(runner, "ROOT", checkout)
    output = checkout / "artifacts/evaluation"
    assert runner.main(["--validate-only"]) == 0
    assert not output.exists()
    fixture = _fixture_file(tmp_path)
    fixture_bytes = fixture.read_bytes() + b"\r\n"
    fixture.write_bytes(fixture_bytes)
    assert runner.main(["--fixture", str(fixture), "--inputs-are-synthetic"]) == 0
    assert runner.main(["--fixture", str(fixture), "--inputs-are-synthetic"]) == 0
    runs = sorted(output.iterdir())
    assert len(runs) == 2
    for run_dir in runs:
        assert run_dir.name.startswith("development-")
        manifest = json.loads((run_dir / "manifest.json").read_bytes())
        metrics = json.loads((run_dir / "metrics.json").read_bytes())
        assert manifest["mode"] == metrics["mode"] == "development"
        assert manifest["baseline_sha"] == runner.BASELINE_REF
        assert manifest["runner_code_revision"] == RUNNER_SHA
        assert manifest["runner_code_dirty"] is False
        assert manifest["inputs_are_synthetic_acknowledged"] is True
        assert manifest["raw_responses_retained_verbatim"] is True
        assert len(manifest["manifest_sha256"]) == 64
        assert manifest["fixture_sha256"] == hashlib.sha256(fixture_bytes).hexdigest()
        assert str(fixture) not in json.dumps(manifest)
        assert manifest["automatic_retries"] == 0
        assert manifest["analyst_context_transmitted"] is False
        assert metrics["execution_completed"] is metrics["execution_successful"] is True


def test_cli_rejects_duplicate_fixture_keys_and_unsafe_run_id(
    checkout: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(runner, "ROOT", checkout)
    path = tmp_path / "fixture.json"
    path.write_text('{"BM-001":"first","BM-001":"second"}', encoding="utf-8")
    assert runner.main(["--fixture", str(path), "--inputs-are-synthetic"]) == 1
    assert "unique keys" in capsys.readouterr().err
    assert runner.main(["--fixture", str(path), "--run-id", "../unsafe"]) == 1
    assert "safe directory name" in capsys.readouterr().err
    assert not (checkout / "artifacts").exists()


def test_cli_failing_fixture_logs_no_raw_text(
    benchmark: runner.Benchmark,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(runner, "load_cases", lambda _: benchmark)
    fixture = _fixture_file(tmp_path, first=SECRET)
    args = ["--fixture", str(fixture), "--output-dir", str(tmp_path), "--inputs-are-synthetic"]
    assert runner.main(args) == 1
    output = capsys.readouterr()
    assert SECRET not in output.out + output.err
    assert "19 successful" in output.out


def test_cli_interrupt_preserves_completed_records_and_refuses_overwrite(
    benchmark: runner.Benchmark,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(runner, "load_cases", lambda _: benchmark)
    raw = _report()

    def interrupt(
        self: runner.FixtureAdapter, request: runner.ExecutionInput, *, timeout_s: float
    ) -> str:
        if request.case_id == "BM-001":
            return raw
        raise KeyboardInterrupt(SECRET)

    monkeypatch.setattr(runner.FixtureAdapter, "__call__", interrupt)
    fixture = _fixture_file(tmp_path)
    args = [
        "--fixture",
        str(fixture),
        "--output-dir",
        str(tmp_path),
        "--run-id",
        "interrupted",
        "--inputs-are-synthetic",
    ]
    assert runner.main(args) == 130
    output = capsys.readouterr()
    assert SECRET not in output.out + output.err
    run_dir = tmp_path / "interrupted"
    before = {path.name: path.read_bytes() for path in run_dir.iterdir()}
    metrics = json.loads(before["metrics.json"])
    assert metrics["interrupted"] is True
    assert metrics["execution_completed"] is metrics["execution_successful"] is False
    assert metrics["attempted_cases"] == 2
    assert metrics["recorded_attempts"] == 1
    assert metrics["interrupted_case_id"] == "BM-002"
    assert metrics["unattempted_case_ids"] == sorted(runner.CASE_IDS)[2:]
    assert [record["raw_response"] for record in _records(run_dir)] == [raw]
    assert runner.main(args) == 1
    assert "run directory already exists" in capsys.readouterr().err
    assert {path.name: path.read_bytes() for path in run_dir.iterdir()} == before


def test_fixture_run_refused_without_synthetic_input_acknowledgement(
    benchmark: runner.Benchmark,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(runner, "load_cases", lambda _: benchmark)
    fixture = _fixture_file(tmp_path, first=SECRET)
    output = tmp_path / "runs"
    args = ["--fixture", str(fixture), "--output-dir", str(output), "--run-id", "refused"]
    assert runner.main(args) == 1
    captured = capsys.readouterr()
    assert "--inputs-are-synthetic" in captured.err
    assert SECRET not in captured.out + captured.err
    assert not output.exists()

    def adapter(request: runner.ExecutionInput, *, timeout_s: float) -> str:
        pytest.fail("unacknowledged run reached adapter")

    with pytest.raises(runner.BenchmarkError, match="--inputs-are-synthetic"):
        runner.run_benchmark(
            benchmark,
            adapter,
            run_dir=output / "direct",
            timeout_s=1.0,
            adapter_name="test",
            inputs_are_synthetic=False,
        )
    assert not output.exists()


def test_acknowledged_run_records_it_and_restricts_access(
    benchmark: runner.Benchmark, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(runner, "load_cases", lambda _: benchmark)
    fixture = _fixture_file(tmp_path, first=SECRET)
    args = [
        "--fixture",
        str(fixture),
        "--output-dir",
        str(tmp_path),
        "--run-id",
        "acknowledged",
        "--inputs-are-synthetic",
    ]
    assert runner.main(args) == 1  # BM-001 is not a valid report
    run_dir = tmp_path / "acknowledged"
    manifest = json.loads((run_dir / "manifest.json").read_bytes())
    assert manifest["inputs_are_synthetic_acknowledged"] is True
    assert manifest["raw_responses_retained_verbatim"] is True
    # The invalid response is retained verbatim, as documented.
    assert _records(run_dir)[0]["raw_response"] == SECRET
    if os.name == "posix":
        assert run_dir.stat().st_mode & 0o077 == 0


def test_help_documents_raw_response_handling(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        runner.main(["--help"])
    text = " ".join(capsys.readouterr().out.split())
    for phrase in (
        "--inputs-are-synthetic",
        "synthetic or sanitized",
        "including invalid and non-JSON ones, is kept verbatim",
        "records the operator's declaration",
        "does not verify that the content is synthetic or sanitized",
        "Output storage (operator responsibility)",
        "does not guarantee where outputs go or who can read them",
        "never committing or uploading them, and restricting access to them",
        "a custom output destination may be tracked by Git or shared",
        "mode 0700 (owner only) on POSIX systems only",
        "on Windows, protection depends on the directory's ACLs",
        "the declaration is recorded, not verified",
    ):
        assert phrase in text


@pytest.mark.parametrize(
    ("status", "dirty"),
    [("", False), (" M scripts/run_benchmark.py\n", True), ("?? notes.txt\n", True)],
)
def test_manifest_separates_runner_revision_from_input_baseline(
    benchmark: runner.Benchmark,
    tmp_path: Path,
    runner_git: dict[str, str | None],
    status: str,
    dirty: bool,
) -> None:
    runner_git["status"] = status
    run_dir = tmp_path / "run"
    runner.run_benchmark(
        benchmark,
        runner.FixtureAdapter.load(_fixture_file(tmp_path)),
        run_dir=run_dir,
        timeout_s=1.0,
        adapter_name="offline_fixture",
        inputs_are_synthetic=True,
    )
    manifest = json.loads((run_dir / "manifest.json").read_bytes())
    assert manifest["baseline_sha"] == BASELINE_SHA
    assert manifest["runner_code_revision"] == RUNNER_SHA
    assert manifest["runner_code_revision"] != manifest["baseline_sha"]
    assert manifest["runner_code_dirty"] is dirty


def test_manifest_records_unknown_provenance_outside_a_git_checkout(
    benchmark: runner.Benchmark, tmp_path: Path, runner_git: dict[str, str | None]
) -> None:
    runner_git["rev-parse"] = runner_git["status"] = None
    run_dir = tmp_path / "run"
    runner.run_benchmark(
        benchmark,
        runner.FixtureAdapter.load(_fixture_file(tmp_path)),
        run_dir=run_dir,
        timeout_s=1.0,
        adapter_name="offline_fixture",
        inputs_are_synthetic=True,
    )
    manifest = json.loads((run_dir / "manifest.json").read_bytes())
    assert manifest["baseline_sha"] == BASELINE_SHA
    assert manifest["runner_code_revision"] == "unknown"
    assert manifest["runner_code_dirty"] == "unknown"


@pytest.mark.parametrize("failure", ["missing_git", "not_a_checkout"])
def test_runner_git_reports_unavailable_without_raising(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    monkeypatch.setattr(runner, "_runner_git", REAL_RUNNER_GIT)  # fake subprocess.run instead
    calls: list[list[str]] = []

    def fake_run(command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        calls.append(command)
        if failure == "missing_git":
            raise FileNotFoundError("git")
        raise subprocess.CalledProcessError(128, command)

    monkeypatch.setattr(runner.subprocess, "run", fake_run)
    assert runner.runner_provenance(tmp_path) == {
        "runner_code_revision": "unknown",
        "runner_code_dirty": "unknown",
    }
    assert [command[4:] for command in calls] == [
        ["rev-parse", "--verify", "HEAD^{commit}"],
        ["status", "--porcelain"],
    ]
    prefix = ["git", "--no-replace-objects", "-C", str(tmp_path)]
    assert all(command[:4] == prefix for command in calls)


def test_runner_git_reads_revision_and_dirty_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(runner, "_runner_git", REAL_RUNNER_GIT)
    outputs = {"rev-parse": f"{RUNNER_SHA}\n".encode(), "status": b" M README.md\n"}

    def fake_run(command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        return subprocess.CompletedProcess(command, 0, outputs[command[4]], b"")

    monkeypatch.setattr(runner.subprocess, "run", fake_run)
    assert runner.runner_provenance(tmp_path) == {
        "runner_code_revision": RUNNER_SHA,
        "runner_code_dirty": True,
    }
