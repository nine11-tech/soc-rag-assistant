"""Offline S4-13 harness tests; simulated timings are never campaign evidence."""

from __future__ import annotations

import asyncio
import csv
import itertools
import json
import logging
import time
from pathlib import Path
from typing import Any

import pytest

from api.pipeline import FakePipeline
from api.schemas import BilingualText, IncidentReport
from generation.provider import ProviderError
from generation.report import DETERMINISTIC_MODEL
from observability import Trace, tracing
from observability.latency import (
    REQUIRED_STAGES,
    Analyze,
    measure_attempt,
    render_summary,
    summarize,
)
from scripts import latency_alpha


@pytest.fixture
def report() -> IncidentReport:
    return FakePipeline().analyze(
        {"Image": "powershell.exe", "CommandLine": "powershell.exe -enc SYNTHETIC"},
        "both",
        "json",
    )


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> None:
    ticks = itertools.count(step=1_000_000)
    monkeypatch.setattr(tracing, "perf_counter_ns", lambda: next(ticks))


def measure(callback: Any, **overrides: Any) -> dict[str, Any]:
    arguments: dict[str, Any] = dict(
        scenario="SC-01", phase="first_call", attempt=1, mode="simulated", versions={}
    )
    arguments.update(overrides)
    return asyncio.run(measure_attempt(callback, **arguments))


def callback_for(
    report: IncidentReport, *, omit: str | None = None, duplicate: bool = False
) -> Analyze:
    async def analyze(trace: Trace) -> IncidentReport:
        for stage in ("normalization", "query_build", "retrieval", "generation"):
            if stage != omit:
                with trace.stage(stage):
                    pass
        if duplicate:
            with trace.stage("retrieval"):
                pass
        return report

    return analyze


def test_monotonic_stage_and_total_measurement(report: IncidentReport, clock: None) -> None:
    row = measure(callback_for(report))
    assert row["status"] == "ok"
    assert row["duration_ms"] == 13.0
    assert row["stage_ms"] == {stage: [1.0] for stage in REQUIRED_STAGES}
    assert row["mode"] == "simulated"
    assert row["scope"] == "in_process_analysis_through_json"
    assert row["invalid_stages"] == []


@pytest.mark.parametrize("missing", ["normalization", "query_build", "retrieval", "generation"])
def test_incomplete_paths_are_not_successful_e2e_samples(
    report: IncidentReport, missing: str, clock: None
) -> None:
    row = measure(callback_for(report, omit=missing))
    assert row["status"] == "incomplete"
    assert row["invalid_stages"] == [missing]
    assert row["stage_ms"][missing] == []
    assert summarize([row], mode="simulated")[0]["median_ms"] is None


def test_repeated_spans_are_retained_and_flagged(report: IncidentReport, clock: None) -> None:
    row = measure(callback_for(report, duplicate=True))
    assert row["status"] == "incomplete"
    assert row["stage_ms"]["retrieval"] == [1.0, 1.0]


def test_mixed_campaign_counts_planned_blocked_and_attempted_separately(
    report: IncidentReport, clock: None
) -> None:
    good = measure(callback_for(report))
    rows = [good]
    for status in ("error", "timeout", "incomplete", "blocked"):
        rows.append(dict(good, status=status, attempted_events=0 if status == "blocked" else 1))
    group = summarize(rows, mode="simulated")[0]
    assert group["planned"] == 5 and group["blocked"] == 1
    assert group["attempted"] == group["results"] == 4
    assert group["errors"] == group["timeouts"] == group["incomplete"] == 1
    assert group["n"] == 1 and group["failed"] == 3


def test_pre_request_error_is_not_an_attempt(report: IncidentReport, clock: None) -> None:
    row = dict(measure(callback_for(report)), status="error", attempted_events=0)
    group = summarize([row], mode="simulated")[0]
    assert group["planned"] == group["results"] == group["unattempted_errors"] == 1
    assert group["attempted"] == group["errors"] == group["failed"] == 0


@pytest.mark.parametrize(
    "exception,status,code",
    [
        (RuntimeError("SECRET"), "error", "execution_error"),
        (TimeoutError("SECRET"), "timeout", "timeout"),
        (ProviderError("timeout"), "timeout", "timeout"),
        (ProviderError("invalid_output"), "error", "provider_error"),
    ],
)
def test_errors_and_timeouts_are_measured_without_sensitive_text(
    exception: Exception, status: str, code: str, clock: None, caplog: pytest.LogCaptureFixture
) -> None:
    async def fail(trace: Trace) -> IncidentReport:
        with trace.stage("generation"):
            raise exception

    caplog.set_level(logging.INFO, logger="soc_assistant.trace")
    row = measure(fail, versions={"model": "SECRET", "prompt": "SECRET"})
    assert row["status"] == status
    assert row["error_code"] == code
    assert row["duration_ms"] > 0
    assert row["stage_ms"]["normalization"] == []
    assert row["stage_status"]["generation"] == ["error"]
    assert row["outcome"] is None
    assert "SECRET" not in json.dumps(row) + caplog.text
    assert "prompt" not in row["versions"]
    assert summarize([row], mode="simulated")[0]["n"] == 0


def test_outer_deadline_is_enforced_without_a_service() -> None:
    async def wait(trace: Trace) -> IncidentReport:
        await asyncio.Future()
        raise AssertionError("unreachable")

    row = measure(wait, timeout_seconds=0.01)
    assert row["status"] == "timeout"
    assert row["error_code"] == "timeout"


def test_synchronous_work_past_deadline_cannot_report_success(report: IncidentReport) -> None:
    async def late(trace: Trace) -> IncidentReport:
        time.sleep(0.02)
        return await callback_for(report)(trace)

    assert measure(late, timeout_seconds=0.001)["status"] == "timeout"


def test_invalid_interval_is_not_success(report: IncidentReport, clock: None) -> None:
    async def invalid(trace: Trace) -> IncidentReport:
        result = await callback_for(report)(trace)
        trace.intervals.append(("retrieval", -10, -20))
        return result

    row = measure(invalid)
    assert row["status"] == "incomplete"
    assert row["error_code"] == "invalid_stage_interval"


def test_invalid_stage_order_is_not_success(report: IncidentReport, clock: None) -> None:
    async def wrong_order(trace: Trace) -> IncidentReport:
        for stage in ("retrieval", "normalization", "query_build", "generation"):
            with trace.stage(stage):
                pass
        return report

    row = measure(wrong_order)
    assert row["status"] == "incomplete"
    assert row["error_code"] == "invalid_stage_order"


def test_external_cancellation_is_not_reported_as_success() -> None:
    async def cancel(trace: Trace) -> IncidentReport:
        raise asyncio.CancelledError

    with pytest.raises(asyncio.CancelledError):
        measure(cancel)


def test_caught_stage_errors_do_not_become_successful_samples(
    report: IncidentReport, clock: None
) -> None:
    async def fallback(trace: Trace) -> IncidentReport:
        try:
            with trace.stage("retrieval"):
                raise RuntimeError("SECRET")
        except RuntimeError:
            pass
        return await callback_for(report, omit="retrieval")(trace)

    row = measure(fallback)
    assert row["status"] == "incomplete"
    assert row["error_code"] == "stage_execution_error"
    assert row["stage_status"]["retrieval"] == ["error"]


def test_invalid_public_report_is_not_counted(report: IncidentReport, clock: None) -> None:
    report.summary.fr = 42  # type: ignore[assignment]
    row = measure(callback_for(report))
    assert row["status"] == "error"
    assert row["error_code"] == "invalid_report"
    assert row["stage_ms"]["serialization"] == []


@pytest.mark.parametrize("value", [0, -1, float("nan"), float("inf"), True])
def test_invalid_deadlines_do_not_call_adapter(value: float) -> None:
    with pytest.raises(ValueError, match="timeout_seconds"):
        measure(None, timeout_seconds=value)


@pytest.mark.parametrize(
    "override",
    [
        {"scenario": "SECRET"},
        {"phase": "SECRET"},
        {"mode": "SECRET"},
        {"attempt": 0},
        {"attempt": True},
    ],
)
def test_untrusted_categories_are_rejected(override: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        measure(None, **override)


def test_first_warm_and_simulated_populations_never_mix(
    report: IncidentReport, clock: None
) -> None:
    first = measure(callback_for(report))
    warm = measure(callback_for(report), phase="warm", attempt=2)
    groups = summarize([first, warm], mode="simulated")
    assert groups[0]["attempted"] == groups[1]["attempted"] == 1
    assert all(group["attempted"] == 0 for group in summarize([first, warm], mode="real"))
    text = render_summary([first, warm], mode="real")
    assert "not measured" in text
    assert "13.0" not in text


def test_percentiles_use_successes_and_keep_failures_visible(
    report: IncidentReport, clock: None
) -> None:
    prototype = measure(callback_for(report), phase="warm")
    # Fabricated arithmetic inputs, not benchmark results.
    rows = [dict(prototype, duration_ms=value) for value in (1, 3, 10)]
    rows.append(dict(prototype, duration_ms=100, status="timeout"))
    group = summarize(rows, mode="simulated")[1]
    assert group["n"] == 3
    assert group["attempted"] == 4
    assert group["timeouts"] == 1
    assert group["median_ms"] == 3
    assert group["p95_ms"] == 10
    assert group["stages"]["generation"]["n"] == 3


def test_abstentions_are_visible_separately(report: IncidentReport, clock: None) -> None:
    generated = measure(callback_for(report))
    report.abstained = True
    report.hypotheses = []
    report.sources = []
    report.abstention_reason = BilingualText(
        fr="Preuves insuffisantes.", en="Insufficient evidence."
    )
    abstained = measure(callback_for(report))
    report.pipeline_version.model = DETERMINISTIC_MODEL
    deterministic = measure(callback_for(report))
    groups = summarize([generated, abstained, deterministic], mode="simulated")
    assert groups[0]["outcomes"]["generated"]["n"] == 1
    assert groups[0]["outcomes"]["model_abstention"]["n"] == 1
    assert groups[0]["outcomes"]["deterministic_abstention"]["n"] == 1


def test_captured_trace_has_the_existing_privacy_allowlist(clock: None) -> None:
    events: list[dict[str, Any]] = []
    first, second = Trace({}, events=events), Trace({})
    with first.stage("initialization"):
        pass
    with second.stage("generation"):
        pass
    assert len(events) == 1
    assert set(events[0]) == tracing.FIELDS
    assert events[0]["correlation_id"] == first.correlation_id
    assert events[0]["duration_ms"] == 1.0


@pytest.fixture
def input_root(tmp_path: Path) -> Path:
    directory = tmp_path / "data/benchmark/alerts"
    directory.mkdir(parents=True)
    with (directory.parent / "manifest.csv").open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=["id", "scenario", "source_type"])
        writer.writeheader()
        for scenario, case_id in latency_alpha.CASES.items():
            writer.writerow(dict(id=case_id, scenario=scenario, source_type="synthetic"))
            (directory / f"{case_id}.json").write_text(
                '[{"CommandLine": "SECRET"}]', encoding="utf-8"
            )
    return tmp_path


def test_preflight_preserves_all_scenarios_and_never_invents_measurements(input_root: Path) -> None:
    manifest = latency_alpha.inspect(input_root)
    assert manifest["status"] == "blocked"
    assert manifest["counts"]["attempted"] == 0
    assert manifest["counts"]["planned_attempts"] == 20
    assert len(manifest["cases"]) == 5
    assert all(case["duration_ms"] is None for case in manifest["cases"])
    assert "local_index_missing" in manifest["blockers"]
    assert "SECRET" not in json.dumps(manifest)
    assert manifest["availability"]["runtime_probed"] is False


@pytest.mark.parametrize(
    "change",
    ["missing", "invalid_json", "not_a_batch", "non_synthetic", "wrong_scenario", "duplicate"],
)
def test_input_integrity_blockers_remain_in_plan(input_root: Path, change: str) -> None:
    path = input_root / "data/benchmark/alerts/BM-001.json"
    manifest_path = input_root / "data/benchmark/manifest.csv"
    if change == "missing":
        path.unlink()
    elif change in {"invalid_json", "not_a_batch"}:
        path.write_text("invalid" if change == "invalid_json" else "{}", encoding="utf-8")
    else:
        text = manifest_path.read_text(encoding="utf-8")
        if change == "non_synthetic":
            text = text.replace("synthetic", "private", 1)
        elif change == "wrong_scenario":
            text = text.replace("SC-01", "SC-05", 1)
        else:
            text += "BM-001,SC-01,synthetic\n"
        manifest_path.write_text(text, encoding="utf-8")
    manifest = latency_alpha.inspect(input_root)
    assert manifest["cases"][0]["input_errors"]
    assert "input_integrity_error" in manifest["blockers"]
    assert len(manifest["cases"]) == 5


def test_file_presence_cannot_certify_real_pipeline_readiness(input_root: Path) -> None:
    for relative in (
        "src/api/analyze.py",
        "data/index/ACTIVE.json",
        "data/sources/mitre_attack/v20.0/enterprise-attack.json",
    ):
        path = input_root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("{}", encoding="utf-8")
    manifest = latency_alpha.inspect(input_root)
    assert "local_index_missing" not in manifest["blockers"]
    assert manifest["status"] == "blocked"
    assert "in_process_stage_adapter_missing" in manifest["blockers"]


def test_unique_destinations_preserve_historical_results(input_root: Path) -> None:
    manifest = latency_alpha.inspect(input_root)
    destination = input_root / "campaign-1"
    latency_alpha.write_preflight(destination, manifest)
    before = {path.name: path.read_bytes() for path in destination.iterdir()}
    with pytest.raises(FileExistsError):
        latency_alpha.write_preflight(destination, manifest)
    assert {path.name: path.read_bytes() for path in destination.iterdir()} == before
    assert before["attempts.jsonl"] == b""
    assert "not measured" in before["summary.md"].decode()
    summary = json.loads(before["summary.json"])
    assert sum(group["planned"] for group in summary) == 20
    assert sum(group["blocked"] for group in summary) == 20
    assert sum(group["attempted"] for group in summary) == 0
    assert "SECRET" not in str(before)


def test_cli_records_commit_and_returns_blocked_without_submitting_calls(
    input_root: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(latency_alpha, "ROOT", input_root)
    calls: list[list[str]] = []

    def git(command: list[str], **kwargs: Any) -> str:
        calls.append(command)
        return "a" * 40 if command[1] == "rev-parse" else " M src/example.py"

    monkeypatch.setattr(latency_alpha.subprocess, "check_output", git)
    destination = input_root / "campaign-1"
    assert latency_alpha.main(["--output", str(destination)]) == 2
    manifest = json.loads((destination / "manifest.json").read_text())
    assert manifest["git_commit"] == "a" * 40
    assert manifest["git_dirty"] is True
    assert calls == [["git", "rev-parse", "HEAD"], ["git", "status", "--porcelain"]]
    assert "No analysis calls made" in capsys.readouterr().out
    with pytest.raises(SystemExit) as error:
        latency_alpha.main(["--output", str(destination)])
    assert error.value.code == 2


def test_default_campaign_directories_are_unique(
    input_root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(latency_alpha, "ROOT", input_root)
    monkeypatch.setattr(latency_alpha.subprocess, "check_output", lambda *args, **kwargs: "")
    assert latency_alpha.main([]) == 2
    assert latency_alpha.main([]) == 2
    directories = list((input_root / "artifacts/latency").iterdir())
    assert len(directories) == 2
    assert all((path / "attempts.jsonl").read_bytes() == b"" for path in directories)
