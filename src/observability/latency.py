"""S4-13 measurement primitives; no pipeline selection, service startup or I/O.

An adapter must supply actual normalization/query/retrieval/generation spans.
The real endpoint exists, but does not expose these spans to the client.
Simulated calls are labelled and never included in real-mode summaries.
"""

from __future__ import annotations

import asyncio
import math
from collections import Counter
from collections.abc import Awaitable, Callable, Mapping, Sequence
from itertools import pairwise
from typing import Any, Literal

from pydantic import ValidationError

from api.schemas import IncidentReport
from generation.provider import ProviderError
from generation.report import DETERMINISTIC_MODEL
from observability.retrieval_eval import latency_summary
from observability.tracing import Trace

SCENARIOS = ("SC-01", "SC-02", "SC-03", "SC-04", "SC-05")
PHASES = ("first_call", "warm")
REQUIRED_STAGES = (
    "normalization",
    "query_build",
    "retrieval",
    "generation",
    "validation",
    "serialization",
)
Mode = Literal["real", "simulated"]
Phase = Literal["first_call", "warm"]
Analyze = Callable[[Trace], Awaitable[IncidentReport]]


async def measure_attempt(
    analyze: Analyze,
    *,
    scenario: str,
    phase: Phase,
    attempt: int,
    mode: Mode,
    versions: Mapping[str, str | None],
    timeout_seconds: float = 30.0,
) -> dict[str, Any]:
    """Time one serial in-process call through validated JSON serialization.

    The callback must use this Trace for the first four REQUIRED_STAGES, once
    each. Nested or concurrent spans are not assumed to be sequential.
    Public contract revalidation and JSON serialization are timed here. Missing
    or duplicated spans flag an incomplete measurement, never a successful E2E
    sample. Initialization and HTTP/UI overhead are outside this boundary.
    No automatic retries. Cancellation is propagated, not converted to success.
    """
    if scenario not in SCENARIOS or phase not in PHASES or mode not in {"real", "simulated"}:
        raise ValueError("Unknown measurement category")
    if type(attempt) is not int or attempt < 1:
        raise ValueError("attempt must be a positive integer")
    if (
        isinstance(timeout_seconds, bool)
        or not math.isfinite(timeout_seconds)
        or timeout_seconds <= 0
    ):
        raise ValueError("timeout_seconds must be finite and positive")
    events: list[dict[str, Any]] = []
    trace = Trace(versions, events=events)
    status, error_code, outcome = "ok", None, None
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout_seconds
    try:
        with trace.stage("analyze"):
            async with asyncio.timeout_at(deadline):
                report = await analyze(trace)
                if loop.time() >= deadline:
                    raise TimeoutError
                with trace.stage("validation"):
                    # Suppress serializer warnings: malformed values can otherwise
                    # be echoed before the contract validator rejects them.
                    report = IncidentReport.model_validate(
                        report.model_dump(warnings=False), strict=True
                    )
                with trace.stage("serialization"):
                    report.model_dump_json()
                if loop.time() >= deadline:
                    raise TimeoutError
                if report.pipeline_version.model == DETERMINISTIC_MODEL:
                    outcome = "deterministic_abstention"
                else:
                    outcome = "model_abstention" if report.abstained else "generated"
    except TimeoutError:
        status, error_code = "timeout", "timeout"
    except ProviderError as exc:
        status = "timeout" if exc.code == "timeout" else "error"
        error_code = "timeout" if exc.code == "timeout" else "provider_error"
    except ValidationError:
        status, error_code = "error", "invalid_report"
    except Exception:
        status, error_code = "error", "execution_error"

    counts = Counter(event["stage"] for event in events)
    invalid_stages = [stage for stage in REQUIRED_STAGES if counts[stage] != 1]
    if status == "ok" and invalid_stages:
        status, error_code = "incomplete", "stage_coverage_error"
    if status == "ok" and any(event["status"] != "ok" for event in events):
        status, error_code = "incomplete", "stage_execution_error"
    total = next(event["duration_ms"] for event in events if event["stage"] == "analyze")
    # Lists preserve repeated spans as evidence; never silently replace one.
    stages = {
        stage: [event["duration_ms"] for event in events if event["stage"] == stage]
        for stage in REQUIRED_STAGES
    }
    spans = [(name, start, end) for name, start, end in trace.intervals if name != "analyze"]
    outer = next((start, end) for name, start, end in trace.intervals if name == "analyze")
    if status == "ok" and any(
        start < outer[0] or end > outer[1] or end < start for _, start, end in spans
    ):
        status, error_code = "incomplete", "invalid_stage_interval"
    if status == "ok":
        starts = {name: start for name, start, _ in spans}
        if any(starts[a] > starts[b] for a, b in pairwise(REQUIRED_STAGES)):
            status, error_code = "incomplete", "invalid_stage_order"
    return {
        "scenario": scenario,
        "phase": phase,
        "attempt": attempt,
        "mode": mode,
        "scope": "in_process_analysis_through_json",
        "status": status,
        "error_code": error_code,
        "outcome": outcome,
        "duration_ms": total,
        "stage_ms": stages,
        "stage_status": {
            stage: [event["status"] for event in events if event["stage"] == stage]
            for stage in REQUIRED_STAGES
        },
        "invalid_stages": invalid_stages,
        "timeout_seconds": timeout_seconds,
        "correlation_id": trace.correlation_id,
        "versions": trace.versions,
    }


def summarize(attempts: Sequence[dict[str, Any]], *, mode: Mode) -> list[dict[str, Any]]:
    """Keep first/warm calls and generated/abstained outcomes distinguishable.

    Failed and incomplete samples stay in counts but never enter successful
    latency percentiles. Empty populations yield null, not zero milliseconds.
    Reuse S3-12's median and nearest-rank p95 calculation.
    """
    groups = []
    for scenario in SCENARIOS:
        for phase in PHASES:
            rows = [
                row
                for row in attempts
                if row["scenario"] == scenario and row["phase"] == phase and row["mode"] == mode
            ]
            valid = [row for row in rows if row["status"] == "ok"]
            groups.append(
                {
                    "scenario": scenario,
                    "phase": phase,
                    "mode": mode,
                    "attempted": len(rows),
                    "errors": sum(row["status"] == "error" for row in rows),
                    "timeouts": sum(row["status"] == "timeout" for row in rows),
                    "incomplete": sum(row["status"] == "incomplete" for row in rows),
                    **latency_summary(rows),
                    "outcomes": {
                        outcome: latency_summary(
                            [row for row in valid if row["outcome"] == outcome]
                        )
                        for outcome in ("generated", "model_abstention", "deterministic_abstention")
                    },
                    "stages": {
                        stage: latency_summary(
                            [
                                {"status": "ok", "duration_ms": row["stage_ms"][stage][0]}
                                for row in valid
                            ]
                        )
                        for stage in REQUIRED_STAGES
                    },
                }
            )
    return groups


def render_summary(attempts: Sequence[dict[str, Any]], *, mode: Mode) -> str:
    """Render only fixed identifiers, counts and measured numbers, never input text."""
    lines = [
        f"# Latency campaign ({mode})",
        "",
        "Scope: in-process analysis through JSON; initialization and HTTP/UI excluded.",
        "",
        "| Scenario | Phase | Attempts | OK | Errors | Timeouts | Incomplete | Med ms | p95 ms |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for group in summarize(attempts, mode=mode):
        cells = [
            group[key]
            for key in (
                "scenario",
                "phase",
                "attempted",
                "n",
                "errors",
                "timeouts",
                "incomplete",
                "median_ms",
                "p95_ms",
            )
        ]
        lines.append(
            "| " + " | ".join("not measured" if c is None else str(c) for c in cells) + " |"
        )
    lines += [
        "",
        "## Stage durations",
        "",
        "Successful samples only; outcome populations are separate in summary.json.",
        "",
        "| Scenario | Phase | Stage | n | Median ms | p95 ms |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for group in summarize(attempts, mode=mode):
        for stage, values in group["stages"].items():
            if values["n"] == 0:
                continue
            cells = [
                group["scenario"],
                group["phase"],
                stage,
                values["n"],
                values["median_ms"],
                values["p95_ms"],
            ]
            lines.append(
                "| " + " | ".join("not measured" if c is None else str(c) for c in cells) + " |"
            )
    return "\n".join(lines) + "\n"
