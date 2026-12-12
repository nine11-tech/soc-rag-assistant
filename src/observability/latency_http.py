"""Measure one supported single-event HTTP request, without starting a runtime."""

from __future__ import annotations

import asyncio
import math
import re
from collections.abc import Mapping, Sequence
from time import perf_counter_ns
from typing import Any

import httpx
from pydantic import ValidationError

from api.schemas import IncidentReport
from ingestion.sysmon import SysmonParseError, parse_sysmon_event
from observability.latency import PHASES, SCENARIOS
from observability.tracing import fingerprint


async def measure_http(
    client: httpx.AsyncClient,
    events: Sequence[Mapping[str, Any]],
    *,
    timeout_seconds: float,
    scenario: str | None = None,
    phase: str | None = None,
    mode: str | None = None,
) -> dict[str, Any]:
    """Measure HTTP and server-reported pipeline duration for one event.

    This intentionally neither starts a model nor claims runtime identity from a
    requested setting. Missing or invalid server timing remains incomplete.
    """
    if (
        isinstance(timeout_seconds, bool)
        or not math.isfinite(timeout_seconds)
        or timeout_seconds <= 0
    ):
        raise ValueError("timeout_seconds must be finite and positive")
    if (
        (scenario is not None and scenario not in SCENARIOS)
        or (phase is not None and phase not in PHASES)
        or (mode is not None and mode not in {"real", "simulated"})
    ):
        raise ValueError("Unknown measurement category")
    result: dict[str, Any] = {
        "scenario": scenario,
        "phase": phase,
        "mode": mode,
        "scope": "http_endpoint",
        "event_count": len(events),
        "attempted_events": 0,
        "http_ms": None,
        "pipeline_ms": None,
        "pipeline_unavailable_reason": "server_timing_missing_or_invalid",
        "observed_version_fingerprints": None,
        "runtime_identity": "unverified",
        "status": "blocked",
        "error_code": None,
    }
    if len(events) != 1:
        result["error_code"] = "multi_event_policy_required" if events else "empty_events"
        return result
    try:
        alert = parse_sysmon_event(events[0]).alert.model_dump(
            mode="json", exclude={"missing_fields", "completeness"}
        )
    except (SysmonParseError, ValidationError, ValueError):
        result["status"], result["error_code"] = "error", "invalid_input"
        return result
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout_seconds
    started = perf_counter_ns()
    result["attempted_events"] = 1
    try:
        async with asyncio.timeout_at(deadline):
            response = await client.post(
                "/analyze", json={"source": "normalized", "language": "both", "alert": alert}
            )
            result["http_ms"] = (perf_counter_ns() - started) / 1_000_000
            if loop.time() >= deadline:
                raise TimeoutError
            if response.status_code != 200:
                try:
                    code = response.json().get("error", {}).get("code")
                except (ValueError, AttributeError):
                    code = None
                if response.status_code == 504 or code == "timeout":
                    result["status"], result["error_code"] = "timeout", "timeout"
                elif isinstance(code, str) and code in {
                    "internal_error",
                    "analysis_unavailable",
                    "analysis_busy",
                }:
                    result["status"], result["error_code"] = "error", "pipeline_error"
                else:
                    result["status"], result["error_code"] = "error", "http_error"
                return result
            report = IncidentReport.model_validate_json(response.content, strict=True)
            if loop.time() >= deadline:
                raise TimeoutError
            result["observed_version_fingerprints"] = {
                key: fingerprint(value)
                for key, value in report.pipeline_version.model_dump().items()
                if isinstance(value, str)
            }
            timing = response.headers.get("server-timing", "")
            match = re.fullmatch(r"soc_pipeline;dur=([0-9]+(?:\.[0-9]+)?)", timing)
            if match:
                pipeline_ms = float(match.group(1))
                if math.isfinite(pipeline_ms) and 0 <= pipeline_ms <= result["http_ms"] + 0.01:
                    result["pipeline_ms"] = pipeline_ms
                    result["pipeline_unavailable_reason"] = None
                    result["status"] = "ok"
                else:
                    result["status"], result["error_code"] = "incomplete", "invalid_pipeline_timing"
            else:
                result["status"], result["error_code"] = "incomplete", "missing_pipeline_timing"
    except (TimeoutError, httpx.TimeoutException):
        result["status"], result["error_code"] = "timeout", "timeout"
    except httpx.TransportError:
        result["status"], result["error_code"] = "error", "transport_error"
    except (ValidationError, ValueError):
        result["status"], result["error_code"] = "error", "invalid_output"
    if result["http_ms"] is None:
        result["http_ms"] = (perf_counter_ns() - started) / 1_000_000
    return result
