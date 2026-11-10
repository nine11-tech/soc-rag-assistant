"""Retrieval scoring independent of the future S3-08 backend.

Inputs are adjudicated document identities, never allowed MITRE mappings.
The caller must freeze corpus/configuration and adapt S3-08 without gold leakage.
"""

from __future__ import annotations

import math
import statistics
from collections.abc import Callable, Sequence
from time import perf_counter_ns
from typing import Any


def score_references(expected: set[str] | None, found: Sequence[str]) -> dict[str, Any]:
    """None = unannotated; empty = explicitly no relevant corpus documents."""
    if expected is None:
        return {"status": "unjudged", "matched": None, "expected": None, "recall": None}
    matched = len(expected.intersection(found))
    return {
        "status": "judged" if expected else "no_expected_sources",
        "matched": matched,
        "expected": len(expected),
        "recall": matched / len(expected) if expected else None,
    }


def measure_case(
    case_id: str,
    retrieve: Callable[[int], Sequence[str]],
    expected: set[str] | None,
    *,
    top_k: int = 5,
    repetitions: int = 3,
) -> list[dict[str, Any]]:
    """Time serial backend calls; retain every failure, without retries or raw errors.

    Each result identity must include source type, document ID and corpus version.
    Ranking is truncated before document deduplication; duplicate chunks cannot
    inflate recall. Setup, input parsing and scoring are outside the timed scope.
    """
    if top_k < 1 or repetitions < 1:
        raise ValueError("top_k and repetitions must be positive")
    attempts = []
    for number in range(1, repetitions + 1):
        start = perf_counter_ns()
        found: list[str] = []
        error = None
        try:
            found = list(retrieve(top_k))[:top_k]
        except TimeoutError:
            error = "timeout"
        except Exception:
            error = "execution_error"
        elapsed = (perf_counter_ns() - start) / 1_000_000
        attempts.append(
            {
                "case_id": case_id,
                "attempt": number,
                "status": error or "ok",
                "duration_ms": elapsed,
                "found": found,
                "empty_result": error is None and not found,
                "scoring": score_references(expected, found) if error is None else None,
            }
        )
    return attempts


def latency_summary(attempts: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """Successful calls only; p95 uses nearest rank ceil(.95*n), no interpolation."""
    values = sorted(float(row["duration_ms"]) for row in attempts if row["status"] == "ok")
    return {
        "n": len(values),
        "failed": sum(row["status"] != "ok" for row in attempts),
        "median_ms": statistics.median(values) if values else None,
        "p95_ms": values[math.ceil(0.95 * len(values)) - 1] if values else None,
    }
