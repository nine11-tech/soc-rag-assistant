"""Bounded, content-free summaries of existing analysis trace JSON lines.

No prompts, output text, exception details, references or operation IDs are read
into the summary. This is a local observation, not a durable metrics service.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import sys
from collections import Counter
from collections.abc import Iterable
from typing import Any, TextIO

ERROR_CODES = (
    "timeout",
    "analysis_busy",
    "analysis_unavailable",
    "context_budget_exceeded",
    "execution_error",
)
VERSION_KEYS = ("code_revision", "corpus_version", "index_version")
DIGEST = re.compile(r"^[0-9a-f]{64}$")


def finite_duration(value: object) -> bool:
    """Reject invalid or unrepresentable untrusted numeric values."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    try:
        return math.isfinite(value) and value >= 0
    except OverflowError:
        return False


def summarize(lines: Iterable[str]) -> dict[str, Any]:
    """Aggregate allowlisted values only; do not echo malformed input."""
    counts: Counter[str] = Counter()
    errors: Counter[str] = Counter()
    abstention: Counter[str] = Counter()
    duration_n: Counter[str] = Counter()
    duration_sum: Counter[str] = Counter()
    version_states: dict[str, Counter[str]] = {key: Counter() for key in VERSION_KEYS}
    version_values: dict[str, set[str]] = {key: set() for key in VERSION_KEYS}
    for line in lines:
        try:
            event = json.loads(line)
        except (ValueError, RecursionError):
            counts["unrecognized_lines"] += 1
            continue
        if not isinstance(event, dict) or event.get("stage") != "analyze":
            counts["other_lines"] += 1
            continue
        status = event.get("status")
        if status not in ("ok", "error"):
            counts["invalid_analysis_events"] += 1
            continue
        counts["analysis_events"] += 1
        counts[status] += 1
        if status == "error":
            code = event.get("error_code")
            errors[code if isinstance(code, str) and code in ERROR_CODES else "other"] += 1
        duration = event.get("duration_ms")
        if duration is None:
            counts["duration_missing" if "duration_ms" not in event else "duration_null"] += 1
        elif not finite_duration(duration):
            counts["duration_invalid"] += 1
        else:
            next_sum = duration_sum[status] + duration
            if not math.isfinite(next_sum):
                counts["duration_invalid"] += 1
            else:
                duration_n[status] += 1
                duration_sum[status] = next_sum
        if status == "ok":
            if "abstained" not in event:
                abstention["missing"] += 1
            elif event["abstained"] is None:
                abstention["null"] += 1
            elif type(event["abstained"]) is bool:
                abstention["yes" if event["abstained"] else "no"] += 1
            else:
                abstention["invalid"] += 1
        versions = event.get("versions")
        for key in VERSION_KEYS:
            state = version_states[key]
            if "versions" not in event:
                state["missing"] += 1
            elif versions is None:
                state["null"] += 1
            elif not isinstance(versions, dict):
                state["invalid"] += 1
            elif key not in versions:
                state["missing"] += 1
            elif versions[key] is None:
                state["null"] += 1
            elif isinstance(versions[key], str) and DIGEST.fullmatch(versions[key]):
                state["known"] += 1
                # Keep at most two distinct fingerprints: one or mixed, bounded memory.
                if len(version_values[key]) < 2:
                    version_values[key].add(versions[key])
            else:
                state["invalid"] += 1
    known = abstention["yes"] + abstention["no"]
    return {
        "kind": "local_trace_summary",
        "scope": "entered_analyze_stage_only",
        "counts": {
            key: counts[key]
            for key in (
                "analysis_events",
                "ok",
                "error",
                "duration_missing",
                "duration_null",
                "duration_invalid",
                "invalid_analysis_events",
                "other_lines",
                "unrecognized_lines",
            )
        },
        "errors": {key: errors[key] for key in (*ERROR_CODES, "other")},
        "duration_ms": {
            status: {
                "n": duration_n[status],
                "mean": duration_sum[status] / duration_n[status] if duration_n[status] else None,
            }
            for status in ("ok", "error")
        },
        "abstention": {
            **{key: abstention[key] for key in ("yes", "no", "missing", "null", "invalid")},
            "known_denominator": known,
            "rate": abstention["yes"] / known if known else None,
        },
        "versions": {
            key: {
                "known": version_states[key]["known"],
                "missing": version_states[key]["missing"],
                "null": version_states[key]["null"],
                "invalid": version_states[key]["invalid"],
                "state": (
                    "unknown"
                    if not version_values[key]
                    else "single"
                    if len(version_values[key]) == 1
                    else "mixed"
                ),
                "fingerprint": hashlib.sha256(
                    next(iter(version_values[key])).encode("ascii")
                ).hexdigest()
                if len(version_values[key]) == 1
                else None,
            }
            for key in VERSION_KEYS
        },
        "feedback": {"status": "unavailable", "reason": "no_feedback_contract_on_dev"},
        "limitations": [
            "Counts cover only entered analysis stages, not rejected requests.",
            "Version fingerprints and operator declarations are not verified identities.",
            "Feedback availability does not imply human review or approval.",
        ],
    }


def demo_lines() -> list[str]:
    """Fully synthetic fixed events; no model, API or service is invoked."""
    from .tracing import fingerprint

    return [
        json.dumps(
            {
                "stage": "analyze",
                "status": status,
                "duration_ms": duration,
                "error_code": error,
                "abstained": abstained,
                "versions": {
                    "corpus_version": fingerprint("synthetic-corpus"),
                    "index_version": fingerprint("synthetic-index"),
                },
            }
        )
        for status, duration, error, abstained in (
            ("ok", 12.0, None, True),
            ("ok", 8.0, None, False),
            ("error", 30.0, "timeout", None),
        )
    ]


def main(argv: list[str] | None = None, *, stdin: TextIO = sys.stdin) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--demo", action="store_true", help="synthetic offline events")
    group.add_argument("--stdin", action="store_true", help="read trace JSON lines from stdin")
    args = parser.parse_args(argv)
    result = summarize(demo_lines() if args.demo else stdin)
    result["input_kind"] = "synthetic_demo" if args.demo else "operator_supplied_unverified"
    print(json.dumps(result, indent=2, sort_keys=True, allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
