"""Summarize a single, explicitly identified evaluation run without launching it.

This is a provisional interchange adapter, not a frozen runner contract. The
caller supplies case decisions, attempt outcomes, capture and judgment records.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from observability.retrieval_eval import latency_summary, score_references

CASE_IDS = {f"BM-{number:03d}" for number in range(1, 21)}
IDENTITIES = (
    "run_id",
    "language",
    "server_commit",
    "runner_commit",
    "manifest_revision",
    "manifest_sha256",
    "input_snapshot",
    "corpus",
    "index",
    "model",
    "settings_sha256",
)
STATUSES = {"ok", "timeout", "execution_error", "invalid_output", "empty_output", "http_error"}
KINDS = ("http", "pipeline", "retrieval")


def required_text(value: Any, description: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"missing {description}")
    return value


def identities(value: Any) -> dict[str, str]:
    if not isinstance(value, dict):
        raise ValueError("missing provenance")
    return {key: required_text(value.get(key), key) for key in IDENTITIES}


def string_list(value: Any, description: str) -> list[str]:
    if not isinstance(value, list) or any(not isinstance(x, str) or not x.strip() for x in value):
        raise ValueError(f"{description} must be a list of document identities")
    return value


def summarize(documents: list[dict[str, Any]]) -> dict[str, Any]:
    """Reject mixed identities and duplicates; report unavailable populations as null."""
    if not documents:
        raise ValueError("no input")
    provenance = identities(documents[0].get("provenance"))
    cases: dict[str, dict[str, Any]] = {}
    for document in documents:
        if identities(document.get("provenance")) != provenance:
            raise ValueError("incompatible run or configuration identities")
        rows = document.get("cases")
        if not isinstance(rows, list):
            raise ValueError("cases must be a list")
        for row in rows:
            if not isinstance(row, dict):
                raise ValueError("invalid case")
            case_id = row.get("case_id")
            if not isinstance(case_id, str) or case_id not in CASE_IDS or case_id in cases:
                raise ValueError("unknown or duplicate case")
            cases[case_id] = row
    if set(cases) != CASE_IDS:
        raise ValueError("all 20 planned cases must be present")

    counts: Counter[str] = Counter(
        {
            name: 0
            for name in (
                "eligible",
                "blocked",
                "excluded",
                "attempted_cases",
                "valid_output_cases",
                "attempts",
                "valid_outputs",
                "failed_attempts",
                "judged_cases",
            )
        }
    )
    capture: Counter[str] = Counter(
        {name: 0 for name in ("unavailable", "captured_empty", "captured_nonempty")}
    )
    scored_cases = []
    matched_total = expected_total = 0
    latency: dict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)
    latency_missing: Counter[tuple[str, str, str]] = Counter()
    latency_missing_failed: Counter[tuple[str, str, str]] = Counter()
    case_results = []
    for case_id, row in sorted(cases.items()):
        decision = row.get("decision")
        if decision not in {"eligible", "blocked", "excluded"}:
            raise ValueError(f"{case_id}: invalid decision")
        if decision != "eligible":
            required_text(row.get("reason"), f"{case_id} decision reason")
        counts[decision] += 1
        attempts = row.get("attempts")
        if not isinstance(attempts, list) or (decision != "eligible" and attempts):
            raise ValueError(f"{case_id}: invalid attempts for decision")
        counts["attempted_cases"] += bool(attempts)
        counts["valid_output_cases"] += any(
            isinstance(attempt, dict) and attempt.get("status") == "ok" for attempt in attempts
        )
        seen_attempts: set[int] = set()
        for attempt in attempts:
            if not isinstance(attempt, dict):
                raise ValueError(f"{case_id}: invalid attempt")
            number, status = attempt.get("attempt"), attempt.get("status")
            if type(number) is not int or number < 1 or number in seen_attempts:
                raise ValueError(f"{case_id}: duplicate or invalid attempt number")
            seen_attempts.add(number)
            if status not in STATUSES:
                raise ValueError(f"{case_id}: invalid attempt status")
            counts["attempts"] += 1
            counts["valid_outputs"] += status == "ok"
            counts["failed_attempts"] += status != "ok"
            phase = required_text(attempt.get("phase"), f"{case_id} phase")
            mode = required_text(attempt.get("mode"), f"{case_id} mode")
            durations = attempt.get("duration_ms")
            if not isinstance(durations, dict) or set(durations) - set(KINDS):
                raise ValueError(f"{case_id}: invalid duration fields")
            for kind in KINDS:
                key = (kind, phase, mode)
                value = durations.get(kind)
                if value is None:
                    latency_missing[key] += 1
                    latency_missing_failed[key] += status != "ok"
                elif (
                    isinstance(value, bool)
                    or not isinstance(value, (int, float))
                    or (not math.isfinite(value) or value < 0)
                ):
                    raise ValueError(f"{case_id}: invalid duration")
                else:
                    latency[key].append({"status": status, "duration_ms": value})

        found = row.get("retrieved_references")
        if found is None:
            required_text(row.get("retrieval_unavailable_reason"), f"{case_id} capture reason")
            capture["unavailable"] += 1
        else:
            found = string_list(found, f"{case_id} retrieved_references")
            capture["captured_empty" if not found else "captured_nonempty"] += 1
            capture_attempt = row.get("retrieval_attempt")
            if type(capture_attempt) is not int or not any(
                attempt["status"] == "ok" and attempt["attempt"] == capture_attempt
                for attempt in attempts
            ):
                raise ValueError(f"{case_id}: capture needs its successful attempt number")
        expected = row.get("judged_references")
        if expected is not None:
            expected = string_list(expected, f"{case_id} judged_references")
            if len(expected) != len(set(expected)):
                raise ValueError(f"{case_id}: duplicate judged reference")
            required_text(row.get("judgment_source"), f"{case_id} judgment source")
            counts["judged_cases"] += 1
        score = None
        if found is not None and expected is not None:
            score = score_references(set(expected), found[:5])
            if expected:
                matched_total += score["matched"]
                expected_total += score["expected"]
                scored_cases.append(case_id)
        case_results.append(
            {
                "case_id": case_id,
                "decision": decision,
                "reason": row.get("reason"),
                "attempts": [
                    {
                        "attempt": item["attempt"],
                        "status": item["status"],
                        "phase": item["phase"],
                        "mode": item["mode"],
                    }
                    for item in attempts
                ],
                "retrieval_score": score,
                "capture_status": (
                    "unavailable"
                    if found is None
                    else "captured_empty"
                    if not found
                    else "captured_nonempty"
                ),
                "judgment_status": (
                    "unjudged"
                    if expected is None
                    else "judged_empty"
                    if not expected
                    else "judged_positive"
                ),
                "top5_outside_positive_set": (
                    sorted(set(found[:5]) - set(expected))
                    if found is not None and expected is not None
                    else None
                ),
                "retrieval_unavailable_reason": row.get("retrieval_unavailable_reason"),
                "retrieval_attempt": row.get("retrieval_attempt"),
                "judgment_source": row.get("judgment_source"),
            }
        )
    groups = []
    for key in sorted(set(latency) | set(latency_missing)):
        kind, phase, mode = key
        summary = latency_summary(latency[key])
        summary["failed"] += latency_missing_failed[key]
        groups.append(
            {
                "kind": kind,
                "phase": phase,
                "mode": mode,
                "missing_durations": latency_missing[key],
                "missing_failed_durations": latency_missing_failed[key],
                **summary,
                "percentile_population": "successful_attempts_with_duration",
                "p95_method": "nearest_rank_ceil_0.95n",
            }
        )
    return {
        "status": "provisional_not_official",
        "provenance": provenance,
        "coverage": {"planned": 20, **dict(counts), "retrieval_capture": dict(capture)},
        "retrieval": {
            "method": "micro_recall_at_5",
            "matched_documents": matched_total,
            "expected_documents": expected_total,
            "value": matched_total / expected_total if expected_total else None,
            "contributing_cases": scored_cases,
            "note": "Unjudged documents are not automatically irrelevant; no approved target.",
        },
        "completeness": {
            "value": None,
            "reason": "approved rubric and reviewed scores unavailable",
        },
        "latency": groups,
        "cases": case_results,
        "limits": [
            "Input identities, judgment independence and runtime are declarations, not verified.",
            "Not an approved evaluation, acceptance decision, or evidence of a real campaign.",
            "Completeness and hallucination metrics require separately approved contracts.",
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, action="append", required=True)
    parser.add_argument("--output", type=Path, required=True, help="new file, never overwritten")
    args = parser.parse_args(argv)
    try:
        contents = [path.read_bytes() for path in args.input]
        docs = [json.loads(content) for content in contents]
        result = summarize(docs)
        result["sources"] = [
            {"path": str(path), "sha256": hashlib.sha256(content).hexdigest()}
            for path, content in zip(args.input, contents, strict=True)
        ]
        with args.output.open("x", encoding="utf-8", newline="\n") as handle:
            json.dump(result, handle, ensure_ascii=False, allow_nan=False, indent=2)
            handle.write("\n")
        print(f"Wrote provisional summary: {args.output}")
        return 0
    except (OSError, ValueError, TypeError, KeyError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
