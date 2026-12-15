"""Synthetic-only quality summary tests; no backend or model."""

from __future__ import annotations

from copy import deepcopy
from typing import Any

import pytest

from scripts.summarize_quality import IDENTITIES, summarize


def fixture() -> dict[str, Any]:
    return {
        "provenance": {name: "synthetic-" + name for name in IDENTITIES},
        "cases": [
            {
                "case_id": f"BM-{i:03d}",
                "decision": "eligible",
                "attempts": [],
                "retrieved_references": None,
                "retrieval_unavailable_reason": "not captured",
                "judged_references": None,
            }
            for i in range(1, 21)
        ],
    }


def attempt(status: str = "ok", phase: str = "warm", mode: str = "compact") -> dict[str, Any]:
    return {
        "attempt": 1,
        "status": status,
        "phase": phase,
        "mode": mode,
        "duration_ms": {"http": 100.0, "pipeline": 80.0},
    }


def test_empty_and_missing_judgments_never_mean_zero_recall() -> None:
    data = fixture()
    data["cases"][0].update(attempts=[attempt()], retrieved_references=[], retrieval_attempt=1)
    result = summarize([data])
    assert result["retrieval"]["value"] is None
    assert result["coverage"]["retrieval_capture"] == {
        "captured_empty": 1,
        "captured_nonempty": 0,
        "unavailable": 19,
    }
    assert result["coverage"]["blocked"] == 0
    assert result["coverage"]["failed_attempts"] == 0
    assert result["coverage"]["judged_cases"] == 0
    assert result["coverage"]["attempted_cases"] == 1
    assert result["coverage"]["valid_output_cases"] == 1
    assert result["completeness"]["value"] is None


def test_independent_expected_documents_top5_and_empty_set() -> None:
    data = fixture()
    first = data["cases"][0]
    first.update(
        attempts=[attempt()],
        retrieval_attempt=1,
        retrieved_references=["a", "a", "b", "x", "y", "c"],
        judged_references=["a", "b", "c"],
        judgment_source="synthetic-reviewed",
    )
    data["cases"][1].update(
        attempts=[attempt()],
        retrieval_attempt=1,
        retrieved_references=[],
        judged_references=[],
        judgment_source="synthetic-reviewed",
    )
    result = summarize([data])
    assert result["cases"][0]["top5_outside_positive_set"] == ["x", "y"]
    assert result["retrieval"]["matched_documents"] == 2
    assert result["retrieval"]["expected_documents"] == 3
    assert result["retrieval"]["contributing_cases"] == ["BM-001"]
    assert result["cases"][1]["retrieval_score"]["recall"] is None
    assert result["coverage"]["judged_cases"] == 2


def test_failures_blocked_and_incomplete_latency_remain_visible() -> None:
    data = fixture()
    data["cases"][0].update(decision="blocked", reason="synthetic reason")
    data["cases"][1].update(decision="excluded", reason="synthetic reason")
    data["cases"][2]["attempts"] = [attempt("timeout", "cold")]
    data["cases"][2]["attempts"][0]["duration_ms"]["pipeline"] = None
    data["cases"][3]["attempts"] = [attempt("ok", "warm")]
    data["cases"][4]["attempts"] = [attempt("ok", "warm", "full")]
    data["cases"][3]["attempts"][0]["duration_ms"]["pipeline"] = None
    result = summarize([data])
    assert result["coverage"]["planned"] == 20
    assert result["coverage"]["eligible"] == 18
    assert result["coverage"]["blocked"] == 1
    assert result["coverage"]["excluded"] == 1
    assert result["coverage"]["attempted_cases"] == 3
    assert result["coverage"]["failed_attempts"] == 1
    groups = {(x["kind"], x["phase"], x["mode"]): x for x in result["latency"]}
    assert groups[("http", "cold", "compact")]["n"] == 0
    assert groups[("http", "cold", "compact")]["failed"] == 1
    assert groups[("pipeline", "cold", "compact")]["failed"] == 1
    assert groups[("pipeline", "cold", "compact")]["missing_failed_durations"] == 1
    assert groups[("pipeline", "cold", "compact")]["n"] == 0
    assert groups[("pipeline", "cold", "compact")]["median_ms"] is None
    assert groups[("pipeline", "cold", "compact")]["p95_ms"] is None
    assert all(
        group["percentile_population"] == "successful_attempts_with_duration"
        for group in groups.values()
    )
    assert groups[("pipeline", "warm", "compact")]["missing_durations"] == 1
    assert groups[("http", "warm", "full")]["n"] == 1
    assert groups[("http", "warm", "compact")]["p95_method"] == "nearest_rank_ceil_0.95n"


def test_latency_percentiles_use_successes_with_duration() -> None:
    data = fixture()
    data["cases"][0]["attempts"] = [attempt()]
    data["cases"][0]["attempts"][0]["duration_ms"]["http"] = 12.0
    data["cases"][1]["attempts"] = [attempt("timeout")]
    data["cases"][1]["attempts"][0]["duration_ms"]["http"] = 900.0
    data["cases"][2]["attempts"] = [attempt()]
    data["cases"][2]["attempts"][0]["duration_ms"]["http"] = None
    groups = {(g["kind"], g["phase"], g["mode"]): g for g in summarize([data])["latency"]}
    group = groups[("http", "warm", "compact")]
    assert group["percentile_population"] == "successful_attempts_with_duration"
    assert (group["n"], group["median_ms"], group["p95_ms"]) == (1, 12.0, 12.0)
    assert (group["failed"], group["missing_durations"]) == (1, 1)


@pytest.mark.parametrize(
    "field", ["run_id", "language", "server_commit", "corpus", "index", "settings_sha256"]
)
def test_incompatible_runs_rejected(field: str) -> None:
    one = fixture()
    two = deepcopy(one)
    two["provenance"][field] = "different"
    with pytest.raises(ValueError, match="incompatible"):
        summarize([one, two])


def test_invalid_capture_or_judgment_is_rejected() -> None:
    data = fixture()
    data["cases"][0]["retrieval_unavailable_reason"] = ""
    with pytest.raises(ValueError, match="capture reason"):
        summarize([data])
    data = fixture()
    data["cases"][0]["judged_references"] = ["a"]
    with pytest.raises(ValueError, match="judgment source"):
        summarize([data])
    data = fixture()
    data["cases"][0].update(retrieved_references=[], attempts=[attempt()])
    with pytest.raises(ValueError, match="attempt number"):
        summarize([data])


def test_missing_duplicate_and_blocked_attempts_are_rejected() -> None:
    data = fixture()
    data["cases"].pop()
    with pytest.raises(ValueError, match="20"):
        summarize([data])
    data = fixture()
    data["cases"][0].update(decision="blocked", reason="synthetic", attempts=[attempt()])
    with pytest.raises(ValueError, match="attempts"):
        summarize([data])
    data = fixture()
    data["cases"][1]["case_id"] = "BM-001"
    with pytest.raises(ValueError, match="duplicate"):
        summarize([data])
    data = fixture()
    data["cases"][0]["case_id"] = []
    with pytest.raises(ValueError, match="unknown"):
        summarize([data])


def test_cli_uses_exact_input_hash_and_never_overwrites(tmp_path: Any) -> None:
    import json

    from scripts.summarize_quality import main

    input_path = tmp_path / "synthetic.json"
    output_path = tmp_path / "summary.json"
    input_path.write_text(json.dumps(fixture()), encoding="utf-8")
    args = ["--input", str(input_path), "--output", str(output_path)]
    assert main(args) == 0
    saved = output_path.read_bytes()
    assert json.loads(saved)["sources"][0]["sha256"]
    assert main(args) == 1
    assert output_path.read_bytes() == saved
