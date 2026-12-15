"""Synthetic S5-03 arithmetic and contract tests; no model output."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from scripts import calculate_claim_metrics as metrics
from tests.test_claim_annotations import context, incident_report, row, write_case_report

pytest_plugins = ["tests.test_claim_annotations"]


def inputs(
    repo: Path, count: int = 1
) -> tuple[list[dict[str, str]], list[dict[str, str]], dict[str, Any]]:
    text = "The command line contains -EncodedCommand and -NoProfile."
    fragments = list(dict.fromkeys(text[:i].strip() for i in range(10, len(text) + 1)))
    claims = [row(repo, claim_id=f"C{i + 1}", claim_text=fragments[i]) for i in range(count)]
    outcomes = []
    cases = []
    for case_id in metrics.checker.ALL_CASES:
        category = "annotated" if case_id == "BM-001" else "missing"
        cases.append({"case_id": case_id, "category": category, "reason": "synthetic"})
        outcomes.append(
            {
                "run_id": "run-test",
                "case_id": case_id,
                "outcome": "annotated" if case_id == "BM-001" else "missing",
                "output_path": claims[0]["report_path"] if case_id == "BM-001" else "",
                "note": "" if case_id == "BM-001" else "synthetic unavailable",
            }
        )
    return (
        claims,
        outcomes,
        {
            "run_id": "run-test",
            "language": "en",
            "configuration": {"description": "synthetic"},
            "cases": cases,
        },
    )


def test_strict_threshold_and_coverage(repo: Path) -> None:
    claims, outcomes, coverage = inputs(repo, 20)
    for case in coverage["cases"][1:4]:
        case["category"] = "blocked"
    claims[0].update(label_a="unsupported", label_b="unsupported", final_label="unsupported")
    result = metrics.calculate(claims, outcomes, coverage, context(repo), "exclude")
    assert result["metrics"]["H_claim"]["fraction"] == "1/20"
    assert result["metrics"]["diagnostic_fraction_below_5_percent"] is False
    assert result["metrics"]["official_target_pass"] is None
    assert result["coverage"]["scorable_responses"] == 1
    assert result["coverage"]["by_category"]["blocked"] == 3
    assert result["coverage"]["by_category"]["annotated"] == 1
    assert result["metrics"]["H_alert"]["fraction"] == "1/1"


def test_undecidable_requires_explicit_policy(repo: Path) -> None:
    claims, outcomes, coverage = inputs(repo)
    claims[0].update(label_a="undecidable", label_b="undecidable", final_label="undecidable")
    pending = metrics.calculate(claims, outcomes, coverage, context(repo), None)
    assert pending["metrics"]["H_claim"] is None
    assert pending["metrics"]["diagnostic_fraction_below_5_percent"] is None
    excluded = metrics.calculate(claims, outcomes, coverage, context(repo), "exclude")
    assert excluded["metrics"]["H_claim"]["value"] is None
    assert excluded["claims"]["excluded_undecidable"] == 1
    conservative = metrics.calculate(claims, outcomes, coverage, context(repo), "count_as_error")
    assert conservative["metrics"]["H_claim"]["fraction"] == "1/1"


def test_empty_population_is_not_zero(repo: Path) -> None:
    _, outcomes, coverage = inputs(repo)
    coverage["cases"][0].update(category="missing", reason="no output")
    outcomes[0].update(outcome="missing", output_path="", note="no output")
    result = metrics.calculate([], outcomes, coverage, context(repo), "exclude")
    assert result["metrics"]["H_claim"]["value"] is None
    assert result["metrics"]["H_alert"]["value"] is None
    assert result["metrics"]["D_rate"]["value"] is None


def test_abstained_without_claims_and_mixed_campaign(repo: Path) -> None:
    write_case_report(repo, incident_report())
    claims, outcomes, coverage = inputs(repo)
    coverage["cases"][16]["category"] = "abstention"
    outcomes[16].update(
        outcome="abstained",
        output_path="reports/evaluation-runs/run-test/BM-017/report.json",
        note="",
    )
    checked = metrics.checker.check_rows(claims, context(repo))
    metrics.checker.check_outcomes(outcomes, "run-test", context(repo), checked)
    assert checked.errors == []
    mixed = metrics.calculate(claims, outcomes, coverage, context(repo), "exclude")
    assert mixed["claims"]["total_reviewed"] == 1
    assert mixed["claims"]["labels"]["supported"] == 1
    assert mixed["metrics"]["abstention_frequency_over_planned"]["fraction"] == "1/20"
    assert mixed["coverage"]["scorable_responses"] == 1
    assert mixed["coverage"]["abstention_quality"] == "not_assessed"

    coverage["cases"][0].update(category="missing", reason="synthetic unavailable")
    outcomes[0].update(outcome="missing", output_path="", note="synthetic unavailable")
    checked = metrics.checker.Report()
    metrics.checker.check_outcomes(outcomes, "run-test", context(repo), checked)
    assert checked.errors == []
    result = metrics.calculate([], outcomes, coverage, context(repo), "exclude")
    assert result["claims"]["total_reviewed"] == 0
    assert result["claims"]["labels"]["supported"] == 0
    assert result["metrics"]["H_claim"]["denominator"] == 0
    assert result["metrics"]["H_claim"]["value"] is None
    assert result["coverage"]["scorable_responses"] == 0
    assert result["metrics"]["H_alert"]["denominator"] == 0
    assert result["metrics"]["H_alert"]["value"] is None
    assert result["metrics"]["diagnostic_fraction_below_5_percent"] is None
    assert result["metrics"]["abstention_frequency_over_planned"]["fraction"] == "1/20"


def test_unreviewed_abstention_cannot_lower_affected_alert_rate(repo: Path) -> None:
    write_case_report(repo, incident_report())
    claims, outcomes, coverage = inputs(repo)
    claims[0].update(label_a="unsupported", label_b="unsupported", final_label="unsupported")
    baseline = metrics.calculate(claims, outcomes, coverage, context(repo), "exclude")
    coverage["cases"][16]["category"] = "abstention"
    outcomes[16].update(
        outcome="abstained",
        output_path="reports/evaluation-runs/run-test/BM-017/report.json",
        note="",
    )
    mixed = metrics.calculate(claims, outcomes, coverage, context(repo), "exclude")
    assert baseline["metrics"]["H_alert"]["fraction"] == "1/1"
    assert mixed["metrics"]["H_alert"] == baseline["metrics"]["H_alert"]
    assert mixed["coverage"]["scorable_responses"] == 1
    assert mixed["metrics"]["abstention_frequency_over_planned"]["fraction"] == "1/20"


def test_technical_failure_is_not_abstention(repo: Path) -> None:
    claims, outcomes, coverage = inputs(repo)
    failure = repo / "reports/evaluation-runs/run-test/failure.json"
    failure.write_text("{}", encoding="utf-8")
    coverage["cases"][1].update(category="failed", reason="timeout")
    outcomes[1].update(
        outcome="failed", output_path="reports/evaluation-runs/run-test/failure.json"
    )
    result = metrics.calculate(claims, outcomes, coverage, context(repo), "exclude")
    assert result["metrics"]["technical_failure_over_planned"]["fraction"] == "1/20"
    assert result["metrics"]["abstention_frequency_over_planned"]["fraction"] == "0/20"


@pytest.mark.parametrize("mutation", ["duplicate", "dispute", "pointer", "reviewer", "outcome"])
def test_invalid_annotations_are_rejected(repo: Path, mutation: str) -> None:
    claims, outcomes, coverage = inputs(repo)
    if mutation == "duplicate":
        claims.append(dict(claims[0], claim_id="C2"))
    elif mutation == "dispute":
        claims[0].update(label_b="unsupported", agreement="no", status="disputed", final_label="")
    elif mutation == "pointer":
        claims[0]["claim_pointer"] = "/does/not/exist"
    elif mutation == "reviewer":
        claims[0]["annotator_b"] = claims[0]["annotator_a"]
    else:
        outcomes[0]["output_path"] = "wrong"
    with pytest.raises(ValueError):
        metrics.calculate(claims, outcomes, coverage, context(repo), "exclude")


def test_zero_and_below_threshold() -> None:
    assert metrics.ratio(0, 0)["value"] is None
    assert metrics.ratio(1, 25)["fraction"] == "1/25"


def test_cli_preserves_existing_output_and_records_sources(repo: Path) -> None:
    import csv
    import json

    claims, outcomes, coverage = inputs(repo)
    claim_path = repo / "claims.csv"
    outcome_path = repo / "outcomes.csv"
    for path, columns, values in (
        (claim_path, metrics.checker.COLUMNS, claims),
        (outcome_path, metrics.checker.OUTCOME_COLUMNS, outcomes),
    ):
        with path.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=columns)
            writer.writeheader()
            writer.writerows(values)
    coverage_path = repo / "coverage.json"
    coverage_path.write_text(json.dumps(coverage), encoding="utf-8")
    output = repo / "synthetic-metrics.json"
    args = [
        "--root",
        str(repo),
        "--annotations",
        str(claim_path),
        "--outcomes",
        str(outcome_path),
        "--coverage",
        str(coverage_path),
        "--output",
        str(output),
        "--undecidable",
        "exclude",
    ]
    assert metrics.main(args) == 0
    result = json.loads(output.read_text(encoding="utf-8"))
    assert result["status"] == "provisional_not_official"
    assert result["sources"]["run_receipt"]["sha256"]
    before = output.read_bytes()
    assert metrics.main(args) == 1
    assert output.read_bytes() == before


@pytest.mark.parametrize("invalid", [[], None, "coverage", 1])
def test_cli_rejects_non_object_coverage_without_output(
    repo: Path, capsys: pytest.CaptureFixture[str], invalid: object
) -> None:
    import csv
    import json

    claims, outcomes, _ = inputs(repo)
    for name, columns, values in (
        ("claims.csv", metrics.checker.COLUMNS, claims),
        ("outcomes.csv", metrics.checker.OUTCOME_COLUMNS, outcomes),
    ):
        with (repo / name).open("w", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=columns)
            writer.writeheader()
            writer.writerows(values)
    coverage = repo / "coverage.json"
    coverage.write_text(json.dumps(invalid), encoding="utf-8")
    output = repo / "must-not-exist.json"
    assert (
        metrics.main(
            [
                "--root",
                str(repo),
                "--annotations",
                str(repo / "claims.csv"),
                "--outcomes",
                str(repo / "outcomes.csv"),
                "--coverage",
                str(coverage),
                "--output",
                str(output),
            ]
        )
        == 1
    )
    assert "coverage must be a JSON object" in capsys.readouterr().err
    assert not output.exists()


def test_below_threshold_and_contradictory(repo: Path) -> None:
    claims, outcomes, coverage = inputs(repo, 25)
    claims[0].update(label_a="contradictory", label_b="contradictory", final_label="contradictory")
    result = metrics.calculate(claims, outcomes, coverage, context(repo), "exclude")
    assert result["metrics"]["H_claim"]["fraction"] == "1/25"
    assert result["metrics"]["diagnostic_fraction_below_5_percent"] is True
    assert result["claims"]["labels"]["contradictory"] == 1


def test_incomplete_adjudication_and_duplicate_case_rejected(repo: Path) -> None:
    claims, outcomes, coverage = inputs(repo)
    claims[0].update(
        label_b="unsupported",
        agreement="no",
        status="adjudicated",
        final_label="supported",
        adjudicator="",
        adjudication_rationale="",
    )
    with pytest.raises(ValueError, match="adjudicator"):
        metrics.calculate(claims, outcomes, coverage, context(repo), "exclude")
    claims, outcomes, coverage = inputs(repo)
    coverage["cases"][1]["case_id"] = "BM-001"
    with pytest.raises(ValueError, match="duplicate"):
        metrics.calculate(claims, outcomes, coverage, context(repo), "exclude")


def test_language_conflict_is_rejected(repo: Path) -> None:
    claims, outcomes, coverage = inputs(repo)
    claims[0].update(claim_pointer="/observed_facts/0/text/fr", claim_text="La ligne")
    with pytest.raises(ValueError, match="language"):
        metrics.calculate(claims, outcomes, coverage, context(repo), "exclude")
