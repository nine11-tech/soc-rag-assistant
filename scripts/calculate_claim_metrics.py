"""Prepare provisional S5-03 metrics from reviewed S5-02 annotations, offline."""

from __future__ import annotations

import argparse
import hashlib
import importlib
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from scripts import check_claim_annotations as checker
else:
    checker = importlib.import_module(
        "scripts.check_claim_annotations" if __package__ else "check_claim_annotations"
    )

CATEGORIES = {"annotated", "abstention", "failed", "missing", "blocked", "excluded"}


def ratio(numerator: int, denominator: int) -> dict[str, Any]:
    return {
        "numerator": numerator,
        "denominator": denominator,
        "fraction": f"{numerator}/{denominator}" if denominator else None,
        "value": numerator / denominator if denominator else None,
    }


def calculate(
    rows: list[dict[str, str]],
    outcomes: list[dict[str, str]],
    coverage: object,
    ctx: checker.Context,
    policy: str | None,
) -> dict[str, Any]:
    """Validate S5-02 rows and 20 outcomes, then calculate diagnostic metrics.

    The coverage supplement distinguishes blocked/excluded/missing and explicit
    abstention, alongside the corresponding S5-02 outcomes.
    """
    if policy not in {None, "exclude", "count_as_error"}:
        raise ValueError("invalid undecidable policy")
    if not isinstance(coverage, dict):
        raise ValueError("coverage must be a JSON object")
    run_id = coverage.get("run_id")
    language = coverage.get("language")
    if not isinstance(run_id, str) or not run_id.strip() or language not in {"fr", "en"}:
        raise ValueError("coverage needs one run_id and language fr or en")
    configuration = coverage.get("configuration")
    if (
        not isinstance(configuration, dict)
        or not isinstance(configuration.get("description"), str)
        or not configuration["description"].strip()
    ):
        raise ValueError("coverage needs a configuration description")
    cases = coverage.get("cases")
    if not isinstance(cases, list) or len(cases) != len(checker.ALL_CASES):
        raise ValueError(f"coverage must declare all {len(checker.ALL_CASES)} cases exactly once")
    categories: dict[str, str] = {}
    for case in cases:
        if not isinstance(case, dict):
            raise ValueError("invalid coverage case")
        case_id, category, reason = case.get("case_id"), case.get("category"), case.get("reason")
        if case_id not in checker.ALL_CASES or case_id in categories:
            raise ValueError("invalid or duplicate coverage case")
        if category not in CATEGORIES:
            raise ValueError("invalid coverage category")
        if category in {"failed", "missing", "blocked", "excluded"} and (
            not isinstance(reason, str) or not reason.strip()
        ):
            raise ValueError("failed, missing, blocked and excluded cases need a reason")
        categories[case_id] = category
    if set(categories) != set(checker.ALL_CASES):
        raise ValueError("coverage must contain the checker case inventory")

    checked = checker.check_rows(rows, ctx) if rows else checker.Report()
    checker.check_outcomes(outcomes, run_id, ctx, checked)
    errors = list(checked.errors)
    if checked.statuses["disputed"]:
        errors.append("unresolved disputes require adjudication")
    report_refs: dict[str, tuple[str, str]] = {}
    unique_claims: set[tuple[str, str, str]] = set()
    for row in rows:
        if row["run_id"] != run_id:
            errors.append("annotation run_id differs from coverage")
        case_id = row["case_id"]
        pointer_parts = row["claim_pointer"].split("/")
        if ("fr" if language == "en" else "en") in pointer_parts:
            errors.append(f"{case_id} claim pointer conflicts with declared language")
        claim_key = (case_id, row["claim_pointer"], checker.normalize(row["claim_text"]))
        if claim_key in unique_claims:
            errors.append(f"{case_id} has a duplicate claim at the same pointer")
        unique_claims.add(claim_key)
        reference = (row["report_path"], row["report_sha256"])
        if case_id in report_refs and report_refs[case_id] != reference:
            errors.append(f"{case_id} has inconsistent report references")
        report_refs[case_id] = reference
    for item in outcomes:
        case_id = item.get("case_id", "")
        category = categories.get(case_id)
        expected = (
            ("abstained" if category == "abstention" else "annotated")
            if category in {"annotated", "abstention"}
            else ("failed" if category == "failed" else "missing")
        )
        if category and item.get("outcome", "").strip() != expected:
            errors.append(f"{case_id} coverage and outcome disagree")
        if (
            category == "annotated"
            and item.get("output_path", "").strip() != (report_refs.get(case_id, (None,))[0])
        ):
            errors.append(f"{case_id} outcome and report paths disagree")
    if errors:
        raise ValueError("; ".join(errors))

    counts: Counter[str] = Counter(row["final_label"].strip() for row in rows)
    by_case: dict[str, Counter[str]] = defaultdict(Counter)
    for row in rows:
        by_case[row["case_id"]][row["final_label"].strip()] += 1
    s, u, c, d = (counts[label] for label in checker.LABELS)
    total = s + u + c + d
    numerator = u + c + (d if policy == "count_as_error" else 0)
    denominator = s + u + c + (d if policy == "count_as_error" else 0)
    scorable = sum(category == "annotated" for category in categories.values())
    affected = sum(
        bool(
            labels["unsupported"]
            or labels["contradictory"]
            or (policy == "count_as_error" and labels["undecidable"])
        )
        for labels in by_case.values()
    )
    claim = ratio(numerator, denominator) if policy else None
    alert = ratio(affected, scorable) if policy else None
    return {
        "status": "provisional_not_official",
        "run_id": run_id,
        "language": language,
        "configuration": {"declared": configuration, "verification": "not_verified"},
        "policy": {
            "undecidable": policy,
            "status": "caller_selected_not_approved" if policy else "not_selected",
        },
        "coverage": {
            "planned": len(categories),
            "by_category": dict(Counter(categories.values())),
            "cases": cases,
            "scorable_responses": scorable,
            "abstention_quality": "not_assessed",
        },
        "claims": {
            "labels": {label: counts[label] for label in checker.LABELS},
            "included": denominator if policy else None,
            "excluded_undecidable": d if policy == "exclude" else (0 if policy else None),
            "total_reviewed": total,
            "per_case": dict(by_case),
        },
        "reviews": {
            "statuses": dict(checked.statuses),
            "unresolved_disputes": 0,
            "corpus_checks_pending": checked.corpus_pending,
        },
        "metrics": {
            "H_claim": claim,
            "H_alert": alert,
            "D_rate": ratio(d, total),
            "H_conservative": ratio(u + c + d, total),
            "diagnostic_fraction_below_5_percent": (
                numerator * 20 < denominator if policy and denominator else None
            ),
            "official_target_pass": None,
            "abstention_frequency_over_planned": ratio(
                sum(v == "abstention" for v in categories.values()), len(categories)
            ),
            "technical_failure_over_planned": ratio(
                sum(v == "failed" for v in categories.values()), len(categories)
            ),
        },
        "reports": [
            {"case_id": case_id, "path": ref[0], "sha256": ref[1]}
            for case_id, ref in sorted(report_refs.items())
        ],
        "limits": [
            "Diagnostic arithmetic only; no policy, run, label or threshold is approved.",
            "Checker cannot prove claim extraction completeness or reviewer independence.",
            "Language is operator-declared; abstention quality is not assessed.",
            "All annotated claim kinds are included; claim-kind selection is not approved.",
            "The exact threshold comparison is diagnostic, not an acceptance decision.",
            "Legacy ATT&CK scoring and corpus reconciliation remain pending.",
        ],
    }


def read_table(path: Path, columns: list[str]) -> list[dict[str, str]]:
    header, rows = checker.read_csv(path)
    if header != columns or any(
        None in row or any(value is None for value in row.values()) for row in rows
    ):
        raise ValueError(f"invalid CSV structure: {path}")
    return [{key: value.strip() for key, value in row.items()} for row in rows]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=checker.ROOT)
    parser.add_argument("--annotations", type=Path, required=True)
    parser.add_argument("--outcomes", type=Path, required=True)
    parser.add_argument("--coverage", type=Path, required=True)
    parser.add_argument(
        "--output", type=Path, required=True, help="new output file; never overwritten"
    )
    parser.add_argument("--undecidable", choices=("exclude", "count_as_error"))
    parser.add_argument("--attack-stix", type=Path)
    args = parser.parse_args(argv)
    root = args.root.resolve()
    try:
        rows = read_table(args.annotations, checker.COLUMNS)
        outcomes = read_table(args.outcomes, checker.OUTCOME_COLUMNS)
        coverage = json.loads(args.coverage.read_text(encoding="utf-8"))
        corpus = checker.load_corpus(args.attack_stix) if args.attack_stix else None
        ctx = checker.Context(
            root=root,
            gold=checker.load_gold(root / checker.DEFAULT_GOLD),
            manifest=checker.load_manifest(root / checker.DEFAULT_MANIFEST),
            corpus=corpus,
        )
        result = calculate(rows, outcomes, coverage, ctx, args.undecidable)
        result["sources"] = {
            name: {"path": str(path), "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
            for name, path in {
                "annotations": args.annotations,
                "outcomes": args.outcomes,
                "coverage": args.coverage,
                "gold": root / checker.DEFAULT_GOLD,
                "benchmark_manifest": root / checker.DEFAULT_MANIFEST,
                "calculator": Path(__file__),
            }.items()
        }
        result["sources"]["attack_stix_sha256"] = corpus.sha256 if corpus else None
        receipt = ctx.path(f"{checker.RUNS_DIR}/{result['run_id']}/{ctx.receipt_name}")
        result["sources"]["run_receipt"] = (
            {"path": str(receipt), "sha256": hashlib.sha256(receipt.read_bytes()).hexdigest()}
            if receipt
            else None
        )
        with args.output.open("x", encoding="utf-8", newline="\n") as handle:
            json.dump(result, handle, indent=2, ensure_ascii=False, allow_nan=False)
            handle.write("\n")
        print(f"Wrote provisional metrics to {args.output}")
        return 0
    except (OSError, ValueError, TypeError, KeyError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
