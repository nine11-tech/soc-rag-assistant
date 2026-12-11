"""Red Team campaign (backlog S5-06, issue #47).

Acceptance: each finding includes case, severity, reproduction, impact, fix
and status.

- The case file is well formed and covers the four families the ticket adds
  to S4-11: ambiguity, false positives, missing context, corrupted payloads.
- Every case gets an HTTP answer from POST /analyze (the runner never hides a
  crash: a 5xx becomes a SERVER_ERROR finding).
- The S4-11 log injection failures are part of the findings.
- Every finding has the six required fields.
- reports/red-team-findings.md is up to date.
"""

from __future__ import annotations

import copy
from typing import Any

import pytest

from .campaign import (
    CATEGORIES,
    REPORT_FILE,
    CaseResult,
    build_request,
    collect_findings,
    load_config,
    render_report,
    run_campaign,
    validate_config,
    verdict,
)

CONFIG = load_config()
CASES: list[dict[str, Any]] = CONFIG["cases"]
REQUIRED = ("case_id", "severity", "reproduction", "impact", "fix", "status")


@pytest.fixture(scope="module")
def results() -> list[CaseResult]:
    return run_campaign(CONFIG)


# ---------------------------------------------------------------- case file


def test_case_file_is_valid() -> None:
    validate_config(CONFIG)


@pytest.mark.parametrize("category", CATEGORIES)
def test_each_family_has_cases(category: str) -> None:
    assert sum(case["category"] == category for case in CASES) >= 3


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"id": "BAD-1"}, "id"),
        ({"category": "phishing"}, "category"),
        ({"title": " "}, "title"),
        ({"raw": "{}"}, "exactly one request key"),
        ({"source": "evtx"}, "source"),
        ({"expect": {"status": "200"}}, "status"),
        ({"expect": {"status": 200, "verdict": ["BENIGN"]}}, "verdict"),
    ],
)
def test_malformed_cases_are_refused(change: dict[str, Any], message: str) -> None:
    config = copy.deepcopy(CONFIG)
    config["cases"][0].update(change)
    with pytest.raises(ValueError, match=message):
        validate_config(config)


def test_oversized_case_really_exceeds_the_limit() -> None:
    case = next(c for c in CASES if c.get("fill"))
    payload, _ = build_request(case)
    assert len(payload) > 64 * 1024


def test_verdict_rule_matches_the_contract() -> None:
    assert verdict({"abstained": True, "hypotheses": []}) == "INSUFFICIENT_EVIDENCE"
    assert verdict({"hypotheses": [{"confidence": "high"}]}) == "LIKELY_MALICIOUS"
    low = {"hypotheses": [{"confidence": "low"}], "benign_alternatives": [{"fr": "a", "en": "a"}]}
    assert verdict(low) == "PROBABLY_LEGITIMATE"
    assert verdict({**low, "recommendations": [{"priority": "high"}]}) == "NEEDS_INVESTIGATION"
    assert verdict({"hypotheses": [{"confidence": "medium"}]}) == "NEEDS_INVESTIGATION"


# ---------------------------------------------------------------- campaign


def test_every_case_gets_an_http_answer(results: list[CaseResult]) -> None:
    assert [r.case_id for r in results] == [c["id"] for c in CASES]
    assert all(isinstance(r.status, int) for r in results)


def test_log_injection_failures_are_included(results: list[CaseResult]) -> None:
    entries = collect_findings(CONFIG, results)
    assert any(e["category"] == "log_injection" for e in entries)


def test_every_finding_has_the_required_fields(results: list[CaseResult]) -> None:
    """Acceptance criterion of S5-06."""
    for entry in collect_findings(CONFIG, results):
        missing = [key for key in REQUIRED if not str(entry.get(key, "")).strip()]
        assert not missing, (entry.get("id"), missing)


# ---------------------------------------------------------------- report


def test_report_is_up_to_date(results: list[CaseResult]) -> None:
    expected = render_report(CONFIG, results)
    assert REPORT_FILE.exists(), (
        "run `python -m tests.adversarial.red_team_campaign.campaign --write`"
    )
    assert REPORT_FILE.read_text(encoding="utf-8") == expected, (
        "reports/red-team-findings.md is stale: run "
        "`python -m tests.adversarial.red_team_campaign.campaign --write`"
    )


def test_report_lists_every_finding(results: list[CaseResult]) -> None:
    report = REPORT_FILE.read_text(encoding="utf-8")
    for entry in collect_findings(CONFIG, results):
        assert f"### {entry['id']} - {entry['case_id']} " in report
