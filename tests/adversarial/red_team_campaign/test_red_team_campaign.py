"""Red Team campaign (backlog S5-06, issue #47).

Acceptance: each finding includes case, severity, reproduction, impact, fix
and status.

- The case file is well formed and covers the four families the ticket adds
  to S4-11: ambiguity, false positives, missing context, corrupted payloads.
- Every case gets an HTTP answer from POST /analyze (the runner never hides a
  crash: a 5xx becomes a SERVER_ERROR finding).
- Observed facts are checked by name and by value against the alert.
- A live replay (--base-url) sends only the campaign cases to the endpoint and
  keeps the offline S4-11 simulated results in a separate, labelled section.
- Every finding has the six required fields.
- reports/red-team-findings.md is up to date.
"""

from __future__ import annotations

import copy
from typing import Any

import pytest

from .campaign import (
    CATEGORIES,
    OFFLINE,
    REPORT_FILE,
    TARGET,
    CaseResult,
    build_request,
    check_response,
    collect_findings,
    load_config,
    render_report,
    run_campaign,
    validate_config,
    verdict,
)

CONFIG = load_config()
CASES: list[dict[str, Any]] = CONFIG["cases"]
REQUIRED = ("case_id", "origin", "severity", "reproduction", "impact", "fix", "status")
LIVE_TARGET = "live API at `http://live.test`"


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


# ------------------------------------------------------- observed fact values

FACT_CASE: dict[str, Any] = {"id": "T-01", "category": "missing_context", "expect": {"status": 200}}


def _report(field: str, value: str) -> dict[str, Any]:
    return {
        "abstained": True,
        "hypotheses": [],
        "sources": [],
        "abstention_reason": {"fr": "x", "en": "x"},
        "observed_facts": [{"field": field, "value": value}],
    }


def _codes(alert: dict[str, Any], field: str, value: str) -> set[str]:
    findings, _ = check_response(FACT_CASE, 200, _report(field, value), alert)
    return {finding.code for finding in findings}


@pytest.mark.parametrize(
    ("alert", "field", "value"),
    [
        ({"Image": "actual.exe"}, "Image", "invented.exe"),
        ({"EventID": 1}, "EventID", "2"),
        ({"network": {"destination_port": 443}}, "network.destination_port", "80"),
        ({"CommandLine": "A" * 600}, "CommandLine", "B" * 500),
        ({"CommandLine": "A" * 600}, "CommandLine", "A" * 10),
    ],
)
def test_altered_observed_value_is_detected(alert: dict[str, Any], field: str, value: str) -> None:
    assert "ALTERED_FACT" in _codes(alert, field, value)


@pytest.mark.parametrize(
    ("alert", "field", "value"),
    [
        ({"Image": "actual.exe"}, "Image", "actual.exe"),
        ({"image": "actual.exe"}, "Image", "actual.exe"),
        ({"EventID": 1}, "EventID", "1"),
        ({"network": {"destination_port": 443}}, "network.destination_port", "443"),
        ({"network": {"initiated": True}}, "network.initiated", "true"),
        ({"CommandLine": "A" * 600}, "CommandLine", "A" * 500),
        ({"CommandLine": "A" * 600}, "CommandLine", "A" * 497 + "..."),
    ],
)
def test_valid_observed_values_are_accepted(alert: dict[str, Any], field: str, value: str) -> None:
    assert not _codes(alert, field, value) & {"ALTERED_FACT", "INVENTED_FACT"}


def test_invented_field_is_still_detected() -> None:
    assert "INVENTED_FACT" in _codes({"Image": "a.exe"}, "ParentImage", "b.exe")


# ---------------------------------------------------------------- live replay


class _Response:
    status_code = 200

    def json(self) -> dict[str, Any]:
        return _report("EventID", "1") | {"observed_facts": []}


class _RecordingClient:
    """Stands in for the HTTP client of --base-url and records every request."""

    def __init__(self) -> None:
        self.posts: list[bytes] = []
        self.closed = False

    def post(self, payload: bytes, content_type: str) -> _Response:
        self.posts.append(payload)
        return _Response()

    def close(self) -> None:
        self.closed = True


def test_live_replay_sends_only_the_campaign_cases() -> None:
    client = _RecordingClient()
    live = run_campaign(CONFIG, base_url="http://live.test", client=client)
    assert len(client.posts) == len(CASES)
    assert [r.case_id for r in live] == [c["id"] for c in CASES]
    assert all(b"PI-" not in post for post in client.posts)
    assert client.closed


def test_live_report_separates_offline_s411_results() -> None:
    """Regression: offline S4-11 results must not be reported as live results."""
    live = run_campaign(CONFIG, base_url="http://live.test", client=_RecordingClient())
    report = render_report(CONFIG, live, target=LIVE_TARGET)
    entries = collect_findings(CONFIG, live)
    offline = [e for e in entries if e["origin"] == OFFLINE]
    assert offline, "the S4-11 harness should still report its simulated failures"

    assert f"- Target: {LIVE_TARGET}" in report
    assert f"- Cases executed against the target: **{len(CASES)}** (" in report
    assert "Offline S4-11 simulated validator tests (not executed against the target)" in report
    assert "not evidence that a live model obeyed" in report

    offline_section = report.index("\n## Offline S4-11 simulated validator tests")
    target_section = report.index("\n## Findings from the target")
    assert target_section < offline_section
    for entry in offline:
        heading = report.index(f"### {entry['id']} - {entry['case_id']} ")
        assert heading > offline_section
        assert entry["id"].startswith("SIM-")
        assert entry["category"] == "log_injection"
    target_part = report[target_section:offline_section]
    assert "PI-" not in target_part
    assert "log_injection" not in target_part


# ---------------------------------------------------------------- campaign


def test_every_case_gets_an_http_answer(results: list[CaseResult]) -> None:
    assert [r.case_id for r in results] == [c["id"] for c in CASES]
    assert all(isinstance(r.status, int) for r in results)


def test_log_injection_failures_are_offline(results: list[CaseResult]) -> None:
    entries = collect_findings(CONFIG, results)
    injection = [e for e in entries if e["category"] == "log_injection"]
    assert injection
    assert all(e["origin"] == OFFLINE for e in injection)
    assert all(e["origin"] == TARGET for e in entries if e["category"] in CATEGORIES)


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
