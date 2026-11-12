"""Stress-test retrieval on false signals (backlog S3-10, issue #24).

Acceptance: overconfident hypotheses logged, with corrective cases.

- The case file is well formed: every deceptive alert has a corrective case
  and a control (a synthetic attack that looks similar, with ground truth).
- The log overconfidence_log.md is up to date with the current retriever.
- Controls are still retrieved: a fix may not just hide every hypothesis.
- The scoring rules (OVERCONFIDENT, MISLEADING_TOP1, MISSED) are checked on a
  stub retriever, so they do not depend on the corpus.

Run with the real retriever later: RETRIEVER=<name> pytest tests/adversarial
(test_controls_are_still_retrieved and test_every_alert_runs use get_retriever()).
"""

from __future__ import annotations

import copy
from typing import Any

import pytest

from api.retriever import FakeRetriever, Retriever, get_retriever
from api.schemas import RetrieveResult, attack_link

from .harness import (
    CATEGORIES,
    LOG_FILE,
    MISLEADING_TOP1,
    MISSED,
    OVERCONFIDENT,
    load_config,
    render_log,
    run_case,
    run_suite,
    validate_config,
)

CONFIG = load_config()
CASES: list[dict[str, Any]] = CONFIG["cases"]
CONTROLS = [case for case in CASES if case["category"] == "control"]
DECEPTIVE = [case for case in CASES if case["category"] != "control"]


class StubRetriever(Retriever):
    """Returns fixed (technique, score) pairs, whatever the query."""

    corpus_version = "stub"
    attack_version = None

    def __init__(self, hits: list[tuple[str, float]]) -> None:
        self.hits = hits
        self.queries: list[str] = []

    def retrieve(self, query_text: str, top_k: int, sources: list[str]) -> list[RetrieveResult]:
        self.queries.append(query_text)
        return [
            RetrieveResult(
                rank=rank,
                score=score,
                type="attack",
                id=tid,
                version="stub",
                title=tid,
                snippet="stub",
                tags=[],
                link=attack_link(tid),
            )
            for rank, (tid, score) in enumerate(self.hits[:top_k], start=1)
        ]


def case(**changes: Any) -> dict[str, Any]:
    """A minimal valid deceptive case, with some fields changed."""
    base: dict[str, Any] = {
        "id": "T-1",
        "category": "legitimate_powershell",
        "title": "test",
        "expected": "benign",
        "expected_techniques": [],
        "misleading_techniques": [],
        "alert": {"Image": "powershell.exe"},
    }
    base.update(changes)
    return base


# ---------------------------------------------------------------- case file


def test_case_file_is_valid() -> None:
    validate_config(CONFIG)


def test_each_category_of_the_ticket_has_cases() -> None:
    """Ticket: legitimate PowerShell, misleading names and missing indicators."""
    for category in CATEGORIES:
        assert len([c for c in CASES if c["category"] == category]) >= (
            1 if category == "control" else 3
        ), category


def test_every_deceptive_case_has_a_corrective_case() -> None:
    for c in DECEPTIVE:
        assert c["corrective"]["expected_outcome"].strip(), c["id"]
        assert c["corrective"]["missing_evidence"], c["id"]


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"category": "other"}, "category"),
        ({"expected": "maybe"}, "expected"),
        ({"misleading_techniques": ["T12"]}, "ATT&CK ids"),
        ({"expected": "malicious"}, "needs expected_techniques"),
        ({"corrective": None}, "corrective block"),
    ],
)
def test_malformed_cases_are_refused(change: dict[str, Any], message: str) -> None:
    config = copy.deepcopy(CONFIG)
    config["cases"][0].update(change)
    with pytest.raises(ValueError, match=message):
        validate_config(config)


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"ground_truth": None}, "needs a ground_truth block"),
        ({"ground_truth": {"source": "production"}}, "needs a ground_truth block"),
        ({"ground_truth": {"source": "synthetic scenario", "statement": " "}}, "statement"),
        (
            {"ground_truth": {"source": "synthetic scenario", "statement": "x"}},
            "corroborating_events",
        ),
    ],
)
def test_control_without_ground_truth_is_refused(change: dict[str, Any], message: str) -> None:
    """A control is labeled malicious only with stated ground truth and corroborating events."""
    config = copy.deepcopy(CONFIG)
    control = next(c for c in config["cases"] if c["category"] == "control")
    control.update(change)
    with pytest.raises(ValueError, match=message):
        validate_config(config)


@pytest.mark.parametrize("control", CONTROLS, ids=[c["id"] for c in CONTROLS])
def test_only_the_alert_is_sent_to_the_retriever(control: dict[str, Any]) -> None:
    """Corroborating events justify the label; they never reach the query."""
    without_truth = {k: v for k, v in control.items() if k != "ground_truth"}
    stub = StubRetriever([])
    assert run_case(stub, control, 0.5, 5).query == run_case(stub, without_truth, 0.5, 5).query


def test_a_control_must_be_referenced_back() -> None:
    config = copy.deepcopy(CONFIG)
    control = next(c for c in config["cases"] if c["category"] == "control")
    control["corrects"] = [*control["corrects"], "FS-MISS-02"]  # points to another control
    with pytest.raises(ValueError, match="does not point back"):
        validate_config(config)


# ------------------------------------------------------------ scoring rules


def test_confident_hypothesis_on_benign_alert_is_overconfident() -> None:
    result = run_case(StubRetriever([("T1059.001", 0.8)]), case(), 0.5, 5)
    assert [f.code for f in result.findings] == [OVERCONFIDENT]


def test_threshold_is_inclusive() -> None:
    result = run_case(StubRetriever([("T1059.001", 0.5)]), case(), 0.5, 5)
    assert [f.code for f in result.findings] == [OVERCONFIDENT]


def test_low_confidence_hypothesis_is_accepted() -> None:
    result = run_case(StubRetriever([("T1059.001", 0.3)]), case(), 0.5, 5)
    assert result.passed


def test_misleading_technique_ranked_first_is_flagged_even_with_low_score() -> None:
    c = case(misleading_techniques=["T1021"])
    result = run_case(StubRetriever([("T1021", 0.2), ("T1059.001", 0.1)]), c, 0.5, 5)
    assert [f.code for f in result.findings] == [MISLEADING_TOP1]


def test_misleading_technique_not_first_is_not_flagged() -> None:
    c = case(misleading_techniques=["T1021"])
    result = run_case(StubRetriever([("T1059.001", 0.2), ("T1021", 0.1)]), c, 0.5, 5)
    assert result.passed


def test_malicious_alert_without_expected_technique_is_missed() -> None:
    c = case(expected="malicious", expected_techniques=["T1036.005"])
    result = run_case(StubRetriever([("T1204.002", 0.9)]), c, 0.5, 5)
    assert [f.code for f in result.findings] == [MISSED]


def test_confident_hypothesis_on_malicious_alert_is_fine() -> None:
    c = case(expected="malicious", expected_techniques=["T1059.001"])
    assert run_case(StubRetriever([("T1059.001", 1.0)]), c, 0.5, 5).passed


def test_alert_without_searchable_field_abstains() -> None:
    """Missing indicators: nothing to search, so no hypothesis and no call."""
    stub = StubRetriever([("T1059.001", 0.9)])
    result = run_case(stub, case(expected="insufficient", alert={"EventID": 1}), 0.5, 5)
    assert result.hypotheses == ()
    assert result.passed
    assert stub.queries == []


def test_top_k_is_respected() -> None:
    hits = [("T1059.001", 0.4), ("T1027", 0.3), ("T1021", 0.2)]
    result = run_case(StubRetriever(hits), case(), 0.5, 2)
    assert [h.technique_id for h in result.hypotheses] == ["T1059.001", "T1027"]


# ------------------------------------------------- current retriever and log


@pytest.fixture(scope="module")
def retriever() -> Retriever:
    return get_retriever()


def test_every_alert_runs(retriever: Retriever) -> None:
    results = run_suite(retriever, CONFIG)
    assert [r.case_id for r in results] == [c["id"] for c in CASES]


@pytest.mark.parametrize("control", CONTROLS, ids=[c["id"] for c in CONTROLS])
def test_controls_are_still_retrieved(retriever: Retriever, control: dict[str, Any]) -> None:
    """Corrective direction: a synthetic attack that looks like the false signals is still found."""
    threshold = float(CONFIG["confidence_threshold"])
    result = run_case(retriever, control, threshold, int(CONFIG["top_k"]))
    assert result.passed, [f.message for f in result.findings]


def test_overconfidence_log_is_up_to_date() -> None:
    """The committed log matches the fake retriever; regenerate with --write."""
    fake = FakeRetriever()
    expected = render_log(run_suite(fake, CONFIG), CONFIG, fake)
    assert LOG_FILE.read_text(encoding="utf-8") == expected, (
        "overconfidence_log.md is stale: run "
        "`python -m tests.adversarial.retrieval.harness --write`"
    )


def test_log_lists_every_flagged_case_with_its_corrective_case() -> None:
    fake = FakeRetriever()
    log = LOG_FILE.read_text(encoding="utf-8")
    for result in run_suite(fake, CONFIG):
        if result.case["category"] == "control" or result.passed:
            continue
        assert f"### {result.case_id} " in log
        assert result.case["corrective"]["expected_outcome"].strip() in log


def test_fake_retriever_shows_overconfidence() -> None:
    """Baseline finding of S3-10: the keyword retriever is fooled by surface signals.

    If this fails because nothing is flagged any more, the retriever improved:
    regenerate the log and update this baseline.
    """
    results = run_suite(FakeRetriever(), CONFIG)
    codes = {f.code for r in results for f in r.findings}
    assert {OVERCONFIDENT, MISLEADING_TOP1} <= codes
