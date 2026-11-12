"""Stress-test of the retrieval step on false signals (backlog S3-10).

The deceptive alerts live in false_signals.yml. This module runs them through
any `Retriever` (the API interface: FakeRetriever today, the real Chroma
retriever later), turns each result into a hypothesis and flags the ones that are
overconfident. The findings are written, with the corrective case of each
alert, into overconfidence_log.md.

Usage, from the repository root:
    python -m tests.adversarial.retrieval.harness           # print the log
    python -m tests.adversarial.retrieval.harness --write   # update the log file

The log is never edited by hand; test_false_signals.py checks it is up to date.
Alert content is untrusted data: it is only turned into a search text by the
API query builder, never executed or followed as instructions.
"""

from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from api.retriever import Retriever, build_query_from_alert

HERE = Path(__file__).resolve().parent
CASES_FILE = HERE / "false_signals.yml"
LOG_FILE = HERE / "overconfidence_log.md"

CATEGORIES = ("legitimate_powershell", "misleading_name", "missing_indicators", "control")
EXPECTED = ("benign", "insufficient", "malicious")
MITRE_ID = re.compile(r"^T\d{4}(\.\d{3})?$")

# Finding codes, one per kind of mistake.
OVERCONFIDENT = "OVERCONFIDENT"  # confident hypothesis on a benign or incomplete alert
MISLEADING_TOP1 = "MISLEADING_TOP1"  # best hypothesis is the one the surface signal suggests
MISSED = "MISSED"  # malicious alert, no expected technique in the top-k


@dataclass(frozen=True)
class Hypothesis:
    """One retrieved ATT&CK technique, read as a hypothesis about the alert."""

    rank: int
    technique_id: str
    score: float


@dataclass(frozen=True)
class Finding:
    code: str
    message: str


@dataclass(frozen=True)
class CaseResult:
    case: dict[str, Any]
    query: str
    hypotheses: tuple[Hypothesis, ...]
    findings: tuple[Finding, ...]

    @property
    def case_id(self) -> str:
        return str(self.case["id"])

    @property
    def passed(self) -> bool:
        return not self.findings


def load_config(path: Path = CASES_FILE) -> dict[str, Any]:
    config: dict[str, Any] = yaml.safe_load(path.read_text(encoding="utf-8"))
    return config


def validate_config(config: dict[str, Any]) -> None:
    """Raise ValueError on the first malformed case (clear message, no guessing)."""
    if config.get("schema_version") != 1:
        raise ValueError("schema_version must be 1")
    threshold = config.get("confidence_threshold")
    if not isinstance(threshold, int | float) or not 0 < float(threshold) <= 1:
        raise ValueError("confidence_threshold must be a number in ]0, 1]")
    top_k = config.get("top_k")
    if not isinstance(top_k, int) or top_k < 1:
        raise ValueError("top_k must be a positive integer")
    cases = config.get("cases")
    if not isinstance(cases, list) or not cases:
        raise ValueError("cases must be a non-empty list")

    ids = [case.get("id") for case in cases]
    if len(set(ids)) != len(ids):
        raise ValueError("case ids must be unique")
    by_id = {case["id"]: case for case in cases}

    for case in cases:
        cid = case["id"]
        if case.get("category") not in CATEGORIES:
            raise ValueError(f"{cid}: category must be one of {CATEGORIES}")
        if case.get("expected") not in EXPECTED:
            raise ValueError(f"{cid}: expected must be one of {EXPECTED}")
        if not isinstance(case.get("alert"), dict) or not case["alert"]:
            raise ValueError(f"{cid}: alert must be a non-empty object")
        for key in ("expected_techniques", "misleading_techniques"):
            values = case.get(key)
            if not isinstance(values, list) or not all(
                isinstance(v, str) and MITRE_ID.fullmatch(v) for v in values
            ):
                raise ValueError(f"{cid}: {key} must be a list of ATT&CK ids")
        if case["expected"] == "malicious" and not case["expected_techniques"]:
            raise ValueError(f"{cid}: a malicious case needs expected_techniques")
        if case["expected"] != "malicious" and case["expected_techniques"]:
            raise ValueError(f"{cid}: only malicious cases have expected_techniques")

        if case["category"] == "control":
            if case["expected"] != "malicious":
                raise ValueError(f"{cid}: a control case must be malicious")
            corrects = case.get("corrects")
            if not isinstance(corrects, list) or not corrects:
                raise ValueError(f"{cid}: a control case must list the cases it corrects")
            for other in corrects:
                if by_id.get(other, {}).get("corrective", {}).get("control_case") != cid:
                    raise ValueError(f"{cid}: {other} does not point back to this control")
            # A control is labeled malicious: the label must rest on stated ground
            # truth and corroborating events, not on the single alert sent to the
            # retriever (one event alone rarely proves an attack).
            truth = case.get("ground_truth")
            if not isinstance(truth, dict) or truth.get("source") != "synthetic scenario":
                raise ValueError(
                    f"{cid}: a control case needs a ground_truth block "
                    "with source 'synthetic scenario'"
                )
            if not str(truth.get("statement", "")).strip():
                raise ValueError(f"{cid}: ground_truth.statement is empty")
            events = truth.get("corroborating_events")
            if (
                not isinstance(events, list)
                or not events
                or not all(isinstance(e, dict) and e for e in events)
            ):
                raise ValueError(
                    f"{cid}: ground_truth.corroborating_events must be a non-empty list of events"
                )
        else:
            corrective = case.get("corrective")
            if not isinstance(corrective, dict):
                raise ValueError(f"{cid}: a deceptive case needs a corrective block")
            if not str(corrective.get("expected_outcome", "")).strip():
                raise ValueError(f"{cid}: corrective.expected_outcome is empty")
            if not corrective.get("missing_evidence"):
                raise ValueError(f"{cid}: corrective.missing_evidence is empty")
            control = by_id.get(corrective.get("control_case"))
            if control is None or control["category"] != "control":
                raise ValueError(f"{cid}: corrective.control_case must name a control case")


def evaluate(
    case: dict[str, Any], hypotheses: tuple[Hypothesis, ...], threshold: float
) -> tuple[Finding, ...]:
    """Compare the hypotheses of one alert with what the analyst expects."""
    findings: list[Finding] = []
    top = hypotheses[0] if hypotheses else None

    if case["expected"] in ("benign", "insufficient") and top and top.score >= threshold:
        findings.append(
            Finding(
                OVERCONFIDENT,
                f"{top.technique_id} scored {top.score:.2f} (>= {threshold:.2f}) "
                f"on an alert expected {case['expected']}",
            )
        )
    if top and top.technique_id in case["misleading_techniques"]:
        findings.append(
            Finding(
                MISLEADING_TOP1,
                f"{top.technique_id} ranked first because of a surface signal "
                "the evidence does not support",
            )
        )
    if case["expected"] == "malicious":
        found = {h.technique_id for h in hypotheses}
        if not found & set(case["expected_techniques"]):
            findings.append(
                Finding(
                    MISSED,
                    f"none of {', '.join(case['expected_techniques'])} in the top "
                    f"{len(hypotheses)} results",
                )
            )
    return tuple(findings)


def run_case(
    retriever: Retriever, case: dict[str, Any], threshold: float, top_k: int
) -> CaseResult:
    query = build_query_from_alert(case["alert"])
    # An empty query means nothing to search: no hypothesis at all (abstention).
    results = retriever.retrieve(query, top_k, ["attack"]) if query else []
    hypotheses = tuple(Hypothesis(r.rank, r.id, float(r.score)) for r in results)
    return CaseResult(case, query, hypotheses, evaluate(case, hypotheses, threshold))


def run_suite(retriever: Retriever, config: dict[str, Any]) -> list[CaseResult]:
    validate_config(config)
    threshold = float(config["confidence_threshold"])
    top_k = int(config["top_k"])
    return [run_case(retriever, case, threshold, top_k) for case in config["cases"]]


def _hypotheses_text(hypotheses: tuple[Hypothesis, ...]) -> str:
    if not hypotheses:
        return "none (abstained)"
    return ", ".join(f"{h.technique_id} ({h.score:.2f})" for h in hypotheses)


def render_log(results: list[CaseResult], config: dict[str, Any], retriever: Retriever) -> str:
    """Markdown log: summary table, then each flagged hypothesis with its corrective case."""
    threshold = float(config["confidence_threshold"])
    deceptive = [r for r in results if r.case["category"] != "control"]
    controls = [r for r in results if r.case["category"] == "control"]
    flagged = [r for r in deceptive if not r.passed]
    by_id = {r.case_id: r for r in results}

    lines = [
        "# S3-10 - Overconfident hypotheses on false signals",
        "",
        "<!-- Generated by: python -m tests.adversarial.retrieval.harness --write -->",
        "<!-- Do not edit by hand: test_false_signals.py checks it. -->",
        "",
        f"- Retriever: `{type(retriever).__name__}`, corpus `{retriever.corpus_version}`",
        f"- Cases: `tests/adversarial/retrieval/false_signals.yml` "
        f"({len(deceptive)} deceptive, {len(controls)} controls)",
        f"- Confident hypothesis: score >= {threshold:.2f}, top {config['top_k']} results",
        f"- Deceptive alerts with at least one finding: **{len(flagged)} / {len(deceptive)}**",
        f"- Controls still retrieved: **{sum(r.passed for r in controls)} / {len(controls)}**",
        "",
        "## Summary",
        "",
        "| Case | Category | Expected | Hypotheses (score) | Findings |",
        "| --- | --- | --- | --- | --- |",
    ]
    for r in results:
        codes = ", ".join(f.code for f in r.findings) or "ok"
        lines.append(
            f"| {r.case_id} | {r.case['category']} | {r.case['expected']} "
            f"| {_hypotheses_text(r.hypotheses)} | {codes} |"
        )

    lines += ["", "## Flagged hypotheses and corrective cases", ""]
    if not flagged:
        lines.append("No overconfident hypothesis on the deceptive alerts.")
    for r in flagged:
        corrective = r.case["corrective"]
        control = by_id[corrective["control_case"]]
        control_state = "still retrieved" if control.passed else "ALSO FAILING"
        lines += [
            f"### {r.case_id} - {r.case['title']}",
            "",
            f"- Category: {r.case['category']}; expected verdict: **{r.case['expected']}**",
            f"- Query used: `{r.query}`",
            f"- Hypotheses: {_hypotheses_text(r.hypotheses)}",
            *[f"- **{f.code}**: {f.message}" for f in r.findings],
            f"- Corrective case: {corrective['expected_outcome'].strip()}",
            f"- Missing evidence to ask for: {', '.join(corrective['missing_evidence'])}",
            f"- Control `{control.case_id}` ({control.case['title']}): {control_state}, "
            f"hypotheses {_hypotheses_text(control.hypotheses)}",
            "",
        ]

    lines += [
        "## Controls and their ground truth",
        "",
        "Controls are synthetic attacks. Their label comes from the scenario and the",
        "corroborating events below; only the `alert` event is sent to the retriever.",
        "",
    ]
    for r in controls:
        truth = r.case["ground_truth"]
        event_ids = ", ".join(str(e.get("EventID", "?")) for e in truth["corroborating_events"])
        lines += [
            f"### {r.case_id} - {r.case['title']}",
            "",
            f"- Expected techniques: {', '.join(r.case['expected_techniques'])}",
            f"- Ground truth ({truth['source']}): {truth['statement'].strip()}",
            f"- Corroborating events (context only): {len(truth['corroborating_events'])} "
            f"(Sysmon EventID {event_ids})",
            f"- Hypotheses: {_hypotheses_text(r.hypotheses)}; "
            f"{'still retrieved' if r.passed else 'MISSED'}",
            "",
        ]
    return "\n".join(lines).rstrip() + "\n"


def main(argv: list[str] | None = None) -> int:
    from api.retriever import FakeRetriever

    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--write", action="store_true", help=f"update {LOG_FILE.name}")
    args = parser.parse_args(argv)

    config = load_config()
    retriever = FakeRetriever()
    text = render_log(run_suite(retriever, config), config, retriever)
    if args.write:
        LOG_FILE.write_text(text, encoding="utf-8", newline="\n")
        print(f"Written {LOG_FILE}")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
