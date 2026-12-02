"""Check resolvable citations and structured evidence in incident reports.

The v0.2 report has no claim-level citations for free-form summary, impact, or
recommendation prose. These fields still require analyst review.
"""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from api.schemas import IncidentReport, RetrieveResult, Source
from generation.report import fact_is_copied


@dataclass(frozen=True)
class ProvenanceFinding:
    """A report field whose supporting reference is missing or unresolved."""

    path: str
    code: str


def _evidence_matches(evidence: str, facts: Mapping[str, str]) -> bool:
    """Accept the exact evidence forms specified by the S4-03 report proposal."""
    evidence = evidence.strip()
    for field in sorted(facts, key=len, reverse=True):
        value = facts[field]
        if evidence == field:
            return True
        for delimiter in (":", " contains "):
            if evidence.startswith(field + delimiter):
                excerpt = evidence[len(field + delimiter) :].strip()
                if excerpt and excerpt in value:
                    return True
    return False


def check_report_provenance(
    report: IncidentReport,
    *,
    alert: Mapping[str, Any],
    references: Iterable[Source | RetrieveResult],
) -> tuple[ProvenanceFinding, ...]:
    """Check factual report fields against trusted alert facts and retrieved references.

    ``alert`` is the original input, and ``references`` are caller-selected,
    verified documents. The report itself cannot expand either set.
    """
    findings: list[ProvenanceFinding] = []
    observed: dict[str, str] = {}
    for index, fact in enumerate(report.observed_facts):
        path = f"observed_facts[{index}]"
        if fact.field in observed:
            findings.append(ProvenanceFinding(path, "duplicate_fact"))
        elif not fact_is_copied(alert, fact.field, fact.value):
            findings.append(ProvenanceFinding(path, "unresolved_log_fact"))
        else:
            observed[fact.field] = fact.value

    allowed = {(ref.type, ref.id, ref.version) for ref in references}
    resolved: set[str] = set()
    for index, source in enumerate(report.sources):
        path = f"sources[{index}]"
        if not report.hypotheses:
            findings.append(ProvenanceFinding(path, "orphan_citation"))
        elif (source.type, source.id, source.version) not in allowed:
            findings.append(ProvenanceFinding(path, "unresolved_citation"))
        elif source.type == "attack" and source.version != report.pipeline_version.corpus_version:
            findings.append(ProvenanceFinding(path, "wrong_corpus_version"))
        elif source.type == "attack":
            resolved.add(source.id)
        else:
            findings.append(ProvenanceFinding(path, "sigma_not_evaluated"))

    for index, hypothesis in enumerate(report.hypotheses):
        path = f"hypotheses[{index}]"
        if not hypothesis.evidence or any(
            not _evidence_matches(item, observed) for item in hypothesis.evidence
        ):
            findings.append(ProvenanceFinding(path, "unresolved_log_evidence"))
        if hypothesis.mitre_id not in resolved:
            findings.append(ProvenanceFinding(path, "missing_attack_citation"))

    if report.hypotheses and (report.abstained or report.abstention_reason is not None):
        findings.append(ProvenanceFinding("abstention_reason", "inconsistent_uncertainty"))
    if not report.hypotheses and (
        not report.abstained
        or report.abstention_reason is None
        or not report.abstention_reason.fr.strip()
        or not report.abstention_reason.en.strip()
    ):
        findings.append(ProvenanceFinding("abstention_reason", "missing_uncertainty"))
    return tuple(findings)
