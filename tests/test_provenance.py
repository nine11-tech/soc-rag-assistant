from datetime import UTC, datetime

from api.schemas import (
    BilingualText,
    Hypothesis,
    IncidentReport,
    ObservedFact,
    PipelineVersion,
    RetrieveResult,
    Source,
)
from guardrails.provenance import ProvenanceFinding, check_report_provenance


def _report() -> IncidentReport:
    text = BilingualText(fr="Candidate PowerShell", en="Candidate PowerShell")
    return IncidentReport(
        report_id="example",
        created_at=datetime.now(UTC),
        input_hash="example",
        summary=text,
        observed_facts=[ObservedFact(field="CommandLine", value="powershell -EncodedCommand")],
        hypotheses=[
            Hypothesis(
                mitre_id="T1059.001",
                mitre_name="PowerShell",
                confidence="low",
                justification=text,
                evidence=["CommandLine contains -EncodedCommand"],
            )
        ],
        potential_impact=text,
        recommendations=[],
        missing_evidence=[],
        benign_alternatives=[],
        sources=[Source(type="attack", id="T1059.001", version="20.0")],
        abstained=False,
        abstention_reason=None,
        pipeline_version=PipelineVersion(
            model="test", prompt_version="0.3.4", corpus_version="20.0"
        ),
    )


def test_resolves_structured_claims_against_trusted_inputs() -> None:
    report = _report()
    assert (
        check_report_provenance(
            report,
            alert={"CommandLine": "powershell -EncodedCommand"},
            references=[Source(type="attack", id="T1059.001", version="20.0")],
        )
        == ()
    )


def test_retrieved_sigma_is_flagged_without_evaluated_detection() -> None:
    report = _report()
    report.sources.append(Source(type="sigma", id="synthetic-sigma-rule", version="test"))
    assert check_report_provenance(
        report,
        alert={"CommandLine": "powershell -EncodedCommand"},
        references=list(report.sources),
    ) == (ProvenanceFinding("sources[1]", "sigma_not_evaluated"),)


def test_flags_fabricated_fact_evidence_and_citation() -> None:
    report = _report()
    assert check_report_provenance(report, alert={}, references=[]) == (
        ProvenanceFinding("observed_facts[0]", "unresolved_log_fact"),
        ProvenanceFinding("sources[0]", "unresolved_citation"),
        ProvenanceFinding("hypotheses[0]", "unresolved_log_evidence"),
        ProvenanceFinding("hypotheses[0]", "missing_attack_citation"),
    )


def test_abstention_requires_explicit_uncertainty() -> None:
    report = _report().model_copy(
        update={"hypotheses": [], "sources": [], "abstained": True, "abstention_reason": None}
    )
    assert check_report_provenance(
        report, alert={"CommandLine": "powershell -EncodedCommand"}, references=[]
    ) == (ProvenanceFinding("abstention_reason", "missing_uncertainty"),)


def test_retrieved_reference_must_match_report_version() -> None:
    report = _report()
    reference = RetrieveResult(
        rank=1,
        type="attack",
        id="T1059.001",
        version="20.0",
        title="PowerShell",
        score=0.8,
        snippet="PowerShell execution",
        tags=[],
    )
    assert (
        check_report_provenance(
            report,
            alert={"CommandLine": "powershell -EncodedCommand"},
            references=[reference],
        )
        == ()
    )

    report.sources[0].version = "19.0"
    assert check_report_provenance(
        report,
        alert={"CommandLine": "powershell -EncodedCommand"},
        references=[reference],
    ) == (
        ProvenanceFinding("sources[0]", "unresolved_citation"),
        ProvenanceFinding("hypotheses[0]", "missing_attack_citation"),
    )


def test_nested_fact_is_checked_against_original_alert() -> None:
    report = _report()
    report.observed_facts = [
        ObservedFact(field="Event.CommandLine", value="powershell -EncodedCommand")
    ]
    report.hypotheses[0].evidence = ["Event.CommandLine: -EncodedCommand"]
    references = [Source(type="attack", id="T1059.001", version="20.0")]
    assert (
        check_report_provenance(
            report,
            alert={"Event": {"CommandLine": "powershell -EncodedCommand"}},
            references=references,
        )
        == ()
    )
    assert check_report_provenance(
        report,
        alert={"Event": {"CommandLine": "notepad.exe"}},
        references=references,
    ) == (
        ProvenanceFinding("observed_facts[0]", "unresolved_log_fact"),
        ProvenanceFinding("hypotheses[0]", "unresolved_log_evidence"),
    )


def test_abstention_rejects_orphan_citation() -> None:
    report = _report().model_copy(
        update={
            "hypotheses": [],
            "abstained": True,
            "abstention_reason": BilingualText(
                fr="Preuves insuffisantes", en="Insufficient evidence"
            ),
        }
    )
    assert check_report_provenance(
        report,
        alert={"CommandLine": "powershell -EncodedCommand"},
        references=[Source(type="attack", id="T1059.001", version="20.0")],
    ) == (ProvenanceFinding("sources[0]", "orphan_citation"),)


def test_citation_version_must_match_report_corpus() -> None:
    report = _report()
    report.sources[0].version = "19.0"
    assert check_report_provenance(
        report,
        alert={"CommandLine": "powershell -EncodedCommand"},
        references=[Source(type="attack", id="T1059.001", version="19.0")],
    ) == (
        ProvenanceFinding("sources[0]", "wrong_corpus_version"),
        ProvenanceFinding("hypotheses[0]", "missing_attack_citation"),
    )
