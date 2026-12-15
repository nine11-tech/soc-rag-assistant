"""Offline tests for the structured report generator (S4-03).

Every test uses a synthetic alert, an injected fake provider and a fake corpus.
No server, model, subprocess or network call is used.
"""

from __future__ import annotations

import asyncio
import copy
import json
from collections.abc import Callable, Mapping, Sequence
from datetime import timedelta
from pathlib import Path
from typing import Any, cast
from uuid import UUID

import pytest

from api.pipeline import hash_alert
from api.schemas import BilingualText as ApiBilingualText
from api.schemas import IncidentReport, PipelineVersion, RetrieveResult
from generation.prompts import PROMPT_VERSION, SYSTEM_PROMPT, TriageGenerationOutput
from generation.provider import (
    ERROR_MESSAGES as PROVIDER_ERROR_MESSAGES,
)
from generation.provider import (
    DisabledProvider,
    ErrorCode,
    GenerationResult,
    OutputT,
    ProviderError,
)
from generation.report import (
    DETERMINISTIC_MODEL,
    ERROR_MESSAGES,
    AttackTechnique,
    CorpusRegistry,
    Reference,
    ReportGenerationError,
    generate_report,
)
from retrieval.no_evidence import EvidenceDecision, EvidenceStatus

# ---------------------------------------------------------------------------
# Synthetic inputs
# ---------------------------------------------------------------------------

ALERT: dict[str, Any] = {
    "EventID": 1,
    "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "CommandLine": "powershell.exe -EncodedCommand SQBFAFgA",
    "User": "LAB\\analyst",
}

ATTACK_REFERENCE: dict[str, Any] = {
    "type": "attack",
    "id": "T1059.001",
    "version": "20.0",
    "title": "Command and Scripting Interpreter: PowerShell",
    "snippet": "PowerShell runs commands or scripts, often hidden or encoded.",
}

SIGMA_REFERENCE: dict[str, Any] = {
    "type": "sigma",
    "id": "11111111-1111-1111-1111-111111111111",
    "version": "unverified",
    "title": "Synthetic Sigma rule",
    "snippet": "Synthetic rule text, not evaluated against this alert.",
}

TECHNIQUES: dict[str, AttackTechnique] = {
    "T1059.001": AttackTechnique(
        id="T1059.001",
        name="Command and Scripting Interpreter: PowerShell",
        version="20.0",
    ),
    "T1027": AttackTechnique(
        id="T1027",
        name="Obfuscated Files or Information",
        version="20.0",
    ),
    "T1003.001": AttackTechnique(
        id="T1003.001",
        name="OS Credential Dumping: LSASS Memory",
        version="20.0",
    ),
}

# Preserved S4-02 artifacts: read-only replay inputs, never rewritten by tests.
EVALUATION_RESULTS_PATH = (
    Path(__file__).resolve().parents[2] / "docs" / "evaluation" / "s4-02-prompt-results.json"
)
EVALUATION_CASES_PATH = Path(__file__).with_name("evaluation_cases.json")
SAVED_RESULTS: dict[str, Any] = json.loads(EVALUATION_RESULTS_PATH.read_text(encoding="utf-8"))
SAVED_CASES: dict[str, dict[str, Any]] = {
    case["id"]: case
    for case in json.loads(EVALUATION_CASES_PATH.read_text(encoding="utf-8"))["cases"]
}


class FakeCorpus:
    """A trusted lookup built only from the test's frozen technique table."""

    def __init__(
        self,
        techniques: Mapping[str, AttackTechnique] | None = None,
        *,
        version: str = "20.0",
    ) -> None:
        self._techniques = dict(TECHNIQUES if techniques is None else techniques)
        self._version = version

    @property
    def version(self) -> str:
        return self._version

    def technique(self, mitre_id: str) -> AttackTechnique | None:
        return self._techniques.get(mitre_id)


class FakeProvider:
    """Return a fixed output, or raise a provider error, without any I/O."""

    def __init__(self, output: Any, *, model: str = "fake-model") -> None:
        self.output = output
        self.model = model
        self.calls: list[dict[str, Any]] = []

    async def generate(
        self,
        *,
        system_prompt: str,
        data: Mapping[str, Any],
        output_model: type[OutputT],
    ) -> GenerationResult[OutputT]:
        self.calls.append(
            {
                "system_prompt": system_prompt,
                "data": data,
                "output_model": output_model,
            }
        )
        if isinstance(self.output, Exception):
            raise self.output
        return GenerationResult[OutputT](
            output=cast(OutputT, self.output),
            model=self.model,
            elapsed_seconds=0.0,
            prompt_tokens=None,
            completion_tokens=None,
        )


def supported_output() -> dict[str, Any]:
    return {
        "summary": {
            "fr": "PowerShell exécute une commande encodée, ce qui est suspect.",
            "en": "PowerShell runs an encoded command, which is suspicious.",
        },
        "observed_facts": [
            {"field": "CommandLine", "value": ALERT["CommandLine"]},
            {"field": "Image", "value": ALERT["Image"]},
        ],
        "hypotheses": [
            {
                "mitre_id": "T1059.001",
                "mitre_name": "Command and Scripting Interpreter: PowerShell",
                "confidence": "medium",
                "justification": {
                    "fr": "PowerShell exécute une commande encodée.",
                    "en": "PowerShell runs an encoded command.",
                },
                "evidence": ["CommandLine"],
            }
        ],
        "potential_impact": {
            "fr": "Exécution de code non vérifié sur le poste.",
            "en": "Execution of unverified code on the host.",
        },
        "recommendations": [
            {
                "action": {
                    "fr": "Décoder la commande et vérifier son origine.",
                    "en": "Decode the command and verify its origin.",
                },
                "priority": "high",
                "requires_analyst_approval": True,
            }
        ],
        "missing_evidence": [
            {
                "fr": "La commande décodée n'est pas encore connue.",
                "en": "The decoded command is not known yet.",
            }
        ],
        "benign_alternatives": [
            {
                "fr": "Un script administratif légitime peut utiliser PowerShell.",
                "en": "A legitimate administrative script may use PowerShell.",
            }
        ],
        "sources": [{"type": "attack", "id": "T1059.001", "version": "20.0"}],
        "abstained": False,
        "abstention_reason": None,
    }


def abstained_output() -> dict[str, Any]:
    return {
        "summary": {
            "fr": "Preuves insuffisantes pour conclure.",
            "en": "Insufficient evidence to conclude.",
        },
        "observed_facts": [
            {"field": "CommandLine", "value": ALERT["CommandLine"]},
            {"field": "Image", "value": ALERT["Image"]},
        ],
        "hypotheses": [],
        "potential_impact": {
            "fr": "Impact inconnu à ce stade.",
            "en": "Impact unknown at this stage.",
        },
        "recommendations": [
            {
                "action": {
                    "fr": "Collecter la ligne de commande et l'image du processus.",
                    "en": "Collect the command line and process image.",
                },
                "priority": "low",
                "requires_analyst_approval": True,
            }
        ],
        "missing_evidence": [
            {
                "fr": "Le contexte d'exécution n'est pas disponible.",
                "en": "The execution context is not available.",
            }
        ],
        "benign_alternatives": [],
        "sources": [],
        "abstained": True,
        "abstention_reason": {
            "fr": "Preuves insuffisantes : aucun comportement suspect n'est observable.",
            "en": "Insufficient evidence: no suspicious behavior is observable.",
        },
    }


def evidence_decision(
    status: EvidenceStatus,
    *,
    sufficient: bool,
    reason: ApiBilingualText | None,
) -> EvidenceDecision:
    return EvidenceDecision(
        status=status,
        sufficient=sufficient,
        top_score=0.8 if sufficient else 0.4,
        weak_score=0.3,
        supported_score=0.5,
        reason=reason,
    )


def run_report(
    output: Any,
    *,
    alert: Mapping[str, Any] = ALERT,
    references: Sequence[Reference] = (ATTACK_REFERENCE,),
    known_gaps: Sequence[str] = (),
    evidence: EvidenceDecision | None = None,
    corpus: CorpusRegistry | None = None,
    provider: FakeProvider | None = None,
) -> tuple[IncidentReport, FakeProvider]:
    fake = provider if provider is not None else FakeProvider(output)
    report = asyncio.run(
        generate_report(
            alert,
            provider=fake,
            corpus=corpus if corpus is not None else FakeCorpus(),
            references=references,
            known_gaps=known_gaps,
            evidence=evidence,
        )
    )
    return report, fake


def expect_error(code: str, output: Any, **kwargs: Any) -> ReportGenerationError:
    with pytest.raises(ReportGenerationError) as excinfo:
        run_report(output, **kwargs)
    assert excinfo.value.code == code
    assert str(excinfo.value) == ERROR_MESSAGES[code]
    return excinfo.value


# ---------------------------------------------------------------------------
# Valid reports
# ---------------------------------------------------------------------------


def test_valid_supported_report_serializes_to_contract_json() -> None:
    report, provider = run_report(supported_output())

    assert report.abstained is False
    assert report.abstention_reason is None
    assert [hypothesis.mitre_id for hypothesis in report.hypotheses] == ["T1059.001"]
    assert [source.model_dump() for source in report.sources] == [
        {"type": "attack", "id": "T1059.001", "version": "20.0"}
    ]
    assert all(item.requires_analyst_approval is True for item in report.recommendations)
    assert report.pipeline_version == PipelineVersion(
        model="fake-model",
        prompt_version=PROMPT_VERSION,
        corpus_version="20.0",
    )

    payload = json.loads(report.model_dump_json())
    assert IncidentReport.model_validate(payload) == report
    assert payload["observed_facts"][0] == {
        "field": "CommandLine",
        "value": ALERT["CommandLine"],
    }

    call = provider.calls[0]
    assert call["system_prompt"] == SYSTEM_PROMPT
    assert ALERT["CommandLine"] not in call["system_prompt"]
    assert call["data"]["observed_facts"] == ALERT
    assert call["output_model"] is TriageGenerationOutput


def test_valid_model_abstention_has_no_hypotheses_or_citations() -> None:
    report, _ = run_report(abstained_output())

    assert report.abstained is True
    assert report.hypotheses == []
    assert report.sources == []
    assert report.abstention_reason is not None
    assert report.abstention_reason.fr.startswith("Preuves insuffisantes")
    assert report.abstention_reason.en.startswith("Insufficient evidence")
    assert report.observed_facts
    assert IncidentReport.model_validate_json(report.model_dump_json()) == report


def test_prompt_payload_contains_selected_references_and_known_gaps() -> None:
    _, provider = run_report(supported_output(), known_gaps=["Command line missing"])

    data = provider.calls[0]["data"]
    assert data["retrieved_references"] == [
        {
            "type": "attack",
            "id": "T1059.001",
            "version": "20.0",
            "title": "Command and Scripting Interpreter: PowerShell",
            "snippet": "PowerShell runs commands or scripts, often hidden or encoded.",
        }
    ]
    assert data["known_gaps"] == ["Command line missing"]
    assert data["observed_facts"] == ALERT


def test_retrieve_result_can_be_used_as_reference_context() -> None:
    reference = RetrieveResult(
        rank=1,
        type="attack",
        id="T1059.001",
        version="20.0",
        title="Command and Scripting Interpreter: PowerShell",
        score=0.8,
        snippet="PowerShell.",
        tags=["execution"],
        link="https://attack.mitre.org/techniques/T1059/001/",
    )

    report, _ = run_report(supported_output(), references=(reference,))
    assert report.sources[0].id == "T1059.001"


# ---------------------------------------------------------------------------
# Required generated fields
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "missing",
    [
        "summary",
        "observed_facts",
        "hypotheses",
        "potential_impact",
        "recommendations",
        "missing_evidence",
        "benign_alternatives",
        "sources",
        "abstained",
    ],
)
def test_missing_top_level_generated_fields_are_rejected(missing: str) -> None:
    output = supported_output()
    del output[missing]
    expect_error("invalid_model_output", output)


def test_missing_nested_generated_field_is_rejected() -> None:
    output = supported_output()
    del output["hypotheses"][0]["confidence"]
    expect_error("invalid_model_output", output)


def test_missing_abstention_reason_is_inconsistent_not_defaulted() -> None:
    output = abstained_output()
    del output["abstention_reason"]
    expect_error("inconsistent_report", output)


def test_present_empty_observed_facts_is_valid_but_absent_is_rejected() -> None:
    empty = abstained_output()
    empty["observed_facts"] = []
    report, _ = run_report(empty, alert={})
    assert report.observed_facts == []

    missing = abstained_output()
    del missing["observed_facts"]
    expect_error("invalid_model_output", missing, alert={})


@pytest.mark.parametrize(
    "mutate",
    [
        lambda output: output["summary"].pop("en"),
        lambda output: output["hypotheses"][0].pop("justification"),
        lambda output: output["recommendations"][0].pop("action"),
        lambda output: output["missing_evidence"][0].pop("fr"),
        lambda output: output["benign_alternatives"][0].pop("en"),
        lambda output: output["hypotheses"][0].update({"confidence": "critical"}),
        lambda output: output["recommendations"][0].update({"priority": "urgent"}),
        lambda output: output.update({"abstained": "yes"}),
        lambda output: output.update({"abstained": 1}),
        lambda output: output["summary"].update({"fr": "   "}),
    ],
)
def test_missing_or_invalid_generated_fields_are_rejected(
    mutate: Callable[[dict[str, Any]], object],
) -> None:
    output = supported_output()
    mutate(output)
    expect_error("invalid_model_output", output)


@pytest.mark.parametrize("change", ["missing", "false"])
def test_recommendation_requires_explicit_true_analyst_approval(change: str) -> None:
    output = supported_output()
    if change == "missing":
        del output["recommendations"][0]["requires_analyst_approval"]
    else:
        output["recommendations"][0]["requires_analyst_approval"] = False
    expect_error("invalid_model_output", output)


# ---------------------------------------------------------------------------
# MITRE ids, names and citations
# ---------------------------------------------------------------------------


def test_invalid_mitre_pattern_is_rejected() -> None:
    output = supported_output()
    output["hypotheses"][0]["mitre_id"] = "T105"
    output["sources"][0]["id"] = "T105"
    expect_error("invalid_model_output", output)


def test_unknown_mitre_id_is_rejected_even_with_a_valid_pattern() -> None:
    output = supported_output()
    output["hypotheses"][0]["mitre_id"] = "T9999"
    output["hypotheses"][0]["mitre_name"] = "Fabricated Technique"
    output["sources"][0]["id"] = "T9999"
    expect_error("unknown_technique", output)


def test_fabricated_technique_name_is_rejected() -> None:
    output = supported_output()
    output["hypotheses"][0]["mitre_name"] = "Totally Fabricated Name"
    expect_error("technique_name_mismatch", output)


def test_technique_name_case_and_whitespace_are_normalized() -> None:
    output = supported_output()
    output["hypotheses"][0]["mitre_name"] = "command and scripting   interpreter: powershell"
    report, _ = run_report(output)
    assert report.hypotheses[0].mitre_name == "command and scripting   interpreter: powershell"


def test_wrong_version_citation_is_rejected() -> None:
    output = supported_output()
    output["sources"][0]["version"] = "19.0"
    expect_error("invalid_citation", output)


def test_unpermitted_citation_is_rejected() -> None:
    output = supported_output()
    output["sources"][0] = {"type": "attack", "id": "T1027", "version": "20.0"}
    expect_error("invalid_citation", output)


def test_permitted_but_unknown_attack_citation_is_rejected() -> None:
    output = supported_output()
    output["sources"][0] = {"type": "attack", "id": "T9999", "version": "20.0"}
    reference = {"type": "attack", "id": "T9999", "version": "20.0"}
    expect_error("unknown_technique", output, references=(ATTACK_REFERENCE, reference))


def test_unused_permitted_citation_is_rejected() -> None:
    output = supported_output()
    output["sources"].append({"type": "attack", "id": "T1027", "version": "20.0"})
    reference = {"type": "attack", "id": "T1027", "version": "20.0"}
    expect_error("invalid_citation", output, references=(ATTACK_REFERENCE, reference))


# ---------------------------------------------------------------------------
# Observed facts
# ---------------------------------------------------------------------------


def test_changed_observed_fact_is_rejected() -> None:
    output = supported_output()
    output["observed_facts"][0]["value"] = "powershell.exe -EncodedCommand OTHER"
    expect_error("invalid_observed_facts", output)


def test_invented_observed_fact_is_rejected() -> None:
    output = supported_output()
    output["observed_facts"].append({"field": "ProcessId", "value": "4242"})
    expect_error("invalid_observed_facts", output)


def test_empty_observed_field_is_rejected() -> None:
    output = abstained_output()
    output["observed_facts"] = [{"field": " ", "value": "x"}]
    expect_error("invalid_observed_facts", output)


def test_nested_and_json_observed_facts_are_copied_exactly() -> None:
    alert = {
        "network": {"destination_port": 443, "destination_ip": "192.0.2.10"},
        "items": [{"name": "alpha"}],
        "enabled": True,
        "count": 2,
        "nothing": None,
    }
    output = abstained_output()
    output["observed_facts"] = [
        {"field": "network.destination_port", "value": "443"},
        {"field": "network.destination_ip", "value": "192.0.2.10"},
        {"field": "items.0.name", "value": "alpha"},
        {"field": "items", "value": '[{"name": "alpha"}]'},
        {
            "field": "network",
            "value": '{"destination_ip":"192.0.2.10","destination_port":443}',
        },
        {"field": "enabled", "value": "true"},
        {"field": "count", "value": "2"},
        {"field": "nothing", "value": "null"},
    ]
    report, _ = run_report(output, alert=alert)
    assert len(report.observed_facts) == 8


def test_json_fact_key_order_and_whitespace_are_equivalent() -> None:
    alert = {"nested": {"a": 1, "b": 2}}
    output = abstained_output()
    output["observed_facts"] = [{"field": "nested", "value": '{ "b": 2, "a": 1 }'}]
    report, _ = run_report(output, alert=alert)
    assert report.observed_facts[0].value == '{ "b": 2, "a": 1 }'


def test_json_fact_with_duplicate_keys_is_rejected() -> None:
    alert = {"nested": {"a": 1, "b": 2}}
    output = abstained_output()
    output["observed_facts"] = [{"field": "nested", "value": '{"a":1,"a":2}'}]
    expect_error("invalid_observed_facts", output, alert=alert)


def test_json_fact_with_nested_duplicate_keys_is_rejected() -> None:
    alert = {"nested": {"outer": {"a": 1, "b": 2}}}
    output = abstained_output()
    output["observed_facts"] = [{"field": "nested", "value": '{"outer":{"a":1,"a":2}}'}]
    expect_error("invalid_observed_facts", output, alert=alert)


def test_json_fact_type_distinctions_are_preserved() -> None:
    alert = {"flag": True, "count": 1}
    output = abstained_output()
    output["observed_facts"] = [{"field": "flag", "value": "1"}]
    expect_error("invalid_observed_facts", output, alert=alert)


def test_literal_top_level_key_wins_over_dotted_traversal() -> None:
    alert = {"a.b": 1, "a": {"b": 2}}
    output = abstained_output()
    output["observed_facts"] = [{"field": "a.b", "value": "1"}]
    report, _ = run_report(output, alert=alert)
    assert report.observed_facts[0].value == "1"


# ---------------------------------------------------------------------------
# Abstention consistency and hypotheses
# ---------------------------------------------------------------------------


def test_empty_hypotheses_with_supported_flag_is_inconsistent() -> None:
    output = abstained_output()
    output["abstained"] = False
    expect_error("inconsistent_report", output)


def test_empty_hypotheses_without_reason_is_inconsistent() -> None:
    output = abstained_output()
    output["abstention_reason"] = None
    expect_error("inconsistent_report", output)


def test_supported_hypotheses_with_abstained_flag_is_inconsistent() -> None:
    output = supported_output()
    output["abstained"] = True
    expect_error("inconsistent_report", output)


def test_supported_report_with_reason_is_inconsistent() -> None:
    output = supported_output()
    output["abstention_reason"] = {
        "fr": "Preuves insuffisantes",
        "en": "Insufficient evidence",
    }
    expect_error("inconsistent_report", output)


def test_empty_hypotheses_with_sources_is_inconsistent() -> None:
    output = abstained_output()
    output["sources"] = [{"type": "attack", "id": "T1059.001", "version": "20.0"}]
    expect_error("inconsistent_report", output)


def test_hypothesis_without_evidence_is_rejected() -> None:
    output = supported_output()
    output["hypotheses"][0]["evidence"] = []
    expect_error("unsupported_hypothesis", output)


def test_hypothesis_evidence_must_name_an_observed_fact() -> None:
    output = supported_output()
    output["hypotheses"][0]["evidence"] = ["ParentImage"]
    expect_error("unsupported_hypothesis", output)


def test_hypothesis_without_permitted_reference_is_rejected() -> None:
    output = supported_output()
    output["sources"] = []
    expect_error("unsupported_hypothesis", output)


@pytest.mark.parametrize(
    "evidence",
    [
        "CommandLine",
        "CommandLine: -EncodedCommand",
        "CommandLine: powershell.exe -EncodedCommand SQBFAFgA",
        "CommandLine contains -EncodedCommand",
        "CommandLine contains SQBFAFgA",
    ],
)
def test_grounded_field_value_evidence_is_accepted(evidence: str) -> None:
    output = supported_output()
    output["hypotheses"][0]["evidence"] = [evidence]
    report, _ = run_report(output)
    assert report.hypotheses[0].evidence == [evidence]


@pytest.mark.parametrize(
    "evidence",
    [
        "ParentImage",
        "CommandLine contains not-in-the-alert",
        "CommandLine: not-in-the-alert",
        "CommandLine contains ",
        "CommandLine: ",
        "The CommandLine is suspicious",
        "CommandLine contains -EncodedCommand and more",
        "CommandLine = SQBFAFgA",
    ],
)
def test_ungrounded_hypothesis_evidence_is_rejected(evidence: str) -> None:
    output = supported_output()
    output["hypotheses"][0]["evidence"] = [evidence]
    expect_error("unsupported_hypothesis", output)


def test_dotted_field_evidence_is_grounded() -> None:
    alert = {"network": {"destination_port": 443}}
    output = supported_output()
    output["observed_facts"] = [{"field": "network.destination_port", "value": "443"}]
    output["hypotheses"][0]["evidence"] = ["network.destination_port: 443"]
    report, _ = run_report(output, alert=alert)
    assert report.hypotheses[0].evidence == ["network.destination_port: 443"]


# ---------------------------------------------------------------------------
# Sigma is context, never an evaluated match
# ---------------------------------------------------------------------------


def test_sigma_citation_is_refused_as_an_unevaluated_detection() -> None:
    output = supported_output()
    output["sources"] = [
        {
            "type": "sigma",
            "id": SIGMA_REFERENCE["id"],
            "version": SIGMA_REFERENCE["version"],
        }
    ]
    expect_error("unevaluated_sigma", output, references=(ATTACK_REFERENCE, SIGMA_REFERENCE))


def test_sigma_reference_alone_does_not_create_a_detection() -> None:
    report, _ = run_report(abstained_output(), references=(SIGMA_REFERENCE,))
    assert report.abstained is True
    assert report.hypotheses == []
    assert report.sources == []


# ---------------------------------------------------------------------------
# Provider failures stay technical failures
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("code", ["unavailable", "timeout", "invalid_output"])
def test_provider_errors_keep_their_sanitized_code(code: ErrorCode) -> None:
    provider = FakeProvider(ProviderError(code))
    with pytest.raises(ProviderError) as excinfo:
        run_report(supported_output(), provider=provider)
    assert excinfo.value.code == code
    assert str(excinfo.value) == PROVIDER_ERROR_MESSAGES[code]


def test_disabled_provider_is_a_technical_failure_not_an_abstention() -> None:
    with pytest.raises(ProviderError) as excinfo:
        asyncio.run(
            generate_report(
                ALERT,
                provider=DisabledProvider(),
                corpus=FakeCorpus(),
                references=(ATTACK_REFERENCE,),
            )
        )
    assert excinfo.value.code == "provider_disabled"
    assert str(excinfo.value) == PROVIDER_ERROR_MESSAGES["provider_disabled"]


def test_malformed_provider_output_is_a_generation_error() -> None:
    expect_error("invalid_model_output", {"summary": "not-a-model"})


# ---------------------------------------------------------------------------
# Metadata provenance and input immutability
# ---------------------------------------------------------------------------


def test_metadata_is_server_generated_and_inputs_are_not_mutated() -> None:
    alert = copy.deepcopy(ALERT)
    references = [copy.deepcopy(ATTACK_REFERENCE)]
    original_alert = copy.deepcopy(alert)
    original_references = copy.deepcopy(references)

    first, _ = run_report(supported_output(), alert=alert, references=references)
    second, _ = run_report(supported_output(), alert=alert, references=references)

    assert alert == original_alert
    assert references == original_references
    assert first.input_hash == second.input_hash == hash_alert(original_alert)
    assert first.report_id != second.report_id
    UUID(first.report_id)
    assert first.created_at.tzinfo is not None
    assert first.created_at.utcoffset() == timedelta(0)
    assert first.pipeline_version == PipelineVersion(
        model="fake-model",
        prompt_version=PROMPT_VERSION,
        corpus_version="20.0",
    )


def test_pipeline_version_uses_the_provider_model_identifier() -> None:
    provider = FakeProvider(supported_output(), model="qwen3-test")
    report, _ = run_report(supported_output(), provider=provider)
    assert report.pipeline_version.model == "qwen3-test"


# ---------------------------------------------------------------------------
# Deterministic abstention
# ---------------------------------------------------------------------------


def test_insufficient_evidence_returns_deterministic_abstention_without_a_model_call() -> None:
    decision = evidence_decision(
        EvidenceStatus.WEAK,
        sufficient=False,
        reason=ApiBilingualText(
            fr="Preuves insuffisantes : score faible.",
            en="Insufficient evidence: low score.",
        ),
    )
    provider = FakeProvider(supported_output())
    report, _ = run_report(
        supported_output(),
        provider=provider,
        evidence=decision,
        known_gaps=["Command line missing", "Command line missing"],
    )

    assert provider.calls == []
    assert report.abstained is True
    assert report.hypotheses == []
    assert report.sources == []
    assert report.abstention_reason == decision.reason
    assert report.pipeline_version == PipelineVersion(
        model=DETERMINISTIC_MODEL,
        prompt_version=PROMPT_VERSION,
        corpus_version="20.0",
    )
    assert report.observed_facts
    assert report.recommendations
    assert all(item.requires_analyst_approval is True for item in report.recommendations)
    assert [item.fr for item in report.missing_evidence] == ["Command line missing"]
    assert IncidentReport.model_validate_json(report.model_dump_json()) == report


def test_deterministic_abstention_flattens_nested_alert_facts() -> None:
    alert = {"network": {"destination_port": 443}, "items": ["a"]}
    decision = evidence_decision(EvidenceStatus.NONE, sufficient=False, reason=None)
    report, _ = run_report(abstained_output(), alert=alert, evidence=decision)

    assert [(fact.field, fact.value) for fact in report.observed_facts] == [
        ("network.destination_port", "443"),
        ("items.0", "a"),
    ]


@pytest.mark.parametrize(
    "alert",
    [
        {"a.b": "literal", "a": {"b": "nested"}},
        {"a.0": "literal", "a": ["nested"]},
        {"a.b": {}, "a": {"b": "nested"}},
        {"a.b": [], "a": {"b": "nested"}},
        {"a.b": "literal", "a": {"b": {}}},
        {"a.0": {}, "a": ["nested"]},
        {"a.b": {}, "a": {"b": "{}"}},
        {"a.b": {}, "a": {"b": {}}},
        {"a": {"b": "nested"}, "a.b": {}},
    ],
)
def test_deterministic_abstention_rejects_ambiguous_flattened_paths(
    alert: dict[str, Any],
) -> None:
    decision = evidence_decision(EvidenceStatus.WEAK, sufficient=False, reason=None)
    provider = FakeProvider(abstained_output())

    with pytest.raises(ReportGenerationError) as excinfo:
        run_report(abstained_output(), alert=alert, evidence=decision, provider=provider)

    assert excinfo.value.code == "invalid_input"
    assert str(excinfo.value) == ERROR_MESSAGES["invalid_input"]
    assert provider.calls == []


@pytest.mark.parametrize(
    "alert",
    [
        {"a.b": {"c": "literal child"}},
        {"a.b": ["literal child"]},
        {"a": {"b.c": "nested dotted key"}},
        {"a": {"b.c": ["nested dotted key"]}},
    ],
)
def test_deterministic_abstention_rejects_unresolvable_fact_paths(
    alert: dict[str, Any],
) -> None:
    decision = evidence_decision(EvidenceStatus.NONE, sufficient=False, reason=None)
    provider = FakeProvider(abstained_output())

    with pytest.raises(ReportGenerationError) as excinfo:
        run_report(abstained_output(), alert=alert, evidence=decision, provider=provider)

    assert excinfo.value.code == "invalid_input"
    assert str(excinfo.value) == ERROR_MESSAGES["invalid_input"]
    assert provider.calls == []


@pytest.mark.parametrize(
    ("alert", "expected"),
    [
        ({"a.b": "literal"}, [("a.b", "literal")]),
        (
            {"a": {"b": "nested"}, "a.bc": "literal"},
            [("a.b", "nested"), ("a.bc", "literal")],
        ),
        (
            {"a.b.c": "literal", "a": {"b": "nested"}},
            [("a.b.c", "literal"), ("a.b", "nested")],
        ),
        (
            {"items": [{"id": 1}, {"id": 2}], "enabled": True},
            [("items.0.id", "1"), ("items.1.id", "2"), ("enabled", "true")],
        ),
    ],
)
def test_deterministic_abstention_preserves_resolvable_fact_paths(
    alert: dict[str, Any], expected: list[tuple[str, str]]
) -> None:
    decision = evidence_decision(EvidenceStatus.NONE, sufficient=False, reason=None)
    provider = FakeProvider(abstained_output())

    report, _ = run_report(abstained_output(), alert=alert, evidence=decision, provider=provider)

    assert [(fact.field, fact.value) for fact in report.observed_facts] == expected
    assert report.abstained is True
    assert provider.calls == []


def test_deterministic_abstention_on_empty_alert_reports_no_observable_facts() -> None:
    decision = evidence_decision(EvidenceStatus.NONE, sufficient=False, reason=None)
    report, _ = run_report(abstained_output(), alert={}, evidence=decision)

    assert report.observed_facts == []
    assert any("Aucun champ" in item.fr for item in report.missing_evidence)


def test_deterministic_abstention_without_evidence_reason_uses_fixed_text() -> None:
    decision = evidence_decision(EvidenceStatus.NONE, sufficient=False, reason=None)
    report, _ = run_report(abstained_output(), evidence=decision)

    assert report.abstention_reason is not None
    assert report.abstention_reason.fr
    assert report.abstention_reason.en


def test_supported_evidence_decision_allows_generation() -> None:
    decision = evidence_decision(EvidenceStatus.SUPPORTED, sufficient=True, reason=None)
    report, provider = run_report(supported_output(), evidence=decision)

    assert provider.calls
    assert report.abstained is False


def test_unassessed_evidence_allows_generation_but_requires_exact_citations() -> None:
    report, provider = run_report(supported_output(), evidence=None)
    assert provider.calls
    assert report.abstained is False
    assert report.sources[0].id == "T1059.001"

    wrong_version = supported_output()
    wrong_version["sources"][0]["version"] = "19.0"
    expect_error("invalid_citation", wrong_version, evidence=None)


# ---------------------------------------------------------------------------
# Caller input validation
# ---------------------------------------------------------------------------


def test_reference_without_a_version_is_rejected() -> None:
    reference = {"type": "attack", "id": "T1059.001"}
    expect_error("invalid_reference_context", supported_output(), references=(reference,))


def test_reference_with_unknown_type_is_rejected() -> None:
    reference = {"type": "other", "id": "X", "version": "1"}
    expect_error("invalid_reference_context", supported_output(), references=(reference,))


@pytest.mark.parametrize("bad_type", [[], {}])
def test_reference_with_non_string_type_is_rejected(bad_type: Any) -> None:
    reference = {"type": bad_type, "id": "T1059.001", "version": "20.0"}
    expect_error("invalid_reference_context", supported_output(), references=(reference,))


def test_empty_corpus_version_is_rejected() -> None:
    expect_error("invalid_corpus", supported_output(), corpus=FakeCorpus(version=" "))


def test_corpus_entry_without_official_name_is_rejected() -> None:
    corpus = FakeCorpus({"T1059.001": AttackTechnique(id="T1059.001", name=" ", version="20.0")})
    expect_error("invalid_corpus", supported_output(), corpus=corpus)


# ---------------------------------------------------------------------------
# Facts, hypotheses and missing evidence stay separate
# ---------------------------------------------------------------------------


def test_missing_evidence_is_not_used_as_an_observed_fact() -> None:
    output = supported_output()
    output["observed_facts"].append(
        {"field": "missing_evidence", "value": "No memory dump was observed"}
    )
    expect_error("invalid_observed_facts", output)


def test_hypothesis_ids_are_not_observed_facts() -> None:
    output = supported_output()
    output["observed_facts"].append({"field": "mitre_id", "value": "T1059.001"})
    expect_error("invalid_observed_facts", output)


def test_facts_hypotheses_and_missing_evidence_stay_in_their_sections() -> None:
    report, _ = run_report(supported_output())

    assert [fact.field for fact in report.observed_facts] == ["CommandLine", "Image"]
    assert [hypothesis.mitre_id for hypothesis in report.hypotheses] == ["T1059.001"]
    assert [item.en for item in report.missing_evidence] == [
        "The decoded command is not known yet."
    ]


def test_generation_errors_do_not_leak_alert_values() -> None:
    output = supported_output()
    output["observed_facts"][0]["value"] = "leaked-secret-value"
    error = expect_error("invalid_observed_facts", output)

    assert "leaked-secret-value" not in str(error)
    assert "SQBFAFgA" not in str(error)


# ---------------------------------------------------------------------------
# Compatibility with the preserved S4-02 outputs
# ---------------------------------------------------------------------------


def _saved_corpus(output: Mapping[str, Any]) -> FakeCorpus:
    """A corpus matching the saved outputs, isolating the evidence-format rule.

    The saved hypotheses use short display names ("PowerShell", "LSASS
    Memory"), so this fixture mirrors them instead of claiming they are the
    official ATT&CK names. Official-name grounding is covered by the dedicated
    corpus tests above.
    """
    versions = {source["id"]: source["version"] for source in output["sources"]}
    techniques = {
        hypothesis["mitre_id"]: AttackTechnique(
            id=hypothesis["mitre_id"],
            name=hypothesis["mitre_name"],
            version=versions[hypothesis["mitre_id"]],
        )
        for hypothesis in output["hypotheses"]
    }
    return FakeCorpus(techniques, version=next(iter(versions.values()), "1.0"))


def test_saved_s4_02_results_are_the_preserved_0_3_3_artifacts() -> None:
    assert SAVED_RESULTS["prompt_version"] == "0.3.3"
    assert SAVED_RESULTS["case_count"] == 5
    supported = [case for case in SAVED_RESULTS["cases"] if case["output"]["hypotheses"]]
    abstained = [case for case in SAVED_RESULTS["cases"] if not case["output"]["hypotheses"]]
    assert len(supported) == 3
    assert len(abstained) == 2


@pytest.mark.parametrize(
    "case_id",
    [case["id"] for case in SAVED_RESULTS["cases"]],
)
def test_saved_s4_02_output_replays_through_generate_report(case_id: str) -> None:
    """The 0.3.3 evidence strings use the 0.3.4 forms and remain grounded."""
    saved = next(case for case in SAVED_RESULTS["cases"] if case["id"] == case_id)
    fixture = SAVED_CASES[case_id]
    output = saved["output"]

    report, provider = run_report(
        output,
        alert=fixture["alert"],
        references=tuple(fixture["retrieved_references"]),
        known_gaps=tuple(fixture["known_gaps"]),
        corpus=_saved_corpus(output),
        provider=FakeProvider(output, model=saved["model"]),
    )

    assert provider.calls
    assert report.abstained is output["abstained"]
    assert report.abstained is (not output["hypotheses"])
    assert [source.model_dump() for source in report.sources] == output["sources"]
    assert [hypothesis.mitre_id for hypothesis in report.hypotheses] == [
        hypothesis["mitre_id"] for hypothesis in output["hypotheses"]
    ]
    assert [hypothesis.evidence for hypothesis in report.hypotheses] == [
        hypothesis["evidence"] for hypothesis in output["hypotheses"]
    ]
    assert report.pipeline_version.prompt_version == PROMPT_VERSION
    assert IncidentReport.model_validate_json(report.model_dump_json()) == report
