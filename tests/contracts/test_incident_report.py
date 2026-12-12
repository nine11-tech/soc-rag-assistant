"""S4-12: exercise the existing output contracts and real S4-03/S4-04 boundary.

Only the completion transport is simulated. The provider, generator, corpus
loader and reference validators run normally against synthetic local data.
These tests do not measure model quality or the future S4-07 API integration.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import httpx
import pytest
import yaml
from jsonschema import Draft202012Validator
from pydantic import ValidationError

from api.pipeline import hash_alert
from api.schemas import IncidentReport, RetrieveResult, Source
from generation.prompts import PROMPT_VERSION, TriageGenerationOutput
from generation.provider import LlamaCppProvider, ProviderError, ProviderSettings
from generation.report import DETERMINISTIC_MODEL, ReportGenerationError, generate_report
from guardrails.mitre_ids import TechniqueValidator
from guardrails.provenance import ProvenanceFinding, check_report_provenance
from knowledge_base.paths import MITRE_SOURCE, MITRE_SOURCE_MANIFEST
from knowledge_base.sources import sha256_file
from retrieval.no_evidence import assess_evidence

ALERT = {"CommandLine": "powershell.exe -EncodedCommand SYNTHETIC"}
REFERENCE = {"type": "attack", "id": "T1059.001", "version": "20.0"}
MODEL = "synthetic-contract-completion"
REASON = {"fr": "Preuves insuffisantes pour conclure.", "en": "Insufficient evidence to conclude."}
GENERATION_SCHEMA = Draft202012Validator(TriageGenerationOutput.model_json_schema())
REPORT_SCHEMA = Draft202012Validator(IncidentReport.model_json_schema())
BILINGUAL_PATHS = (
    "summary",
    "potential_impact",
    "hypotheses.0.justification",
    "recommendations.0.action",
    "missing_evidence.0",
    "benign_alternatives.0",
    "abstention_reason",
)


@pytest.fixture(autouse=True)
def forbid_network(monkeypatch: pytest.MonkeyPatch) -> None:
    async def forbidden(*args: Any, **kwargs: Any) -> httpx.Response:
        pytest.fail("Contract tests must not perform real network I/O")

    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", forbidden)


@pytest.fixture(scope="module")
def corpus(tmp_path_factory: pytest.TempPathFactory) -> TechniqueValidator:
    """Use the real pinned-corpus loader with the existing synthetic STIX fixture."""
    directory = tmp_path_factory.mktemp("report-contract-corpus")
    fixture = Path(__file__).resolve().parents[1] / "fixtures" / "synthetic_attack_stix.json"
    artifact = directory / MITRE_SOURCE.name
    artifact.write_bytes(fixture.read_bytes())
    manifest = yaml.safe_load(MITRE_SOURCE_MANIFEST.read_text(encoding="utf-8"))
    manifest["artifacts"][0].update(
        sha256=sha256_file(artifact), size_bytes=artifact.stat().st_size
    )
    manifest_path = directory / "manifest.yml"
    manifest_path.write_text(yaml.safe_dump(manifest), encoding="utf-8")
    return TechniqueValidator.from_pinned_corpus(manifest_path)


@pytest.fixture
def output() -> dict[str, Any]:
    return {
        "summary": {
            "fr": "Commande PowerShell encodée observée.",
            "en": "Encoded PowerShell observed.",
        },
        "observed_facts": [{"field": "CommandLine", "value": ALERT["CommandLine"]}],
        "hypotheses": [
            {
                "mitre_id": "T1059.001",
                "mitre_name": "Synthetic Child Technique",
                "confidence": "low",
                "justification": {"fr": "PowerShell est observé.", "en": "PowerShell is observed."},
                "evidence": ["CommandLine"],
            }
        ],
        "potential_impact": {"fr": "Exécution possible de code.", "en": "Possible code execution."},
        "recommendations": [
            {
                "action": {"fr": "Vérifier la commande.", "en": "Review the command."},
                "priority": "medium",
                "requires_analyst_approval": True,
            }
        ],
        "missing_evidence": [{"fr": "Origine inconnue.", "en": "Unknown origin."}],
        "benign_alternatives": [
            {"fr": "Administration légitime.", "en": "Legitimate administration."}
        ],
        "sources": [dict(REFERENCE)],
        "abstained": False,
        "abstention_reason": None,
    }


def node(value: Any, path: str) -> Any:
    """Locate a fixture object; dotted numeric components are list indexes."""
    for part in path.split(".") if path else ():
        value = value[int(part)] if part.isdecimal() else value[part]
    return value


def abstain(output: dict[str, Any]) -> None:
    output.update(hypotheses=[], sources=[], abstained=True, abstention_reason=dict(REASON))


def run_report(
    output: dict[str, Any],
    corpus: TechniqueValidator,
    *,
    references: list[dict[str, str]] | None = None,
) -> IncidentReport:
    """Run real JSON parsing, schema validation, generation and corpus lookup."""
    completion = {
        "model": MODEL,
        "choices": [
            {
                "message": {"role": "assistant", "content": json.dumps(output)},
                "finish_reason": "stop",
            }
        ],
    }
    provider = LlamaCppProvider(
        ProviderSettings(provider="llama_cpp", model=MODEL),
        transport=httpx.MockTransport(lambda _: httpx.Response(200, json=completion)),
    )
    return asyncio.run(
        generate_report(
            ALERT,
            provider=provider,
            corpus=corpus,
            references=[REFERENCE] if references is None else references,
        )
    )


@pytest.mark.parametrize("abstained", [False, True], ids=["supported", "abstained"])
def test_valid_output_crosses_generation_and_public_contracts(
    output: dict[str, Any], corpus: TechniqueValidator, abstained: bool
) -> None:
    if abstained:
        abstain(output)
    GENERATION_SCHEMA.validate(output)
    report = run_report(output, corpus)
    REPORT_SCHEMA.validate(report.model_dump(mode="json"))
    assert IncidentReport.model_validate_json(report.model_dump_json(), strict=True) == report
    assert report.abstained is abstained
    assert report.input_hash == hash_alert(ALERT)
    assert report.pipeline_version.model_dump() == {
        "model": MODEL,
        "prompt_version": PROMPT_VERSION,
        "corpus_version": corpus.version,
    }
    assert corpus.check_all(h.mitre_id for h in report.hypotheses) == (
        () if abstained else ("valid",)
    )
    assert (
        check_report_provenance(report, alert=ALERT, references=[Source.model_validate(REFERENCE)])
        == ()
    )
    assert all(r.requires_analyst_approval is True for r in report.recommendations)
    if abstained:
        assert report.hypotheses == []
        assert report.sources == []
        assert report.abstention_reason is not None
    else:
        assert report.abstention_reason is None


@pytest.mark.parametrize(
    "path",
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
        "observed_facts.0.field",
        "observed_facts.0.value",
        "hypotheses.0.mitre_id",
        "hypotheses.0.mitre_name",
        "hypotheses.0.confidence",
        "hypotheses.0.justification",
        "hypotheses.0.evidence",
        "recommendations.0.action",
        "recommendations.0.priority",
        "recommendations.0.requires_analyst_approval",
        "sources.0.type",
        "sources.0.id",
        "sources.0.version",
    ],
)
def test_missing_generated_fields_are_rejected(
    output: dict[str, Any], corpus: TechniqueValidator, path: str
) -> None:
    parent, _, key = path.rpartition(".")
    del node(output, parent)[key]
    assert any(error.validator == "required" for error in GENERATION_SCHEMA.iter_errors(output))
    with pytest.raises(ValidationError) as error:
        TriageGenerationOutput.model_validate(output, strict=True)
    location = tuple(int(p) if p.isdecimal() else p for p in path.split("."))
    assert any(e["type"] == "missing" and e["loc"] == location for e in error.value.errors())
    with pytest.raises(ProviderError) as refused:
        run_report(output, corpus)
    assert refused.value.code == "invalid_output"


@pytest.mark.parametrize(
    "path",
    [
        "report_id",
        "created_at",
        "input_hash",
        "summary",
        "observed_facts",
        "hypotheses",
        "potential_impact",
        "recommendations",
        "missing_evidence",
        "benign_alternatives",
        "sources",
        "abstained",
        "pipeline_version",
        "pipeline_version.model",
        "pipeline_version.prompt_version",
        "pipeline_version.corpus_version",
    ],
)
def test_public_report_requires_generated_content_and_server_metadata(
    output: dict[str, Any], corpus: TechniqueValidator, path: str
) -> None:
    payload = run_report(output, corpus).model_dump(mode="json")
    parent, _, key = path.rpartition(".")
    del node(payload, parent)[key]
    assert any(error.validator == "required" for error in REPORT_SCHEMA.iter_errors(payload))
    with pytest.raises(ValidationError):
        IncidentReport.model_validate_json(json.dumps(payload), strict=True)


@pytest.mark.parametrize(
    "path,value",
    [
        ("summary", "plain text"),
        ("observed_facts", {}),
        ("observed_facts.0.value", 42),
        ("hypotheses", {}),
        ("hypotheses.0.evidence", "CommandLine"),
        ("hypotheses.0.evidence", [42]),
        ("hypotheses.0.confidence", "certain"),
        ("recommendations", {}),
        ("recommendations.0.priority", "urgent"),
        ("recommendations.0.requires_analyst_approval", False),
        ("recommendations.0.requires_analyst_approval", "true"),
        ("recommendations.0.requires_analyst_approval", 1),
        ("missing_evidence", ["untranslated"]),
        ("benign_alternatives", ["untranslated"]),
        ("sources", {}),
        ("sources.0.version", 20),
        ("abstained", "false"),
        ("abstained", 0),
        ("abstention_reason", "plain text"),
        ("hypotheses.0.mitre_id", "t1059.001"),
        ("hypotheses.0.mitre_id", "T1059.01"),
        ("hypotheses.0.mitre_id", "T1059.001 trailing"),
    ],
)
def test_wrong_types_literals_and_malformed_ids_are_rejected_at_provider_boundary(
    output: dict[str, Any], corpus: TechniqueValidator, path: str, value: Any
) -> None:
    parent, _, key = path.rpartition(".")
    node(output, parent)[key] = value
    assert not GENERATION_SCHEMA.is_valid(output)
    with pytest.raises(ProviderError) as error:
        run_report(output, corpus)
    assert error.value.code == "invalid_output"


@pytest.mark.parametrize(
    "path",
    ["", "observed_facts.0", "hypotheses.0", "recommendations.0", "sources.0", *BILINGUAL_PATHS],
)
def test_extra_generated_fields_are_forbidden_in_every_object(
    output: dict[str, Any], corpus: TechniqueValidator, path: str
) -> None:
    if path == "abstention_reason":
        abstain(output)
    node(output, path)["unexpected"] = "synthetic-extra"
    # Optional bilingual text is wrapped in JSON Schema anyOf, so its outer
    # error is anyOf rather than additionalProperties.
    assert not GENERATION_SCHEMA.is_valid(output)
    with pytest.raises(ValidationError) as invalid:
        TriageGenerationOutput.model_validate(output, strict=True)
    assert any(error["type"] == "extra_forbidden" for error in invalid.value.errors())
    with pytest.raises(ProviderError) as error:
        run_report(output, corpus)
    assert error.value.code == "invalid_output"


@pytest.mark.parametrize("field", ["report_id", "created_at", "input_hash", "pipeline_version"])
def test_generated_output_cannot_supply_server_metadata(
    output: dict[str, Any], corpus: TechniqueValidator, field: str
) -> None:
    output[field] = "synthetic-model-metadata"
    with pytest.raises(ProviderError) as error:
        run_report(output, corpus)
    assert error.value.code == "invalid_output"


@pytest.mark.parametrize("path", BILINGUAL_PATHS)
@pytest.mark.parametrize("language", ["fr", "en"])
@pytest.mark.parametrize("change", ["missing", "wrong_type", "blank"])
def test_every_generated_text_requires_both_populated_languages(
    output: dict[str, Any], corpus: TechniqueValidator, path: str, language: str, change: str
) -> None:
    if path == "abstention_reason":
        abstain(output)
    text = node(output, path)
    if change == "missing":
        del text[language]
    else:
        text[language] = 42 if change == "wrong_type" else " \t "
    if change == "blank":
        # Nonempty wording is a generator rule, not a JSON/Pydantic schema rule.
        GENERATION_SCHEMA.validate(output)
        TriageGenerationOutput.model_validate(output, strict=True)
        with pytest.raises(ReportGenerationError) as error:
            run_report(output, corpus)
        assert error.value.code == "invalid_model_output"
    else:
        assert not GENERATION_SCHEMA.is_valid(output)
        with pytest.raises(ProviderError) as refused:
            run_report(output, corpus)
        assert refused.value.code == "invalid_output"


@pytest.mark.parametrize(
    "change",
    [
        "hypotheses_and_abstained",
        "supported_with_reason",
        "empty_supported",
        "no_reason",
        "sources",
    ],
)
def test_schema_valid_but_contradictory_abstentions_are_rejected(
    output: dict[str, Any], corpus: TechniqueValidator, change: str
) -> None:
    if change == "hypotheses_and_abstained":
        output["abstained"] = True
    elif change == "supported_with_reason":
        output["abstention_reason"] = dict(REASON)
    else:
        abstain(output)
        if change == "empty_supported":
            output.update(abstained=False, abstention_reason=None)
        elif change == "no_reason":
            del output["abstention_reason"]
        else:
            output["sources"] = [dict(REFERENCE)]
    GENERATION_SCHEMA.validate(output)
    TriageGenerationOutput.model_validate(output, strict=True)
    with pytest.raises(ReportGenerationError) as error:
        run_report(output, corpus)
    assert error.value.code == "inconsistent_report"


@pytest.mark.parametrize(
    "mitre_id,status", [("T9999", "unknown"), ("T1105", "inactive"), ("T1197", "inactive")]
)
def test_schema_valid_ids_must_resolve_to_active_corpus_entries(
    output: dict[str, Any], corpus: TechniqueValidator, mitre_id: str, status: str
) -> None:
    output["hypotheses"][0]["mitre_id"] = mitre_id
    output["sources"][0]["id"] = mitre_id
    GENERATION_SCHEMA.validate(output)
    TriageGenerationOutput.model_validate(output, strict=True)
    assert corpus.check(mitre_id) == status
    with pytest.raises(ReportGenerationError) as error:
        run_report(output, corpus, references=output["sources"])
    assert error.value.code == "unknown_technique"


@pytest.mark.parametrize(
    "change,code",
    [
        ("not_retrieved", "invalid_citation"),
        ("wrong_version", "invalid_citation"),
        ("unknown_but_retrieved", "unknown_technique"),
        ("missing", "unsupported_hypothesis"),
        ("sigma", "unevaluated_sigma"),
    ],
)
def test_schema_valid_citations_require_reference_and_corpus_resolution(
    output: dict[str, Any], corpus: TechniqueValidator, change: str, code: str
) -> None:
    references = [dict(REFERENCE)]
    if change == "not_retrieved":
        references = []
    elif change == "wrong_version":
        output["sources"][0]["version"] = "wrong-version"
        references = output["sources"]
    elif change == "unknown_but_retrieved":
        output["sources"][0]["id"] = "T9999"
        references = output["sources"]
    elif change == "missing":
        output["sources"] = []
    else:
        output["sources"].append({"type": "sigma", "id": "synthetic-rule", "version": "test"})
        references = output["sources"]
    GENERATION_SCHEMA.validate(output)
    TriageGenerationOutput.model_validate(output, strict=True)
    with pytest.raises(ReportGenerationError) as error:
        run_report(output, corpus, references=references)
    assert error.value.code == code


def test_public_schema_alone_does_not_resolve_citations(
    output: dict[str, Any], corpus: TechniqueValidator
) -> None:
    payload = run_report(output, corpus).model_dump(mode="json")
    payload["sources"][0]["id"] = "T9999"
    REPORT_SCHEMA.validate(payload)
    report = IncidentReport.model_validate_json(json.dumps(payload), strict=True)
    assert check_report_provenance(
        report, alert=ALERT, references=[Source.model_validate(REFERENCE)]
    ) == (
        ProvenanceFinding("sources[0]", "unresolved_citation"),
        ProvenanceFinding("hypotheses[0]", "missing_attack_citation"),
    )


@pytest.mark.parametrize("weak", [False, True], ids=["no_evidence", "weak_evidence"])
def test_evidence_gate_abstention_never_calls_completion_transport(
    corpus: TechniqueValidator, weak: bool
) -> None:
    def forbidden(request: httpx.Request) -> httpx.Response:
        pytest.fail("Insufficient evidence must bypass model generation")

    results = (
        [
            RetrieveResult.model_validate(
                dict(
                    REFERENCE,
                    rank=1,
                    title="Synthetic reference",
                    score=0.4,
                    snippet="Synthetic",
                    tags=[],
                )
            )
        ]
        if weak
        else []
    )
    decision = assess_evidence(results, evidence_text=ALERT["CommandLine"])
    assert decision.sufficient is False
    provider = LlamaCppProvider(
        ProviderSettings(provider="llama_cpp", model=MODEL),
        transport=httpx.MockTransport(forbidden),
    )
    report = asyncio.run(
        generate_report(ALERT, provider=provider, corpus=corpus, evidence=decision)
    )
    REPORT_SCHEMA.validate(report.model_dump(mode="json"))
    assert report.abstained is True
    assert report.hypotheses == []
    assert report.sources == []
    assert report.abstention_reason == decision.reason
    assert report.pipeline_version.model == DETERMINISTIC_MODEL
    assert all(r.requires_analyst_approval is True for r in report.recommendations)
    assert check_report_provenance(report, alert=ALERT, references=[]) == ()
