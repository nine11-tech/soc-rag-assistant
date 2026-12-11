"""Technique-specific access-plan wording and two-artifact authorization, offline."""

import asyncio
import copy
import json
from typing import Any

import httpx
import pytest
from jsonschema import Draft202012Validator

from api.schemas import Source
from generation.compact import COMPACT_VERSION, generate_compact_report
from generation.provider import LlamaCppProvider, ProviderError, ProviderSettings
from generation.report import AttackTechnique
from guardrails.provenance import check_report_provenance
from tests.generation.test_compact import StubProvider
from tests.generation.test_report import TECHNIQUES, FakeCorpus

ALERT = {
    "EventID": 10,
    "SourceImage": r"C:\Windows\System32\rundll32.exe",
    "TargetImage": r"C:\Windows\System32\lsass.exe",
    "GrantedAccess": "0x1010",
    "CallTrace": r"C:\Windows\System32\comsvcs.dll+5a2b1|C:\Windows\System32\rundll32.exe+3b7a",
}
REFERENCE = {"type": "attack", "id": "T1218.011", "version": "20.0"}
CORPUS = FakeCorpus(
    {
        **TECHNIQUES,
        "T1218.011": AttackTechnique(id="T1218.011", name="Rundll32", version="20.0"),
    }
)


def plan(evidence: list[str] | None = None, confidence: str = "low") -> dict[str, Any]:
    return {
        "hypotheses": [
            {
                "mitre_id": "T1218.011",
                "confidence": confidence,
                "evidence": ["f1", "f4"] if evidence is None else evidence,
            }
        ]
    }


def generate(alert: dict[str, Any], provider: StubProvider, **kwargs: Any) -> Any:
    return asyncio.run(
        generate_compact_report(
            alert, provider=provider, corpus=CORPUS, references=[REFERENCE], **kwargs
        )
    )


def test_rundll32_rationale_gaps_and_advice_are_specific_and_equivalent() -> None:
    provider = StubProvider(plan())
    report = generate(ALERT, provider)
    hypothesis = report.hypotheses[0]
    assert hypothesis.evidence == ["SourceImage", "CallTrace"]
    assert hypothesis.confidence == "low"
    assert "possible exécution par procuration via Rundll32" in hypothesis.justification.fr
    assert "possible Rundll32 proxy execution" in hypothesis.justification.en
    assert "l'intention ne sont pas confirmés" in hypothesis.justification.fr
    assert "intent are unconfirmed" in hypothesis.justification.en
    assert "ni tentative de lecture mémoire" in hypothesis.justification.fr
    assert "neither a memory-read attempt" in hypothesis.justification.en
    gap = report.missing_evidence[-1]
    action = report.recommendations[-1].action
    for fr, en in (
        ("ligne de commande source", "source command line"),
        ("DLL/export invoqué", "invoked DLL/export"),
        ("parent", "parent"),
        ("identité du binaire", "binary identity"),
        ("contexte d'autorisation", "authorization context"),
    ):
        assert fr in gap.fr and en in gap.en
        assert fr in action.fr and en in action.en
    assert all(r.priority == "low" and r.requires_analyst_approval for r in report.recommendations)
    assert "Genuine Windows LSASS identity is unverified" in report.summary.en
    assert report.pipeline_version.prompt_version == COMPACT_VERSION
    assert report.pipeline_version.model == "test-local-model"
    assert [(f.field, f.value) for f in report.observed_facts] == [
        (k, str(v)) for k, v in ALERT.items()
    ]
    assert check_report_provenance(report, alert=ALERT, references=[Source(**REFERENCE)]) == ()


@pytest.mark.parametrize(
    "change",
    [
        "source_only",
        "trace_only",
        "other_source",
        "trace_without_comsvcs",
        "trace_without_rundll32",
        "backup_module",
        "no_offsets",
        "invalid_offset",
        "free_message",
        "unrecognized_source_alias",
    ],
)
def test_incomplete_or_unrelated_artifacts_abstain_without_provider(change: str) -> None:
    alert: dict[str, Any] = copy.deepcopy(ALERT)
    if change == "source_only":
        del alert["CallTrace"]
    elif change == "trace_only":
        del alert["SourceImage"]
    elif change == "other_source":
        alert["SourceImage"] = "notepad.exe"
    elif change == "trace_without_comsvcs":
        alert["CallTrace"] = "rundll32.exe+123"
    elif change == "trace_without_rundll32":
        alert["CallTrace"] = "comsvcs.dll+123"
    elif change == "backup_module":
        alert["CallTrace"] = "comsvcs.dll.bak+123|rundll32.exe+456"
    elif change == "no_offsets":
        alert["CallTrace"] = "comsvcs.dll|rundll32.exe"
    elif change == "invalid_offset":
        alert["CallTrace"] = "comsvcs.dll+not-an-offset|rundll32.exe+456"
    elif change == "free_message":
        alert["Message"] = alert.pop("CallTrace")
    else:
        alert["source_image"] = alert.pop("SourceImage")
    provider = StubProvider(AssertionError("insufficient technique support must not generate"))
    report = generate(alert, provider)
    assert report.abstained and report.hypotheses == [] and report.sources == []
    assert provider.calls == [] and report.pipeline_version.model == "none-deterministic"


@pytest.mark.parametrize("excluded", ["SourceImage", "CallTrace", "all"])
def test_omitted_artifacts_cannot_authorize_the_candidate(excluded: str) -> None:
    authorized = [] if excluded == "all" else [k for k in ALERT if k != excluded]
    provider = StubProvider(AssertionError("must not widen the fitted-field scope"))
    report = generate(ALERT, provider, authorized_evidence_fields=authorized)
    assert report.abstained and provider.calls == []
    assert {f.field: f.value for f in report.observed_facts}["CallTrace"] == ALERT["CallTrace"]


@pytest.mark.parametrize("evidence", [["f1"], ["f4"], ["f1", "f2"], ["f4", "f4"], ["f999"]])
def test_selected_hypothesis_requires_both_distinct_authorized_artifacts(
    evidence: list[str],
) -> None:
    with pytest.raises(ProviderError) as error:
        generate(ALERT, StubProvider(plan(evidence)))
    assert error.value.code == "invalid_output"


@pytest.mark.parametrize("event", [10, 10.0, "1e1", 1, None])
@pytest.mark.parametrize("confidence", ["medium", "high"])
def test_bounded_rundll32_candidate_is_always_low_confidence(event: Any, confidence: str) -> None:
    alert: dict[str, Any] = {**ALERT, "EventID": event}
    if event is None:
        del alert["EventID"]
        # Fact indexes change, but the returned provider plan is still rejected.
        document = plan(["f0", "f3"], confidence)
    else:
        document = plan(confidence=confidence)
    with pytest.raises(ProviderError) as error:
        generate(alert, StubProvider(document))
    assert error.value.code == "invalid_output"


@pytest.mark.parametrize("spelling", ["upper", "mixed", "call_trace"])
def test_recognized_aliases_keep_exact_evidence_paths(spelling: str) -> None:
    names = (
        [key.upper() for key in ALERT]
        if spelling == "upper"
        else ["eVeNtId", "sOuRcEiMaGe", "tArGeTiMaGe", "gRaNtEdAcCeSs", "cAlLtRaCe"]
        if spelling == "mixed"
        else ["event_id", "SourceImage", "target_image", "granted_access", "call_trace"]
    )
    alert = dict(zip(names, ALERT.values(), strict=True))
    report = generate(alert, StubProvider(plan(["f4", "f1"])))
    assert report.hypotheses[0].evidence == [names[4], names[1]]


def test_model_can_abstain_and_cannot_supply_proxy_execution_prose() -> None:
    provider = StubProvider({"hypotheses": []})
    report = generate(ALERT, provider)
    assert report.abstained and len(provider.calls) == 1
    assert report.sources == [] and report.pipeline_version.model == "test-local-model"
    assert not any("Rundll32 abuse" in gap.en for gap in report.missing_evidence)
    document = plan()
    document["hypotheses"][0]["justification"] = {
        "fr": "Exécution malveillante confirmée.",
        "en": "Malicious proxy execution confirmed.",
    }
    with pytest.raises(ProviderError) as error:
        generate(ALERT, StubProvider(document))
    assert error.value.code == "invalid_output"


def test_untrusted_snippet_cannot_supply_missing_trace_support() -> None:
    alert = {k: v for k, v in ALERT.items() if k != "CallTrace"}
    provider = StubProvider(AssertionError("snippet is not observed trace evidence"))
    report = asyncio.run(
        generate_compact_report(
            alert,
            provider=provider,
            corpus=CORPUS,
            references=[{**REFERENCE, "snippet": ALERT["CallTrace"]}],
        )
    )
    assert report.abstained and provider.calls == []


def test_ineligible_rundll32_does_not_remove_a_supported_lsass_candidate() -> None:
    alert = {k: v for k, v in ALERT.items() if k != "CallTrace"}
    selected = {"hypotheses": [{"mitre_id": "T1003.001", "confidence": "low", "evidence": ["f2"]}]}
    references = [REFERENCE, {**REFERENCE, "id": "T1003.001"}]
    provider = StubProvider(selected)
    report = asyncio.run(
        generate_compact_report(alert, provider=provider, corpus=CORPUS, references=references)
    )
    assert not report.abstained and len(provider.calls) == 1
    assert report.hypotheses[0].mitre_id == "T1003.001"
    assert "conditional on verifying" in report.hypotheses[0].justification.en
    assert all(source.id != "T1218.011" for source in report.sources)
    assert not any("Rundll32 abuse" in gap.en for gap in report.missing_evidence)
    with pytest.raises(ProviderError) as error:
        asyncio.run(
            generate_compact_report(
                alert,
                provider=StubProvider(plan(["f1", "f2"])),
                corpus=CORPUS,
                references=references,
            )
        )
    assert error.value.code == "invalid_output"


def test_real_provider_transport_uses_the_two_artifact_selection_schema() -> None:
    calls = []

    def handle(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content)
        calls.append(payload)
        validator = Draft202012Validator(payload["response_format"]["json_schema"]["schema"])
        validator.validate(plan())
        assert not validator.is_valid(plan(["f1"]))
        assert not validator.is_valid(plan(confidence="high"))
        return httpx.Response(
            200,
            json={
                "model": "rundll32-test-model",
                "choices": [
                    {
                        "message": {"role": "assistant", "content": json.dumps(plan())},
                        "finish_reason": "stop",
                    }
                ],
            },
        )

    provider = LlamaCppProvider(
        ProviderSettings(provider="llama_cpp", model="rundll32-test-model"),
        transport=httpx.MockTransport(handle),
    )
    report = asyncio.run(
        generate_compact_report(ALERT, provider=provider, corpus=CORPUS, references=[REFERENCE])
    )
    assert len(calls) == 1 and not report.abstained
    assert report.pipeline_version.model == "rundll32-test-model"
    assert "possible Rundll32 proxy execution" in report.hypotheses[0].justification.en
