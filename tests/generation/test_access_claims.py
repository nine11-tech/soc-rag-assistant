"""Access-only generation uses a selection plan, never repairs model prose."""

import asyncio
import copy
import json
from typing import Any

import httpx
import pytest
from jsonschema import Draft202012Validator

from api.schemas import BilingualText, Source
from generation.compact import COMPACT_VERSION, generate_compact_report
from generation.provider import LlamaCppProvider, ProviderError, ProviderSettings
from generation.report import ReportGenerationError
from guardrails.provenance import check_report_provenance
from tests.generation.test_compact import StubProvider
from tests.generation.test_report import FakeCorpus

ALERT = {
    "EventID": 10,
    "SourceImage": "rundll32.exe",
    "TargetImage": "C:\\Windows\\System32\\lsass.exe",
    "GrantedAccess": "0x1010",
}
REFERENCE = {"type": "attack", "id": "T1003.001", "version": "20.0"}


def plan() -> dict[str, Any]:
    return {
        "hypotheses": [{"mitre_id": "T1003.001", "confidence": "low", "evidence": ["f2", "f3"]}]
    }


def run(document: dict[str, Any], **kwargs: Any) -> tuple[Any, StubProvider]:
    provider = StubProvider(document)
    report = asyncio.run(
        generate_compact_report(
            ALERT, provider=provider, corpus=FakeCorpus(), references=[REFERENCE], **kwargs
        )
    )
    return report, provider


def test_access_plan_has_no_model_authored_claim_slots() -> None:
    report, provider = run(plan())
    schema = provider.calls[0]["schema"]
    assert set(schema["properties"]) == {"hypotheses"}
    assert set(schema["$defs"]["_AccessChoice"]["oneOf"][0]["properties"]) == {
        "mitre_id",
        "confidence",
        "evidence",
    }
    assert "ni tentative de lecture mémoire" in report.hypotheses[0].justification.fr
    assert "neither a memory-read attempt" in report.hypotheses[0].justification.en
    assert report.hypotheses[0].confidence == "low"
    assert report.pipeline_version.model == "test-local-model"
    assert report.pipeline_version.prompt_version == COMPACT_VERSION
    assert report.missing_evidence[0].en.startswith("Independent telemetry")
    assert report.potential_impact.en.startswith("If credential exposure")
    assert all(r.requires_analyst_approval for r in report.recommendations)
    assert [(f.field, f.value) for f in report.observed_facts][-1] == ("GrantedAccess", "0x1010")
    assert check_report_provenance(report, alert=ALERT, references=[Source(**REFERENCE)]) == ()


@pytest.mark.parametrize(
    "field",
    [
        "summary",
        "potential_impact",
        "recommendations",
        "missing_evidence",
        "benign_alternatives",
        "abstention_reason",
    ],
)
@pytest.mark.parametrize(
    "claim", ["Attempted reading of LSASS memory.", "Lecture mémoire réussie de LSASS."]
)
def test_unrequested_prose_is_rejected_instead_of_rewritten(field: str, claim: str) -> None:
    document = plan()
    document[field] = {"fr": claim, "en": claim}
    with pytest.raises(ProviderError) as error:
        run(document)
    assert error.value.code == "invalid_output"


def test_hypothesis_read_attempt_claim_is_rejected_even_with_valid_ids() -> None:
    document = plan()
    document["hypotheses"][0]["justification"] = {
        "fr": "Le programme a tenté de lire la mémoire.",
        "en": "The program attempted to read memory.",
    }
    with pytest.raises(ProviderError) as error:
        run(document)
    assert error.value.code == "invalid_output"


@pytest.mark.parametrize("change", ["medium", "invented_fact", "no_anchor", "duplicate"])
def test_existing_guards_remain_authoritative(change: str) -> None:
    document = plan()
    if change == "medium":
        document["hypotheses"][0]["confidence"] = "medium"
    elif change == "invented_fact":
        document["hypotheses"][0]["evidence"] = ["f999"]
    elif change == "no_anchor":
        document["hypotheses"][0]["evidence"] = ["f3"]
    else:
        document["hypotheses"][0]["evidence"] = ["f2", "f2"]
    with pytest.raises((ProviderError, ReportGenerationError)):
        run(document)


def test_model_can_abstain_without_fake_or_retry() -> None:
    report, provider = run({"hypotheses": []})
    assert len(provider.calls) == 1 and report.abstained and report.sources == []
    assert report.abstention_reason.fr.startswith("Preuves insuffisantes")
    assert report.abstention_reason.en.startswith("Insufficient evidence")
    assert report.pipeline_version.model == "test-local-model"


def test_timeout_is_propagated_without_replacement_report() -> None:
    failure = ProviderError("timeout")
    provider = StubProvider(failure)
    with pytest.raises(ProviderError) as error:
        asyncio.run(
            generate_compact_report(
                ALERT, provider=provider, corpus=FakeCorpus(), references=[REFERENCE]
            )
        )
    assert error.value is failure and len(provider.calls) == 1


def test_excluded_target_does_not_reenter_model_or_bounded_mode() -> None:
    provider = StubProvider(AssertionError("must not call"))
    report = asyncio.run(
        generate_compact_report(
            ALERT,
            provider=provider,
            corpus=FakeCorpus(),
            references=[REFERENCE],
            authorized_evidence_fields=["SourceImage", "GrantedAccess"],
        )
    )
    assert provider.calls == [] and report.abstained


def test_caller_gaps_need_localization_before_access_plan_inference() -> None:
    provider = StubProvider(AssertionError("must not call"))
    with pytest.raises(ReportGenerationError) as error:
        asyncio.run(
            generate_compact_report(
                ALERT,
                provider=provider,
                corpus=FakeCorpus(),
                references=[REFERENCE],
                known_gaps=["Untranslated unknown gap."],
            )
        )
    assert error.value.code == "invalid_input" and provider.calls == []
    pair = BilingualText(
        fr="Le contexte d'autorisation est inconnu.", en="Authorization context is unknown."
    )
    report, _ = run(plan(), known_gaps=[pair])
    assert pair in report.missing_evidence


def test_actual_provider_request_and_validation_use_selection_schema() -> None:
    requests = []

    def handle(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        requests.append(body)
        Draft202012Validator(body["response_format"]["json_schema"]["schema"]).validate(plan())
        return httpx.Response(
            200,
            json={
                "model": "test-local-model",
                "choices": [
                    {
                        "message": {"role": "assistant", "content": json.dumps(plan())},
                        "finish_reason": "stop",
                    }
                ],
            },
        )

    provider = LlamaCppProvider(
        ProviderSettings(provider="llama_cpp", model="test-local-model"),
        transport=httpx.MockTransport(handle),
    )
    report = asyncio.run(
        generate_compact_report(
            ALERT, provider=provider, corpus=FakeCorpus(), references=[REFERENCE]
        )
    )
    assert not report.abstained and len(requests) == 1


@pytest.mark.parametrize(
    "target,mask,event",
    [
        ("notlsass.exe", "0x1010", 10),
        ("lsass.exe", "", 1),
        ("lsass.exe.bak", "0x1010", 10),
        ("lsass.exe", "null", 1),
        ("lsass.exe", "not-an-access-mask", 1),
    ],
)
def test_guard_does_not_claim_unrelated_targets_are_lsass(
    target: str, mask: str, event: int
) -> None:
    from generation.access_claims import is_lsass_access_context

    facts = {
        "f1": {"field": "TargetImage", "value": target},
        "f2": {"field": "GrantedAccess", "value": mask},
    }
    assert not is_lsass_access_context(
        facts, {"f1": "TargetImage", "f2": "GrantedAccess"}, access_event=event == 10
    )


@pytest.mark.parametrize("normalized", [False, True])
def test_equivalent_access_field_aliases_use_the_same_narrative(normalized: bool) -> None:
    alert = (
        {
            "event_id": 10,
            "image": "rundll32.exe",
            "target_image": "lsass.exe",
            "granted_access": "0x1010",
        }
        if normalized
        else copy.deepcopy(ALERT)
    )
    report = asyncio.run(
        generate_compact_report(
            alert, provider=StubProvider(plan()), corpus=FakeCorpus(), references=[REFERENCE]
        )
    )
    assert report.hypotheses[0].evidence == (
        ["target_image", "granted_access"] if normalized else ["TargetImage", "GrantedAccess"]
    )
    assert "neither a memory-read attempt" in report.hypotheses[0].justification.en
