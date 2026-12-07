"""S4-07 regressions for expanding a mixed compact completion into reports."""

import asyncio
import json
from collections.abc import Iterable, Mapping
from typing import Any
from unittest.mock import patch

import httpx
import pytest

from api.analyze import GroundedAnalysis
from api.pipeline import hash_alert
from api.retriever import Retriever
from api.schemas import AnalyzeRequest, IncidentReport, RetrieveResult, Source
from generation.compact import COMPACT_VERSION, generate_compact_report
from generation.provider import LlamaCppProvider, ProviderError, ProviderSettings
from guardrails.provenance import ProvenanceFinding, check_report_provenance
from tests.generation.test_compact import StubProvider
from tests.generation.test_report import ATTACK_REFERENCE, FakeCorpus


@pytest.mark.parametrize(
    ("event", "technique", "confidence", "accepted"),
    [
        (1, "T1003.001", "low", True),
        (1, "T1003.001", "medium", False),
        (1, "T1003.001", "high", False),
        (1, "T1059.001", "medium", True),
        (10, "T1059.001", "medium", False),
    ],
)
def test_mixed_candidates_preserve_other_techniques_and_event_10_cap(
    event: int,
    technique: str,
    confidence: str,
    accepted: bool,
) -> None:
    alert = {"EventID": event, "TargetImage": "lsass.exe", "Image": "powershell.exe"}
    reference = {"type": "attack", "id": "T1003.001", "version": "20.0"}
    doc = {
        "hypotheses": [
            {
                "mitre_id": technique,
                "confidence": confidence,
                "evidence": ["f1" if technique == "T1003.001" else "f2"],
            }
        ]
    }
    provider = StubProvider(doc)
    pending = generate_compact_report(
        alert, provider=provider, corpus=FakeCorpus(), references=[ATTACK_REFERENCE, reference]
    )
    if accepted:
        report = asyncio.run(pending)
        assert [(h.mitre_id, h.confidence) for h in report.hypotheses] == [(technique, confidence)]
    else:
        with pytest.raises(ProviderError) as error:
            asyncio.run(pending)
        assert error.value.code == "invalid_output"
    assert len(provider.calls) == 1
    assert set(provider.calls[0]["schema"]["properties"]) == {"hypotheses"}
    assert {ref["id"] for ref in provider.calls[0]["data"]["references"]} == {
        "T1059.001",
        "T1003.001",
    }


def test_expands_both_technique_variants_in_the_same_report() -> None:
    alert = {"EventID": 1, "TargetImage": "lsass.exe", "Image": "powershell.exe"}
    lsass_reference = {"type": "attack", "id": "T1003.001", "version": "20.0"}
    output = {
        "hypotheses": [
            {"mitre_id": "T1059.001", "confidence": "high", "evidence": ["f2"]},
            {"mitre_id": "T1003.001", "confidence": "low", "evidence": ["f1"]},
        ]
    }
    provider = StubProvider(output)

    report = asyncio.run(
        generate_compact_report(
            alert,
            provider=provider,
            corpus=FakeCorpus(),
            references=[lsass_reference, ATTACK_REFERENCE],
            authorized_evidence_fields=("TargetImage", "Image"),
        )
    )

    assert len(provider.calls) == 1
    assert set(provider.calls[0]["schema"]["properties"]) == {"hypotheses"}
    assert [(h.mitre_id, h.confidence, h.evidence) for h in report.hypotheses] == [
        ("T1059.001", "high", ["Image"]),
        ("T1003.001", "low", ["TargetImage"]),
    ]
    assert [(item.type, item.id, item.version) for item in report.sources] == [
        ("attack", "T1059.001", "20.0"),
        ("attack", "T1003.001", "20.0"),
    ]


def test_ambiguous_lsass_abstains_for_whole_alert_with_supported_powershell() -> None:
    class MixedHits(Retriever):
        corpus_version = "fixture-index"
        attack_version = "20.0"
        score_semantics = "cosine_similarity"

        def retrieve(self, query_text: str, top_k: int, sources: list[str]) -> list[RetrieveResult]:
            assert "powershell.exe" in query_text and "lsass.exe" in query_text
            return [
                RetrieveResult(rank=1, score=0.91, tags=[], **ATTACK_REFERENCE),
                RetrieveResult(
                    rank=2,
                    score=0.89,
                    tags=[],
                    type="attack",
                    id="T1003.001",
                    version="20.0",
                    title="OS Credential Dumping: LSASS Memory",
                    snippet="LSASS target process evidence.",
                ),
            ]

    async def exercise() -> None:
        calls: list[tuple[str, bytes]] = []
        findings: list[tuple[ProvenanceFinding, ...]] = []
        allow_control = False

        def transport(request: httpx.Request) -> httpx.Response:
            calls.append((request.url.path, request.content))
            assert allow_control, "Ambiguous alert must dispatch neither count nor completion"
            if request.url.path == "/v1/chat/completions/input_tokens":
                return httpx.Response(200, json={"input_tokens": 100})
            assert request.url.path == "/v1/chat/completions"
            data = json.loads(json.loads(request.content)["messages"][1]["content"])
            assert {row["id"] for row in data["references"]} == {"T1059.001", "T1003.001"}
            powershell = next(row for row in data["references"] if row["id"] == "T1059.001")
            assert powershell["supporting_facts"] == ["f2"]
            assert data["facts"]["f2"] == {"field": "Image", "value": "powershell.exe"}
            plan = {
                "hypotheses": [
                    {"mitre_id": "T1059.001", "confidence": "medium", "evidence": ["f2"]}
                ]
            }
            return httpx.Response(
                200,
                json={
                    "model": "test-model",
                    "usage": {"prompt_tokens": 100, "completion_tokens": 30},
                    "choices": [
                        {
                            "finish_reason": "stop",
                            "message": {"role": "assistant", "content": json.dumps(plan)},
                        }
                    ],
                },
            )

        def provenance(
            report: IncidentReport,
            *,
            alert: Mapping[str, Any],
            references: Iterable[Source | RetrieveResult],
        ) -> tuple[ProvenanceFinding, ...]:
            result = check_report_provenance(report, alert=alert, references=references)
            findings.append(result)
            return result

        provider = LlamaCppProvider(
            ProviderSettings(
                provider="llama_cpp",
                model="test-model",
                max_output_tokens=1200,
                timeout_seconds=300,
            ),
            transport=httpx.MockTransport(transport),
            context_tokens=8192,
        )
        with patch.object(provider, "generate", wraps=provider.generate) as generate:
            analysis = GroundedAnalysis(
                retriever=MixedHits(),
                provider=provider,
                corpus=FakeCorpus(),
                check_provenance=provenance,
                fits_embedding=lambda _: True,
                timeout_seconds=330,
                report_generation="compact",
            )
            alert = {
                "EventID": 1,
                "TargetImage": '"C:\\Windows\\System32\\lsass.exe',
                "Image": "powershell.exe",
            }
            request = AnalyzeRequest(source="sysmon", language="both", alert=alert)
            context = analysis._search(request)
            assert context.decision is not None and context.decision.sufficient
            assert {ref.id for ref in context.references} == {"T1003.001", "T1059.001"}
            assert set(context.fitted_evidence_fields) == {"TargetImage", "Image"}
            assert not context.omitted

            report = await analysis.analyze(request, real=True)
            assert report.abstained and report.hypotheses == [] and report.sources == []
            assert report.pipeline_version.model == "none-deterministic"
            assert report.pipeline_version.prompt_version == COMPACT_VERSION
            assert report.input_hash == hash_alert(alert)
            assert {f.field: f.value for f in report.observed_facts} == {
                k: str(v) for k, v in alert.items()
            }
            assert report.abstention_reason is not None
            assert "contexte LSASS" in report.abstention_reason.fr
            assert (
                "LSASS context cannot be interpreted unambiguously" in report.abstention_reason.en
            )
            generate.assert_not_awaited()
            assert not calls and findings == [()]
            assert not analysis.slots.locked() and not analysis._real_provider.unresolved

            allow_control = True
            control = request.model_copy(update={"alert": {**alert, "TargetImage": "lsass.exe"}})
            result = await analysis.analyze(control, real=True)
            assert not result.abstained
            assert [(h.mitre_id, h.confidence, h.evidence) for h in result.hypotheses] == [
                ("T1059.001", "medium", ["Image"])
            ]
            assert [url for url, _ in calls] == [
                "/v1/chat/completions/input_tokens",
                "/v1/chat/completions",
            ]
            assert calls[0][1] == calls[1][1]
            assert generate.await_count == 1 and findings == [(), ()]
            assert not analysis.slots.locked() and not analysis._real_provider.unresolved

    asyncio.run(exercise())
