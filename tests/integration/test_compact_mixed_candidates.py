"""S4-07 regressions for expanding a mixed compact completion into reports."""

import asyncio

import pytest

from generation.compact import generate_compact_report
from generation.provider import ProviderError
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
