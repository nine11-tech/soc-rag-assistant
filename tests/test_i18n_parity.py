"""FR/EN parity (backlog S4-09): both languages are tested on the same alerts.

For every sample alert, the report asked in French and the report asked in
English must contain the same facts, techniques, confidences and citations,
with the same structure. Only the wording may change.
"""

import json
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from api.main import app

client = TestClient(app)

SAMPLES_DIR = Path(__file__).resolve().parent.parent / "data" / "samples"
SAMPLES = sorted(p.name for p in SAMPLES_DIR.glob("*.json"))

# Lists of the report whose length must be the same in both languages.
LIST_FIELDS = ["hypotheses", "recommendations", "missing_evidence", "benign_alternatives"]

# The same question in French and English, one pair per chat topic.
QUESTION_PAIRS = [
    ("Pourquoi cette technique MITRE ?", "Why this MITRE technique?", "hypotheses"),
    ("Quelles preuves manquent ?", "What evidence is missing?", "missing"),
    ("Comment vérifier cela ?", "How do I check that?", "verify"),
    ("Est-ce que cela change la confiance ?", "Does it change the confidence?", "confidence"),
    ("Est-ce un faux positif ?", "Could this be a false positive?", "benign"),
    ("Que dois-je faire maintenant ?", "What should I do now?", "recommendations"),
    ("Quel est l'impact ?", "What is the impact?", "impact"),
    ("Bonjour", "Hello", "summary"),
]


def analyze(sample: str, language: str) -> dict[str, Any]:
    """Call /analyze on one sample file with the given report language."""
    body = json.loads((SAMPLES_DIR / sample).read_text(encoding="utf-8"))
    body["language"] = language
    response = client.post("/analyze", json=body)
    assert response.status_code == 200, response.text
    result: dict[str, Any] = response.json()
    return result


def bilingual_fields(report: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    """Every {fr, en} field of a report, with a readable name for error messages."""
    fields = [("summary", report["summary"]), ("potential_impact", report["potential_impact"])]
    fields += [
        (f"hypotheses[{i}].justification", h["justification"])
        for i, h in enumerate(report["hypotheses"])
    ]
    fields += [
        (f"recommendations[{i}].action", r["action"])
        for i, r in enumerate(report["recommendations"])
    ]
    for name in ("missing_evidence", "benign_alternatives"):
        fields += [(f"{name}[{i}]", item) for i, item in enumerate(report[name])]
    if report["abstention_reason"] is not None:
        fields.append(("abstention_reason", report["abstention_reason"]))
    return fields


def test_there_are_samples() -> None:
    assert SAMPLES, "data/samples/ should contain at least one alert"


@pytest.mark.parametrize("sample", SAMPLES)
def test_fr_and_en_reports_have_the_same_content(sample: str) -> None:
    fr, en = analyze(sample, "fr"), analyze(sample, "en")

    # Same input and same verdict (abstention + techniques with their confidence).
    # report_id and created_at are new on every call, so they are not compared.
    assert fr["input_hash"] == en["input_hash"]
    assert fr["abstained"] == en["abstained"]
    assert fr["abstention_reason"] == en["abstention_reason"]
    assert [h["mitre_id"] for h in fr["hypotheses"]] == [h["mitre_id"] for h in en["hypotheses"]]
    assert [h["confidence"] for h in fr["hypotheses"]] == [
        h["confidence"] for h in en["hypotheses"]
    ]
    assert [h["evidence"] for h in fr["hypotheses"]] == [h["evidence"] for h in en["hypotheses"]]

    # Same observed facts: fields and values identical.
    assert fr["observed_facts"] == en["observed_facts"]

    # Same citations: sources with the same type, id and version.
    assert fr["sources"] == en["sources"]

    # Same structure: same number of items in every list.
    for name in LIST_FIELDS:
        assert len(fr[name]) == len(en[name]), f"{sample}: {name} has a different length"
    assert [r["priority"] for r in fr["recommendations"]] == [
        r["priority"] for r in en["recommendations"]
    ]
    assert all(
        r["requires_analyst_approval"] is True
        for r in fr["recommendations"] + en["recommendations"]
    )


@pytest.mark.parametrize("sample", SAMPLES)
@pytest.mark.parametrize("language", ["fr", "en"])
def test_every_bilingual_field_has_fr_and_en_text(sample: str, language: str) -> None:
    report = analyze(sample, language)
    for name, text in bilingual_fields(report):
        assert text["fr"].strip(), f"{sample}: {name}.fr is empty"
        assert text["en"].strip(), f"{sample}: {name}.en is empty"


@pytest.mark.parametrize("sample", SAMPLES)
@pytest.mark.parametrize("question_fr, question_en, topic", QUESTION_PAIRS)
def test_same_question_in_fr_and_en_gives_same_topic_and_sources(
    sample: str, question_fr: str, question_en: str, topic: str
) -> None:
    report = analyze(sample, "en")

    def ask(question: str, language: str) -> dict[str, Any]:
        body = {
            "conversation_id": "parity-test",
            "report": report,
            "question": question,
            "language": language,
            "history": [],
        }
        response = client.post("/chat", json=body)
        assert response.status_code == 200, response.text
        result: dict[str, Any] = response.json()
        return result

    fr, en = ask(question_fr, "fr"), ask(question_en, "en")
    assert fr["topic"] == en["topic"] == topic
    assert fr["sources"] == en["sources"]
    for answer in (fr["answer"], en["answer"]):
        assert answer["fr"].strip() and answer["en"].strip()
