"""Compare rendered sections and evidence across all report language choices."""

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from streamlit.testing.v1 import AppTest
from streamlit.testing.v1.element_tree import Element, Text

from ui import helpers

APP_PATH = str(Path(helpers.__file__).with_name("app.py"))
REPORT_SECTIONS = ("mitre", "facts", "impact", "reco", "gaps", "sources", "raw")
TECHNIQUE = ("T1059.001", "https://attack.mitre.org/techniques/T1059/001/")
SECOND_TECHNIQUE = ("T1059", "https://attack.mitre.org/techniques/T1059/")


def fixed_report(abstained: bool) -> dict[str, Any]:
    return {
        "report_id": "fixed-report",
        "created_at": "2026-12-02T12:00:00Z",
        "input_hash": "a" * 64,
        "pipeline_version": {"model": "mock", "prompt_version": "1", "corpus_version": "18.1"},
        "summary": {"fr": "Résumé fixe", "en": "Fixed summary"},
        "abstained": abstained,
        "abstention_reason": (
            {"fr": "Indices insuffisants", "en": "Insufficient indicators"} if abstained else None
        ),
        "observed_facts": [{"field": "Computer", "value": "host-01"}],
        "potential_impact": {"fr": "Impact à vérifier", "en": "Unconfirmed impact"},
        "hypotheses": []
        if abstained
        else [
            {
                "mitre_id": TECHNIQUE[0],
                "mitre_name": "PowerShell",
                "confidence": "medium",
                "justification": {"fr": "Justification fixe", "en": "Fixed justification"},
                "evidence": ["Image"],
            },
            {
                "mitre_id": SECOND_TECHNIQUE[0],
                "mitre_name": "Command and Scripting Interpreter",
                "confidence": "low",
                "justification": {"fr": "Indice secondaire", "en": "Secondary indicator"},
                "evidence": ["CommandLine"],
            },
        ],
        "recommendations": [
            {
                "action": {"fr": "Vérifier le processus", "en": "Check the process"},
                "priority": "medium",
                "requires_analyst_approval": True,
            }
        ],
        "missing_evidence": [{"fr": "Journal manquant", "en": "Missing log"}],
        "benign_alternatives": [{"fr": "Tâche planifiée", "en": "Scheduled task"}],
        "sources": []
        if abstained
        else [
            {"type": "sigma", "id": "sigma-rule-z", "version": "2026.11"},
            {"type": "attack", "id": TECHNIQUE[0], "version": "18.1"},
            {"type": "attack", "id": SECOND_TECHNIQUE[0], "version": "17.0"},
        ],
    }


@pytest.mark.parametrize("ui_language", ["fr", "en"])
@pytest.mark.parametrize("abstained", [False, True], ids=["with-evidence", "abstained"])
def test_same_report_renders_with_section_and_source_parity(
    monkeypatch: pytest.MonkeyPatch, abstained: bool, ui_language: str
) -> None:
    report = fixed_report(abstained)
    requests: list[str] = []

    def fake_request(
        method: str, url: str, content: bytes | None = None, **kwargs: Any
    ) -> httpx.Response:
        if method == "POST":
            assert url.endswith("/analyze") and content is not None
            requests.append(json.loads(content)["language"])
            return httpx.Response(200, json=report)
        return httpx.Response(200, json={"status": "ok"})

    monkeypatch.setattr(helpers.httpx, "request", fake_request)
    labels = helpers.load_labels(ui_language)
    for language in ("fr", "en", "both"):
        at = AppTest.from_file(APP_PATH, default_timeout=30).run()
        at.sidebar.radio(key="ui_language").set_value(ui_language).run()
        at.sidebar.radio(key="report_language").set_value(language).run()
        at.chat_input(key="chat_box").set_value('{"EventID":1}').run()
        assert not at.exception
        assert at.session_state["report"] == report
        assert [item.label for item in at.main.expander] == [
            labels["show_raw_json"],
            *(labels[f"sec_{key}"] for key in REPORT_SECTIONS),
        ]
        technique, _, _, recommendations, _, sources, _ = at.main.expander[1:]

        # Read the emitted source cells in order, retaining the link label and URL
        # in the position where a linked source ID was rendered.
        cells: list[str | tuple[str, str]] = []
        for element in sources:
            if isinstance(element, Text):
                cells.append(element.value)
            elif isinstance(element, Element) and element.type == "link_button":
                cells.append((element.proto.label, element.proto.url))
        source_links = [] if abstained else [TECHNIQUE, SECOND_TECHNIQUE]
        assert cells == (
            [labels["none"]]
            if abstained
            else [
                "type",
                "id",
                "version",
                "sigma",
                "sigma-rule-z",
                "2026.11",
                "attack",
                TECHNIQUE,
                "18.1",
                "attack",
                SECOND_TECHNIQUE,
                "17.0",
            ]
        )
        assert [(link.proto.label, link.proto.url) for link in technique.get("link_button")] == (
            source_links
        )
        expected_links = [] if abstained else [TECHNIQUE, *source_links, *source_links]
        assert [(link.proto.label, link.proto.url) for link in at.get("link_button")] == (
            expected_links
        )

        rendered_text = [item.value for item in at.main.text]
        wanted = ["fr", "en"] if language == "both" else [language]
        for field in ("summary", "potential_impact", "abstention_reason"):
            if report[field]:
                assert [text for text in rendered_text if text in report[field].values()] == [
                    report[field][lang] for lang in wanted
                ]
        reco_text = [item.value for item in recommendations.text]
        actions = report["recommendations"][0]["action"]
        assert [text for text in reco_text if text in actions.values()] == [
            actions[lang] for lang in wanted
        ]
        assert reco_text[-1] == labels["approval_required"]
        assert labels["col_approval"] in reco_text
        if abstained:
            assert [item.value for item in technique.text] == [labels["none"]]
            assert labels["verdict_insufficient"] in rendered_text
            assert labels["abstention_reason"] in [item.value for item in at.main.caption]
    assert requests == ["fr", "en", "both"]
