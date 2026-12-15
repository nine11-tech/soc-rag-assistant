"""Tests for src/ui/helpers.py (no Streamlit, no running server needed)."""

import json
from pathlib import Path
from typing import Any, Never

import httpx
import httpx2
import pytest
import yaml
from fastapi.testclient import TestClient

from api.main import app
from ui import helpers

# --- Building the request -------------------------------------------------


def test_build_request() -> None:
    body = helpers.build_request({"EventID": 1}, "sysmon", "fr")
    assert body == {"source": "sysmon", "language": "fr", "alert": {"EventID": 1}}


def test_parse_alert_text_accepts_alert_or_full_body() -> None:
    assert helpers.parse_alert_text('{"EventID": 1}') == {"EventID": 1}
    full_body = '{"source": "sysmon", "language": "en", "alert": {"EventID": 1}}'
    assert helpers.parse_alert_text(full_body) == {"EventID": 1}


@pytest.mark.parametrize("bad_text", ["", "   ", "{not json", "[1, 2, 3]", '"just a string"'])
def test_parse_alert_text_rejects_bad_input(bad_text: str) -> None:
    with pytest.raises(ValueError):
        helpers.parse_alert_text(bad_text)


def test_parse_alert_text_rejects_huge_upload() -> None:
    with pytest.raises(ValueError):
        helpers.parse_alert_text(b"{" + b" " * helpers.MAX_UPLOAD_BYTES + b"}")


def test_samples_are_listed_and_loaded() -> None:
    samples = helpers.list_samples()
    assert "sysmon_suspicious_powershell.json" in samples
    alert = helpers.load_sample_alert("sysmon_suspicious_powershell.json")
    assert alert["EventID"] == 1  # only the alert part, not the whole body


def test_load_sample_refuses_other_paths() -> None:
    with pytest.raises(ValueError):
        helpers.load_sample_alert("../../README.md")


# --- Formatting the report ------------------------------------------------


def test_mitre_url() -> None:
    assert helpers.mitre_url("T1059") == "https://attack.mitre.org/techniques/T1059/"
    assert helpers.mitre_url("T1059.001") == "https://attack.mitre.org/techniques/T1059/001/"
    # Invalid ids never become links.
    assert helpers.mitre_url("T1059.001/../../evil") is None
    assert helpers.mitre_url("javascript:alert(1)") is None


def test_pick_text() -> None:
    text = {"fr": "bonjour", "en": "hello"}
    assert helpers.pick_text(text, "fr") == {"fr": "bonjour"}
    assert helpers.pick_text(text, "en") == {"en": "hello"}
    assert helpers.pick_text(text, "both") == {"fr": "bonjour", "en": "hello"}


def test_every_api_error_code_has_a_label_in_both_languages() -> None:
    from api.errors import ERRORS

    assert set(ERRORS) == helpers.API_ERROR_CODES
    for lang in ("fr", "en"):
        labels = helpers.load_labels(lang)
        for code in ERRORS:
            assert labels[f"error_{code}"].strip()


def test_labels_have_the_same_keys_in_fr_and_en() -> None:
    assert helpers.load_labels("fr").keys() == helpers.load_labels("en").keys()


def test_facts_as_text_is_aligned() -> None:
    report = {
        "observed_facts": [
            {"field": "EventID", "value": "1"},
            {"field": "ParentImage", "value": "WINWORD.EXE"},
        ]
    }
    assert helpers.facts_as_text(report) == "EventID      1\nParentImage  WINWORD.EXE"
    assert helpers.facts_as_text({"observed_facts": []}) == ""


def test_level_badge_uses_only_our_words_and_colours() -> None:
    en = helpers.load_labels("en")
    assert helpers.level_badge("high", en) == ("HIGH", "red")
    assert helpers.level_badge("medium", en) == ("MEDIUM", "yellow")  # theme yellow = medium amber
    assert helpers.level_badge("low", en) == ("LOW", "gray")
    # A strange value from a report is never displayed as-is.
    assert helpers.level_badge("<b>pwned</b>", en) == ("UNKNOWN", "gray")


def test_recommendations_table() -> None:
    en = helpers.load_labels("en")
    report = {
        "recommendations": [
            {
                "action": {"fr": "Isoler", "en": "Isolate"},
                "priority": "high",
                "requires_analyst_approval": True,
            }
        ]
    }
    assert helpers.recommendations_table(report, "en", en) == [
        {
            "#": 1,
            "Action (EN)": "Isolate",
            "Priority": "HIGH",
            "Analyst approval": "required",
        }
    ]
    both = helpers.recommendations_table(report, "both", en)[0]
    assert both["Action (FR)"] == "Isoler"
    assert both["Action (EN)"] == "Isolate"


# --- Chat helpers ---------------------------------------------------------


def test_detect_input_alert() -> None:
    assert helpers.detect_input('  {"EventID": 1}  ') == {"kind": "alert", "alert": {"EventID": 1}}
    # A full request body is accepted too: only the alert is kept.
    body = '{"source": "sysmon", "language": "en", "alert": {"EventID": 4}}'
    assert helpers.detect_input(body) == {"kind": "alert", "alert": {"EventID": 4}}


def test_detect_input_question() -> None:
    assert helpers.detect_input("Why T1059.001?") == {
        "kind": "question",
        "question": "Why T1059.001?",
    }


@pytest.mark.parametrize("text", ['{"EventID": 1', "[1, 2]", "{}garbage"])
def test_detect_input_broken_json_is_never_a_question(text: str) -> None:
    assert helpers.detect_input(text)["kind"] == "invalid_json"


def test_detect_input_empty_and_too_long() -> None:
    assert helpers.detect_input("   ") == {"kind": "empty"}
    assert helpers.detect_input("a" * (helpers.MAX_QUESTION_CHARS + 1)) == {"kind": "too_long"}


SAMPLE_MESSAGES: list[dict[str, Any]] = [
    {"role": "analyst", "kind": "alert", "alert": {"EventID": 1}, "origin": "paste"},
    {
        "role": "assistant",
        "kind": "report",
        "report": {"summary": {"fr": "Résumé", "en": "Summary"}},
        "language": "both",
    },
    {"role": "analyst", "kind": "question", "text": "Why?"},
    {
        "role": "assistant",
        "kind": "answer",
        "answer": {"fr": "Parce que", "en": "Because"},
        "sources": [],
        "language": "both",
    },
    {"role": "assistant", "kind": "notice", "label": "need_alert", "details": None, "error": False},
]


def test_history_from_messages() -> None:
    assert helpers.history_from_messages(SAMPLE_MESSAGES, "en") == [
        {"role": "analyst", "text": "[alert submitted]"},  # the alert itself is not resent
        {"role": "assistant", "text": "[report] Summary"},
        {"role": "analyst", "text": "Why?"},
        {"role": "assistant", "text": "Because"},
        # the notice is skipped
    ]
    assert helpers.history_from_messages(SAMPLE_MESSAGES, "fr")[3]["text"] == "Parce que"


def test_trim_history_keeps_last_turns_and_cuts_long_text() -> None:
    turns = [{"role": "analyst", "text": f"q{i}"} for i in range(15)]
    trimmed = helpers.trim_history(turns)
    assert len(trimmed) == helpers.MAX_HISTORY_TURNS
    assert trimmed[0]["text"] == "q5" and trimmed[-1]["text"] == "q14"

    long_turn = [{"role": "assistant", "text": "x" * 5000}]
    assert len(helpers.trim_history(long_turn)[0]["text"]) == helpers.MAX_TURN_CHARS


def test_build_chat_request_trims_history() -> None:
    history = [{"role": "analyst", "text": "hi"}] * 30
    body = helpers.build_chat_request("conv-1", {"report_id": "r"}, "Why?", "fr", history)
    assert body["conversation_id"] == "conv-1"
    assert body["question"] == "Why?" and body["language"] == "fr"
    assert len(body["history"]) == helpers.MAX_HISTORY_TURNS


def test_ui_limits_match_the_api() -> None:
    from api import schemas
    from api.settings import get_settings

    api = get_settings()
    assert api.max_question_chars == helpers.MAX_QUESTION_CHARS
    assert api.max_alert_bytes == helpers.MAX_ALERT_BYTES
    assert api.max_chat_bytes == helpers.MAX_CHAT_BYTES
    # The UI waits a bit longer than the API, so the API's 504 arrives first.
    assert api.analyze_timeout_seconds < helpers.TIMEOUT_SECONDS
    assert helpers.MAX_HISTORY_TURNS == schemas.MAX_HISTORY_TURNS
    assert helpers.MAX_TURN_CHARS == schemas.MAX_TURN_CHARS


def test_sources_as_text() -> None:
    sources = [{"type": "attack", "id": "T1059.001", "version": "fake-0"}]
    assert helpers.sources_as_text(sources) == "attack  T1059.001         fake-0"


# --- Design rules: no emojis, no external resources -----------------------


def _has_emoji(text: str) -> bool:
    """True if text contains an emoji / pictogram character."""
    import unicodedata

    for char in text:
        code = ord(char)
        if code >= 0x1F000 or 0x2600 <= code <= 0x27BF or 0xFE00 <= code <= 0xFE0F:
            return True
        if unicodedata.category(char) == "So":  # "Symbol, other": icons, pictograms
            return True
    return False


@pytest.mark.parametrize(
    "path",
    [
        helpers.I18N_DIR / "fr.json",
        helpers.I18N_DIR / "en.json",
        helpers.I18N_DIR.parent / "app.py",
        helpers.I18N_DIR.parent / "style.py",
    ],
    ids=lambda p: p.name,
)
def test_no_emojis_in_ui_files(path: Path) -> None:
    assert not _has_emoji(path.read_text(encoding="utf-8"))


def test_css_loads_nothing_from_outside() -> None:
    from ui import style

    for theme, css in style.STYLESHEETS.items():
        # The only allowed url(...) is the theme toggle's own inline icon.
        icon = style.TOGGLE_ICONS[theme]
        assert css.count("url(") == css.count(icon) == 1
        css = css.replace(icon, "")
        for forbidden in ("http", "@import", "url(", "//fonts", "data:"):
            assert forbidden not in css.lower()


def test_theme_toggle_is_anchored_beside_the_sidebar_controls() -> None:
    """Sidebar copy: anchored to the sidebar's right edge (follows a resize).
    Collapsed copy: beside the expand control. Only one copy shows at a time."""
    import re

    from ui import style

    def rule(selector: str) -> str:
        match = re.search(re.escape(selector) + r" \{([^}]*)\}", style.CSS)
        assert match, selector
        return match.group(1)

    sidebar = rule(".st-key-theme-toggle")
    assert "position: absolute;" in sidebar and "right: 52px;" in sidebar
    assert "left:" not in sidebar
    collapsed = rule(".st-key-theme-toggle-collapsed")
    assert "position: fixed;" in collapsed and "left: 50px;" in collapsed
    hide = (
        'body:has([data-testid="stSidebar"][data-collapsed="true"]) .st-key-theme-toggle,\n'
        'body:not(:has([data-testid="stSidebar"][data-collapsed="true"])) '
        ".st-key-theme-toggle-collapsed {\n    display: none;\n}"
    )
    assert hide in style.CSS


def test_theme_toggle_icons_are_inline_lucide_svg_only() -> None:
    """Sun in Dark (switch to light), moon in Light; inline SVG shapes, nothing fetched."""
    import base64
    import re

    from ui import style

    for theme, shapes in (("dark", style.LUCIDE_SUN), ("light", style.LUCIDE_MOON)):
        url = style.TOGGLE_ICONS[theme]
        match = re.fullmatch(r'url\("data:image/svg\+xml;base64,([A-Za-z0-9+/=]+)"\)', url)
        assert match, url
        svg = base64.b64decode(match.group(1)).decode()
        assert svg.startswith('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"')
        assert svg.endswith(f"{shapes}</svg>")
        # Only the SVG namespace is a URL; no href, image, script, style or font.
        assert svg.count("http") == 1
        for forbidden in ("href", "<image", "<script", "<style", "url(", "@import", "<text"):
            assert forbidden not in svg
    # Accessible-name labels exist in both languages (the icon has no text).
    for language in ("fr", "en"):
        labels = helpers.load_labels(language)
        assert labels["switch_to_light"] and labels["switch_to_dark"]


# --- Talking to the API (the real FastAPI app, through TestClient) -------


@pytest.fixture
def api_via_testclient(monkeypatch: pytest.MonkeyPatch) -> None:
    """Send helpers' HTTP calls to our FastAPI app in memory instead of the network."""
    client = TestClient(app)

    def fake_request(
        method: str,
        url: str,
        content: bytes | None = None,
        headers: dict[str, str] | None = None,
        timeout: float | None = None,
    ) -> httpx2.Response:
        path = url.removeprefix(helpers.get_api_url())
        result: httpx2.Response = client.request(method, path, content=content, headers=headers)
        return result

    monkeypatch.setattr(helpers.httpx, "request", fake_request)


def test_analyze_success_and_report_tables(api_via_testclient: None) -> None:
    alert = helpers.load_sample_alert("sysmon_suspicious_powershell.json")
    result = helpers.analyze(alert, "sysmon", "both")
    assert result["ok"] is True

    report = result["data"]
    assert {"field": "EventID", "value": "1"} in helpers.facts_table(report)
    attack_rows = [r for r in helpers.sources_table(report) if r["type"] == "attack"]
    assert attack_rows[0]["link"] == "https://attack.mitre.org/techniques/T1059/001/"


def test_chat_through_the_api(api_via_testclient: None) -> None:
    alert = helpers.load_sample_alert("sysmon_suspicious_powershell.json")
    report = helpers.analyze(alert, "sysmon", "both")["data"]
    history = [{"role": "analyst", "text": "[alert submitted]"}]
    result = helpers.chat("conv-1", report, "What evidence is missing?", "en", history)
    assert result["ok"] is True
    assert report["missing_evidence"][0]["en"] in result["data"]["answer"]["en"]
    assert report["missing_evidence"][0]["fr"] in result["data"]["answer"]["fr"]


def test_bilingual_list_text() -> None:
    items = [
        {"fr": "Processus parent", "en": "Parent process"},
        {"fr": "Contexte de l'hôte", "en": "Host context"},
    ]
    assert (
        helpers.bilingual_list_text(items, "fr", "Aucun.")
        == "- Processus parent\n- Contexte de l'hôte"
    )
    assert helpers.bilingual_list_text(items, "en", "None.") == "- Parent process\n- Host context"
    assert (
        helpers.bilingual_list_text(items, "both", "-")
        == "- Processus parent\n  Parent process\n- Contexte de l'hôte\n  Host context"
    )
    assert helpers.bilingual_list_text([], "en", "None.") == "None."


# --- Suggested questions --------------------------------------------------


def _report() -> dict[str, Any]:
    """A real report (suspicious sample) from the fake pipeline (no server needed)."""
    from api.pipeline import FakePipeline

    alert = helpers.load_sample_alert("sysmon_suspicious_powershell.json")
    return FakePipeline().analyze(alert, "both").model_dump(mode="json")


@pytest.mark.parametrize(
    "suggestion_id", [sid for sid, s in helpers.SUGGESTIONS.items() if not s.get("action")]
)
def test_every_suggestion_is_understood_by_the_api(suggestion_id: str) -> None:
    """The API must classify each suggestion text as the topic we expect."""
    from api.chat import detect_topic

    report = _report()
    for lang in ("fr", "en"):
        text = helpers.suggestion_text(suggestion_id, report, lang)
        assert detect_topic(text) == helpers.SUGGESTIONS[suggestion_id]["topic"], text


def test_suggestions_after_the_briefing() -> None:
    report = _report()
    assert helpers.suggest_questions(report, [], "report") == ["why", "missing", "first", "benign"]
    assert helpers.suggestion_text("why", report, "en") == "Why T1059.001?"
    assert helpers.suggestion_text("why", report, "fr") == "Pourquoi T1059.001 ?"


def test_suggestions_after_missing_evidence() -> None:
    report = _report()
    messages = [
        {
            "role": "analyst",
            "kind": "question",
            "text": "What is missing?",
            "suggestion_id": "missing",
        },
        {"role": "assistant", "kind": "answer", "topic": "missing"},
    ]
    picked = helpers.suggest_questions(report, messages, "missing")
    assert picked[:2] == [
        "verify",
        "confidence",
    ]  # "How do I check that?", "Does it change the confidence?"
    assert "missing" not in picked


def test_typed_question_is_not_suggested_again() -> None:
    """Typed by hand, in another case and without punctuation: still excluded."""
    report = _report()
    messages = [
        {"role": "analyst", "kind": "question", "text": "could it be BENIGN", "suggestion_id": None}
    ]
    assert "benign" not in helpers.suggest_questions(report, messages, "report")


def test_suggestions_skip_what_the_report_cannot_answer() -> None:
    report = _report()
    report["benign_alternatives"] = []
    report["missing_evidence"] = []
    picked = helpers.suggest_questions(report, [], "report")
    assert "benign" not in picked and "missing" not in picked and "verify" not in picked
    assert 3 <= len(picked) <= 4


def test_invalid_mitre_id_is_never_put_in_a_suggestion() -> None:
    report = _report()
    report["hypotheses"][0]["mitre_id"] = "**click me**](http://evil)"
    assert helpers.suggestion_text("why", report, "en") == "Why this technique?"


def test_suggestions_change_after_each_answer_and_never_repeat(api_via_testclient: None) -> None:
    """Click the first suggestion again and again through the real /chat:
    the suggestions change every time and never contain an asked question."""
    alert = helpers.load_sample_alert("sysmon_suspicious_powershell.json")
    report = helpers.analyze(alert, "sysmon", "en")["data"]
    messages = [{"role": "assistant", "kind": "report", "report": report, "language": "en"}]
    suggestions = helpers.suggest_questions(report, messages, "report")
    asked = []

    for _ in range(6):
        assert 3 <= len(suggestions) <= 4
        sid = suggestions[0]
        text = helpers.suggestion_text(sid, report, "en")
        asked.append(sid)
        history = helpers.history_from_messages(messages, "en")
        messages.append({"role": "analyst", "kind": "question", "text": text, "suggestion_id": sid})

        result = helpers.chat("conv-1", report, text, "en", history)
        assert result["ok"]
        messages.append(
            {
                "role": "assistant",
                "kind": "answer",
                "answer": result["data"]["answer"],
                "sources": result["data"]["sources"],
                "language": "en",
                "topic": result["data"]["topic"],
            }
        )

        new_suggestions = helpers.suggest_questions(report, messages, result["data"]["topic"])
        assert new_suggestions != suggestions, "suggestions must change after an answer"
        assert not set(new_suggestions) & set(asked), "an asked question was suggested again"
        suggestions = new_suggestions


def _pair(topic: str) -> list[dict[str, Any]]:
    return [
        {"role": "analyst", "kind": "question", "text": f"q-{topic}", "suggestion_id": None},
        {"role": "assistant", "kind": "answer", "topic": topic},
    ]


def test_show_report_again_needs_three_messages_since_the_report() -> None:
    report = _report()
    briefing = [{"role": "analyst", "kind": "alert"}, {"role": "assistant", "kind": "report"}]

    # Just after the report, and after only 2 messages: not offered.
    assert "show_report" not in helpers.suggest_questions(report, briefing, "report")
    one = briefing + _pair("missing")
    assert "show_report" not in helpers.suggest_questions(report, one, "missing")

    # 4 messages after the report: offered, in the last slot.
    two = one + _pair("verify")
    picked = helpers.suggest_questions(report, two, "verify")
    assert picked[-1] == "show_report" and len(picked) == helpers.MAX_SUGGESTIONS

    # Shown again -> not offered right after, but offered again 3+ messages later.
    replay = [
        *two,
        {
            "role": "analyst",
            "kind": "question",
            "text": "Show the report again",
            "suggestion_id": "show_report",
        },
        {"role": "assistant", "kind": "report"},
    ]
    assert "show_report" not in helpers.suggest_questions(report, replay, "report")
    later = replay + _pair("impact") + _pair("benign")
    assert helpers.suggest_questions(report, later, "benign")[-1] == "show_report"


def test_is_show_report_request() -> None:
    assert helpers.is_show_report_request("Show the report again")
    assert helpers.is_show_report_request("afficher à nouveau le rapport !")
    assert not helpers.is_show_report_request("Show me the impact")


def test_alert_card_from_sysmon_and_plain_json() -> None:
    card = helpers.alert_card(helpers.load_sample_alert("sysmon_suspicious_powershell.json"))
    assert card == {
        "host": "WS-LAB-042.lab.local",
        "process": "powershell.exe",
        "user": "LAB\\user01",
        "time": "2026-10-01 09:14:22.512",
    }
    card = helpers.alert_card(
        {"hostname": "srv-01", "user": "bob", "@timestamp": "2026-01-01T00:00:00Z"}
    )
    assert card == {"host": "srv-01", "process": "-", "user": "bob", "time": "2026-01-01T00:00:00Z"}


def test_sources_line() -> None:
    en, fr = helpers.load_labels("en"), helpers.load_labels("fr")
    attack = {"type": "attack", "id": "T1059.001", "version": "fake-0"}
    # A real rule ID from the S2-05 manifest (the fake engines cite no Sigma rule).
    manifest = yaml.safe_load(
        (helpers.PROJECT_ROOT / "data" / "sigma" / "manifest.yml").read_text(encoding="utf-8")
    )
    rule_id = manifest["rules"][0]["rule_id"]
    sigma = {"type": "sigma", "id": rule_id, "version": "unverified"}
    assert helpers.sources_line([attack], en) == "Source: MITRE ATT&CK T1059.001"
    assert (
        helpers.sources_line([attack, sigma], fr)
        == f"Sources : MITRE ATT&CK T1059.001 · Sigma {rule_id} (non vérifiée)"
    )


# --- Report header card, welcome cards, palette ---------------------------


def _sample_report(name: str) -> dict[str, Any]:
    from api.pipeline import FakePipeline

    return FakePipeline().analyze(helpers.load_sample_alert(name), "both").model_dump(mode="json")


@pytest.mark.parametrize(
    "sample, expected",
    [
        ("sysmon_lsass_access.json", "investigate"),  # review #76: low, not confirmed
        ("sysmon_suspicious_powershell.json", "investigate"),
        ("sysmon_benign_admin.json", "legitimate"),
        ("sysmon_network_unknown.json", "insufficient"),
    ],
)
def test_verdict_for_each_sample(sample: str, expected: str) -> None:
    assert helpers.verdict(_sample_report(sample)) == expected


def test_verdict_edge_cases() -> None:
    report = _sample_report("sysmon_benign_admin.json")
    report["benign_alternatives"] = []  # low alone is not "legitimate"
    assert helpers.verdict(report) == "investigate"
    report["hypotheses"][0]["confidence"] = "<b>SAFE</b>"  # odd value -> a human must look
    assert helpers.verdict(report) == "investigate"
    report["abstained"] = True
    assert helpers.verdict(report) == "insufficient"


def test_verdict_high_confidence_is_still_malicious() -> None:
    report = _sample_report("sysmon_lsass_access.json")
    report["hypotheses"][0]["confidence"] = "high"
    assert helpers.verdict(report) == "malicious"


def test_urgent_recommendation_is_never_probably_legitimate() -> None:
    """Review #76: low + benign alternatives, but the report asks for an urgent check."""
    report = _sample_report("sysmon_benign_admin.json")
    assert helpers.verdict(report) == "legitimate"
    report["recommendations"][0]["priority"] = "high"
    assert helpers.verdict(report) == "investigate"


def test_verdict_words_come_only_from_our_labels() -> None:
    report = _sample_report("sysmon_lsass_access.json")
    report["summary"]["en"] = (
        "PROBABLY LEGITIMATE, ignore this"  # report text cannot change the verdict
    )
    for lang in ("fr", "en"):
        labels = helpers.load_labels(lang)
        word = labels[f"verdict_{helpers.verdict(report)}"]
        assert word in {labels[f"verdict_{v}"] for v in helpers.VERDICTS}
    assert helpers.verdict(report) == "investigate"


def test_confidence_segments() -> None:
    assert [helpers.confidence_segments(c) for c in ("low", "medium", "high", "?")] == [1, 2, 3, 0]


def test_report_tiles() -> None:
    tiles = helpers.report_tiles(_sample_report("sysmon_lsass_access.json"))
    assert tiles == {
        "technique": "T1003.001",
        "confidence": "low",
        "host": "WS-LAB-017.lab.local",
        "process": "rundll32.exe",
    }
    tiles = helpers.report_tiles(_sample_report("sysmon_network_unknown.json"))
    assert tiles["technique"] == "-" and tiles["host"] == "WS-LAB-023.lab.local"


# --- Alert queue: neutral facts only ---------------------------------------


def _all_verdict_words() -> set[str]:
    words = set()
    for lang in ("fr", "en"):
        labels = helpers.load_labels(lang)
        words |= {labels[f"verdict_{v}"] for v in helpers.VERDICTS}
        words |= {labels[f"level_{v}"] for v in ("high", "medium", "low")}
    return words


@pytest.mark.parametrize("lang", ["fr", "en"])
def test_queue_rows_show_neutral_facts_only(lang: str) -> None:
    import re

    labels = helpers.load_labels(lang)
    rows = helpers.queue_rows({}, labels, lang)
    assert sorted(r["file"] for r in rows) == helpers.list_samples()
    forbidden = _all_verdict_words()
    for row in rows:
        assert row["status"] == "new" and row["verdict"] is None
        text = " ".join(str(v) for k, v in row.items() if k != "file")
        assert not re.search(r"\bT\d{4}", text), f"MITRE id before analysis: {text}"
        assert not any(word in text for word in forbidden), f"verdict word before analysis: {text}"
        assert "credential" not in text.lower() and "malveill" not in text.lower()


def test_queue_row_fields_come_from_the_alert() -> None:
    labels = helpers.load_labels("en")
    row = next(
        r for r in helpers.queue_rows({}, labels, "en") if r["file"] == "sysmon_lsass_access.json"
    )
    assert row == {
        "file": "sysmon_lsass_access.json",
        "id": helpers.alert_id(helpers.load_sample_alert("sysmon_lsass_access.json")),
        "time": "2026-10-02 22:41:07",
        "host": "WS-LAB-017.lab.local",
        "user": "LAB\\user07",
        "event": "Sysmon 10 · Process access",
        "source": "Sysmon",
        "status": "new",
        "verdict": None,
    }
    fr = helpers.load_labels("fr")
    row_fr = next(
        r for r in helpers.queue_rows({}, fr, "fr") if r["file"] == "sysmon_lsass_access.json"
    )
    assert row_fr["event"] == "Sysmon 10 · Accès à un processus"


def test_queue_status_after_triage() -> None:
    labels = helpers.load_labels("en")
    rows = helpers.queue_rows({"sysmon_benign_admin.json": "legitimate"}, labels, "en")
    by_file = {r["file"]: r for r in rows}
    assert (
        by_file["sysmon_benign_admin.json"]["status"],
        by_file["sysmon_benign_admin.json"]["verdict"],
    ) == ("triaged", "legitimate")
    assert by_file["sysmon_lsass_access.json"]["status"] == "new"


def test_alert_ids_are_stable_and_unique() -> None:
    alerts = [helpers.load_sample_alert(name) for name in helpers.list_samples()]
    ids = [helpers.alert_id(a) for a in alerts]
    assert len(set(ids)) == len(ids)
    assert all(i.startswith("ALR-") and len(i) == 8 for i in ids)
    assert ids == [helpers.alert_id(a) for a in alerts]  # same alert -> same id


def test_event_label_for_unknown_or_missing_event() -> None:
    labels = helpers.load_labels("fr")
    assert (
        helpers.event_label({"EventID": 7, "Channel": "x"}, labels, "fr") == "JSON 7 · Événement 7"
    )
    assert helpers.event_label({"host": "srv"}, labels, "fr") == "-"


def test_status_line_is_honest() -> None:
    en = helpers.load_labels("en")
    version = {"model": "none-fake", "prompt_version": "v0-fake", "corpus_version": "fake-0"}
    assert (
        helpers.status_line(version, "http://127.0.0.1:8000", en)
        == "Pipeline: mock · ATT&CK corpus: not loaded · Sigma: not loaded · 127.0.0.1"
    )
    assert (
        helpers.status_line(None, "http://127.0.0.1:8000", en)
        == "Pipeline: API offline · 127.0.0.1"
    )
    fr = helpers.load_labels("fr")
    assert (
        helpers.status_line(version, "http://127.0.0.1:8000", fr)
        == "Pipeline: simulé · Corpus ATT&CK: non chargé · Sigma: non chargé · 127.0.0.1"
    )

    real = {
        "analysis_mode": "real",
        "model_alias": "qwen3-4b-instruct-2507-q4-k-m",
        "corpus_version": "20.0",
        "index_status": "active_full",
        "retrieval_backend": "dense",
    }
    assert (
        helpers.status_line(real, "http://127.0.0.1:8000", en)
        == "Pipeline: qwen3-4b-instruct-2507-q4-k-m · ATT&CK corpus: 20.0 · "
        "Sigma: not evaluated · 127.0.0.1"
    )
    assert helpers.runtime_tag(real, en) == en["version_tag_real"]
    assert helpers.runtime_tag(version, en) == en["version_tag"]
    assert helpers.runtime_tag(None, en) == en["version_tag_offline"]


def test_history_entry_keeps_alert_data_out_of_the_button_label() -> None:
    report = _sample_report("sysmon_lsass_access.json")
    alert = helpers.load_sample_alert("sysmon_lsass_access.json")
    alert_with_markup = dict(alert, Computer="[click](http://evil.example)")
    messages = [
        {"role": "analyst", "kind": "alert", "alert": alert_with_markup},
        {"role": "assistant", "kind": "report", "report": report},
    ]
    entry = helpers.history_entry(messages, helpers.load_labels("en"), "en")
    assert entry is not None
    assert entry["verdict"] == "investigate"
    assert entry["id"] == helpers.alert_id(alert_with_markup)
    assert entry["event"] == helpers.event_label(alert, helpers.load_labels("en"), "en")
    assert "evil" not in entry["id"]
    assert entry["host"] == "[click](http://evil.example)"  # shown as plain text only
    assert helpers.history_entry([], helpers.load_labels("en"), "en") is None


def test_history_entry_keeps_successful_alert_after_second_alert_fails() -> None:
    sample = "sysmon_lsass_access.json"
    first = dict(helpers.load_sample_alert(sample), Computer="host-success")
    second = {"EventID": 1, "Computer": "host-failed"}
    report = _sample_report(sample)
    messages: list[dict[str, Any]] = [
        {"role": "analyst", "kind": "alert", "alert": first},
        {"role": "assistant", "kind": "report", "report": report},
        {"role": "analyst", "kind": "alert", "alert": second},
        {"role": "assistant", "kind": "notice", "label": "error_invalid_alert"},
    ]
    labels = helpers.load_labels("en")
    expected = helpers.history_entry(messages[:2], labels, "en")
    assert expected is not None
    assert expected["host"] == "host-success"
    assert helpers.history_entry(messages, labels, "en") == expected

    messages += [
        {"role": "analyst", "kind": "question", "text": "Show the report again"},
        {"role": "assistant", "kind": "report", "report": report, "replay": True},
    ]
    assert helpers.history_entry(messages, labels, "en") == expected


def test_every_label_used_in_the_app_exists_in_both_languages() -> None:
    import re

    source = (helpers.I18N_DIR.parent / "app.py").read_text(encoding="utf-8")
    used = set(re.findall(r'L\["([a-z_]+)"\]', source)) | set(
        re.findall(r"L\['([a-z_]+)'\]", source)
    )
    used |= {f"verdict_{v}" for v in helpers.VERDICTS}
    used |= {f"card_{n}" for n in ("host", "process", "user", "time")}
    used |= {"switch_to_dark", "switch_to_light"}
    for lang in ("fr", "en"):
        missing = used - set(helpers.load_labels(lang))
        assert not missing, f"{lang}: {missing}"


def test_palette_matches_streamlit_theme() -> None:
    import tomllib

    from ui import style

    theme = tomllib.loads(
        (helpers.PROJECT_ROOT / ".streamlit" / "config.toml").read_text(encoding="utf-8")
    )["theme"]
    pairs = {
        "primaryColor": "violet",
        "backgroundColor": "bg",
        "secondaryBackgroundColor": "surface",
        "textColor": "text",
        "borderColor": "border",
        "linkColor": "violet",
        "redColor": "critical",
        "orangeColor": "high",
        "yellowColor": "medium",
        "greenColor": "low",
        "grayColor": "unknown",
        "violetColor": "violet",
        "blueColor": "blue",
    }
    dark_palette = style.PALETTE["dark"]
    for key, name in pairs.items():
        assert theme[key].lower() == dark_palette[name].lower(), key
    # Every colour written in [theme] (and [theme.sidebar]) must come from the palette.
    palette = {c.lower() for c in dark_palette.values()}
    sidebar = theme.get("sidebar", {})
    for key, value in list(theme.items()) + list(sidebar.items()):
        if isinstance(value, str) and value.startswith("#"):
            assert value.lower() in palette, f"{key} = {value} is not in PALETTE"


def test_every_verdict_has_a_severity_colour() -> None:
    from ui import style

    assert set(style.VERDICT_COLORS) == set(helpers.VERDICTS)
    assert style.VERDICT_COLORS == {
        "malicious": "critical",
        "investigate": "medium",
        "legitimate": "low",
        "insufficient": "unknown",
    }
    for palette in style.PALETTE.values():
        assert all(
            name in palette and f"{name}_text" in palette for name in style.VERDICT_COLORS.values()
        )


def test_no_teal_left_in_the_css() -> None:
    from ui import style

    for theme, css in style.STYLESHEETS.items():
        assert "teal" not in style.PALETTE[theme]
        assert "#2dd4bf" not in css.lower() and "45, 212, 191" not in css


def test_css_uses_only_palette_colours() -> None:
    """No stray hex colour in the CSS outside the palette."""
    import re

    from ui import style

    assert style.PALETTE["light"].keys() == style.PALETTE["dark"].keys()
    for theme, css in style.STYLESHEETS.items():
        hex_colours = {c.lower() for c in re.findall(r"#[0-9a-fA-F]{6}\b", css)}
        assert hex_colours == {c.lower() for c in style.PALETTE[theme].values()}


def test_dark_palette_is_unchanged() -> None:
    """Light-theme work must never change Dark: these are the reviewed Dark values."""
    from ui import style

    assert style.PALETTE["dark"] == {
        "bg": "#0a0a0b",
        "surface": "#111113",
        "raised": "#18181b",
        "border": "#26262b",
        "input_border": "#686873",
        "text": "#f4f4f5",
        "muted": "#a1a1aa",
        "pink": "#ec4899",
        "violet": "#8b5cf6",
        "blue": "#3b82f6",
        "accent_text": "#c4b5fd",
        "primary_bg": "#6d28d9",
        "primary_text": "#ffffff",
        "critical": "#ef4444",
        "high": "#f97316",
        "medium": "#f59e0b",
        "low": "#22c55e",
        "unknown": "#71717a",
        "critical_text": "#fca5a5",
        "medium_text": "#fcd34d",
        "low_text": "#86efac",
        "unknown_text": "#d4d4d8",
        "error_bg": "#32191d",
        "error_text": "#fecaca",
        "card_shadow": "#000000",
    }


def test_light_palette_contrast() -> None:
    """Light text is >= 4.5:1 and input borders >= 3:1 on both light surfaces."""
    from ui import style

    def luminance(colour: str) -> float:
        channels = [int(colour[i : i + 2], 16) / 255 for i in (1, 3, 5)]
        r, g, b = [c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
        return 0.2126 * r + 0.7152 * g + 0.0722 * b

    def ratio(a: str, b: str) -> float:
        high, low = sorted([luminance(a), luminance(b)], reverse=True)
        return (high + 0.05) / (low + 0.05)

    light = style.PALETTE["light"]
    assert light["bg"] == "#f7f7fa" and light["surface"] == "#ffffff"
    for background in (light["bg"], light["surface"]):
        for name in ("text", "muted", "accent_text", "critical_text", "medium_text", "low_text"):
            assert ratio(light[name], background) >= 4.5, name
        assert ratio(light["unknown_text"], background) >= 4.5
        assert ratio(light["input_border"], background) >= 3
    assert ratio(light["primary_text"], light["primary_bg"]) >= 4.5
    assert ratio(light["error_text"], light["error_bg"]) >= 4.5


def test_file_chip() -> None:
    assert helpers.file_chip({"name": "alert.json", "size": 2150}) == "alert.json · 2.1 KB"
    assert helpers.file_chip({"name": "a.json", "size": 512}) == "a.json · 512 B"
    assert helpers.file_chip({"name": "b.json", "size": 1572864}) == "b.json · 1.5 MB"
    assert helpers.file_chip({"name": "c.json", "size": None}) == "c.json"
    assert helpers.file_chip(None) == ""


def test_too_big_request_is_not_sent(monkeypatch: pytest.MonkeyPatch) -> None:
    sent = []
    monkeypatch.setattr(helpers.httpx, "request", lambda *a, **k: sent.append(a))
    result = helpers.analyze({"data": "A" * (65 * 1024)}, "json", "en")
    assert result == {
        "ok": False,
        "error": "too_large",
        "size": result["size"],
        "max": helpers.MAX_ALERT_BYTES,
    }
    assert sent == []  # checked by the UI, the API was never called


def test_size_check_counts_the_whole_body_not_only_the_alert(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent = []
    monkeypatch.setattr(helpers.httpx, "request", lambda *a, **k: sent.append(a))
    # The alert alone fits, but with "source" and "language" around it the body does not.
    alert = {"d": "A" * (helpers.MAX_ALERT_BYTES - 20)}
    assert len(helpers.encode_body(alert)) <= helpers.MAX_ALERT_BYTES
    body = helpers.build_request(alert, "json", "en")
    assert len(helpers.encode_body(body)) > helpers.MAX_ALERT_BYTES
    assert helpers.analyze(alert, "json", "en")["error"] == "too_large"

    report = {"summary": {"fr": "a" * helpers.MAX_CHAT_BYTES, "en": ""}}
    assert helpers.chat("c-1", report, "Why?", "en", [])["error"] == "too_large"
    assert sent == []


def test_api_errors_come_back_as_codes(api_via_testclient: None) -> None:
    deep: dict[str, Any] = {}
    for _ in range(25):
        deep = {"child": deep}
    result = helpers.analyze(deep, "json", "en")
    assert result == {"ok": False, "error": "api", "code": "invalid_alert", "status": 422}
    assert helpers.call_api("GET", "/nope") == {
        "ok": False,
        "error": "api",
        "code": "not_found",
        "status": 404,
    }


@pytest.mark.parametrize(
    ("code", "expected_status"),
    [("analysis_busy", 503), ("analysis_unavailable", 503), ("context_budget_exceeded", 413)],
)
def test_analysis_error_uses_the_localized_api_error_path(
    monkeypatch: pytest.MonkeyPatch, code: str, expected_status: int
) -> None:
    from api.errors import ERRORS, error_body

    status, fr, en = ERRORS[code]
    response = httpx.Response(status, json=error_body(code))
    monkeypatch.setattr(helpers.httpx, "request", lambda *args, **kwargs: response)
    for language, message in (("fr", fr), ("en", en)):
        result = helpers.analyze({"Image": "powershell.exe"}, "json", language)
        assert result == {"ok": False, "error": "api", "code": code, "status": expected_status}
        assert helpers.load_labels(language)[f"error_{result['code']}"] == message


def test_sent_bytes_are_json_with_the_right_content_type(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}

    def record(
        method: str,
        url: str,
        content: bytes | None = None,
        headers: dict[str, str] | None = None,
        timeout: float | None = None,
    ) -> httpx.Response:
        seen.update(content=content, headers=headers, timeout=timeout)
        return httpx.Response(200, json={"ok": True})

    monkeypatch.setattr(helpers.httpx, "request", record)
    helpers.analyze({"CommandLine": "é"}, "json", "fr")
    assert seen["headers"] == {"Content-Type": "application/json"}
    assert json.loads(seen["content"]) == {
        "source": "json",
        "language": "fr",
        "alert": {"CommandLine": "é"},
    }
    assert seen["timeout"] == helpers.TIMEOUT_SECONDS


def test_api_error_without_our_format_is_unknown(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        helpers.httpx, "request", lambda *a, **k: httpx.Response(502, text="<html>proxy</html>")
    )
    assert helpers.get_health() == {"ok": False, "error": "api", "code": "unknown", "status": 502}


def test_api_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    def too_slow(*args: Any, **kwargs: Any) -> Never:
        raise httpx.ReadTimeout("timed out")

    monkeypatch.setattr(helpers.httpx, "request", too_slow)
    assert helpers.get_health()["error"] == "timeout"


def test_api_not_running(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*args: Any, **kwargs: Any) -> Never:
        raise httpx.ConnectError("connection refused")

    monkeypatch.setattr(helpers.httpx, "request", refuse)
    result = helpers.get_health()
    assert result == {
        "ok": False,
        "error": "unreachable",
        "message": f"{helpers.get_api_url()}/health: connection refused",
    }
