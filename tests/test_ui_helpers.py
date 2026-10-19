"""Tests for src/ui/helpers.py (no Streamlit, no running server needed)."""

import httpx
import pytest
from fastapi.testclient import TestClient

from src.api.main import app
from src.ui import helpers


# --- Building the request -------------------------------------------------


def test_build_request():
    body = helpers.build_request({"EventID": 1}, "sysmon", "fr")
    assert body == {"source": "sysmon", "language": "fr", "alert": {"EventID": 1}}


def test_parse_alert_text_accepts_alert_or_full_body():
    assert helpers.parse_alert_text('{"EventID": 1}') == {"EventID": 1}
    full_body = '{"source": "sysmon", "language": "en", "alert": {"EventID": 1}}'
    assert helpers.parse_alert_text(full_body) == {"EventID": 1}


@pytest.mark.parametrize("bad_text", ["", "   ", "{not json", "[1, 2, 3]", '"just a string"'])
def test_parse_alert_text_rejects_bad_input(bad_text):
    with pytest.raises(ValueError):
        helpers.parse_alert_text(bad_text)


def test_parse_alert_text_rejects_huge_upload():
    with pytest.raises(ValueError):
        helpers.parse_alert_text(b"{" + b" " * helpers.MAX_UPLOAD_BYTES + b"}")


def test_samples_are_listed_and_loaded():
    samples = helpers.list_samples()
    assert "sysmon_suspicious_powershell.json" in samples
    alert = helpers.load_sample_alert("sysmon_suspicious_powershell.json")
    assert alert["EventID"] == 1  # only the alert part, not the whole body


def test_load_sample_refuses_other_paths():
    with pytest.raises(ValueError):
        helpers.load_sample_alert("../../README.md")


# --- Formatting the report ------------------------------------------------


def test_mitre_url():
    assert helpers.mitre_url("T1059") == "https://attack.mitre.org/techniques/T1059/"
    assert helpers.mitre_url("T1059.001") == "https://attack.mitre.org/techniques/T1059/001/"
    # Invalid ids never become links.
    assert helpers.mitre_url("T1059.001/../../evil") is None
    assert helpers.mitre_url("javascript:alert(1)") is None


def test_pick_text():
    text = {"fr": "bonjour", "en": "hello"}
    assert helpers.pick_text(text, "fr") == {"fr": "bonjour"}
    assert helpers.pick_text(text, "en") == {"en": "hello"}
    assert helpers.pick_text(text, "both") == {"fr": "bonjour", "en": "hello"}


def test_format_validation_errors():
    detail = [
        {"loc": ["body", "alert"], "msg": "Value error, alert is too large (70000 bytes, max 65536)"},
        {"loc": ["body", "source"], "msg": "Input should be 'sysmon' or 'json'"},
    ]
    assert helpers.format_validation_errors(detail) == [
        "alert: alert is too large (70000 bytes, max 65536)",
        "source: Input should be 'sysmon' or 'json'",
    ]


def test_labels_have_the_same_keys_in_fr_and_en():
    assert helpers.load_labels("fr").keys() == helpers.load_labels("en").keys()


def test_facts_as_text_is_aligned():
    report = {"observed_facts": [{"field": "EventID", "value": "1"}, {"field": "ParentImage", "value": "WINWORD.EXE"}]}
    assert helpers.facts_as_text(report) == "EventID      1\nParentImage  WINWORD.EXE"
    assert helpers.facts_as_text({"observed_facts": []}) == ""


def test_level_badge_uses_only_our_words_and_colours():
    en = helpers.load_labels("en")
    assert helpers.level_badge("high", en) == ("HIGH", "red")
    assert helpers.level_badge("medium", en) == ("MEDIUM", "orange")
    assert helpers.level_badge("low", en) == ("LOW", "gray")
    # A strange value from a report is never displayed as-is.
    assert helpers.level_badge("<b>pwned</b>", en) == ("UNKNOWN", "gray")


def test_recommendations_table():
    en = helpers.load_labels("en")
    report = {"recommendations": [{
        "action": {"fr": "Isoler", "en": "Isolate"},
        "priority": "high",
        "requires_analyst_approval": True,
    }]}
    assert helpers.recommendations_table(report, "en", en) == [{
        "#": 1, "Action (EN)": "Isolate", "Priority": "HIGH", "Analyst approval": "required",
    }]
    both = helpers.recommendations_table(report, "both", en)[0]
    assert both["Action (FR)"] == "Isoler"
    assert both["Action (EN)"] == "Isolate"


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


@pytest.mark.parametrize("path", [
    helpers.LOCALES_DIR / "fr.json",
    helpers.LOCALES_DIR / "en.json",
    helpers.LOCALES_DIR.parent / "app.py",
    helpers.LOCALES_DIR.parent / "style.py",
], ids=lambda p: p.name)
def test_no_emojis_in_ui_files(path):
    assert not _has_emoji(path.read_text(encoding="utf-8"))


def test_css_loads_nothing_from_outside():
    from src.ui import style

    css = style.CSS.lower()
    for forbidden in ("http", "@import", "url(", "//fonts"):
        assert forbidden not in css


# --- Talking to the API (the real FastAPI app, through TestClient) -------


@pytest.fixture
def api_via_testclient(monkeypatch):
    """Send helpers' HTTP calls to our FastAPI app in memory instead of the network."""
    client = TestClient(app)

    def fake_request(method, url, json=None, timeout=None):
        path = url.removeprefix(helpers.get_api_url())
        return client.request(method, path, json=json)

    monkeypatch.setattr(helpers.httpx, "request", fake_request)


def test_analyze_success_and_report_tables(api_via_testclient):
    alert = helpers.load_sample_alert("sysmon_suspicious_powershell.json")
    result = helpers.analyze(alert, "sysmon", "both")
    assert result["ok"] is True

    report = result["data"]
    assert {"field": "EventID", "value": "1"} in helpers.facts_table(report)
    attack_rows = [r for r in helpers.sources_table(report) if r["type"] == "attack"]
    assert attack_rows[0]["link"] == "https://attack.mitre.org/techniques/T1059/001/"


def test_analyze_422_is_reported_nicely(api_via_testclient):
    result = helpers.analyze({"data": "A" * (65 * 1024)}, "json", "en")
    assert result["ok"] is False
    assert result["error"] == "validation"
    assert result["messages"][0].startswith("alert: alert is too large")


def test_api_not_running(monkeypatch):
    def refuse(*args, **kwargs):
        raise httpx.ConnectError("connection refused")

    monkeypatch.setattr(helpers.httpx, "request", refuse)
    result = helpers.get_health()
    assert result == {"ok": False, "error": "unreachable", "message": f"{helpers.get_api_url()}/health: connection refused"}
