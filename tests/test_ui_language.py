"""One language at a time: render the real page (Streamlit AppTest) and check
that no interface label of the OTHER language appears.

The page's HTTP calls go to our FastAPI app in memory (no server needed).
"""

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import httpx2
import pytest
import streamlit as st
from fastapi.testclient import TestClient
from streamlit.testing.v1 import AppTest

from api.main import app as api_app

UI_DIR = Path(__file__).resolve().parent.parent / "src" / "ui"
APP_PATH = str(UI_DIR / "app.py")

# The page imports `from ui import helpers`: the same module object as here.
from ui import conversation, style  # noqa: E402
from ui import helpers as page_helpers  # noqa: E402

# Language names are written in their own language on purpose.
NATIVE_NAMES = {"Français", "English"}


@pytest.fixture
def page(monkeypatch: pytest.MonkeyPatch) -> AppTest:
    client = TestClient(api_app)

    def fake_request(
        method: str,
        url: str,
        content: bytes | None = None,
        headers: dict[str, str] | None = None,
        timeout: float | None = None,
    ) -> httpx2.Response:
        result: httpx2.Response = client.request(
            method, url.removeprefix(page_helpers.get_api_url()), content=content, headers=headers
        )
        return result

    monkeypatch.setattr(page_helpers.httpx, "request", fake_request)
    return AppTest.from_file(APP_PATH, default_timeout=30)


def visible_strings(at: AppTest) -> list[str]:
    """Every interface string the page produced (labels, texts, buttons, ...)."""
    strings = (
        [t.value for t in at.text] + [c.value for c in at.caption] + [e.value for e in at.error]
    )
    strings += [b.label for b in at.button] + [e.label for e in at.expander]
    strings += [r.label for r in at.radio] + [s.label for s in at.selectbox]
    strings += [m.value for m in at.markdown if not m.proto.allow_html]  # badges
    strings += [c.proto.placeholder for c in at.chat_input]
    strings += [b.proto.label for b in at.get("link_button")]
    return [s for s in strings if s]


def other_language_only(language: str) -> set[str]:
    mine = set(page_helpers.load_labels(language).values())
    other = set(page_helpers.load_labels("en" if language == "fr" else "fr").values())
    return {value for value in other - mine if value not in NATIVE_NAMES}


def assert_single_language(at: AppTest, language: str, step: str) -> None:
    foreign = other_language_only(language)
    for text in visible_strings(at):
        if text in NATIVE_NAMES:
            continue
        exact = text in foreign
        inside = [f for f in foreign if len(f) >= 10 and f in text]
        assert not exact and not inside, (
            f"{language} page ({step}) shows other-language text: {text!r}"
        )


@pytest.mark.parametrize("language", ["en", "fr"])
def test_page_uses_one_language_only(page: AppTest, language: str) -> None:
    at = page.run()
    at.sidebar.radio(key="ui_language").set_value(language).run()
    at.sidebar.radio(key="report_language").set_value(language).run()
    assert not at.exception
    assert_single_language(at, language, "alert queue")

    # Triage the first alert of the queue, then ask a question.
    next(b for b in at.button if b.key == "qbtn-0").click().run()
    assert not at.exception
    assert at.session_state["report"] is not None
    assert_single_language(at, language, "report")

    # Contract v0.2: report lists are shown in the report language only.
    report = at.session_state["report"]
    other = "en" if language == "fr" else "fr"
    page_text = "\n".join(visible_strings(at))
    for item in report["missing_evidence"] + report["benign_alternatives"]:
        assert item[language] in page_text
        assert item[other] not in page_text, (
            f"{language} page shows {other} list item: {item[other]!r}"
        )

    at.chat_input(key="chat_box").set_value(
        "What is missing?" if language == "en" else "Que manque-t-il ?"
    ).run()
    assert not at.exception
    assert at.session_state["messages"][-1]["kind"] == "answer"
    assert_single_language(at, language, "answer")


def test_language_switch_changes_every_label(page: AppTest) -> None:
    at = page.run()
    fr_strings = set(visible_strings(at))
    at.sidebar.radio(key="ui_language").set_value("en").run()
    en_strings = set(visible_strings(at))
    assert page_helpers.load_labels("fr")["queue_title"] in fr_strings
    assert page_helpers.load_labels("en")["queue_title"] in en_strings
    assert page_helpers.load_labels("fr")["queue_title"] not in en_strings


def test_theme_switch_is_localized_and_survives_language_change(page: AppTest) -> None:
    at = page.run()
    assert [item.value for item in at.markdown if item.proto.allow_html] == [
        style.STYLESHEETS["dark"]
    ]
    expected = {
        "fr": ("Passer au thème clair", "Passer au thème sombre"),
        "en": ("Switch to light theme", "Switch to dark theme"),
    }
    for language in ("fr", "en"):
        at.sidebar.radio(key="ui_language").set_value(language).run()
        to_light, to_dark = expected[language]
        # The theme is only the icon toggle: Preferences has no theme radio.
        assert {radio.key for radio in at.sidebar.radio} == {"ui_language", "report_language"}
        # One copy in the sidebar's top bar (first sidebar widget, beside the
        # collapse button) and one in the main area for a collapsed sidebar.
        assert at.sidebar.button[0].key == "theme-toggle"
        assert "theme-toggle-collapsed" in [button.key for button in at.main.button]
        assert "theme-toggle-collapsed" not in [button.key for button in at.sidebar.button]

        # Dark -> Light in one click (one rerun), from the sidebar copy.
        for key in ("theme-toggle", "theme-toggle-collapsed"):
            theme = at.button(key=key)
            assert (theme.label, theme.proto.help) == (to_light, to_light)
        at.button(key="theme-toggle").click().run()
        assert at.session_state["appearance"] == "light"
        assert [item.value for item in at.markdown if item.proto.allow_html] == [
            style.STYLESHEETS["light"]
        ]
        assert not at.exception

        # Light -> Dark in one click, from the collapsed-sidebar copy.
        for key in ("theme-toggle", "theme-toggle-collapsed"):
            theme = at.button(key=key)
            assert (theme.label, theme.proto.help) == (to_dark, to_dark)
        at.button(key="theme-toggle-collapsed").click().run()
        assert at.session_state["appearance"] == "dark"
        assert [item.value for item in at.markdown if item.proto.allow_html] == [
            style.STYLESHEETS["dark"]
        ]
        assert not at.exception

    # The chosen theme survives a language change.
    at.button(key="theme-toggle").click().run()
    at.sidebar.radio(key="ui_language").set_value("fr").run()
    assert at.session_state["appearance"] == "light"
    assert at.button(key="theme-toggle").label == expected["fr"][1]


def pause_pending_request(_state: conversation.State, _api: conversation.Api) -> None:
    """Stop after rendering busy widgets so AppTest can inspect the pending run."""
    st.stop()


def test_pending_triage_disables_actions_and_clears_after_failure(
    page: AppTest, monkeypatch: pytest.MonkeyPatch
) -> None:
    at = page.run()
    at.button(key="qbtn-0").click().run()
    history_key = f"history-open-{at.session_state['conversation_id']}"
    at.button(key="new-triage").click().run()
    assert not at.sidebar.button(key=history_key).proto.disabled

    with monkeypatch.context() as paused:
        paused.setattr(conversation, "process", pause_pending_request)
        at.button(key="qbtn-3").click().run()
        assert at.session_state["pending"]["kind"] == "alert"
        assert at.chat_input(key="chat_box").proto.disabled
        assert at.sidebar.button(key=history_key).proto.disabled
        assert at.sidebar.button(key="new-triage").proto.disabled
        for index in range(len(page_helpers.list_samples())):
            assert at.button(key=f"qbtn-{index}").proto.disabled

    monkeypatch.setattr(page_helpers, "analyze", lambda *_args: {"ok": False, "error": "timeout"})
    at.run()
    assert not at.exception
    assert at.session_state["pending"] is None
    assert at.error[0].value == page_helpers.load_labels("fr")["error_timeout"]
    assert not at.chat_input(key="chat_box").proto.disabled
    assert not at.sidebar.button(key=history_key).proto.disabled
    assert not at.sidebar.button(key="new-triage").proto.disabled
    assert not at.button(key="qbtn-3").proto.disabled


def test_pending_follow_up_disables_suggestions_until_the_reply(
    page: AppTest, monkeypatch: pytest.MonkeyPatch
) -> None:
    at = page.run()
    at.button(key="qbtn-3").click().run()

    with monkeypatch.context() as paused:
        paused.setattr(conversation, "process", pause_pending_request)
        at.chat_input(key="chat_box").set_value("Que manque-t-il ?").run()
        assert at.session_state["pending"]["kind"] == "question"
        assert at.chat_input(key="chat_box").proto.disabled
        suggestions = [button for button in at.button if (button.key or "").startswith("sugg-")]
        assert suggestions and all(button.proto.disabled for button in suggestions)

    at.run()
    assert not at.exception
    assert at.session_state["pending"] is None
    assert at.session_state["messages"][-1]["kind"] == "answer"
    assert not at.chat_input(key="chat_box").proto.disabled


@pytest.mark.parametrize(
    ("language", "question"), [("fr", "Que manque-t-il ?"), ("en", "What is missing?")]
)
def test_only_api_calls_show_localized_spinners(
    page: AppTest, monkeypatch: pytest.MonkeyPatch, language: str, question: str
) -> None:
    stages: list[str] = []

    @contextmanager
    def record_spinner(label: str) -> Iterator[None]:
        stages.append(label)
        yield

    monkeypatch.setattr(st, "spinner", record_spinner)
    at = page.run()
    at.sidebar.radio(key="ui_language").set_value(language).run()
    at.chat_input(key="chat_box").set_value('{"EventID":}').run()
    assert at.error and stages == []

    at.button(key="qbtn-3").click().run()
    at.chat_input(key="chat_box").set_value(question).run()
    assert not at.exception
    labels = page_helpers.load_labels(language)
    assert stages == [labels["working_analyze"], labels["working_chat"]]


@pytest.mark.parametrize("language", ["en", "fr"])
def test_abstention_reason_is_shown_in_one_language(page: AppTest, language: str) -> None:
    """Contract v0.2: abstention_reason is {fr, en}; the page shows only the report language."""
    at = page.run()
    at.sidebar.radio(key="ui_language").set_value(language).run()
    at.sidebar.radio(key="report_language").set_value(language).run()
    queue = page_helpers.list_samples()
    index = queue.index("sysmon_network_unknown.json")  # the sample that abstains
    next(b for b in at.button if b.key == f"qbtn-{index}").click().run()
    assert not at.exception

    report = at.session_state["report"]
    assert report["abstained"] is True
    other = "en" if language == "fr" else "fr"
    page_text = "\n".join(visible_strings(at))
    assert report["abstention_reason"][language] in page_text
    assert report["abstention_reason"][other] not in page_text


# Expected verdict for each sample (CLAUDE.md), shown by the unchanged UI.
EXPECTED_VERDICTS = {
    "sysmon_benign_admin.json": "legitimate",
    "sysmon_lsass_access.json": "investigate",  # review #76
    "sysmon_network_unknown.json": "insufficient",
    "sysmon_suspicious_powershell.json": "investigate",
}


@pytest.mark.parametrize("sample", sorted(EXPECTED_VERDICTS))
def test_ui_triages_each_sample_unchanged(page: AppTest, sample: str) -> None:
    """The page still sends the 4 samples as "sysmon" and shows the same verdicts."""
    at = page.run()
    index = page_helpers.list_samples().index(sample)
    next(b for b in at.button if b.key == f"qbtn-{index}").click().run()
    assert not at.exception
    report = at.session_state["report"]
    assert report is not None
    assert page_helpers.verdict(report) == EXPECTED_VERDICTS[sample]
    assert page_helpers.load_labels("fr")[
        f"verdict_{EXPECTED_VERDICTS[sample]}"
    ] in visible_strings(at)
