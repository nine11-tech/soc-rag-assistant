"""One language at a time: render the real page (Streamlit AppTest) and check
that no interface label of the OTHER language appears.

The page's HTTP calls go to our FastAPI app in memory (no server needed).
"""

from pathlib import Path

import httpx2
import pytest
from fastapi.testclient import TestClient
from streamlit.testing.v1 import AppTest

from api.main import app as api_app

UI_DIR = Path(__file__).resolve().parent.parent / "src" / "ui"
APP_PATH = str(UI_DIR / "app.py")

# The page imports `from ui import helpers`: the same module object as here.
from ui import helpers as page_helpers  # noqa: E402
from ui import style  # noqa: E402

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
    at.sidebar.radio(key="appearance").set_value("light").run()
    for language in ("fr", "en"):
        at.sidebar.radio(key="ui_language").set_value(language).run()
        labels = page_helpers.load_labels(language)
        theme = at.sidebar.radio(key="appearance")
        assert theme.label == labels["theme"]
        assert theme.options == [labels["theme_dark"], labels["theme_light"]]
        assert theme.value == "light"
        assert [item.value for item in at.markdown if item.proto.allow_html] == [
            style.STYLESHEETS["light"]
        ]
        assert not at.exception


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
