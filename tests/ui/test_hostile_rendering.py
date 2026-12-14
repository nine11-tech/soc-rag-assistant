"""Hostile alert, report and chat content is only given to text-safe elements.

Every alert field, report field and chat text gets an HTML / Markdown payload
with its own marker. The real app is run with Streamlit's AppTest, the API is
replaced offline by a fake `httpx.request`, then every rendered element is
walked: a marker may appear only in elements that show text literally
(st.text, st.code, st.json, dataframes, tables), never in Markdown, captions,
alerts, HTML, or any widget / container label.

Limit: AppTest does not run a browser. This proves which Streamlit elements
receive the content, not what a browser would execute. The static test
(test_unsafe_html_static.py) covers the single unsafe_allow_html.
The walk reads AppTest's private `_tree` (Streamlit 1.66.0), so a Streamlit
upgrade may need it updated.

Theme: origin/dev has no Light/Dark switch yet (S5-10 is not merged), so only
the interface and report languages are parametrized.
"""

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from streamlit.testing.v1 import AppTest

from ui import helpers

APP_PATH = str(Path(helpers.__file__).with_name("app.py"))

# Elements that show their value as literal text.
SAFE_TYPES = {"text", "code", "json", "arrow_data_frame", "dataframe", "table"}
# Elements known to interpret Markdown or HTML, or to use the value as a label.
UNSAFE_TYPES = {
    "markdown",  # also st.caption, st.badge and st.latex
    "html",
    "alert",  # st.info / st.warning / st.error / st.success
    "exception",
    "toast",
    "button",
    "link_button",
    "download_button",
    "expandable",
    "tab",
    "tab_container",
    "chat_message",
    "chat_input",
    "metric",
    "checkbox",
    "radio",
    "selectbox",
    "text_input",
    "text_area",
}

PAYLOADS = [
    "<script>alert(1)</script>",
    "<img src=x onerror=alert(1)>",
    "<b>raw</b><iframe src=//x></iframe>",
    "[click](javascript:alert(1))",
    "**bold** <u>u</u> `tick` <a href=javascript:alert(1)>a</a> ![i](x)",
]


def hostile(field: str) -> str:
    """A payload with a unique marker FIRST (cards keep only 80 characters)."""
    marker = f"hxm{field}hxm"
    return f"{marker} {PAYLOADS[sum(map(ord, field)) % len(PAYLOADS)]}"


def marker_of(value: str) -> str:
    return value.split(" ", 1)[0]


def bilingual(field: str) -> dict[str, str]:
    return {"fr": hostile(f"{field}fr"), "en": hostile(f"{field}en")}


def hostile_alert() -> dict[str, Any]:
    return {
        "EventID": 1,
        "Computer": hostile("alerthost"),
        "Image": hostile("alertimage"),
        "User": hostile("alertuser"),
        "UtcTime": hostile("alerttime"),
        "CommandLine": hostile("alertcmd"),
        hostile("alertkey"): "value",
    }


def hostile_report() -> dict[str, Any]:
    return {
        "report_id": hostile("reportid"),
        "created_at": hostile("createdat"),
        "input_hash": hostile("inputhash"),
        "pipeline_version": {"model": hostile("model"), "prompt_version": "1"},
        "summary": bilingual("summary"),
        "abstained": False,
        "abstention_reason": None,
        "observed_facts": [{"field": hostile("factfield"), "value": hostile("factvalue")}],
        "potential_impact": bilingual("impact"),
        "hypotheses": [
            {
                "mitre_id": hostile("mitreid"),  # invalid id: never a link or label
                "mitre_name": hostile("mitrename"),
                "confidence": hostile("confidence"),  # mapped to a fixed word
                "justification": bilingual("justification"),
                "evidence": [hostile("evidence")],
            }
        ],
        "recommendations": [
            {
                "action": bilingual("action"),
                "priority": hostile("priority"),  # mapped to a fixed word
                "requires_analyst_approval": True,
            }
        ],
        "missing_evidence": [bilingual("missing")],
        "benign_alternatives": [bilingual("benign")],
        "sources": [
            {"type": "attack", "id": hostile("sourceid"), "version": hostile("sourceversion")},
            {"type": hostile("sourcetype"), "id": "x", "version": "1"},
        ],
    }


QUESTION = hostile("question")
CHAT_REPLY = {
    "answer": bilingual("answer"),
    "sources": [{"type": "attack", "id": hostile("chatsource"), "version": "18.1"}],
    "topic": "other",
}


def all_markers() -> set[str]:
    found: set[str] = set()

    def collect(value: Any) -> None:
        if isinstance(value, str) and value.startswith("hxm"):
            found.add(marker_of(value))
        elif isinstance(value, dict):
            for key, item in value.items():
                collect(key)
                collect(item)
        elif isinstance(value, list):
            for item in value:
                collect(item)

    collect([hostile_alert(), hostile_report(), QUESTION, CHAT_REPLY])
    return found


def walk(node: Any) -> Iterator[Any]:
    yield node
    for child in getattr(node, "children", {}).values():
        yield from walk(child)


def run_hostile_session(
    monkeypatch: pytest.MonkeyPatch, ui_language: str, report_language: str
) -> AppTest:
    def fake_request(
        method: str, url: str, content: bytes | None = None, **kwargs: Any
    ) -> httpx.Response:
        if method == "POST" and url.endswith("/analyze"):
            return httpx.Response(200, json=hostile_report())
        if method == "POST" and url.endswith("/chat"):
            assert content is not None and json.loads(content)["question"] == QUESTION
            return httpx.Response(200, json=CHAT_REPLY)
        if url.endswith("/version"):
            return httpx.Response(200, json={"model": hostile("version")})
        return httpx.Response(200, json={"status": "ok"})

    monkeypatch.setattr(helpers.httpx, "request", fake_request)
    at = AppTest.from_file(APP_PATH, default_timeout=30).run()
    at.sidebar.radio(key="ui_language").set_value(ui_language).run()
    at.sidebar.radio(key="report_language").set_value(report_language).run()
    at.chat_input(key="chat_box").set_value(json.dumps(hostile_alert())).run()
    at.chat_input(key="chat_box").set_value(QUESTION).run()
    assert not at.exception
    kinds = [message["kind"] for message in at.session_state["messages"]]
    assert kinds == ["alert", "report", "question", "answer"], kinds
    return at


@pytest.mark.parametrize("report_language", ["same", "both"])
@pytest.mark.parametrize("ui_language", ["fr", "en"])
def test_hostile_content_reaches_only_text_safe_elements(
    monkeypatch: pytest.MonkeyPatch, ui_language: str, report_language: str
) -> None:
    language = ui_language if report_language == "same" else "both"
    at = run_hostile_session(monkeypatch, ui_language, language)
    markers = all_markers()

    seen_safe: set[str] = set()
    unsafe: list[str] = []
    unknown: list[str] = []
    for node in walk(at._tree):
        proto = getattr(node, "proto", None)
        if proto is None:
            continue
        rendered = str(proto)
        hits = sorted(marker for marker in markers if marker in rendered)
        if not hits:
            continue
        kind = str(getattr(node, "type", type(node).__name__))
        if kind in SAFE_TYPES:
            seen_safe.update(hits)
        elif kind in UNSAFE_TYPES:
            unsafe.append(f"{kind}: {hits}")
        else:
            unknown.append(f"{kind}: {hits}")

    assert not unsafe, "hostile content in an element that renders Markdown/HTML or labels:\n" + (
        "\n".join(unsafe)
    )
    assert not unknown, "hostile content in an unclassified element (classify it):\n" + (
        "\n".join(unknown)
    )
    # The injection really reached the page: confidence and priority are mapped
    # to fixed words, the version is shown in the sidebar code block.
    # The chat answer is not in the raw report, so only its shown language counts.
    hidden = {"hxmconfidencehxm", "hxmpriorityhxm"}
    if language != "both":
        hidden.add("hxmanswer" + ("en" if language == "fr" else "fr") + "hxm")
    expected = markers - hidden
    assert expected <= seen_safe, f"markers never rendered: {sorted(expected - seen_safe)}"
