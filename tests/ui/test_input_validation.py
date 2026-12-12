"""Input validation at the parser, submission, HTTP, and rendering boundaries."""

import json
import runpy
from collections.abc import Callable
from pathlib import Path
from typing import Any, Never

import httpx
import pytest
from streamlit.testing.v1 import AppTest

from ui import conversation, helpers

APP_PATH = str(Path(helpers.__file__).with_name("app.py"))


def nested_alert(depth: int) -> str:
    containers = "[{" * ((depth - 1) // 2) + "[" * ((depth - 1) % 2)
    # Objects nested inside arrays also need keys.
    return (
        '{"data":'
        + containers.replace("{", '{"data":')
        + "0"
        + "".join("]" if opener == "[" else "}" for opener in reversed(containers))
        + "}"
    )


def wrap(alert: str) -> str:
    return '{"source":"json","language":"en","alert":' + alert + "}"


@pytest.mark.parametrize("wrapped", [False, True])
def test_depth_boundary_counts_outgoing_wrapper(
    monkeypatch: pytest.MonkeyPatch, wrapped: bool
) -> None:
    monkeypatch.setattr(helpers, "MAX_JSON_DEPTH", 20)
    fitting, exceeding = nested_alert(19), nested_alert(20)
    if wrapped:
        fitting, exceeding = wrap(fitting), wrap(exceeding)
    assert helpers.parse_alert_text(fitting) == json.loads(nested_alert(19))
    with pytest.raises(helpers.InputValidationError) as error:
        helpers.parse_alert_text(exceeding)
    assert error.value.issue == {"code": "too_deep", "params": {"limit": 20}}


def test_depth_setting_uses_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MAX_JSON_DEPTH", raising=False)
    assert runpy.run_path(helpers.__file__)["MAX_JSON_DEPTH"] == 20
    monkeypatch.setenv("MAX_JSON_DEPTH", "3")
    # Evaluate the same import-time settings in isolation from the UI modules.
    module = runpy.run_path(helpers.__file__)
    parse: Callable[[str], dict[str, Any]] = module["parse_alert_text"]
    assert module["MAX_JSON_DEPTH"] == 3
    assert parse(wrap(nested_alert(2))) == {"data": [0]}
    with pytest.raises(module["InputValidationError"]) as error:
        parse(nested_alert(3))
    assert error.value.issue == {"code": "too_deep", "params": {"limit": 3}}


@pytest.mark.parametrize(
    ("prefix", "code"), [("", "too_deep"), ("]", "invalid_json"), ("{]", "invalid_json")]
)
def test_extreme_depth_never_reaches_decoder(
    monkeypatch: pytest.MonkeyPatch, prefix: str, code: str
) -> None:
    def unexpected_load(*args: Any, **kwargs: Any) -> Never:
        pytest.fail("JSON decoder called on excessive nesting")

    with monkeypatch.context() as patch:
        patch.setattr(helpers, "MAX_JSON_DEPTH", 20)
        patch.setattr(helpers.json, "loads", unexpected_load)
        with pytest.raises(helpers.InputValidationError) as error:
            helpers.parse_alert_text(prefix + nested_alert(1500))
    assert error.value.issue["code"] == code


def test_decoder_recursion_failure_is_sanitized(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail_load(*args: Any, **kwargs: Any) -> Never:
        raise RecursionError("private decoder diagnostic")

    with monkeypatch.context() as patch:
        patch.setattr(helpers.json, "loads", fail_load)
        with pytest.raises(helpers.InputValidationError) as error:
            helpers.parse_alert_text("{}")
    assert error.value.issue == {"code": "decoder_depth", "params": {}}
    assert "private decoder diagnostic" not in str(error.value)


def test_depth_scanner_ignores_escaped_quotes_backslashes_and_brackets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(helpers, "MAX_JSON_DEPTH", 3)
    key = 'key \\" [[{{'
    items: list[str | list[object]] = ['text \\" ' + "[{" * 50 + "\\", "end"]
    alert = {key: items}
    assert helpers.parse_alert_text(json.dumps(alert)) == alert
    assert helpers.parse_alert_text(wrap(json.dumps(alert))) == alert
    items.append([])  # an actual container after the escaped backslash and closing quote
    with pytest.raises(helpers.InputValidationError) as error:
        helpers.parse_alert_text(json.dumps(alert))
    assert error.value.issue["code"] == "too_deep"


def test_depth_scanner_counts_wrapper_fields_before_unwrapping(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(helpers, "MAX_JSON_DEPTH", 3)
    with pytest.raises(helpers.InputValidationError) as error:
        helpers.parse_alert_text('{"source":"json","alert":{},"discarded":[[[0]]]}')
    assert error.value.issue == {"code": "too_deep", "params": {"limit": 3}}


@pytest.mark.parametrize(
    ("data", "code"),
    [
        ('{"data":"\ud800"}', "unpaired_surrogate"),
        (r'{"data":[{"\udfff":"valid"}]}', "unpaired_surrogate"),
        (rb'{"data":[{"nested":"\ud800"}]}', "unpaired_surrogate"),
        (r'{"source":"json","alert":{},"extra":["\udfff"]}', "unpaired_surrogate"),
        (r'{"duplicate":["\ud800"],"duplicate":"valid"}', "unpaired_surrogate"),
        (b'{"data":"\xed\xa0\x80"}', "invalid_utf8"),
        (b'{"data":"\xff"}', "invalid_utf8"),
        (b" \n ", "empty"),
    ],
)
def test_input_validation_reports_only_safe_codes(data: str | bytes, code: str) -> None:
    with pytest.raises(helpers.InputValidationError) as error:
        helpers.parse_alert_text(data)
    assert error.value.issue == {"code": code, "params": {}}
    assert str(error.value) == code


def test_valid_unicode_survives_request_encoding() -> None:
    raw = '{"forêt🌍":["déjà vu","\\ud83c\\udf0d"],"duplicate":"old","duplicate":"fin"}'
    expected = {"forêt🌍": ["déjà vu", "🌍"], "duplicate": "fin"}
    for data in (raw, wrap(raw).encode("utf-8")):
        alert = helpers.parse_alert_text(data)
        assert alert == expected
        assert json.loads(helpers.encode_body(helpers.build_request(alert, "json", "both"))) == {
            "source": "json",
            "language": "both",
            "alert": expected,
        }


def test_input_byte_limit_counts_utf8_and_accepts_the_boundary(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    text = '{"x":"é"}'
    data = text.encode("utf-8")
    monkeypatch.setattr(helpers, "MAX_UPLOAD_BYTES", len(data))
    for fitting in (text, data):
        assert helpers.parse_alert_text(fitting) == {"x": "é"}
    for exceeding in (text + " ", data + b" "):
        with pytest.raises(helpers.InputValidationError) as error:
            helpers.parse_alert_text(exceeding)
        assert error.value.issue == {
            "code": "too_large",
            "params": {"size": len(data) + 1, "limit": len(data)},
        }


@pytest.fixture
def post_requests(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    posts: list[str] = []

    def fake_request(method: str, url: str, **kwargs: Any) -> httpx.Response:
        if method == "POST":
            posts.append(url.removeprefix(helpers.get_api_url()))
            return httpx.Response(422, json={"error": {"code": "invalid_alert"}})
        return httpx.Response(200, json={"status": "ok"})

    monkeypatch.setattr(helpers.httpx, "request", fake_request)
    return posts


@pytest.mark.parametrize(
    ("text", "file_data", "code"),
    [
        (nested_alert(1500), None, "too_deep"),
        ('{"data":"\ud800"}', None, "unpaired_surrogate"),
        ("question \udfff", None, "unpaired_surrogate"),
        ("", nested_alert(1500).encode(), "too_deep"),
        ("What is missing?", b'{"data":"\xff"}', "invalid_utf8"),
        ("What is missing?", rb'{"data":["\ud800"]}', "unpaired_surrogate"),
    ],
)
def test_rejected_submissions_do_not_send_posts(
    post_requests: list[str], text: str, file_data: bytes | None, code: str
) -> None:
    state: dict[str, Any] = {}
    conversation.reset(state)
    previous_report = {"report_id": "existing"}
    state["report"] = previous_report
    request = conversation.request_from_submission(
        text, "alert.json" if file_data is not None else None, file_data, "json", "both"
    )
    assert conversation.submit(state, request)
    json.dumps(state["pending"], ensure_ascii=False).encode("utf-8")
    conversation.process(state, helpers)

    assert post_requests == []
    assert state["pending"] is None
    assert state["report"] is previous_report
    messages = state["messages"]
    assert conversation.every_analyst_message_is_answered(messages)
    json.dumps(messages, ensure_ascii=False).encode("utf-8")
    if "\ud800" in text or "\udfff" in text:
        assert messages[0]["kind"] == "rejected_input"
    if file_data is not None:
        assert messages[0]["kind"] == "attachment"
        assert messages[0]["file"] == {"name": "alert.json", "size": len(file_data)}
        if text:
            assert messages[-1]["label"] == "followup_skipped"
    assert messages[1]["label"] == ("file_error" if file_data is not None else "invalid_json")
    assert messages[1]["validation"]["code"] == code
    assert messages[1]["details"] is None


@pytest.mark.parametrize("with_attachment", [False, True], ids=["text-only", "with-attachment"])
def test_rejected_json_is_excluded_from_next_chat_body(
    monkeypatch: pytest.MonkeyPatch, with_attachment: bool
) -> None:
    posts: list[tuple[str, dict[str, Any]]] = []

    def fake_request(method: str, url: str, content: bytes, **kwargs: Any) -> httpx.Response:
        assert method == "POST"
        path = url.removeprefix(helpers.get_api_url())
        posts.append((path, json.loads(content)))
        if path == "/analyze":
            return httpx.Response(200, json={"summary": {"en": "Report summary"}})
        assert path == "/chat"
        return httpx.Response(200, json={"answer": {"en": "Follow-up answer"}, "sources": []})

    monkeypatch.setattr(helpers.httpx, "request", fake_request)
    state: dict[str, Any] = {}
    conversation.reset(state)

    def submit(text: str, file_name: str | None = None, file_data: bytes | None = None) -> None:
        request = conversation.request_from_submission(text, file_name, file_data, "json", "en")
        assert conversation.submit(state, request)
        conversation.process(state, helpers)

    submit('{"EventID":1}')
    existing_report = state["report"]
    assert existing_report == {"summary": {"en": "Report summary"}}

    marker = "synthetic-rejected-json-marker"
    malformed = f'{{"{marker}":}}'
    if with_attachment:
        attachment = b'{"EventID":2}'
        submit(malformed, "alert.json", attachment)
        assert state["messages"][2]["file"] == {"name": "alert.json", "size": len(attachment)}
        assert state["messages"][3]["kind"] == "report"
    else:
        submit(malformed)
        assert state["report"] is existing_report
    assert [path for path, _ in posts] == ["/analyze"] * (2 if with_attachment else 1)
    rejected, notice = state["messages"][-2:]
    assert notice["kind"] == "notice"
    assert notice["label"] == "invalid_json"
    assert notice["validation"] == {"code": "invalid_json", "params": {}}

    question = "What should I check next?"
    submit(question)
    path, body = posts[-1]
    assert path == "/chat"
    assert body["question"] == question
    assert body["report"] == state["report"]
    assert marker not in json.dumps(body["history"])
    assert body["history"] == [
        {"role": "analyst", "text": "[alert submitted]"},
        {"role": "assistant", "text": "[report] Report summary"},
    ] * (2 if with_attachment else 1)
    assert rejected == {"role": "analyst", "kind": "rejected_input", "text": malformed}
    assert state["messages"][-1]["kind"] == "answer"
    assert conversation.every_analyst_message_is_answered(state["messages"])


def test_deep_alert_within_override_can_render_and_reach_api(
    monkeypatch: pytest.MonkeyPatch, post_requests: list[str]
) -> None:
    monkeypatch.setattr(helpers, "MAX_JSON_DEPTH", 1200)
    at = AppTest.from_file(APP_PATH, default_timeout=30).run()
    text = nested_alert(1100)
    at.chat_input(key="chat_box").set_value(text).run()
    assert not at.exception
    assert post_requests == ["/analyze"]
    preview = next(element.value for element in at.code if element.proto.language == "json")
    assert preview == json.dumps(json.loads(text), ensure_ascii=False)
    assert at.session_state["messages"][-1]["label"] == "error_invalid_alert"


@pytest.mark.parametrize("case", ["malformed-paste", "deep-paste", "upload"])
def test_notice_follows_interface_language_on_rerun(
    monkeypatch: pytest.MonkeyPatch, post_requests: list[str], case: str
) -> None:
    at = AppTest.from_file(APP_PATH, default_timeout=30).run()
    at.sidebar.radio(key="report_language").set_value("both").run()
    params: dict[str, int] = {}
    if case == "upload":
        # Supply attachment bytes at the shared submission boundary.
        at.session_state["pending"] = conversation.request_from_submission(
            "", "broken.json", b"\xff", "json", "both"
        )
        at.run()
        label, detail = "file_error", "input_invalid_utf8"
        assert any("broken.json" in element.value for element in at.text)
    elif case == "deep-paste":
        monkeypatch.setattr(helpers, "MAX_JSON_DEPTH", 3)
        at.chat_input(key="chat_box").set_value(nested_alert(4)).run()
        label, detail = "invalid_json", "input_too_deep"
        params = {"limit": 3}
    else:
        at.chat_input(key="chat_box").set_value('{"private-parser-input":}').run()
        label, detail = "invalid_json", "input_invalid_json"

    for language in ("fr", "en"):
        at.sidebar.radio(key="ui_language").set_value(language).run()
        labels = helpers.load_labels(language)
        other_labels = helpers.load_labels("en" if language == "fr" else "fr")
        assert not at.exception
        assert [error.value for error in at.error] == [labels[label]]
        texts = [element.value for element in at.text]
        assert labels[detail].format(**params) in texts
        assert other_labels[detail].format(**params) not in texts
        if case == "malformed-paste":
            assert '{"private-parser-input":}' in texts
        assert all("private-parser-input" not in element.value for element in at.code)
        assert all("Expecting" not in text for text in texts)
    assert post_requests == []
