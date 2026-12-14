"""Input validation at the parser, submission, HTTP, and rendering boundaries."""

import json
import runpy
import sys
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
    # #127: only the position of the error (the closing brace), never the input.
    assert notice["validation"] == {
        "code": "invalid_json",
        "params": {"line": 1, "column": len(malformed)},
    }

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
        params = {"line": 1, "column": 25}  # the closing brace (#127)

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


# ---------------------------------------------------------------------------
# #127 R1-F1: invalid JSON shows its line and column (numbers only, no input)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("data", "line", "column"),
    [
        ('{"EventID":', 1, 12),  # runbook step 6: the value is missing at the end
        ('{\n  "EventID": 1,\n  "Image": }', 3, 12),  # decoder error on line 3
        (b'{\r\n  "EventID": 1\r\n  "Image": "x"\r\n}', 3, 3),  # missing comma, CRLF file
        ("]", 1, 1),  # bracket check before the decoder
        ('{"data": [1, 2}', 1, 15),  # wrong closer, found by the bracket check
        ('{"note": "]",\n "data": [}', 2, 11),  # a bracket inside a string is ignored
    ],
)
def test_invalid_json_reports_line_and_column(data: str | bytes, line: int, column: int) -> None:
    with pytest.raises(helpers.InputValidationError) as error:
        helpers.parse_alert_text(data)
    assert error.value.issue == {"code": "invalid_json", "params": {"line": line, "column": column}}


def test_integer_over_the_digit_limit_reports_its_position() -> None:
    """json.loads raises a ValueError without position here; the UI finds the integer."""
    digits = sys.get_int_max_str_digits() + 1
    text = '{"text": "' + "9" * digits + '",\n "count": -' + "1" * digits + "}"
    with pytest.raises(helpers.InputValidationError) as error:
        helpers.parse_alert_text(text)
    assert error.value.issue == {"code": "invalid_json", "params": {"line": 2, "column": 11}}


@pytest.mark.parametrize(
    "data",
    [
        "{",
        "]",
        "{]",
        '{"a":}',
        '{"a": 1,}',
        "[1, 2",
        "{\n\n\n  oops",
        '{"secret-value": tru}',
        '{"a": "' + "9" * (sys.get_int_max_str_digits() + 1) + '"} x',
        '{"a": ' + "1" * (sys.get_int_max_str_digits() + 1) + "}",
    ],
)
def test_every_invalid_json_message_formats_in_both_languages(data: str) -> None:
    """Every invalid_json issue carries integer line and column, so .format never fails."""
    with pytest.raises(helpers.InputValidationError) as error:
        helpers.parse_alert_text(data)
    issue = error.value.issue
    assert issue["code"] == "invalid_json"
    assert set(issue["params"]) == {"line", "column"}
    assert all(type(value) is int and value >= 1 for value in issue["params"].values())
    for language in ("fr", "en"):
        message = helpers.load_labels(language)["input_invalid_json"].format(**issue["params"])
        assert "secret-value" not in message


@pytest.mark.parametrize(
    ("language", "expected"),
    [
        ("fr", "L\u2019alerte contient du JSON mal formé (ligne 1, colonne 12)."),
        ("en", "The alert contains malformed JSON (line 1, column 12)."),
    ],
)
def test_runbook_invalid_json_paste_shows_line_and_column(
    post_requests: list[str], language: str, expected: str
) -> None:
    """Runbook step 6 pastes '{"EventID":': the notice names the position, not the input."""
    at = AppTest.from_file(APP_PATH, default_timeout=30).run()
    at.sidebar.radio(key="ui_language").set_value(language).run()
    at.chat_input(key="chat_box").set_value('{"EventID":').run()
    labels = helpers.load_labels(language)
    assert not at.exception
    assert post_requests == []
    assert [error.value for error in at.error] == [labels["invalid_json"]]
    assert expected in [element.value for element in at.text]


# ---------------------------------------------------------------------------
# #127 review of PR #141: positions refer to the original paste, whitespace included
# ---------------------------------------------------------------------------


def _pasted_position(text: str) -> dict[str, Any]:
    result = helpers.detect_input(text)
    assert result["kind"] == "invalid_json"
    issue: dict[str, Any] = result["validation"]
    assert issue["code"] == "invalid_json"
    params: dict[str, Any] = issue["params"]
    return params


@pytest.mark.parametrize(
    ("text", "line", "column"),
    [
        ('\n  {"x":}', 2, 8),  # the reviewers' example (was line 1, column 6)
        ('   {"x":}', 1, 9),  # leading spaces only, still line 1
        ('\r\n\r\n {"x": 1,\r\n "y": }', 4, 7),  # CRLF paste
        ('\u00a0\n {"x":}', 2, 7),  # whitespace json.loads refuses is still accepted
        ('\n\n  {"data": [1, 2}', 3, 17),  # bracket check, before the decoder
    ],
)
def test_pasted_invalid_json_position_counts_leading_whitespace(
    text: str, line: int, column: int
) -> None:
    assert _pasted_position(text) == {"line": line, "column": column}


@pytest.mark.parametrize("text", ['\r\n {"x": 1}\r\n\r\n', '\u00a0\n{"x": 1}\u00a0'])
def test_pasted_alert_with_surrounding_whitespace_still_parses(text: str) -> None:
    assert helpers.detect_input(text) == {"kind": "alert", "alert": {"x": 1}}


def test_pasted_long_integer_position_counts_leading_whitespace() -> None:
    digits = sys.get_int_max_str_digits() + 1
    text = '\n\n  {"count":\n -' + "1" * digits + "}"
    assert _pasted_position(text) == {"line": 4, "column": 2}


def test_uploaded_file_position_matches_the_pasted_text() -> None:
    """The file path parses the bytes as they are; a paste of the same text agrees."""
    text = '\r\n  {"x":}'
    with pytest.raises(helpers.InputValidationError) as error:
        helpers.parse_alert_text(text.encode("utf-8"))
    assert error.value.issue["params"] == {"line": 2, "column": 8}
    assert _pasted_position(text) == {"line": 2, "column": 8}


@pytest.mark.parametrize(
    ("language", "expected"),
    [
        ("fr", "L\u2019alerte contient du JSON mal formé (ligne 2, colonne 8)."),
        ("en", "The alert contains malformed JSON (line 2, column 8)."),
    ],
)
def test_pasted_invalid_json_with_leading_newline_renders_original_position(
    post_requests: list[str], language: str, expected: str
) -> None:
    at = AppTest.from_file(APP_PATH, default_timeout=30).run()
    at.sidebar.radio(key="ui_language").set_value(language).run()
    at.chat_input(key="chat_box").set_value('\n  {"x":}').run()
    assert not at.exception
    assert post_requests == []
    assert expected in [element.value for element in at.text]
