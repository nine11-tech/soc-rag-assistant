"""Tests for src/ui/conversation.py: one request at a time, every question answered."""

import pytest
from fastapi.testclient import TestClient

from src.api.main import app
from src.ui import conversation, helpers


@pytest.fixture
def api(monkeypatch):
    """helpers' HTTP calls go to our FastAPI app in memory; counts /chat calls."""
    client = TestClient(app)
    calls = {"chat": 0}

    def fake_request(method, url, json=None, timeout=None):
        path = url.removeprefix(helpers.get_api_url())
        if path == "/chat":
            calls["chat"] += 1
        return client.request(method, path, json=json)

    monkeypatch.setattr(helpers.httpx, "request", fake_request)
    helpers.calls = calls  # test-only counter
    return helpers


def new_state() -> dict:
    state = {}
    conversation.reset(state)
    return state


def send(state, api, request) -> bool:
    queued = conversation.submit(state, request)
    conversation.process(state, api)
    return queued


def analyze_sample(state, api, name="sysmon_suspicious_powershell.json"):
    alert = helpers.load_sample_alert(name)
    return send(state, api, conversation.alert_request(alert, name, "sysmon", "en"))


def ask(state, api, text, suggestion_id=None):
    return send(state, api, conversation.question_request(text, "en", suggestion_id))


def test_double_submission_is_ignored(api):
    state = new_state()
    analyze_sample(state, api)

    request = conversation.question_request("Why T1059.001?", "en", "why")
    assert conversation.submit(state, request) is True
    assert conversation.submit(state, request) is False  # second click while busy: ignored
    conversation.process(state, api)

    questions = [m for m in state["messages"] if m["kind"] == "question"]
    assert [q["text"] for q in questions] == ["Why T1059.001?"]
    assert state["messages"][-1]["kind"] == "answer"
    assert state["messages"][-1]["suggestions"], "the answer must come with suggestions"
    assert state["pending"] is None


class Interrupted(BaseException):
    """Stands for Streamlit's rerun signal (a BaseException, not an Exception)."""


def test_interrupted_run_is_resumed_exactly_once(api):
    state = new_state()
    analyze_sample(state, api)
    before = len(state["messages"])

    conversation.submit(state, conversation.question_request("What is missing?", "en", "missing"))

    class InterruptingApi:
        analyze = staticmethod(api.analyze)

        @staticmethod
        def chat(*args, **kwargs):
            raise Interrupted()

    with pytest.raises(Interrupted):
        conversation.process(state, InterruptingApi)
    # Nothing half-saved: no question without an answer, request still pending.
    assert len(state["messages"]) == before
    assert state["pending"] is not None

    conversation.process(state, api)  # next run
    assert len(state["messages"]) == before + 2
    assert [m["kind"] for m in state["messages"][-2:]] == ["question", "answer"]
    assert conversation.every_analyst_message_is_answered(state["messages"])


def test_unexpected_error_still_gives_an_answer(api):
    state = new_state()
    analyze_sample(state, api)

    class BrokenApi:
        analyze = staticmethod(api.analyze)

        @staticmethod
        def chat(*args, **kwargs):
            raise RuntimeError("boom")

    ask(state, BrokenApi, "Why T1059.001?")
    last = state["messages"][-1]
    assert last["kind"] == "notice" and last["label"] == "error_unexpected" and last["error"]
    assert conversation.every_analyst_message_is_answered(state["messages"])
    assert state["pending"] is None  # the analyst can continue


def test_every_analyst_message_gets_an_answer_or_an_error(api, monkeypatch):
    state = new_state()
    ask(state, api, "Why?")                                         # no report yet
    send(state, api, conversation.request_from_text('{"EventID": 1,', "sysmon", "en"))   # broken JSON
    send(state, api, conversation.request_from_text("x" * 2000, "sysmon", "en"))         # too long
    analyze_sample(state, api)
    ask(state, api, "What is missing?")
    ask(state, api, "Show the report again")
    send(state, api, conversation.alert_request({"EventID": 3}, None, "json", "en"))     # unknown -> abstains
    send(state, api, conversation.file_error_request("bad.json", "Invalid JSON"))

    monkeypatch.setattr(helpers, "get_api_url", lambda: "http://127.0.0.1:1")  # API down
    monkeypatch.setattr(helpers.httpx, "request", lambda *a, **k: (_ for _ in ()).throw(helpers.httpx.ConnectError("down")))
    ask(state, api, "What should I do?")

    messages = state["messages"]
    assert conversation.every_analyst_message_is_answered(messages)
    analyst = [m for m in messages if m["role"] == "analyst"]
    assert len(analyst) == 9 and len(messages) == 18
    assert messages[-1]["label"] == "error_unreachable"


def test_show_report_again_redisplays_without_calling_chat(api):
    state = new_state()
    analyze_sample(state, api)
    ask(state, api, "What is missing?")
    calls_before = helpers.calls["chat"]

    ask(state, api, helpers.suggestion_text("show_report", state["report"], "fr"), "show_report")
    last = state["messages"][-1]
    assert last["kind"] == "report" and last["replay"] is True
    assert last["report"]["report_id"] == state["report"]["report_id"]
    assert helpers.calls["chat"] == calls_before  # no /chat call

    # Typed by hand (any case / punctuation) works the same.
    ask(state, api, "show the REPORT again!")
    assert state["messages"][-1]["kind"] == "report"


def test_clicked_suggestions_are_disabled():
    state = new_state()
    state["messages"] = [{"role": "assistant", "kind": "answer", "suggestions": ["why"]}]
    conversation.mark_suggestions_used(state, 0)
    assert state["messages"][0]["suggestions_used"] is True


def test_new_alert_replaces_the_current_report(api):
    state = new_state()
    analyze_sample(state, api, "sysmon_suspicious_powershell.json")
    first = state["report"]["report_id"]
    analyze_sample(state, api, "sysmon_benign_admin.json")
    assert state["report"]["report_id"] != first
    assert state["report"]["hypotheses"][0]["confidence"] == "low"
