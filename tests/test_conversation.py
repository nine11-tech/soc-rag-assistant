"""Tests for src/ui/conversation.py: one request at a time, every question answered."""

import re
from typing import Any, Never

import httpx2
import pytest
from fastapi.testclient import TestClient

from api.main import app
from ui import conversation, helpers

# /chat calls seen by the `api` fixture (test-only counter).
CALLS: dict[str, int] = {}


@pytest.fixture
def api(monkeypatch: pytest.MonkeyPatch) -> Any:
    """helpers' HTTP calls go to our FastAPI app in memory; counts /chat calls."""
    client = TestClient(app)
    CALLS["chat"] = 0

    def fake_request(
        method: str,
        url: str,
        content: bytes | None = None,
        headers: dict[str, str] | None = None,
        timeout: float | None = None,
    ) -> httpx2.Response:
        path = url.removeprefix(helpers.get_api_url())
        if path == "/chat":
            CALLS["chat"] += 1
        result: httpx2.Response = client.request(method, path, content=content, headers=headers)
        return result

    monkeypatch.setattr(helpers.httpx, "request", fake_request)
    return helpers


def new_state() -> dict[str, Any]:
    state: dict[str, Any] = {}
    conversation.reset(state)
    return state


def send(state: dict[str, Any], api: Any, request: dict[str, Any] | None) -> bool:
    queued = conversation.submit(state, request)
    conversation.process(state, api)
    return queued


def analyze_sample(
    state: dict[str, Any], api: Any, name: str = "sysmon_suspicious_powershell.json"
) -> bool:
    alert = helpers.load_sample_alert(name)
    return send(state, api, conversation.alert_request(alert, name, "sysmon", "en"))


def ask(state: dict[str, Any], api: Any, text: str, suggestion_id: str | None = None) -> bool:
    return send(state, api, conversation.question_request(text, "en", suggestion_id))


def test_double_submission_is_ignored(api: Any) -> None:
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


def test_interrupted_run_is_resumed_exactly_once(api: Any) -> None:
    state = new_state()
    analyze_sample(state, api)
    before = len(state["messages"])

    conversation.submit(state, conversation.question_request("What is missing?", "en", "missing"))

    class InterruptingApi:
        analyze = staticmethod(api.analyze)

        @staticmethod
        def chat(*args: Any, **kwargs: Any) -> Never:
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


def test_unexpected_error_still_gives_an_answer(api: Any) -> None:
    state = new_state()
    analyze_sample(state, api)

    class BrokenApi:
        analyze = staticmethod(api.analyze)

        @staticmethod
        def chat(*args: Any, **kwargs: Any) -> Never:
            raise RuntimeError("boom")

    ask(state, BrokenApi, "Why T1059.001?")
    last = state["messages"][-1]
    assert last["kind"] == "notice" and last["label"] == "error_unexpected" and last["error"]
    assert conversation.every_analyst_message_is_answered(state["messages"])
    assert state["pending"] is None  # the analyst can continue


def test_every_analyst_message_gets_an_answer_or_an_error(
    api: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = new_state()
    ask(state, api, "Why?")  # no report yet
    send(
        state, api, conversation.request_from_text('{"EventID": 1,', "sysmon", "en")
    )  # broken JSON
    send(state, api, conversation.request_from_text("x" * 2000, "sysmon", "en"))  # too long
    analyze_sample(state, api)
    ask(state, api, "What is missing?")
    ask(state, api, "Show the report again")
    send(
        state, api, conversation.alert_request({"EventID": 3}, None, "json", "en")
    )  # unknown -> abstains
    send(
        state,
        api,
        conversation.file_error_request(
            "bad.json", {"code": "invalid_json", "params": {"line": 1, "column": 2}}
        ),
    )

    monkeypatch.setattr(helpers, "get_api_url", lambda: "http://127.0.0.1:1")  # API down
    monkeypatch.setattr(
        helpers.httpx,
        "request",
        lambda *a, **k: (_ for _ in ()).throw(helpers.httpx.ConnectError("down")),
    )
    ask(state, api, "What should I do?")

    messages = state["messages"]
    assert conversation.every_analyst_message_is_answered(messages)
    analyst = [m for m in messages if m["role"] == "analyst"]
    assert len(analyst) == 9 and len(messages) == 18
    assert messages[-1]["label"] == "error_unreachable"


def test_show_report_again_redisplays_without_calling_chat(api: Any) -> None:
    state = new_state()
    analyze_sample(state, api)
    ask(state, api, "What is missing?")
    calls_before = CALLS["chat"]

    ask(state, api, helpers.suggestion_text("show_report", state["report"], "fr"), "show_report")
    last = state["messages"][-1]
    assert last["kind"] == "report" and last["replay"] is True
    assert last["report"]["report_id"] == state["report"]["report_id"]
    assert CALLS["chat"] == calls_before  # no /chat call

    # Typed by hand (any case / punctuation) works the same.
    ask(state, api, "show the REPORT again!")
    assert state["messages"][-1]["kind"] == "report"


def test_clicked_suggestions_are_disabled() -> None:
    state = new_state()
    state["messages"] = [{"role": "assistant", "kind": "answer", "suggestions": ["why"]}]
    conversation.mark_suggestions_used(state, 0)
    assert state["messages"][0]["suggestions_used"] is True


# --- Chat bar with an attached .json file ----------------------------------

import json  # noqa: E402

from ui.helpers import SAMPLES_DIR  # noqa: E402


def sample_bytes(name: str) -> bytes:
    """A sample file as the browser would send it (full request body)."""
    return (SAMPLES_DIR / name).read_bytes()


def attach(state: dict[str, Any], api: Any, file_name: str, data: bytes, text: str = "") -> bool:
    return send(
        state, api, conversation.request_from_submission(text, file_name, data, "sysmon", "en")
    )


def test_file_only_is_analyzed(api: Any) -> None:
    state = new_state()
    data = sample_bytes("sysmon_lsass_access.json")
    attach(state, api, "alert.json", data)
    alert_msg, report_msg = state["messages"]
    assert alert_msg["kind"] == "alert" and alert_msg["file"] == {
        "name": "alert.json",
        "size": len(data),
    }
    assert report_msg["kind"] == "report"
    assert state["report"]["hypotheses"][0]["mitre_id"] == "T1003.001"
    assert helpers.file_chip(alert_msg["file"]).startswith("alert.json · ")


def test_file_plus_question_answers_about_the_new_report(api: Any) -> None:
    state = new_state()
    analyze_sample(state, api, "sysmon_suspicious_powershell.json")  # an older report
    attach(
        state, api, "lsass.json", sample_bytes("sysmon_lsass_access.json"), "Why this technique?"
    )

    kinds = [m["kind"] for m in state["messages"][-4:]]
    assert kinds == ["alert", "report", "question", "answer"]
    answer = state["messages"][-1]
    assert "T1003.001" in answer["answer"]["en"], "the question must be about the NEW report"
    assert answer["suggestions"], "the last answer comes with suggestions"
    assert conversation.every_analyst_message_is_answered(state["messages"])


@pytest.mark.parametrize(
    "data, expected, params",
    [
        (b"{not json", "invalid_json", {"line": 1, "column": 2}),  # position only (#127)
        (b"[1, 2, 3]", "not_object", {}),
        (b"\xff\xfe\x00bad", "invalid_utf8", {}),
    ],
    ids=["broken-json", "not-an-object", "not-utf8"],
)
def test_invalid_file_gives_a_clear_error(
    api: Any, data: bytes, expected: str, params: dict[str, int]
) -> None:
    state = new_state()
    attach(state, api, "bad.json", data)
    chip_msg, reply = state["messages"]
    assert chip_msg["kind"] == "attachment" and chip_msg["file"]["name"] == "bad.json"
    assert reply["label"] == "file_error" and reply["error"]
    assert reply["validation"] == {"code": expected, "params": params}
    assert reply["details"] is None
    assert state["report"] is None


def test_oversized_file_is_refused_before_parsing(api: Any) -> None:
    state = new_state()
    data = b"{" + b" " * helpers.MAX_UPLOAD_BYTES + b"}"
    attach(state, api, "huge.json", data)
    reply = state["messages"][-1]
    assert reply["label"] == "file_error"
    assert reply["validation"] == {
        "code": "too_large",
        "params": {"size": len(data), "limit": helpers.MAX_UPLOAD_BYTES},
    }
    assert reply["details"] is None


def test_file_too_big_for_the_api_plus_question(api: Any) -> None:
    """Valid JSON but > 64 KB: refused before sending; the question still gets a reply."""
    state = new_state()
    data = json.dumps({"data": "A" * 70000}).encode()
    attach(state, api, "big.json", data, "What is missing?")
    kinds = [(m["role"], m["kind"], m.get("label")) for m in state["messages"]]
    assert kinds == [
        ("analyst", "alert", None),
        ("assistant", "notice", "error_payload_too_large"),
        ("analyst", "question", None),
        ("assistant", "notice", "followup_skipped"),
    ]
    assert conversation.every_analyst_message_is_answered(state["messages"])


def test_sample_from_the_alert_menu(api: Any) -> None:
    state = new_state()
    alert = helpers.load_sample_alert("sysmon_benign_admin.json")
    send(state, api, conversation.alert_request(alert, "sysmon_benign_admin.json", "sysmon", "en"))
    assert state["messages"][0]["origin"] == "sysmon_benign_admin.json"
    assert helpers.verdict(state["report"]) == "legitimate"


def test_no_double_submit_with_a_file(api: Any) -> None:
    state = new_state()
    request = conversation.request_from_submission(
        "", "a.json", sample_bytes("sysmon_lsass_access.json"), "sysmon", "en"
    )
    assert conversation.submit(state, request) is True
    assert conversation.submit(state, request) is False  # second send while busy: ignored
    conversation.process(state, api)
    assert [m["kind"] for m in state["messages"]] == ["alert", "report"]


def test_text_only_still_works_as_before(api: Any) -> None:
    state = new_state()
    send(
        state,
        api,
        conversation.request_from_submission('{"EventID": 1,', None, None, "sysmon", "en"),
    )
    assert state["messages"][-1]["label"] == "invalid_json"


# --- Session history --------------------------------------------------------


def test_history_two_triages_newest_first_and_reopen(api: Any) -> None:
    state = new_state()
    analyze_sample(state, api, "sysmon_lsass_access.json")
    ask(state, api, "What is missing?")
    first_id, first_messages = state["conversation_id"], list(state["messages"])

    assert conversation.start_new(state) is True
    # .get(): the state changes again below, so mypy must not keep "report is None".
    assert state["messages"] == [] and state.get("report") is None
    analyze_sample(state, api, "sysmon_benign_admin.json")
    second_id = state["conversation_id"]

    items = conversation.history_list(state)
    assert [i["id"] for i in items] == [second_id, first_id]  # newest first
    assert [i["active"] for i in items] == [True, False]

    assert conversation.switch_to(state, first_id) is True
    assert state["conversation_id"] == first_id
    assert [m["kind"] for m in state["messages"]] == [m["kind"] for m in first_messages]
    assert state["report"]["hypotheses"][0]["mitre_id"] == "T1003.001"
    # Both conversations are still listed, the reopened one is now active.
    assert {i["id"]: i["active"] for i in conversation.history_list(state)} == {
        second_id: False,
        first_id: True,
    }


def test_history_does_not_list_conversations_without_a_report(api: Any) -> None:
    state = new_state()
    ask(state, api, "Why?")  # no report: "need alert" notice only
    assert conversation.history_list(state) == []
    conversation.start_new(state)
    assert state["history"] == []


def test_switching_is_refused_while_busy(api: Any) -> None:
    state = new_state()
    analyze_sample(state, api)
    first_id = state["conversation_id"]
    conversation.start_new(state)
    conversation.submit(state, conversation.question_request("Why?", "en"))
    assert conversation.switch_to(state, first_id) is False
    assert conversation.start_new(state) is False
    conversation.process(state, api)
    assert conversation.switch_to(state, first_id) is True


def test_triaged_samples_are_recorded_for_the_queue(api: Any) -> None:
    state = new_state()
    analyze_sample(state, api, "sysmon_lsass_access.json")
    analyze_sample(state, api, "sysmon_network_unknown.json")
    assert state["triaged"] == {
        "sysmon_lsass_access.json": "investigate",
        "sysmon_network_unknown.json": "insufficient",
    }
    conversation.start_new(state)
    assert "sysmon_lsass_access.json" in state["triaged"]  # kept for the whole session


def test_new_alert_replaces_the_current_report(api: Any) -> None:
    state = new_state()
    analyze_sample(state, api, "sysmon_suspicious_powershell.json")
    first = state["report"]["report_id"]
    analyze_sample(state, api, "sysmon_benign_admin.json")
    assert state["report"]["report_id"] != first
    assert state["report"]["hypotheses"][0]["confidence"] == "low"


@pytest.mark.parametrize(
    "result, label",
    [
        ({"ok": False, "error": "timeout", "message": "x"}, "error_timeout"),
        (
            {"ok": False, "error": "too_large", "size": 70000, "max": 65536},
            "error_payload_too_large",
        ),
        (
            {"ok": False, "error": "api", "code": "invalid_json", "status": 400},
            "error_invalid_json",
        ),
        (
            {"ok": False, "error": "api", "code": "invalid_alert", "status": 422},
            "error_invalid_alert",
        ),
        (
            {"ok": False, "error": "api", "code": "payload_too_large", "status": 413},
            "error_payload_too_large",
        ),
        (
            {"ok": False, "error": "api", "code": "unsupported_media_type", "status": 415},
            "error_unsupported_media_type",
        ),
        ({"ok": False, "error": "api", "code": "timeout", "status": 504}, "error_timeout"),
        (
            {"ok": False, "error": "api", "code": "internal_error", "status": 500},
            "error_internal_error",
        ),
        ({"ok": False, "error": "api", "code": "unknown", "status": 502}, "error_http"),
    ],
)
def test_each_api_error_has_its_own_label(result: dict[str, Any], label: str) -> None:
    reply = conversation.api_error_notice(result)
    assert reply["label"] == label and reply["error"] is True
    for lang in ("fr", "en"):
        assert helpers.load_labels(lang)[label]


def test_api_error_message_never_shows_the_request(api: Any) -> None:
    """A too-deep alert is refused by the API: the reply has our label, not the alert."""
    state = new_state()
    deep: dict[str, Any] = {"marker": "SECRET-ALERT-TEXT"}
    for _ in range(25):
        deep = {"child": deep}
    send(state, api, conversation.alert_request(deep, None, "json", "en"))
    reply = state["messages"][-1]
    assert reply["label"] == "error_invalid_alert"
    assert reply["details"] == "HTTP 422"
    assert "SECRET-ALERT-TEXT" not in str(reply)


def test_slow_api_gives_a_timeout_message(api: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    state = new_state()
    monkeypatch.setattr(
        helpers.httpx,
        "request",
        lambda *a, **k: (_ for _ in ()).throw(helpers.httpx.ReadTimeout("slow")),
    )
    send(state, api, conversation.alert_request({"EventID": 1}, None, "sysmon", "en"))
    assert state["messages"][-1]["label"] == "error_timeout"
    assert conversation.every_analyst_message_is_answered(state["messages"])


# ---------------------------------------------------------------------------
# #128 R1-F2: a follow-up after reopening a conversation uses ITS report
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("language", "question", "expected_gap"),
    [
        ("fr", "Quelles preuves manquent ?", "Contenu décodé de l'EncodedCommand"),
        ("en", "What evidence is missing?", "Decoded content of the EncodedCommand"),
    ],
)
def test_reopened_conversation_follow_up_uses_its_own_report(
    api: Any, language: str, question: str, expected_gap: str
) -> None:
    """Runbook steps 2-5: PowerShell, benign file, network paste, reopen PowerShell, ask."""
    sent_reports: list[dict[str, Any]] = []

    class Spy:
        """helpers, but records the report each /chat call is about."""

        analyze = staticmethod(helpers.analyze)

        @staticmethod
        def chat(*args: Any) -> dict[str, Any]:
            sent_reports.append(args[1])
            result: dict[str, Any] = helpers.chat(*args)
            return result

    state = new_state()
    ps_alert = helpers.load_sample_alert("sysmon_suspicious_powershell.json")
    send(state, Spy, conversation.alert_request(ps_alert, "ps.json", "sysmon", language))
    powershell_id, powershell_report = state["conversation_id"], state["report"]
    assert not powershell_report["abstained"]

    assert conversation.start_new(state)
    benign = helpers.SAMPLES_DIR.joinpath("sysmon_benign_admin.json").read_bytes()
    send(state, Spy, conversation.request_from_submission("", "b.json", benign, "sysmon", language))
    assert conversation.start_new(state)
    network = helpers.SAMPLES_DIR.joinpath("sysmon_network_unknown.json").read_text("utf-8")
    send(state, Spy, conversation.request_from_text(network, "sysmon", language))
    assert state["report"]["abstained"]  # the last triaged report is the abstention

    assert conversation.switch_to(state, powershell_id)
    assert state["report"] == powershell_report
    send(state, Spy, conversation.request_from_text(question, "sysmon", language))

    assert sent_reports == [powershell_report]  # never the network abstention report
    answer = state["messages"][-1]
    assert answer["kind"] == "answer" and answer["topic"] == "missing"
    text = answer["answer"][language]
    assert expected_gap in text
    # The fields this report observed are never listed as missing.
    observed = {fact["field"] for fact in powershell_report["observed_facts"]}
    assert {"Image", "CommandLine", "ParentImage"} <= observed
    assert not [field for field in observed if re.search(rf"\b{field}\b", text)]
