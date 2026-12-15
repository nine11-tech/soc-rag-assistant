"""Conversation logic for the chat UI, without Streamlit (so it can be tested).

Why a queue? When the analyst clicks while a request is still running,
Streamlit stops the current run and starts the page again. If we saved the
analyst message BEFORE calling the API and the answer AFTER, an interrupted
run would leave a question with no answer (and a second click could send it
twice). So:

1. submit():  every input (typed text, suggestion, sample, file) becomes ONE
              pending request. While a request is pending, new ones are ignored.
2. process(): calls the API, then adds the analyst message AND the assistant
              answer together, in one step with no Streamlit call in between,
              and only then clears the pending request. If the run is
              interrupted before that step, nothing is half-saved: the pending
              request is simply processed again on the next run.

So every analyst message is always followed by an answer or a clear error.

`state` is any dict-like object (st.session_state in the app, a dict in tests).
"""

import uuid
from collections.abc import MutableMapping
from typing import Any, Protocol

from . import helpers

# st.session_state in the app (its keys are typed str | int), a plain dict in tests.
State = MutableMapping[Any, Any]


class Api(Protocol):
    """What process() needs from the API client (the helpers module, or a test fake)."""

    def analyze(self, alert: dict[str, Any], source: str, language: str) -> dict[str, Any]: ...

    def chat(
        self,
        conversation_id: str,
        report: dict[str, Any],
        question: str,
        language: str,
        history: list[dict[str, str]],
    ) -> dict[str, Any]: ...


def reset(state: State) -> None:
    """Start a new, empty conversation (the session history is kept)."""
    state["messages"] = []
    state["report"] = None  # the report questions are about
    state["pending"] = None  # the request being processed, if any
    state["conversation_id"] = str(uuid.uuid4())
    if "history" not in state:
        state["history"] = []  # earlier conversations of this session (memory only)
    if "triaged" not in state:
        state["triaged"] = {}  # sample file name -> verdict key, for the alert queue


def is_busy(state: State) -> bool:
    return state.get("pending") is not None


# ---------------------------------------------------------------------------
# Session history (like ChatGPT): several conversations, one shown at a time
# ---------------------------------------------------------------------------


def _has_report(messages: list[dict[str, Any]]) -> bool:
    return any(m.get("kind") == "report" for m in messages)


def save_current(state: State) -> None:
    """Store the current conversation in the history (if it has a report)."""
    if not _has_report(state["messages"]):
        return
    entry = {
        "id": state["conversation_id"],
        "messages": state["messages"],
        "report": state["report"],
    }
    history = [e for e in state["history"] if e["id"] != entry["id"]]
    position = next((i for i, e in enumerate(state["history"]) if e["id"] == entry["id"]), None)
    if position is None:
        history.insert(0, entry)  # newest first
    else:
        history.insert(position, entry)  # keep its place
    state["history"] = history


def start_new(state: State) -> bool:
    """'New triage': save the current conversation, show the empty alert queue."""
    if is_busy(state):
        return False
    save_current(state)
    reset(state)
    return True


def switch_to(state: State, conversation_id: str) -> bool:
    """Reopen a conversation from the history. Refused while a request runs."""
    if is_busy(state) or conversation_id == state["conversation_id"]:
        return False
    target = next((e for e in state["history"] if e["id"] == conversation_id), None)
    if target is None:
        return False
    save_current(state)
    state["messages"] = target["messages"]
    state["report"] = target["report"]
    state["conversation_id"] = target["id"]
    state["pending"] = None
    return True


def history_list(state: State) -> list[dict[str, Any]]:
    """All conversations with a report, newest first; the current one is live."""
    entries = []
    current_saved = False
    for entry in state["history"]:
        if entry["id"] == state["conversation_id"]:
            entries.append({"id": entry["id"], "messages": state["messages"], "active": True})
            current_saved = True
        else:
            entries.append({"id": entry["id"], "messages": entry["messages"], "active": False})
    if not current_saved and _has_report(state["messages"]):
        entries.insert(
            0, {"id": state["conversation_id"], "messages": state["messages"], "active": True}
        )
    return entries


# ---------------------------------------------------------------------------
# 1. Turning inputs into requests
# ---------------------------------------------------------------------------


def request_from_text(text: str, source: str, language: str) -> dict[str, Any] | None:
    """A request for what the analyst typed in the chat box (None if empty)."""
    detected = helpers.detect_input(text)
    kind = detected["kind"]
    if kind == "empty":
        return None
    if kind == "alert":
        return {
            "kind": "alert",
            "alert": detected["alert"],
            "origin": None,
            "source": source,
            "language": language,
        }
    if kind == "invalid_json":
        preview = text.strip()[:300]
        return {
            "kind": "invalid_json",
            "text": "" if helpers.contains_surrogate(preview) else preview,
            "validation": detected["validation"],
        }
    if kind == "too_long":
        return {"kind": "too_long", "text": text.strip()[:300]}
    return question_request(detected["question"], language)


def question_request(text: str, language: str, suggestion_id: str | None = None) -> dict[str, Any]:
    """A follow-up question, or 'Show the report again' (handled by the UI, not /chat)."""
    if suggestion_id == "show_report" or helpers.is_show_report_request(text):
        return {
            "kind": "show_report",
            "text": text,
            "suggestion_id": suggestion_id,
            "language": language,
        }
    return {"kind": "question", "text": text, "suggestion_id": suggestion_id, "language": language}


def alert_request(
    alert: dict[str, Any], origin: str | None, source: str, language: str
) -> dict[str, Any]:
    return {
        "kind": "alert",
        "alert": alert,
        "origin": origin,
        "source": source,
        "language": language,
    }


def _display_file_name(file_name: str) -> str:
    return file_name[:120].encode("utf-8", errors="replace").decode("utf-8")


def file_error_request(
    file_name: str, validation: helpers.ValidationIssue, size: int | None = None
) -> dict[str, Any]:
    return {
        "kind": "file_error",
        "validation": validation,
        "file": {"name": _display_file_name(file_name), "size": size},
    }


def request_from_file(file_name: str, data: bytes, source: str, language: str) -> dict[str, Any]:
    """An alert request for an attached / imported .json file (or a file_error)."""
    try:
        alert = helpers.parse_alert_text(data)
    except helpers.InputValidationError as exc:
        return file_error_request(file_name, exc.issue, len(data))
    name = _display_file_name(file_name)
    request = alert_request(alert, name, source, language)
    request["file"] = {"name": name, "size": len(data)}
    return request


def request_from_submission(
    text: str,
    file_name: str | None,
    file_data: bytes | None,
    source: str,
    language: str,
) -> dict[str, Any] | None:
    """What the chat bar sent: text, a file, or both.

    - file only        -> analyze the file
    - file + text      -> analyze the file, then answer the text as the
                          first question about the NEW report ("followup")
    - text only        -> as before (JSON alert, or a question)
    """
    if file_data is None:
        return request_from_text(text or "", source, language)
    request = request_from_file(file_name or "alert.json", file_data, source, language)
    followup = request_from_text(text or "", source, language)
    if followup is not None:
        request["followup"] = followup
    return request


def submit(state: State, request: dict[str, Any] | None) -> bool:
    """Queue a request. Returns False (and ignores it) if one is already running."""
    if request is None or is_busy(state):
        return False
    state["pending"] = request
    return True


# ---------------------------------------------------------------------------
# 2. Processing the pending request
# ---------------------------------------------------------------------------


def analyst_message(request: dict[str, Any]) -> dict[str, Any]:
    """What the analyst said, as it appears in the conversation."""
    if request["kind"] == "alert":
        return {
            "role": "analyst",
            "kind": "alert",
            "alert": request["alert"],
            "origin": request.get("origin"),
            "file": request.get("file"),
        }
    if request["kind"] == "file_error":
        # Only the file chip: the content could not be read.
        return {"role": "analyst", "kind": "attachment", "file": request["file"]}
    if request["kind"] == "invalid_json":
        return {"role": "analyst", "kind": "rejected_input", "text": request["text"]}
    return {
        "role": "analyst",
        "kind": "question",
        "text": request["text"],
        "suggestion_id": request.get("suggestion_id"),
    }


def notice(label: str, details: str | None = None, error: bool = True) -> dict[str, Any]:
    return {
        "role": "assistant",
        "kind": "notice",
        "label": label,
        "details": details,
        "error": error,
    }


def api_error_notice(result: dict[str, Any]) -> dict[str, Any]:
    """The message for a failed API call. The text comes from our FR/EN labels,
    never from the API response (so nothing from the request is echoed)."""
    error = result["error"]
    if error == "unreachable":
        return notice("error_unreachable", result["message"])
    if error == "timeout":
        return notice("error_timeout")
    if error == "too_large":  # checked by the UI: the request was not sent
        return notice(
            "error_payload_too_large",
            f"{helpers.human_size(result['size'])} > {helpers.human_size(result['max'])}",
        )
    if result.get("code") in helpers.API_ERROR_CODES:
        return notice(f"error_{result['code']}", f"HTTP {result['status']}")
    return notice("error_http", f"HTTP {result.get('status', '?')}")


def _answer(
    state: State, request: dict[str, Any], api: Api
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """Build the assistant message for a request. Returns (message, new_report)."""
    kind = request["kind"]

    if kind in ("invalid_json", "file_error"):
        return {**notice(kind), "validation": request["validation"]}, None
    if kind == "too_long":
        return notice("question_too_long"), None

    if kind == "alert":
        result = api.analyze(request["alert"], request["source"], request["language"])
        if not result["ok"]:
            return api_error_notice(result), None
        report = result["data"]
        return {
            "role": "assistant",
            "kind": "report",
            "report": report,
            "language": request["language"],
        }, report

    report = state["report"]
    if report is None:
        return notice("need_alert", error=False), None

    if kind == "show_report":
        return {
            "role": "assistant",
            "kind": "report",
            "report": report,
            "language": request["language"],
            "replay": True,
        }, None

    # kind == "question": everything said BEFORE this question is the history.
    history = helpers.history_from_messages(state["messages"], request["language"])
    result = api.chat(
        state["conversation_id"], report, request["text"], request["language"], history
    )
    if not result["ok"]:
        return api_error_notice(result), None
    data = result["data"]
    return {
        "role": "assistant",
        "kind": "answer",
        "answer": data["answer"],
        "sources": data["sources"],
        "language": request["language"],
        "topic": data.get("topic", "other"),
    }, None


def process(state: State, api: Api) -> None:
    """Answer the pending request (if any). `api` has analyze() and chat() like helpers.

    Any unexpected error becomes an error message, so the analyst message is
    never left without an answer. (Streamlit's own stop/rerun signals are not
    `Exception`s, so they are not caught here: the request then stays pending.)
    """
    request = state.get("pending")
    if request is None:
        return
    reply, new_report = _safe_answer(state, request, api)
    report = new_report if new_report is not None else state["report"]
    new_messages = state["messages"] + [analyst_message(request), reply]

    # File + text: answer the text as the first question about the NEW report.
    followup = request.get("followup")
    if followup is not None:
        if new_report is not None:
            context = {
                "messages": new_messages,
                "report": report,
                "conversation_id": state["conversation_id"],
            }
            reply, newer_report = _safe_answer(context, followup, api)
            report = newer_report if newer_report is not None else report
        else:  # the analysis failed: say so, the question is not lost silently
            reply = notice("followup_skipped", error=False)
        new_messages = [*new_messages, analyst_message(followup), reply]

    if report is not None and reply["kind"] in ("report", "answer"):
        topic = "report" if reply["kind"] == "report" else reply["topic"]
        reply["suggestions"] = helpers.suggest_questions(report, new_messages, topic)

    # The alert queue shows which samples were triaged (and the verdict colour).
    triaged = dict(state.get("triaged") or {})
    if new_report is not None and request.get("origin"):
        triaged[request["origin"]] = helpers.verdict(new_report)

    # --- one step: all messages, the report and the cleared queue --------
    state["messages"] = new_messages
    state["report"] = report
    state["triaged"] = triaged
    state["pending"] = None


def _safe_answer(
    state: State, request: dict[str, Any], api: Api
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """_answer(), but any unexpected error becomes a clear error message."""
    try:
        return _answer(state, request, api)
    except Exception as exc:
        return notice("error_unexpected", type(exc).__name__), None


def mark_suggestions_used(state: State, message_index: int) -> None:
    """After a click, the buttons of that message are disabled."""
    messages = state["messages"]
    if 0 <= message_index < len(messages):
        messages[message_index]["suggestions_used"] = True


def every_analyst_message_is_answered(messages: list[dict[str, Any]]) -> bool:
    """Invariant: each analyst message is directly followed by an assistant message."""
    for position, message in enumerate(messages):
        is_last = position + 1 >= len(messages)
        if message["role"] == "analyst" and (
            is_last or messages[position + 1]["role"] != "assistant"
        ):
            return False
    return True
