"""Streamlit UI for the SOC Assistant.

Run it (with the API already running) from the project root:
    streamlit run src/ui/app.py

How it works:
- Empty state: an alert queue built from the sample alerts (neutral facts
  only). Clicking a row triages it: POST /analyze -> report in the chat.
- The chat bar also accepts a pasted JSON alert or an attached .json file,
  and follow-up questions -> POST /chat about the current report.
- The sidebar lists the conversations of this session (memory only).
- Every input goes through conversation.py: one pending request at a time,
  and the question + its answer are saved together (see that file).

This page ONLY talks to our FastAPI API over HTTP, through helpers.py.

Safety rules:
- Alert, report and chat text are shown with st.text / st.code, never as
  Markdown or HTML (log fields may contain markup).
- The only unsafe_allow_html is the static stylesheet in style.py.
- Button labels, badges and links only use our own words, generated ids
  and checked MITRE ids, never alert or report text.
- Questions and alerts are data sent to the API, never instructions.
"""

import json
from typing import Any

import streamlit as st

# Our modules come from the `ui` package: src/ is the single import root
# (made importable once with `pip install -e .`).
from ui import conversation, helpers, notifications, style

st.set_page_config(page_title="SOC Assistant", layout="wide")

state = st.session_state
if "messages" not in state:
    conversation.reset(state)
style.apply_style(str(state.get("appearance", "dark")))

# One language at a time: every interface text comes from this dictionary.
ui_language = state.get("ui_language", "fr")
L = helpers.load_labels(ui_language)

# ---------------------------------------------------------------------------
# Callbacks: they run BEFORE the page is redrawn, and only queue a request.
# ---------------------------------------------------------------------------


def current_source() -> str:
    return str(state.get("source", "sysmon"))


def current_language() -> str:
    return str(state.get("report_language", ui_language))


def on_chat_submit() -> None:
    """The chat bar: text, an attached .json file, or both."""
    value = state.get("chat_box")
    if value is None:
        return
    # With accept_file, the value has .text and .files (at most one file here).
    text = getattr(value, "text", value if isinstance(value, str) else "") or ""
    files = list(getattr(value, "files", []) or [])
    file = files[0] if files else None
    request = conversation.request_from_submission(
        text,
        file.name if file else None,
        file.getvalue() if file else None,
        current_source(),
        current_language(),
    )
    conversation.submit(state, request)


def on_queue_triage(name: str) -> None:
    """A row of the alert queue."""
    alert = helpers.load_sample_alert(name)
    conversation.submit(
        state, conversation.alert_request(alert, name, current_source(), current_language())
    )


def on_suggestion_click(message_index: int, suggestion_id: str, text: str) -> None:
    """A clicked suggestion is sent exactly as if it had been typed."""
    if conversation.submit(
        state, conversation.question_request(text, current_language(), suggestion_id)
    ):
        conversation.mark_suggestions_used(state, message_index)


def on_new_triage() -> None:
    conversation.start_new(state)


def on_open_conversation(conversation_id: str) -> None:
    conversation.switch_to(state, conversation_id)


busy = conversation.is_busy(state)  # True while a request is being answered

health = helpers.get_health()
online = health["ok"] and health["data"].get("status") == "ok"
version: dict[str, Any] = helpers.get_version() if online else {"ok": False}
version_data: dict[str, Any] | None = version["data"] if version["ok"] else None

# ---------------------------------------------------------------------------
# Small display helpers
# ---------------------------------------------------------------------------


def section(key: str, label: str) -> None:
    """Small muted section label (styled by style.py)."""
    with st.container(key=f"section-{key}"):
        st.text(label)


def show_bilingual(bilingual: dict[str, Any], language: str) -> None:
    """Show FR and/or EN report text. With 'both', the two are side by side."""
    texts = helpers.pick_text(bilingual, language)
    columns = st.columns(len(texts))
    for column, text in zip(columns, texts.values(), strict=True):
        with column:
            st.text(text)  # plain text, never Markdown


def show_list(items: list[dict[str, Any]], language: str) -> None:
    """Bilingual report list (contract v0.2) in the report language, as plain text."""
    st.text(helpers.bilingual_list_text(items, language, L["none"]))


def show_text_table(rows: list[dict[str, Any]], key: str, weights: list[float]) -> None:
    """A light table whose cells WRAP (st.dataframe truncates long text).

    Every cell is plain st.text. A value that is a MITRE link
    ({"mitre_id": ..., "url": ...}) becomes a tag button; the url was built
    by helpers.mitre_url() from a checked id.
    """
    if not rows:
        st.text(L["none"])
        return
    with st.container(key=f"tbl-head-{key}"):
        for column, name in zip(st.columns(weights, gap="small"), rows[0].keys(), strict=True):
            with column:
                st.text(name)
    for row_number, row in enumerate(rows):
        with st.container(key=f"tbl-{key}-{row_number}"):
            for column, value in zip(st.columns(weights, gap="small"), row.values(), strict=True):
                with column:
                    if isinstance(value, dict):
                        st.link_button(
                            value["mitre_id"], value["url"], key=f"mitre-{key}-{row_number}"
                        )
                    else:
                        st.text(str(value))


def suggestion_language() -> str:
    """Suggestions use the report language; with FR + EN, the interface language."""
    language = current_language()
    return language if language in ("fr", "en") else ui_language


# ---------------------------------------------------------------------------
# Sidebar: session history, preferences and technical details
# ---------------------------------------------------------------------------


def render_history_card(item: dict[str, Any]) -> None:
    entry = helpers.history_entry(item["messages"], L, ui_language)
    if entry is None:
        return
    conversation_id = item["id"]
    verdict = entry["verdict"]
    selection = "selected" if item["active"] else "available"
    with st.container(key=f"history-card-{verdict}-{selection}-{conversation_id}"):
        st.button(
            entry["id"],  # generated alert id
            key=f"history-open-{conversation_id}",
            on_click=on_open_conversation,
            args=(conversation_id,),
            width="stretch",
            disabled=busy or item["active"],
        )
        st.text(entry["event"])
        with st.container(key=f"history-host-{conversation_id}"):
            st.text(entry["host"])  # alert data: plain text
        with st.container(horizontal=True, gap="xsmall", vertical_alignment="center"):
            with st.container(key=f"history-status-{verdict}-{conversation_id}", width="content"):
                st.text(L[f"verdict_{verdict}"])
            if item["active"]:
                st.caption(L["history_selected"])


def render_preferences() -> None:
    with st.expander(L["preferences"], expanded=False):
        st.radio(
            L["language_label"],
            options=["fr", "en"],
            format_func=lambda code: {"fr": "Français", "en": "English"}[code],
            horizontal=True,
            key="ui_language",
        )
        st.selectbox(L["source"], ["sysmon", "json"], key="source")
        st.radio(
            L["report_language"],
            options=["fr", "en", "both"],
            index=["fr", "en", "both"].index(ui_language),
            format_func=lambda code: L[f"lang_{code}"],
            horizontal=True,
            key="report_language",
        )


def render_technical_details() -> None:
    with st.expander(L["technical_details"], expanded=False):
        st.caption(L["conversation_id"])
        st.code(state["conversation_id"], language=None)
        st.caption(L["api_url"])
        st.code(helpers.get_api_url(), language=None)
        if version_data:
            st.caption(L["pipeline_version"])
            lines = [f"{name:<15}{value}" for name, value in version_data.items()]
            st.code("\n".join(lines), language=None)
        st.button(L["refresh"], width="stretch")  # any click re-runs the page


def switch_theme(theme: str) -> None:
    state["appearance"] = theme


def render_theme_toggle(key: str) -> None:
    """Icon-only theme toggle; the stylesheet draws the sun (Dark) or moon (Light).

    The label stays as its accessible name and the same text is the tooltip.
    Two copies with the same action: "theme-toggle" in the sidebar's top bar
    (beside the collapse button) and "theme-toggle-collapsed" in the main area
    (beside the expand control). The stylesheet shows only the one that fits
    the sidebar state: a collapsed sidebar is moved off-screen by Streamlit, so
    nothing inside it can be shown next to the expand control.
    """
    next_theme = "dark" if state.get("appearance") == "light" else "light"
    st.button(
        L[f"switch_to_{next_theme}"],
        help=L[f"switch_to_{next_theme}"],
        key=key,
        on_click=switch_theme,
        args=(next_theme,),
    )


def render_sidebar() -> None:
    with st.sidebar:
        render_theme_toggle("theme-toggle")
        st.button(
            L["new_triage"],
            key="new-triage",
            type="primary",
            width="stretch",
            on_click=on_new_triage,
            disabled=busy,
        )
        section("history", L["history"])
        items = conversation.history_list(state)
        if not items:
            with st.container(key="history-empty"):
                st.text(L["history_empty"])
        for item in items:
            render_history_card(item)
        with st.container(key="sidebar-bottom"):
            render_preferences()
            render_technical_details()


render_sidebar()

# ---------------------------------------------------------------------------
# Bottom: chat bar (attach inside it) + thin status bar
# ---------------------------------------------------------------------------

with st.bottom:
    st.chat_input(
        L["chat_placeholder"],
        key="chat_box",
        on_submit=on_chat_submit,
        disabled=busy,  # no double send while a request runs
        accept_file=True,  # one file, attach button or drag-and-drop
        file_type=["json"],
        max_upload_size=1,  # MB, checked by Streamlit in the browser
    )
    with st.container(key="statusbar"):
        st.text(helpers.status_line(version_data, helpers.get_api_url(), L))

# ---------------------------------------------------------------------------
# Drawing messages
# ---------------------------------------------------------------------------


def render_alert(alert: dict[str, Any], origin: str | None, index: int | str) -> None:
    """Compact card host / process / user / time, raw JSON in an expander."""
    card = helpers.alert_card(alert)
    with st.container(key=f"alert-card-{index}"):
        for column, name in zip(
            st.columns(4, gap="small"), ["host", "process", "user", "time"], strict=True
        ):
            with column:
                st.caption(L[f"card_{name}"])
                st.text(card[name])  # alert data: plain text only
        if origin:  # sample or uploaded file name (shown as plain text)
            with st.container(key=f"alert-origin-{index}"):
                st.text(origin)
    with st.expander(L["show_raw_json"]):
        # The alert is untrusted data: shown as code, never rendered.
        try:
            raw_json = json.dumps(alert, indent=2, ensure_ascii=False)
        except RecursionError:
            # A high configured depth can exceed the pretty printer's recursion limit.
            raw_json = json.dumps(alert, ensure_ascii=False)
        st.code(raw_json, language="json")


def render_header_card(report: dict[str, Any], index: int | str) -> None:
    """Verdict + thin severity bar, then 4 KPI tiles (report fields only)."""
    verdict = helpers.verdict(report)
    with st.container(key=f"headcard-{index}"):
        with st.container(key=f"verdict-{verdict}-{index}"):
            st.text(L[f"verdict_{verdict}"])
            with st.container(key=f"vbar-{verdict}-{index}"):
                st.empty()  # the bar itself is drawn by style.py

        tiles = helpers.report_tiles(report)
        columns = st.columns(4, gap="small")
        with columns[0], st.container(key=f"tile-{index}-technique"):
            st.caption(L["tile_technique"])
            url = helpers.mitre_url(tiles["technique"])
            if url:
                st.link_button(tiles["technique"], url, key=f"mitre-tile-{index}")
            else:
                st.text("-")
        with columns[1], st.container(key=f"tile-{index}-confidence"):
            st.caption(L["tile_confidence"])
            level = tiles["confidence"]
            st.text(helpers.level_badge(level, L)[0] if level in helpers.LEVEL_COLORS else "-")
            filled = helpers.confidence_segments(level)
            with st.container(key=f"meter-{index}", horizontal=True):
                for segment in range(3):
                    state_class = f"on-{verdict}" if segment < filled else "off"
                    with st.container(key=f"seg-{state_class}-{index}-{segment}"):
                        st.empty()
        with columns[2], st.container(key=f"tile-{index}-host"):
            st.caption(L["tile_host"])
            st.text(tiles["host"])
        with columns[3], st.container(key=f"tile-{index}-process"):
            st.caption(L["tile_process"])
            st.text(tiles["process"])


def render_report(
    report: dict[str, Any], lang: str, index: int | str, replay: bool = False
) -> None:
    """The incident report inside an assistant message: header card, briefing, sections."""
    section(f"report-{index}", L["report_again"] if replay else L["report_ready"])
    render_header_card(report, index)

    if report["abstained"] and report.get("abstention_reason"):
        st.caption(L["abstention_reason"])
        show_bilingual(report["abstention_reason"], lang)  # {fr, en}: only the report language

    with st.container(key=f"summary-{index}"):
        show_bilingual(report["summary"], lang)

    with st.expander(L["sec_mitre"], expanded=bool(report["hypotheses"])):
        if not report["hypotheses"]:
            st.text(L["none"])
        for number, hypothesis in enumerate(report["hypotheses"]):
            head_id, head_name, head_conf = st.columns([1, 4, 2])
            with head_id:
                url = helpers.mitre_url(hypothesis["mitre_id"])
                if url:  # only ids that match T#### / T####.### get a link
                    st.link_button(hypothesis["mitre_id"], url, key=f"mitre-{index}-{number}")
                else:
                    st.code(hypothesis["mitre_id"], language=None)
            with head_name:
                st.text(hypothesis["mitre_name"])
            with head_conf:
                badge_label, badge_color = helpers.level_badge(hypothesis["confidence"], L)
                with st.container(key=f"report-confidence-{badge_color}-{index}-{number}"):
                    st.badge(f"{L['confidence']}: {badge_label}", color=badge_color)
            st.caption(L["justification"])
            show_bilingual(hypothesis["justification"], lang)
            st.caption(L["evidence"])
            st.code(", ".join(hypothesis["evidence"]) or "-", language=None)

    with st.expander(L["sec_facts"]):
        facts = helpers.facts_as_text(report)
        if facts:
            st.code(facts, language=None, wrap_lines=True)
        else:
            st.text(L["none"])

    with st.expander(L["sec_impact"]):
        show_bilingual(report["potential_impact"], lang)

    with st.expander(L["sec_reco"]):
        rows = helpers.recommendations_table(report, lang, L)
        action_columns = 2 if lang == "both" else 1
        show_text_table(rows, f"reco-{index}", [0.5] + [4] * action_columns + [1.3, 1.6])

    with st.expander(L["sec_gaps"]):
        col_missing, col_benign = st.columns(2)
        with col_missing:
            st.caption(L["missing_evidence"])
            show_list(report["missing_evidence"], lang)
        with col_benign:
            st.caption(L["benign_alternatives"])
            show_list(report["benign_alternatives"], lang)

    with st.expander(L["sec_sources"]):
        rows = []
        for source in helpers.sources_table(report):
            # ATT&CK ids with a valid link become a tag; others stay text.
            ident = (
                {"mitre_id": source["id"], "url": source["link"]}
                if source["link"]
                else source["id"]
            )
            rows.append({"type": source["type"], "id": ident, "version": source["version"]})
        show_text_table(rows, f"src-{index}", [1, 2, 1.5])

    with st.expander(L["sec_raw"]):
        st.code(
            f"{L['report_meta']:<10}{report['report_id']}\n"
            f"{'created':<10}{report['created_at']}\n"
            f"{'sha256':<10}{report['input_hash']}",
            language=None,
        )
        st.code(json.dumps(report, indent=2, ensure_ascii=False), language="json")


def render_suggestions(index: int | str, message: dict[str, Any]) -> None:
    """Clickable suggested questions under the latest assistant answer."""
    report = state["report"]
    if not report or not message.get("suggestions"):
        return
    lang = suggestion_language()
    disabled = busy or message.get("suggestions_used", False)
    st.caption(L["suggestions"])
    with st.container(key=f"suggestions-{index}", horizontal=True):
        for suggestion_id in message["suggestions"]:
            # The label is our own fixed text (+ a checked MITRE id), never report text.
            text = helpers.suggestion_text(suggestion_id, report, lang)
            st.button(
                text,
                key=f"sugg-{index}-{suggestion_id}",
                on_click=on_suggestion_click,
                args=(index, suggestion_id, text),
                disabled=disabled,
            )


def render_message(index: int | str, message: dict[str, Any], is_last: bool = False) -> None:
    """Draw one message. Avatars are hidden by style.py; a text label is used."""
    is_analyst = message["role"] == "analyst"
    with st.chat_message("user" if is_analyst else "assistant"):
        with st.container(key=f"role-{'analyst' if is_analyst else 'assistant'}-{index}"):
            st.text(L["role_analyst"] if is_analyst else L["role_assistant"])

        kind = message["kind"]
        # Attached / imported file: small chip "alert.json · 2.1 KB" (plain text).
        chip = helpers.file_chip(message.get("file"))
        if chip:
            with st.container(key=f"chip-{index}", width="content"):
                st.text(chip)

        if kind == "alert":
            # The file name is already in the chip; samples keep their name under the card.
            render_alert(message["alert"], None if chip else message.get("origin"), index)
        elif kind == "attachment":
            pass  # the chip above is the whole message; the error is in the reply
        elif kind == "rejected_input":
            st.text(message.get("text") or L["rejected_input"])
        elif kind == "question":
            st.text(message["text"])
        elif kind == "report":
            render_report(
                message["report"], message["language"], index, replay=message.get("replay", False)
            )
        elif kind == "answer":
            show_bilingual(message["answer"], message["language"])
            if message["sources"]:
                with st.container(key=f"answer-sources-{index}"):
                    st.text(helpers.sources_line(message["sources"], L))
        elif kind == "notice":
            notifications.render_notice(index, message, L)

        # Suggestions only under the latest assistant message (older ones are stale).
        if is_last and not is_analyst:
            render_suggestions(index, message)


def render_queue() -> None:
    """Alert queue: neutral facts from the alerts, a 'Triage' button per row."""
    section("queue", L["queue_title"])
    rows = helpers.queue_rows(state["triaged"], L, ui_language)
    if not rows:
        st.text(L["no_samples"])
        return
    weights = [1.0, 1.55, 1.9, 1.3, 2.3, 0.85, 1.0, 1.15]
    with st.container(key="qhead"):
        names = ["q_id", "q_time", "q_host", "q_user", "q_event", "q_source", "q_status"]
        for column, name in zip(st.columns(weights, gap="small"), [*names, None], strict=True):
            with column:
                st.text(L[name] if name else "")
    for number, row in enumerate(rows):
        with st.container(key=f"qrow-{number}"):
            columns = st.columns(weights, gap="small")
            for column, field in zip(
                columns[:6], ["id", "time", "host", "user", "event", "source"], strict=True
            ):
                with column:
                    st.text(row[field])  # alert data / our labels: plain text
            with columns[6], st.container(key=f"qstatus-{row['verdict'] or 'new'}-{number}"):
                st.text(L["status_triaged"] if row["status"] == "triaged" else L["status_new"])
            with columns[7]:
                # The button covers the whole row, so clicking the row triages it.
                st.button(
                    L["triage_button"],
                    key=f"qbtn-{number}",
                    on_click=on_queue_triage,
                    args=(row["file"],),
                    disabled=busy,
                )
    with st.container(key="queue-hint"):
        st.text(L["queue_hint"])


# ---------------------------------------------------------------------------
# Page: header, review notice, queue or conversation
# ---------------------------------------------------------------------------


# Collapsed-sidebar copy of the theme toggle, beside Streamlit's expand control
# (see render_theme_toggle).
render_theme_toggle("theme-toggle-collapsed")

with st.container(
    key="topbar", horizontal=True, horizontal_alignment="distribute", vertical_alignment="center"
):
    with st.container(
        key="wordmark", horizontal=True, width="content", vertical_alignment="center"
    ):
        with st.container(key="wordmark-name", width="content"):
            st.text(L["app_name"])
        with st.container(key="wordmark-tag", width="content"):
            st.text(helpers.runtime_tag(version_data, L))
    with st.container(key="api-ok" if online else "api-off", width="content"):
        st.text(L["api_connected"] if online else L["api_offline"])

with st.container(key="review-notice"):
    st.text(L["review_notice"])


class LoadingApi:
    """Show a spinner at each API call while keeping the conversation logic UI-free."""

    def analyze(self, alert: dict[str, Any], source: str, language: str) -> dict[str, Any]:
        with st.spinner(L["working_analyze"]):
            return helpers.analyze(alert, source, language)

    def chat(
        self,
        conversation_id: str,
        report: dict[str, Any],
        question: str,
        language: str,
        history: list[dict[str, str]],
    ) -> dict[str, Any]:
        with st.spinner(L["working_chat"]):
            return helpers.chat(conversation_id, report, question, language, history)


def render_pending_request() -> None:
    pending = state["pending"]
    render_message("pending", conversation.analyst_message(pending))
    with st.chat_message("assistant"):
        with st.container(key="role-assistant-pending"):
            st.text(L["role_assistant"])
        conversation.process(state, LoadingApi())


def render_transcript() -> None:
    messages = state["messages"]
    # Streamlit pauses auto-scroll after the analyst scrolls back. Start a new
    # scrollport for a submitted turn and its response, and keep it for reruns
    # such as preference changes while the analyst is reading.
    key = f"transcript-{state['conversation_id']}-{len(messages)}-{int(busy)}"
    # Streamlit enables its scroll hook with a pixel height. The stylesheet
    # sizes this scrollport to the space left by the header and composer.
    with st.container(key=key, height=1, border=False, autoscroll=True):
        if state["report"] is None:
            render_queue()

        last_index = len(messages) - 1
        for index, message in enumerate(messages):
            render_message(index, message, is_last=(index == last_index))

        if busy:
            render_pending_request()


render_transcript()
if busy:
    st.rerun()  # redraw with the answer, suggestions and enabled inputs
