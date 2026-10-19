"""Streamlit chat UI for the SOC Assistant (SOC triage console).

Run it (with the API already running) from the project root:
    streamlit run src/ui/app.py

How it works:
- The analyst pastes an alert (JSON) in the chat box, or picks a sample /
  uploads a file in the sidebar  ->  POST /analyze  ->  the report is shown
  inside an assistant message.
- Any other text is a follow-up question  ->  POST /chat about that report.
- Every input goes through conversation.py: one pending request at a time,
  and the question + its answer are saved together (see that file).
- The conversation lives only in st.session_state (nothing saved to disk).

This page ONLY talks to our FastAPI API over HTTP, through helpers.py.

Safety rules:
- Alert, report and chat text are shown with st.text / st.code / st.json,
  never as Markdown or HTML (log fields may contain markup).
- The only unsafe_allow_html is the static stylesheet in style.py.
- Badges, buttons and links only use our own fixed words and checked MITRE ids.
- Questions and alerts are data sent to the API, never instructions.
"""

import json

import streamlit as st

# `streamlit run src/ui/app.py` puts src/ui/ on the import path, so we can
# import our own modules directly by their file name.
import conversation
import helpers
import style

# The analyst-review notice: always visible, one line, in both languages.
REVIEW_LINE = ("Revue analyste obligatoire, aucune action automatique  ·  "
               "Analyst review required, no automatic action")

st.set_page_config(page_title="SOC Triage Console", layout="wide")
style.apply_style()

state = st.session_state
if "messages" not in state:
    conversation.reset(state)

# ---------------------------------------------------------------------------
# Callbacks: they run BEFORE the page is redrawn, and only queue a request.
# ---------------------------------------------------------------------------


def current_source() -> str:
    return state.get("source", "sysmon")


def current_language() -> str:
    return state.get("report_language", "both")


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


def close_alert_menu() -> None:
    state["alert_menu"] = False  # closes the "+ Alert" popover


def on_sample_click(name: str) -> None:
    """A sample card (welcome screen or "+ Alert" menu)."""
    alert = helpers.load_sample_alert(name)
    conversation.submit(state, conversation.alert_request(alert, name, current_source(), current_language()))
    close_alert_menu()


def on_menu_upload() -> None:
    """A .json file imported from the "+ Alert" menu."""
    uploaded = state.get(f"menu_upload_{state.get('upload_round', 0)}")
    if uploaded is None:
        return
    request = conversation.request_from_file(uploaded.name, uploaded.getvalue(), current_source(), current_language())
    conversation.submit(state, request)
    state["upload_round"] = state.get("upload_round", 0) + 1  # next time the uploader starts empty
    close_alert_menu()


def on_suggestion_click(message_index: int, suggestion_id: str, text: str) -> None:
    """A clicked suggestion is sent exactly as if it had been typed."""
    if conversation.submit(state, conversation.question_request(text, current_language(), suggestion_id)):
        conversation.mark_suggestions_used(state, message_index)


def on_new_conversation() -> None:
    if not conversation.is_busy(state):
        conversation.reset(state)


busy = conversation.is_busy(state)  # True while a request is being answered

# ---------------------------------------------------------------------------
# Sidebar
# ---------------------------------------------------------------------------

with st.sidebar:
    ui_language = st.radio(
        "Langue / Language",
        options=["fr", "en"],
        format_func=lambda code: {"fr": "Français", "en": "English"}[code],
        horizontal=True,
    )

# L["key"] gives the label in the chosen interface language.
L = helpers.load_labels(ui_language)


def section(key: str, label: str) -> None:
    """Small uppercase section label (styled by style.py)."""
    with st.container(key=f"section-{key}"):
        st.text(label)


with st.sidebar:
    section("conversation", L["conversation"])
    st.button(L["new_conversation"], width="stretch", on_click=on_new_conversation, disabled=busy)

    section("settings", L["settings"])
    st.selectbox(L["source"], ["sysmon", "json"], key="source")
    report_language = st.radio(
        L["report_language"],
        options=["fr", "en", "both"],
        index=2,
        format_func=lambda code: L[f"lang_{code}"],
        horizontal=True,
        key="report_language",
    )

    health = helpers.get_health()
    online = health["ok"] and health["data"].get("status") == "ok"

    with st.expander(L["technical_details"], expanded=False):
        st.caption(L["conversation_id"])
        st.code(state["conversation_id"], language=None)
        st.caption(L["api_url"])
        st.code(helpers.get_api_url(), language=None)
        if online:
            version = helpers.get_version()
            if version["ok"]:
                st.caption(L["pipeline_version"])
                lines = [f"{name:<15}{value}" for name, value in version["data"].items()]
                st.code("\n".join(lines), language=None)
        st.button(L["refresh"], width="stretch")  # any click re-runs the page

# ---------------------------------------------------------------------------
# Composer (pinned at the bottom): "+ Alert" menu next to the chat bar.
# Both are disabled while a request is answered (no double send).
# ---------------------------------------------------------------------------

with st.bottom:
    with st.container(key="composer", horizontal=True, vertical_alignment="bottom", gap="small"):
        menu = st.popover(L["alert_menu"], key="alert_menu", on_change="rerun", disabled=busy)
        with menu:
            section("menu-samples", L["menu_samples"])
            for card in helpers.sample_cards(ui_language):
                with st.container(key=f"card-menu-{card['file'].removesuffix('.json')}"):
                    # Our own title (fixed catalogue): the button covers the whole card.
                    st.button(card["title"], key=f"mbtn-{card['file']}", on_click=on_sample_click,
                              args=(card["file"],), disabled=busy)
                    st.text(card["desc"])
            section("menu-import", L["menu_import"])
            st.file_uploader(L["menu_import"], type=["json"], key=f"menu_upload_{state.get('upload_round', 0)}",
                             on_change=on_menu_upload, label_visibility="collapsed", disabled=busy)
            with st.container(key="menu-hint"):
                st.text(L["menu_hint"])
        st.chat_input(
            L["chat_placeholder"],
            key="chat_box",
            on_submit=on_chat_submit,
            disabled=busy,
            accept_file=True,          # one file, attach button or drag-and-drop
            file_type=["json"],
            max_upload_size=1,         # MB, checked by Streamlit in the browser
        )

# ---------------------------------------------------------------------------
# Small display helpers
# ---------------------------------------------------------------------------


def show_bilingual(bilingual: dict, language: str) -> None:
    """Show FR and/or EN text. With 'both', the two are side by side (no labels)."""
    texts = helpers.pick_text(bilingual, language)
    columns = st.columns(len(texts))
    for column, text in zip(columns, texts.values()):
        with column:
            st.text(text)  # plain text, never Markdown


def show_list(items: list[str]) -> None:
    st.text("\n".join(f"- {item}" for item in items) if items else L["none"])


def show_text_table(rows: list[dict], key: str, weights: list[float]) -> None:
    """A light table whose cells WRAP (st.dataframe truncates long text).

    Every cell is plain st.text. A value that is a MITRE link
    ({"mitre_id": ..., "url": ...}) becomes a tag button; the url was built
    by helpers.mitre_url() from a checked id.
    """
    if not rows:
        st.text(L["none"])
        return
    with st.container(key=f"tbl-head-{key}"):
        for column, name in zip(st.columns(weights, gap="small"), rows[0].keys()):
            with column:
                st.text(name)
    for row_number, row in enumerate(rows):
        with st.container(key=f"tbl-{key}-{row_number}"):
            for column, value in zip(st.columns(weights, gap="small"), row.values()):
                with column:
                    if isinstance(value, dict):
                        st.link_button(value["mitre_id"], value["url"], key=f"mitre-{key}-{row_number}")
                    else:
                        st.text(str(value))


def suggestion_language() -> str:
    """Suggestions use the report language; with FR + EN, the interface language."""
    return report_language if report_language in ("fr", "en") else ui_language


# ---------------------------------------------------------------------------
# Drawing messages
# ---------------------------------------------------------------------------


def render_alert(alert: dict, origin: str | None, index) -> None:
    """Compact card host / process / user / time, raw JSON in an expander."""
    card = helpers.alert_card(alert)
    with st.container(key=f"alert-card-{index}"):
        for column, name in zip(st.columns(4, gap="small"), ["host", "process", "user", "time"]):
            with column:
                st.caption(L[f"card_{name}"])
                st.text(card[name])  # alert data: plain text only
        if origin:  # sample or uploaded file name (shown as plain text)
            with st.container(key=f"alert-origin-{index}"):
                st.text(origin)
    with st.expander(L["show_raw_json"]):
        # The alert is untrusted data: shown as code, never rendered.
        st.code(json.dumps(alert, indent=2, ensure_ascii=False), language="json")


def render_header_card(report: dict, index) -> None:
    """Verdict strip + 4 stat tiles, built from report fields only.

    The verdict key and the confidence level are mapped to OUR words (locale
    files); values in the tiles are plain text; the MITRE tag only links a
    checked id.
    """
    verdict = helpers.verdict(report)
    with st.container(key=f"headcard-{index}"):
        render_header_content(report, verdict, index)


def render_header_content(report: dict, verdict: str, index) -> None:
    """Inside the glowing header card: verdict + thin severity bar, then 4 KPI tiles."""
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


def render_report(report: dict, lang: str, index, replay: bool = False) -> None:
    """The incident report inside an assistant message: header card, briefing, sections."""
    section(f"report-{index}", L["report_again"] if replay else L["report_ready"])
    render_header_card(report, index)

    if report["abstained"] and report.get("abstention_reason"):
        st.caption(L["abstention_reason"])
        st.text(report["abstention_reason"])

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
            show_list(report["missing_evidence"])
        with col_benign:
            st.caption(L["benign_alternatives"])
            show_list(report["benign_alternatives"])

    with st.expander(L["sec_sources"]):
        rows = []
        for source in helpers.sources_table(report):
            # ATT&CK ids with a valid link become a tag; others stay text.
            ident = {"mitre_id": source["id"], "url": source["link"]} if source["link"] else source["id"]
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


def render_suggestions(index: int, message: dict) -> None:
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


def render_message(index, message: dict, is_last: bool = False) -> None:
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
        elif kind == "question":
            st.text(message["text"])
        elif kind == "report":
            render_report(message["report"], message["language"], index, replay=message.get("replay", False))
        elif kind == "answer":
            show_bilingual(message["answer"], message["language"])
            if message["sources"]:
                with st.container(key=f"answer-sources-{index}"):
                    st.text(helpers.sources_line(message["sources"], L))
        elif kind == "notice":
            if message.get("error"):
                st.error(L[message["label"]], icon=None)
            else:
                st.text(L[message["label"]])
            if message.get("details"):
                st.code(message["details"], language=None)

        # Suggestions only under the latest assistant message (older ones are stale).
        if is_last and not is_analyst:
            render_suggestions(index, message)


# ---------------------------------------------------------------------------
# Page: header, review bar, conversation
# ---------------------------------------------------------------------------

# Slim top bar: product name + subtitle on the left, API status pill on the right.
with st.container(key="topbar", horizontal=True, horizontal_alignment="distribute", vertical_alignment="center"):
    with st.container(key="topbar-left", width="content"):
        with st.container(key="topbar-name"):
            st.text(L["app_name"])
        with st.container(key="topbar-sub"):
            st.text(L["app_subtitle"])
    with st.container(key="topbar-status", width="content"):
        if online:
            st.badge(L["status_online"], color="green")
        else:
            st.badge(L["status_offline"], color="red")

with st.container(key="review-line"):
    st.text(REVIEW_LINE)

# Session stats (this conversation only), shown once an alert was analysed.
stats = helpers.session_stats(state["messages"])
if stats["total"]:
    with st.container(key="stats", horizontal=True):
        for name in ("total", *helpers.VERDICTS):
            with st.container(key=f"stat-{name}", width="content"):
                st.text(f"{L[f'stat_{name}']} {stats[name]}")

if not state["messages"] and not busy:
    # Welcome screen (drawn, not stored): title, one sentence, sample cards.
    with st.container(key="welcome"):
        with st.container(key="welcome-title"):
            st.text(L["welcome_title"])
        with st.container(key="welcome-text"):
            st.text(L["welcome_text"])
    cards = helpers.sample_cards(ui_language)
    for row_start in range(0, len(cards), 2):
        columns = st.columns(2, gap="small")
        for column, card in zip(columns, cards[row_start:row_start + 2]):
            with column, st.container(key=f"card-{row_start}-{card['file'].removesuffix('.json')}"):
                # Our own title (fixed catalogue): the button covers the whole card.
                st.button(card["title"], key=f"cbtn-{card['file']}", on_click=on_sample_click,
                          args=(card["file"],), disabled=busy)
                st.text(card["desc"])

last_index = len(state["messages"]) - 1
for index, message in enumerate(state["messages"]):
    render_message(index, message, is_last=(index == last_index and not busy))

# ---------------------------------------------------------------------------
# Answer the pending request (if any), then redraw the page
# ---------------------------------------------------------------------------

if busy:
    pending = state["pending"]
    # Show what the analyst sent right away, with a "working" bubble.
    render_message("pending", conversation.analyst_message(pending))
    with st.chat_message("assistant"):
        with st.container(key="role-assistant-pending"):
            st.text(L["role_assistant"])
        with st.spinner(L["working"]):
            conversation.process(state, helpers)
    st.rerun()  # redraw with the answer, suggestions and enabled inputs
