"""Streamlit UI for the SOC Assistant (SOC triage console).

Run it (with the API already running) from the project root:
    streamlit run src/ui/app.py

This page ONLY talks to our FastAPI API over HTTP, through helpers.py.

Safety rules:
- Text that comes from the alert or the report is shown with st.text /
  st.code / st.json / st.dataframe, never as Markdown or HTML, because an
  attacker could put markup or fake links inside log fields.
- The only unsafe_allow_html is the static stylesheet in style.py.
- Badges and links only use our own fixed words and checked MITRE ids.
"""

import json

import streamlit as st

# `streamlit run src/ui/app.py` puts src/ui/ on the import path, so we can
# import our own modules directly by their file name.
import helpers
import style

# The analyst-review notice is always shown in both languages.
REVIEW_FR = "Les recommandations doivent être revues par un analyste. Aucune action n'est exécutée automatiquement."
REVIEW_EN = "Recommendations must be reviewed by an analyst. No action is taken automatically."

# ---------------------------------------------------------------------------
# Page setup and UI language
# ---------------------------------------------------------------------------

st.set_page_config(page_title="SOC Triage Console", layout="wide")
style.apply_style()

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


def show_bilingual(bilingual: dict, language: str) -> None:
    """Show FR and/or EN text. With 'both', the two are side by side."""
    texts = helpers.pick_text(bilingual, language)
    columns = st.columns(len(texts))
    for column, (lang, text) in zip(columns, texts.items()):
        with column:
            st.caption(lang.upper())
            st.text(text)  # plain text, never Markdown


def show_list(items: list[str]) -> None:
    """A list of report strings as plain text lines."""
    st.text("\n".join(f"- {item}" for item in items) if items else L["none"])


# ---------------------------------------------------------------------------
# Sidebar: API status and pipeline version
# ---------------------------------------------------------------------------

with st.sidebar:
    section("api", L["api_status"])

    health = helpers.get_health()
    online = health["ok"] and health["data"].get("status") == "ok"
    if online:
        st.badge(L["status_online"], color="green")
    else:
        st.badge(L["status_offline"], color="red")

    st.caption(L["api_url"])
    st.code(helpers.get_api_url(), language=None)

    if online:
        version = helpers.get_version()
        if version["ok"]:
            st.caption(L["pipeline_version"])
            lines = [f"{name:<15}{value}" for name, value in version["data"].items()]
            st.code("\n".join(lines), language=None)

    st.button(L["refresh"])  # clicking any button re-runs the page

# ---------------------------------------------------------------------------
# Header bar and slim analyst-review bar (always visible)
# ---------------------------------------------------------------------------

with st.container(key="header-bar"):
    with st.container(key="header-title"):
        st.text(L["header_title"])
    with st.container(key="header-subtitle"):
        st.text(L["header_subtitle"])

with st.container(key="review-bar"):
    st.text("FR  " + REVIEW_FR)
    st.text("EN  " + REVIEW_EN)

# ---------------------------------------------------------------------------
# Alert input
# ---------------------------------------------------------------------------

section("input", L["input_header"])

col_mode, col_source, col_language = st.columns([2, 1, 1])
with col_mode:
    mode = st.radio(
        L["input_mode"],
        options=["sample", "paste", "upload"],
        format_func=lambda m: L[f"mode_{m}"],
        horizontal=True,
    )
with col_source:
    source = st.selectbox(L["source"], ["sysmon", "json"])
with col_language:
    report_language = st.radio(
        L["report_language"],
        options=["fr", "en", "both"],
        index=2,
        format_func=lambda code: L[f"lang_{code}"],
        horizontal=True,
    )

alert = None        # the alert as a dict, once we managed to read it
input_error = None  # message to show if reading failed

if mode == "paste":
    text = st.text_area(L["paste_label"], height=220, placeholder='{"EventID": 1, "Image": "..."}')
    if text.strip():
        try:
            alert = helpers.parse_alert_text(text)
        except ValueError as exc:
            input_error = str(exc)

elif mode == "upload":
    uploaded = st.file_uploader(L["upload_label"], type=["json"])
    if uploaded is not None:
        try:
            alert = helpers.parse_alert_text(uploaded.getvalue())
        except (ValueError, UnicodeDecodeError) as exc:
            input_error = str(exc)

else:  # mode == "sample"
    samples = helpers.list_samples()
    if samples:
        sample_name = st.selectbox(L["sample_label"], samples)
        alert = helpers.load_sample_alert(sample_name)
    else:
        st.info(L["no_samples"], icon=None)

if input_error:
    st.error(L["input_error"], icon=None)
    st.code(input_error, language=None)

if alert is not None:
    with st.expander(L["preview"]):
        # Shown as code, never rendered: the alert is untrusted data.
        st.code(json.dumps(alert, indent=2, ensure_ascii=False), language="json")

# ---------------------------------------------------------------------------
# Analyze button -> POST /analyze
# ---------------------------------------------------------------------------

if st.button(L["analyze"], type="primary"):
    if alert is None:
        st.warning(L["no_alert"], icon=None)
    else:
        with st.spinner(L["analyzing"]):
            result = helpers.analyze(alert, source, report_language)

        if result["ok"]:
            # Keep the report between page re-runs (e.g. when changing tabs
            # or the interface language).
            st.session_state["report"] = result["data"]
            st.session_state["report_language"] = report_language
        else:
            st.session_state.pop("report", None)
            if result["error"] == "unreachable":
                st.error(L["error_unreachable"], icon=None)
                st.code(result["message"], language=None)
            elif result["error"] == "validation":
                st.error(L["error_validation"], icon=None)
                st.code("\n".join(result["messages"]), language=None)
            else:
                st.error(L["error_http"], icon=None)
                st.code(result["message"], language=None)

# ---------------------------------------------------------------------------
# Incident report
# ---------------------------------------------------------------------------

report = st.session_state.get("report")
if report:
    lang = st.session_state["report_language"]
    section("report", L["report_header"])
    st.code(
        f"{L['report_meta']:<10}{report['report_id']}\n"
        f"{'created':<10}{report['created_at']}\n"
        f"{'sha256':<10}{report['input_hash']}",
        language=None,
    )

    if report["abstained"]:
        st.error(L["abstained"], icon=None)
        if report.get("abstention_reason"):
            st.caption(L["abstention_reason"])
            st.text(report["abstention_reason"])

    tabs = st.tabs([
        L["tab_summary"], L["tab_facts"], L["tab_mitre"], L["tab_impact"],
        L["tab_reco"], L["tab_missing"], L["tab_sources"], L["tab_raw"],
    ])

    with tabs[0]:  # Summary
        show_bilingual(report["summary"], lang)

    with tabs[1]:  # Observed facts, as aligned monospace lines
        facts = helpers.facts_as_text(report)
        if facts:
            st.code(facts, language=None, wrap_lines=True)
        else:
            st.text(L["none"])

    with tabs[2]:  # MITRE techniques
        if not report["hypotheses"]:
            st.text(L["none"])
        for number, hypothesis in enumerate(report["hypotheses"]):
            with st.container(border=True):
                head_id, head_name, head_conf = st.columns([1, 4, 1])
                with head_id:
                    url = helpers.mitre_url(hypothesis["mitre_id"])
                    if url:  # only ids that match T#### / T####.### get a link
                        st.link_button(hypothesis["mitre_id"], url, key=f"mitre-{number}")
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

    with tabs[3]:  # Impact
        show_bilingual(report["potential_impact"], lang)

    with tabs[4]:  # Recommendations, as a table
        rows = helpers.recommendations_table(report, lang, L)
        if rows:
            st.dataframe(rows, hide_index=True)
        else:
            st.text(L["none"])

    with tabs[5]:  # Missing evidence & benign alternatives
        col_missing, col_benign = st.columns(2)
        with col_missing:
            st.caption(L["missing_evidence"])
            show_list(report["missing_evidence"])
        with col_benign:
            st.caption(L["benign_alternatives"])
            show_list(report["benign_alternatives"])

    with tabs[6]:  # Sources
        st.dataframe(
            helpers.sources_table(report),
            hide_index=True,
            column_config={"link": st.column_config.LinkColumn("link")},
        )

    with tabs[7]:  # Raw JSON
        st.code(json.dumps(report, indent=2, ensure_ascii=False), language="json")
