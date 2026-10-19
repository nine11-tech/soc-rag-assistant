"""Static CSS for the SOC console look.

Safety rule: this is the ONLY place where the UI uses unsafe_allow_html, and
the string below is a constant written by us. Alert and report content must
never be added to it.

No external fonts or files: only system fonts, and no "@import" / "url(" /
"http" (a test checks this), so the page never loads anything from outside.

Colours come from .streamlit/config.toml [theme]; this file only adjusts
fonts, sizes, borders and a few named containers. Containers created with
st.container(key="xyz") get the CSS class "st-key-xyz", which is how we
target them below.
"""

import streamlit as st

SANS = 'system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif'
MONO = 'ui-monospace, "Cascadia Mono", Consolas, "SFMono-Regular", Menlo, "Liberation Mono", monospace'

CSS = f"""
<style>
/* ---------- Fonts ---------- */
html, body, [data-testid="stAppViewContainer"], [data-testid="stSidebar"],
[data-testid="stMarkdownContainer"], [data-testid="stText"], button, input, textarea {{
    font-family: {SANS};
}}
/* Alert data, field values, ids, hashes and JSON: monospace. */
code, pre, [data-testid="stCode"] *, textarea {{
    font-family: {MONO} !important;
}}

/* ---------- Layout: one centred column, never wider than the screen ---------- */
/* The page itself never scrolls sideways. "clip" (not "hidden") so these
   containers do not become scroll boxes, which would break the sticky
   chat input at the bottom. */
[data-testid="stAppViewContainer"], .stMain {{
    overflow-x: clip;
}}
.stMain *, .stMain *::before, .stMain *::after {{
    box-sizing: border-box;
}}
/* Conversation column and input box: same centred width (like ChatGPT/Claude). */
[data-testid="stMainBlockContainer"],
[data-testid="stBottomBlockContainer"] {{
    width: 100%;
    max-width: 900px;
    margin-left: auto;
    margin-right: auto;
    padding-left: 1.25rem;
    padding-right: 1.25rem;
}}
[data-testid="stMainBlockContainer"] {{
    padding-top: 1.2rem;
}}
/* Flex children may shrink below their content width (stops overflow). */
.stMain [data-testid="stVerticalBlock"],
.stMain [data-testid="stHorizontalBlock"],
.stMain [data-testid="stColumn"],
.stMain [data-testid="stLayoutWrapper"],
.stMain [data-testid="stElementContainer"] {{
    min-width: 0;
    max-width: 100%;
}}
[data-testid="stHeader"] {{
    background: transparent;
}}

/* ---------- Long text, hashes, paths and JSON wrap inside their own box ---------- */
.stMain [data-testid="stText"] {{
    white-space: pre-wrap;
    overflow-wrap: anywhere;
    max-width: 100%;
}}
.stMain [data-testid="stCode"],
.stMain [data-testid="stCode"] pre {{
    max-width: 100%;
    overflow-x: auto;
}}
.stMain [data-testid="stCode"] pre,
.stMain [data-testid="stCode"] pre * {{
    white-space: pre-wrap !important;
    word-break: break-all;
    overflow-wrap: anywhere;
    max-width: 100%;
}}
.stMain [data-testid="stDataFrame"] {{
    max-width: 100%;
    overflow-x: auto;
}}

/* ---------- Header bar ---------- */
.st-key-header-bar {{
    border-bottom: 1px solid #1f2a44;
    padding-bottom: 0.6rem;
    gap: 0.1rem;
}}
.st-key-header-bar [data-testid="stText"]:first-of-type,
.st-key-header-title [data-testid="stText"] {{
    font-size: 1.15rem;
    font-weight: 700;
    letter-spacing: 0.18em;
    color: #e6edf3;
}}
.st-key-header-subtitle [data-testid="stText"] {{
    font-size: 0.78rem;
    letter-spacing: 0.06em;
    color: #8b98a9;
}}

/* ---------- Slim amber analyst-review bar ---------- */
.st-key-review-bar {{
    background: rgba(245, 158, 11, 0.08);
    border-left: 3px solid #f59e0b;
    padding: 0.35rem 0.75rem;
    gap: 0;
}}
.st-key-review-bar [data-testid="stText"] {{
    color: #fbbf24;
    font-size: 0.8rem;
}}

/* ---------- Small uppercase section labels ---------- */
[class*="st-key-section-"] [data-testid="stText"] {{
    text-transform: uppercase;
    font-size: 0.72rem;
    font-weight: 600;
    letter-spacing: 0.12em;
    color: #8b98a9;
    border-bottom: 1px solid #1f2a44;
    padding-bottom: 0.2rem;
    margin-top: 0.6rem;
}}

/* ---------- MITRE technique id as a monospace tag ---------- */
[class*="st-key-mitre-"] a {{
    font-family: {MONO} !important;
    font-size: 0.85rem;
    padding: 0.1rem 0.5rem;
    min-height: 0;
    border: 1px solid #2dd4bf;
    color: #2dd4bf !important;
    background: rgba(45, 212, 191, 0.08);
}}
[class*="st-key-mitre-"] a p {{
    font-family: {MONO} !important;
}}

/* ---------- Tabs: compact, uppercase ---------- */
.stTabs [data-baseweb="tab"] p {{
    font-size: 0.78rem;
    text-transform: uppercase;
    letter-spacing: 0.06em;
}}

/* ---------- Chat: no avatars, text role labels, two message styles ---------- */
[data-testid="stChatMessageAvatarUser"],
[data-testid="stChatMessageAvatarAssistant"],
[data-testid="stChatMessageAvatarCustom"] {{
    display: none !important;
}}
[data-testid="stChatMessage"] {{
    border: 1px solid #1f2a44;
    border-radius: 0.2rem;
    padding: 0.6rem 0.9rem;
    margin-bottom: 0.5rem;
    gap: 0;
    max-width: 100%;
    min-width: 0;
}}
[data-testid="stChatMessageContent"] {{
    min-width: 0;
    max-width: 100%;
    overflow-wrap: anywhere;
}}
/* Assistant: left, full column width, standard panel colour, teal edge. */
[data-testid="stChatMessage"]:has([data-testid="stChatMessageAvatarAssistant"]) {{
    background: #111a2e;
    border-left: 2px solid #2dd4bf;
    width: 100%;
}}
/* Analyst: right-aligned with margin-left: auto, at most 85% of the column. */
[data-testid="stChatMessage"]:has([data-testid="stChatMessageAvatarUser"]) {{
    background: rgba(45, 212, 191, 0.06);
    border-color: rgba(45, 212, 191, 0.35);
    width: fit-content;
    max-width: 85%;
    margin-left: auto;
}}
/* Role labels "ANALYST" / "ASSISTANT": never cut. */
[class*="st-key-role-"] [data-testid="stText"] {{
    font-size: 0.68rem;
    font-weight: 700;
    letter-spacing: 0.14em;
    color: #8b98a9;
    white-space: nowrap;
    overflow: visible;
}}
[class*="st-key-role-analyst-"] [data-testid="stText"] {{
    color: #2dd4bf;
}}
/* Analyst message with an alert card: wide enough for the 4 card fields. */
[data-testid="stChatMessage"]:has([class*="st-key-alert-card-"]) {{
    width: 85%;
}}
[class*="st-key-alert-card-"] {{
    border: 1px solid #1f2a44;
    border-radius: 0.2rem;
    padding: 0.4rem 0.6rem;
    gap: 0.2rem;
}}
[class*="st-key-alert-card-"] [data-testid="stText"] {{
    font-family: {MONO};
    font-size: 0.82rem;
    color: #e6edf3;
}}
[class*="st-key-alert-origin-"] [data-testid="stText"],
[class*="st-key-answer-sources-"] [data-testid="stText"] {{
    font-size: 0.75rem;
    color: #8b98a9;
}}

/* Suggested questions: small outlined text buttons that wrap to new lines. */
[class*="st-key-suggestions-"] {{
    flex-wrap: wrap;
    gap: 0.4rem;
}}
[class*="st-key-suggestions-"] button {{
    background: transparent;
    border: 1px solid rgba(45, 212, 191, 0.45);
    border-radius: 0.2rem;
    color: #2dd4bf;
    min-height: 0;
    padding: 0.2rem 0.65rem;
    max-width: 100%;
}}
[class*="st-key-suggestions-"] button p {{
    font-size: 0.8rem;
    white-space: normal;
    text-align: left;
}}
[class*="st-key-suggestions-"] button:disabled {{
    opacity: 0.4;
}}
[class*="st-key-suggestions-"] button:hover {{
    background: rgba(45, 212, 191, 0.10);
    border-color: #2dd4bf;
}}

/* Light text tables (recommendations, sources): rows that wrap. */
[class*="st-key-tbl-head-"] [data-testid="stText"] {{
    font-size: 0.7rem;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: #8b98a9;
}}
[class*="st-key-tbl-"] {{
    border-bottom: 1px solid #1f2a44;
    padding: 0.25rem 0;
}}
/* Expanders inside messages: thin and compact. */
[data-testid="stChatMessage"] [data-testid="stExpander"] details {{
    border: 1px solid #1f2a44;
    border-radius: 0.2rem;
}}
[data-testid="stChatMessage"] [data-testid="stExpander"] summary p {{
    font-size: 0.78rem;
    text-transform: uppercase;
    letter-spacing: 0.06em;
}}
/* Chat input bar at the bottom: same dark background. */
[data-testid="stBottom"] > div {{
    background: #0b1220;
}}
[data-testid="stBottom"] {{
    overflow-x: clip;
}}

/* ---------- Captions: muted ---------- */
[data-testid="stCaptionContainer"] {{
    color: #8b98a9;
}}
</style>
"""


def apply_style() -> None:
    """Inject the static stylesheet once per page run."""
    st.markdown(CSS, unsafe_allow_html=True)
