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

/* ---------- Density ---------- */
[data-testid="stMainBlockContainer"] {{
    padding-top: 1.2rem;
    max-width: 1400px;
}}
[data-testid="stHeader"] {{
    background: transparent;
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

/* ---------- Captions: muted ---------- */
[data-testid="stCaptionContainer"] {{
    color: #8b98a9;
}}
</style>
"""


def apply_style() -> None:
    """Inject the static stylesheet once per page run."""
    st.markdown(CSS, unsafe_allow_html=True)
