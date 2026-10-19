"""Static CSS for the SOC console look.

Safety rule: this is the ONLY place where the UI uses unsafe_allow_html, and
the string below is a constant written by us. Alert and report content must
never be added to it.

No external fonts or files: only system fonts, and no "@import" / "url(" /
"http" (a test checks this), so the page never loads anything from outside.
The background grid is drawn with CSS gradients, not an image.

All colours come from PALETTE below (defined once). .streamlit/config.toml
repeats a few of them for Streamlit's own theme; a test checks they match.

Containers created with st.container(key="xyz") get the CSS class
"st-key-xyz", which is how we target them below.
"""

import streamlit as st

# ---------------------------------------------------------------------------
# Palette: the only place where colours are written
# ---------------------------------------------------------------------------

PALETTE = {
    "bg": "#0b1220",          # page background (near-black navy)
    "surface": "#111a2e",     # assistant messages, panels, sidebar inputs
    "raised": "#16213a",      # tiles, chat input
    "sidebar": "#0e1626",     # sidebar background
    "border": "#1f2a44",      # thin borders and dividers
    "text": "#c9d1d9",        # main text
    "strong": "#e6edf3",      # titles, values
    "muted": "#8b98a9",       # labels, captions
    "teal": "#2dd4bf",        # the ONE accent
    "red": "#f87171",         # LIKELY MALICIOUS
    "amber": "#f59e0b",       # NEEDS INVESTIGATION, review line
    "green": "#34d399",       # PROBABLY LEGITIMATE
    "grey": "#64748b",        # INSUFFICIENT EVIDENCE
}

# Verdict key (helpers.VERDICTS) -> palette colour name.
VERDICT_COLORS = {"malicious": "red", "investigate": "amber", "legitimate": "green", "insufficient": "grey"}


def rgba(name: str, alpha: float) -> str:
    """A palette colour with transparency: rgba('teal', 0.1) -> 'rgba(45, 212, 191, 0.1)'."""
    value = PALETTE[name].lstrip("#")
    red, green, blue = (int(value[i:i + 2], 16) for i in (0, 2, 4))
    return f"rgba({red}, {green}, {blue}, {alpha})"


P = PALETTE
SANS = 'system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif'
MONO = 'ui-monospace, "Cascadia Mono", Consolas, "SFMono-Regular", Menlo, "Liberation Mono", monospace'
EASE = "150ms ease"


def _verdict_rules() -> str:
    """One CSS block per verdict colour (strip + filled meter segments)."""
    rules = []
    for key, color in VERDICT_COLORS.items():
        rules.append(f"""
[class*="st-key-verdict-{key}-"] {{
    background: linear-gradient(90deg, {rgba(color, 0.18)}, {rgba(color, 0.04)});
    border-left: 3px solid {P[color]};
}}
[class*="st-key-verdict-{key}-"] [data-testid="stText"] {{
    color: {P[color]};
}}
[class*="st-key-seg-on-{key}-"] {{
    background: {P[color]};
}}""")
    return "\n".join(rules)


CSS = f"""
<style>
/* ======================= Base: fonts, text, background ======================= */
html, body, [data-testid="stAppViewContainer"], [data-testid="stSidebar"],
[data-testid="stMarkdownContainer"], [data-testid="stText"], button, input, textarea {{
    font-family: {SANS};
}}
code, pre, [data-testid="stCode"] *, textarea {{
    font-family: {MONO} !important;
}}
.stMain [data-testid="stText"], .stMain [data-testid="stMarkdownContainer"] p {{
    line-height: 1.6;
}}
/* Very faint grid on the main background (pure CSS gradients). */
[data-testid="stAppViewContainer"] {{
    background-color: {P["bg"]};
    background-image:
        linear-gradient({rgba("teal", 0.035)} 1px, transparent 1px),
        linear-gradient(90deg, {rgba("teal", 0.035)} 1px, transparent 1px);
    background-size: 32px 32px;
}}
[data-testid="stHeader"] {{
    background: transparent;
}}
button, a, [data-testid="stChatInput"] {{
    transition: background-color {EASE}, border-color {EASE}, box-shadow {EASE}, color {EASE};
}}
[data-testid="stCaptionContainer"] {{
    color: {P["muted"]};
}}

/* ======================= Layout: centred column, no sideways scroll ======================= */
/* "clip" (not "hidden") so these do not become scroll boxes: that would
   break the sticky chat input at the bottom. */
[data-testid="stAppViewContainer"], .stMain, [data-testid="stBottom"] {{
    overflow-x: clip;
}}
.stMain *, .stMain *::before, .stMain *::after {{
    box-sizing: border-box;
}}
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
    padding-top: 0.9rem;
}}
.stMain [data-testid="stVerticalBlock"],
.stMain [data-testid="stHorizontalBlock"],
.stMain [data-testid="stColumn"],
.stMain [data-testid="stLayoutWrapper"],
.stMain [data-testid="stElementContainer"] {{
    min-width: 0;
    max-width: 100%;
}}
/* Long text, hashes, paths and JSON wrap inside their own box. */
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

/* ======================= 1. Top bar + review line ======================= */
.st-key-topbar {{
    border-bottom: 1px solid {P["border"]};
    padding: 0.2rem 0 0.7rem 0;
    align-items: center;
}}
.st-key-topbar-name [data-testid="stText"] {{
    font-size: 1.05rem;
    font-weight: 700;
    color: {P["strong"]};
    line-height: 1.3;
}}
.st-key-topbar-sub [data-testid="stText"] {{
    font-size: 0.75rem;
    color: {P["muted"]};
    line-height: 1.3;
}}
.st-key-topbar-left {{
    gap: 0.1rem;
}}
.st-key-review-line {{
    border-left: 2px solid {P["amber"]};
    background: {rgba("amber", 0.06)};
    padding: 0.2rem 0.7rem;
    margin-bottom: 0.4rem;
}}
.st-key-review-line [data-testid="stText"] {{
    color: {P["amber"]};
    font-size: 0.75rem;
    line-height: 1.4;
}}

/* ======================= Small uppercase section headers ======================= */
[class*="st-key-section-"] [data-testid="stText"] {{
    text-transform: uppercase;
    font-size: 0.68rem;
    font-weight: 600;
    letter-spacing: 0.12em;
    color: {P["muted"]};
    margin-top: 0.8rem;
}}

/* ======================= 2. Messages: fewer boxes, more space ======================= */
[data-testid="stChatMessageAvatarUser"],
[data-testid="stChatMessageAvatarAssistant"],
[data-testid="stChatMessageAvatarCustom"] {{
    display: none !important;
}}
[data-testid="stChatMessage"] {{
    border: none;
    padding: 0.9rem 1.1rem;
    margin-bottom: 0.8rem;
    gap: 0;
    max-width: 100%;
    min-width: 0;
}}
[data-testid="stChatMessageContent"] {{
    min-width: 0;
    max-width: 100%;
    overflow-wrap: anywhere;
}}
/* Assistant: subtle surface + thin teal accent line on the left. */
[data-testid="stChatMessage"]:has([data-testid="stChatMessageAvatarAssistant"]) {{
    background: {rgba("surface", 0.85)};
    border-left: 2px solid {P["teal"]};
    border-radius: 0 10px 10px 0;
    width: 100%;
}}
/* Analyst: soft teal-tinted rounded bubble on the right. */
[data-testid="stChatMessage"]:has([data-testid="stChatMessageAvatarUser"]) {{
    background: {rgba("teal", 0.08)};
    border: 1px solid {rgba("teal", 0.22)};
    border-radius: 10px;
    width: fit-content;
    max-width: 85%;
    margin-left: auto;
}}
[data-testid="stChatMessage"]:has([class*="st-key-alert-card-"]) {{
    width: 85%;
}}
[class*="st-key-role-"] [data-testid="stText"] {{
    font-size: 0.66rem;
    font-weight: 700;
    letter-spacing: 0.14em;
    color: {P["muted"]};
    white-space: nowrap;
    overflow: visible;
}}
[class*="st-key-role-analyst-"] [data-testid="stText"] {{
    color: {P["teal"]};
}}
/* Alert card in the analyst message. */
[class*="st-key-alert-card-"] {{
    background: {rgba("bg", 0.35)};
    border-radius: 8px;
    padding: 0.5rem 0.7rem;
    gap: 0.2rem;
}}
[class*="st-key-alert-card-"] [data-testid="stText"] {{
    font-family: {MONO};
    font-size: 0.82rem;
    color: {P["strong"]};
}}
[class*="st-key-alert-origin-"] [data-testid="stText"],
[class*="st-key-answer-sources-"] [data-testid="stText"] {{
    font-size: 0.75rem;
    color: {P["muted"]};
}}
/* Report sections: clean rows separated by thin dividers, not boxes. */
[data-testid="stChatMessage"] [data-testid="stExpander"] details {{
    border: none;
    border-top: 1px solid {P["border"]};
    border-radius: 0;
    background: transparent;
}}
[data-testid="stChatMessage"] [data-testid="stExpander"] summary {{
    padding-left: 0.1rem;
}}
[data-testid="stChatMessage"] [data-testid="stExpander"] summary p {{
    font-size: 0.76rem;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: {P["muted"]};
}}
[data-testid="stChatMessage"] [data-testid="stExpander"] summary:hover p {{
    color: {P["teal"]};
}}

/* ======================= 3. Report header card ======================= */
[class*="st-key-verdict-"] {{
    border-radius: 6px;
    padding: 0.45rem 0.8rem;
}}
[class*="st-key-verdict-"] [data-testid="stText"] {{
    font-size: 0.8rem;
    font-weight: 700;
    letter-spacing: 0.12em;
}}
[class*="st-key-tiles-"] {{
    gap: 0.5rem;
}}
[class*="st-key-tile-"] {{
    background: {P["raised"]};
    border: 1px solid {P["border"]};
    border-radius: 8px;
    padding: 0.5rem 0.7rem;
    gap: 0.25rem;
    height: 100%;
}}
[class*="st-key-tile-"] [data-testid="stCaptionContainer"] p {{
    font-size: 0.66rem;
    text-transform: uppercase;
    letter-spacing: 0.1em;
}}
[class*="st-key-tile-"] [data-testid="stText"] {{
    font-family: {MONO};
    font-size: 0.85rem;
    color: {P["strong"]};
    line-height: 1.4;
}}
/* 3-segment confidence meter. */
[class*="st-key-meter-"] {{
    gap: 4px;
    flex-wrap: nowrap;
}}
[class*="st-key-seg-"] {{
    flex: 1 1 0;
    height: 6px;
    min-height: 6px;
    border-radius: 3px;
    background: {P["border"]};
}}
[class*="st-key-summary-"] [data-testid="stText"] {{
    color: {P["strong"]};
}}
/* Verdict colours: AFTER the generic rules above so they win. */
{_verdict_rules()}

/* MITRE technique id: monospace teal tag. */
[class*="st-key-mitre-"] a {{
    font-family: {MONO} !important;
    font-size: 0.82rem;
    padding: 0.05rem 0.5rem;
    min-height: 0;
    border: 1px solid {rgba("teal", 0.6)};
    border-radius: 4px;
    color: {P["teal"]} !important;
    background: {rgba("teal", 0.08)};
}}
[class*="st-key-mitre-"] a:hover {{
    box-shadow: 0 0 0 3px {rgba("teal", 0.15)};
}}
[class*="st-key-mitre-"] a p {{
    font-family: {MONO} !important;
}}

/* Light text tables (recommendations, sources): rows that wrap. */
[class*="st-key-tbl-head-"] [data-testid="stText"] {{
    font-size: 0.68rem;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: {P["muted"]};
}}
[class*="st-key-tbl-"] {{
    border-bottom: 1px solid {P["border"]};
    padding: 0.3rem 0;
}}

/* ======================= 4. Welcome screen ======================= */
.st-key-welcome {{
    text-align: center;
    padding: 2.2rem 0 0.6rem 0;
    gap: 0.3rem;
}}
.st-key-welcome-title [data-testid="stText"] {{
    font-size: 1.5rem;
    font-weight: 700;
    color: {P["strong"]};
}}
.st-key-welcome-text [data-testid="stText"] {{
    color: {P["muted"]};
}}
[class*="st-key-card-"] {{
    position: relative;
    background: {P["surface"]};
    border: 1px solid {P["border"]};
    border-radius: 10px;
    padding: 0.8rem 0.9rem;
    gap: 0.2rem;
    height: 100%;
    transition: border-color {EASE}, box-shadow {EASE};
}}
[class*="st-key-card-"]:hover {{
    border-color: {rgba("teal", 0.6)};
    box-shadow: 0 0 0 3px {rgba("teal", 0.10)};
}}
/* The title button covers the whole card, so the full card is clickable. */
[class*="st-key-card-"] button {{
    position: static;
    background: transparent;
    border: none;
    padding: 0;
    min-height: 0;
    justify-content: flex-start;
    color: {P["strong"]};
}}
[class*="st-key-card-"] button::after {{
    content: "";
    position: absolute;
    inset: 0;
    border-radius: 10px;
}}
[class*="st-key-card-"] button p {{
    font-weight: 600;
    font-size: 0.92rem;
    text-align: left;
}}
[class*="st-key-card-"] [data-testid="stText"] {{
    font-size: 0.8rem;
    color: {P["muted"]};
    line-height: 1.45;
}}
[class*="st-key-card-"] [data-testid="stElementContainer"],
[class*="st-key-card-"] [data-testid="stButton"] {{
    position: static;
}}

/* ======================= 5. Suggestions: pill chips ======================= */
[class*="st-key-suggestions-"] {{
    flex-wrap: wrap;
    gap: 0.45rem;
}}
[class*="st-key-suggestions-"] button {{
    background: {rgba("teal", 0.04)};
    border: 1px solid {rgba("teal", 0.40)};
    border-radius: 999px;
    color: {P["teal"]};
    min-height: 0;
    padding: 0.25rem 0.85rem;
    max-width: 100%;
}}
[class*="st-key-suggestions-"] button p {{
    font-size: 0.8rem;
    white-space: normal;
    text-align: left;
}}
[class*="st-key-suggestions-"] button:hover:not(:disabled) {{
    background: {rgba("teal", 0.10)};
    border-color: {P["teal"]};
    box-shadow: 0 0 0 3px {rgba("teal", 0.15)}, 0 0 12px {rgba("teal", 0.25)};
}}
[class*="st-key-suggestions-"] button:disabled {{
    opacity: 0.4;
}}

/* ======================= Composer: "+ Alert" menu next to the chat bar ======================= */
.st-key-composer {{
    align-items: flex-end;
    flex-wrap: nowrap;
}}
.st-key-composer [data-testid="stPopover"] {{
    flex: 0 0 auto;
    margin-bottom: 0.35rem;
}}
.st-key-composer [data-testid="stPopover"] button {{
    background: {P["raised"]};
    border: 1px solid {P["border"]};
    border-radius: 999px;
    color: {P["teal"]};
    padding: 0.35rem 0.9rem;
    min-height: 0;
    white-space: nowrap;
}}
.st-key-composer [data-testid="stPopover"] button:hover:not(:disabled) {{
    border-color: {P["teal"]};
    box-shadow: 0 0 0 3px {rgba("teal", 0.15)};
}}
.st-key-composer [data-testid="stPopover"] button p {{
    font-weight: 600;
    font-size: 0.85rem;
}}
/* The chat bar takes the rest of the row. */
.st-key-composer > [data-testid="stElementContainer"]:has([data-testid="stChatInput"]),
.st-key-composer [data-testid="stChatInput"] {{
    flex: 1 1 auto;
    min-width: 0;
}}
[data-testid="stPopoverBody"] {{
    background: {P["surface"]};
    border: 1px solid {P["border"]};
    border-radius: 12px;
    box-shadow: 0 12px 32px rgba(0, 0, 0, 0.45);
    max-width: min(420px, 92vw);
}}
[data-testid="stPopoverBody"] [class*="st-key-card-"] {{
    background: {P["raised"]};
    padding: 0.55rem 0.75rem;
}}
/* No icons: hide the popover chevron and the uploader's upload arrow
   (only the chat bar's own attach symbol is kept). */
.st-key-composer [data-testid="stPopoverButton"] svg,
.st-key-composer [data-testid="stPopoverButton"] [data-testid="stIconMaterial"],
[data-testid="stPopoverBody"] [data-testid="stFileUploaderDropzone"] svg,
[data-testid="stPopoverBody"] [data-testid="stFileUploaderDropzone"] [data-testid="stIconMaterial"] {{
    display: none !important;
}}
[data-testid="stPopoverBody"] [data-testid="stFileUploaderDropzone"] {{
    background: {P["raised"]};
    border: 1px dashed {rgba("teal", 0.35)};
    border-radius: 10px;
}}
.st-key-menu-hint [data-testid="stText"] {{
    font-size: 0.75rem;
    color: {P["muted"]};
    line-height: 1.45;
}}

/* Attached-file chip in the analyst message. */
[class*="st-key-chip-"] {{
    background: {rgba("grey", 0.22)};
    border: 1px solid {rgba("grey", 0.45)};
    border-radius: 999px;
    padding: 0.1rem 0.7rem;
    margin-bottom: 0.3rem;
}}
[class*="st-key-chip-"] [data-testid="stText"] {{
    font-family: {MONO};
    font-size: 0.75rem;
    color: {P["text"]};
    line-height: 1.5;
}}

/* ======================= 6. Chat input ======================= */
[data-testid="stBottom"] > div {{
    background: transparent;
}}
[data-testid="stBottomBlockContainer"] {{
    background: linear-gradient(180deg, transparent, {P["bg"]} 35%);
    padding-bottom: 1rem;
}}
[data-testid="stChatInput"] {{
    background: {P["raised"]};
    border: 1px solid {P["border"]};
    border-radius: 14px;
    box-shadow: 0 6px 24px rgba(0, 0, 0, 0.35);
}}
[data-testid="stChatInput"]:focus-within {{
    border-color: {P["teal"]};
    box-shadow: 0 0 0 3px {rgba("teal", 0.18)}, 0 6px 24px rgba(0, 0, 0, 0.35);
}}
[data-testid="stChatInput"] textarea {{
    background: transparent;
}}

/* ======================= 8. Sidebar: clean groups ======================= */
[data-testid="stSidebar"] {{
    background: {P["sidebar"]};
    border-right: 1px solid {P["border"]};
}}
[data-testid="stSidebar"] [class*="st-key-section-"] [data-testid="stText"] {{
    margin-top: 1.1rem;
    padding-bottom: 0.1rem;
}}
[data-testid="stSidebar"] [data-testid="stExpander"] details {{
    border: none;
    border-top: 1px solid {P["border"]};
    border-radius: 0;
    background: transparent;
}}
[data-testid="stSidebar"] [data-testid="stExpander"] summary p {{
    font-size: 0.68rem;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.12em;
    color: {P["muted"]};
}}
</style>
"""


def apply_style() -> None:
    """Inject the static stylesheet once per page run."""
    st.markdown(CSS, unsafe_allow_html=True)
