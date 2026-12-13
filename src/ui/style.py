"""Static CSS for the SOC Assistant (calm, professional SOC product look).

Safety rule: this is the ONLY place where the UI uses unsafe_allow_html, and
the string below is a constant written by us. Alert and report content must
never be added to it.

No external fonts or files: only fonts already on the machine, and no
"@import" / "url(" / "http" (a test checks this).

All colours come from PALETTE below (defined once). .streamlit/config.toml
repeats some of them for Streamlit's own theme; a test checks they match.

Typography: interface font everywhere; monospace only for alert data, ids,
hashes, paths and JSON. Sizes: title 18px, body 14px, labels 11-12px.

Containers created with st.container(key="xyz") get the CSS class
"st-key-xyz", which is how we target them below.
"""

import streamlit as st

# ---------------------------------------------------------------------------
# Palette: the only place where colours are written
# ---------------------------------------------------------------------------

PALETTE = {
    # Neutrals
    "bg": "#0a0a0b",  # page background (near-black)
    "surface": "#111113",  # cards, assistant messages, report sections, sidebar
    "raised": "#18181b",  # analyst bubble, tiles, chat bar, table header
    "border": "#26262b",  # thin, subtle borders
    "text": "#f4f4f5",  # main text and values
    "muted": "#8b8b93",  # small labels, captions
    # Accent: gradient pink -> violet -> blue; violet is the solid accent
    "pink": "#ec4899",
    "violet": "#8b5cf6",
    "blue": "#3b82f6",
    # Severity
    "critical": "#ef4444",
    "high": "#f97316",
    "medium": "#f59e0b",
    "low": "#22c55e",
    "unknown": "#71717a",
    "error_bg": "#32191d",
    "error_text": "#fecaca",
}

# Verdict key (helpers.VERDICTS) -> severity colour name in PALETTE.
VERDICT_COLORS = {
    "malicious": "critical",
    "investigate": "medium",
    "legitimate": "low",
    "insufficient": "unknown",
}


def rgba(name: str, alpha: float) -> str:
    """A palette colour with transparency: rgba('violet', 0.1) -> 'rgba(139, 92, 246, 0.1)'."""
    value = PALETTE[name].lstrip("#")
    red, green, blue = (int(value[i : i + 2], 16) for i in (0, 2, 4))
    return f"rgba({red}, {green}, {blue}, {alpha})"


P = PALETTE
# "Inter" is used only if it is already installed; nothing is downloaded.
SANS = '"Inter", "Segoe UI", system-ui, -apple-system, Roboto, "Helvetica Neue", Arial, sans-serif'
MONO = (
    'ui-monospace, "Cascadia Mono", Consolas, "SFMono-Regular", Menlo, "Liberation Mono", monospace'
)
EASE = "150ms ease"
GRADIENT = f"linear-gradient(90deg, {P['pink']}, {P['violet']}, {P['blue']})"


def glow(fill: str) -> str:
    """Thin gradient border + very soft shadow (report header, focused chat bar only)."""
    return (
        "border: 1px solid transparent !important;\n"
        f"    background: linear-gradient({P[fill]}, {P[fill]}) padding-box, {GRADIENT} border-box "
        "!important;\n"
        f"    box-shadow: 0 8px 28px {rgba('violet', 0.10)} !important;"
    )


def _verdict_rules() -> str:
    """Per verdict: report accents, queue status, and history badge."""
    rules = []
    for key, color in VERDICT_COLORS.items():
        rules.append(f"""
[class*="st-key-verdict-{key}-"] [data-testid="stText"] {{ color: {P[color]}; }}
[class*="st-key-vbar-{key}-"] {{ background: {P[color]}; }}
[class*="st-key-seg-on-{key}-"] {{ background: {P[color]}; }}
[class*="st-key-qstatus-{key}-"] [data-testid="stText"] {{ color: {P[color]}; }}
[class*="st-key-history-status-{key}-"] {{
    --history-status-text: {P[color]};
    --history-status-bg: {rgba(color, 0.12)};
}}""")
    return "\n".join(rules)


# Monospace: alert data, ids, hashes, paths (queue cells 1-4, cards, tiles, chips).
_MONO_BLOCKS = ", ".join(
    [
        '[class*="st-key-qrow-"] [data-testid="stColumn"]:nth-child(-n+4) [data-testid="stText"]',
        '[class*="st-key-alert-card-"] [data-testid="stText"]',
        '[class*="st-key-tile-"][class*="-host"] [data-testid="stText"]',
        '[class*="st-key-tile-"][class*="-process"] [data-testid="stText"]',
        '[class*="st-key-chip-"] [data-testid="stText"]',
        '[class*="st-key-history-host-"] [data-testid="stText"]',
        '.st-key-wordmark-tag [data-testid="stText"]',
        '.st-key-statusbar [data-testid="stText"]',
    ]
)

CSS = f"""
<style>
/* ======================= Base: fonts, sizes, background ======================= */
html, body, [data-testid="stAppViewContainer"], [data-testid="stSidebar"],
[data-testid="stMarkdownContainer"], [data-testid="stText"], button, input, textarea,
[data-testid="stChatInput"] textarea {{
    font-family: {SANS};
}}
code, pre, [data-testid="stCode"] *, {_MONO_BLOCKS} {{
    font-family: {MONO} !important;
}}
/* st.text wraps its text in an inner <span> that has its own colour and font.
   Make it inherit, so our colour / font / size rules on the container apply. */
.stMain [data-testid="stText"] *, [data-testid="stSidebar"] [data-testid="stText"] *,
[data-testid="stBottom"] [data-testid="stText"] * {{
    color: inherit;
    font: inherit;
    white-space: inherit;
}}
/* Line height and size only: the colour comes from the theme (textColor). */
.stMain [data-testid="stText"], .stMain [data-testid="stMarkdownContainer"] p,
[data-testid="stSidebar"] [data-testid="stText"] {{
    line-height: 1.55;
    font-size: 14px;
    font-weight: 400;   /* normal by default; only a few items use 500-600 */
}}
.stMain button p, [data-testid="stSidebar"] button p {{
    font-weight: 500;
}}
[data-testid="stAppViewContainer"] {{
    background-color: {P["bg"]};
    background-image: radial-gradient({rgba("muted", 0.08)} 1px, transparent 1.3px);
    background-size: 24px 24px;
}}
[data-testid="stHeader"] {{
    background: transparent;
}}
button, a, [data-testid="stChatInput"] {{
    transition: background-color {EASE}, border-color {EASE}, box-shadow {EASE}, color {EASE};
}}
[data-testid="stCaptionContainer"], [data-testid="stCaptionContainer"] p {{
    color: {P["muted"]};
    font-size: 12px;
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
    max-width: 960px;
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
    font-size: 12.5px;
}}

/* ======================= Header: wordmark, version tag, API status ======================= */
.st-key-topbar {{
    border-bottom: 1px solid {P["border"]};
    padding: 0.1rem 0 0.6rem 0;
    align-items: center;
}}
.st-key-wordmark {{
    gap: 0.6rem;
    align-items: baseline;
}}
.st-key-wordmark-name [data-testid="stText"] {{
    font-size: 18px;
    font-weight: 600;
    letter-spacing: -0.01em;
    line-height: 1.3;
}}
.st-key-wordmark-tag [data-testid="stText"] {{
    font-size: 11px;
    color: {P["muted"]} !important;
    line-height: 1.3;
}}
.st-key-api-ok [data-testid="stText"],
.st-key-api-off [data-testid="stText"] {{
    font-size: 12px;
    line-height: 1.3;
}}
.st-key-api-ok [data-testid="stText"] {{ color: {P["muted"]} !important; }}
.st-key-api-off [data-testid="stText"] {{ color: {P["critical"]} !important; }}
.st-key-review-notice [data-testid="stText"] {{
    font-size: 12px;
    color: {P["muted"]} !important;
    line-height: 1.4;
}}
.st-key-review-notice {{
    padding: 0.1rem 0 0.4rem 0;
}}

/* ======================= Section labels ======================= */
[class*="st-key-section-"] [data-testid="stText"] {{
    text-transform: uppercase;
    font-size: 11px !important;
    font-weight: 500;
    letter-spacing: 0.08em;
    color: {P["muted"]} !important;
    margin-top: 0.7rem;
}}

/* ======================= Alert queue (empty state) ======================= */
.st-key-qhead {{
    background: {P["raised"]};
    border: 1px solid {P["border"]};
    border-radius: 10px 10px 0 0;
    padding: 0.4rem 0.75rem;
}}
.st-key-qhead [data-testid="stText"] {{
    font-size: 11px !important;
    font-weight: 500;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: {P["muted"]} !important;
}}
[class*="st-key-qrow-"] {{
    position: relative;
    background: {P["surface"]};
    border: 1px solid {P["border"]};
    border-top: none;
    padding: 0.55rem 0.75rem;
}}
[class*="st-key-qrow-"]:hover {{
    background: {P["raised"]};
}}
[class*="st-key-qrow-"] [data-testid="stText"] {{
    font-size: 13px !important;
    line-height: 1.45;
}}
/* Alert ids stay on one line. */
[class*="st-key-qrow-"] [data-testid="stHorizontalBlock"]
    > [data-testid="stColumn"]:nth-child(1) [data-testid="stText"] {{
    white-space: nowrap;
}}
[class*="st-key-qrow-"] [data-testid="stHorizontalBlock"],
.st-key-qhead [data-testid="stHorizontalBlock"] {{
    align-items: center;
}}
[class*="st-key-qstatus-new-"] [data-testid="stText"] {{
    color: {P["muted"]} !important;
}}
/* The "Triage" button covers the whole row, so the full row is clickable. */
[class*="st-key-qrow-"] [data-testid="stElementContainer"],
[class*="st-key-qrow-"] [data-testid="stButton"],
[class*="st-key-qrow-"] [data-testid="stColumn"] {{
    position: static;
}}
[class*="st-key-qrow-"] button {{
    position: static;
    background: transparent;
    border: 1px solid {P["border"]};
    border-radius: 6px;
    color: {P["text"]};
    min-height: 0;
    padding: 0.15rem 0.6rem;
}}
[class*="st-key-qrow-"] button::after {{
    content: "";
    position: absolute;
    inset: 0;
}}
[class*="st-key-qrow-"]:hover button {{
    border-color: {P["violet"]};
    color: {P["violet"]};
}}
[class*="st-key-qrow-"] button p {{
    font-size: 12px;
    font-weight: 500;
    white-space: nowrap;
}}
[class*="st-key-qrow-"] [data-testid="stButton"] button {{
    min-width: max-content;
}}
/* Narrow screens: drop the Source column (the event label already says "Sysmon ..."). */
@media (max-width: 1200px) {{
    .st-key-qhead [data-testid="stHorizontalBlock"] > [data-testid="stColumn"]:nth-child(6),
    [class*="st-key-qrow-"] [data-testid="stHorizontalBlock"]
        > [data-testid="stColumn"]:nth-child(6) {{
        display: none;
    }}
}}
.st-key-queue-hint [data-testid="stText"] {{
    font-size: 12px;
    color: {P["muted"]} !important;
    padding-top: 0.5rem;
}}

/* ======================= Messages as cards ======================= */
[data-testid="stChatMessageAvatarUser"],
[data-testid="stChatMessageAvatarAssistant"],
[data-testid="stChatMessageAvatarCustom"] {{
    display: none !important;
}}
[data-testid="stChatMessage"] {{
    padding: 1rem 1.15rem;
    margin-bottom: 0.8rem;
    gap: 0;
    max-width: 100%;
    min-width: 0;
    border-radius: 12px;
    border: 1px solid {P["border"]};
}}
[data-testid="stChatMessageContent"] {{
    min-width: 0;
    max-width: 100%;
    overflow-wrap: anywhere;
}}
[data-testid="stChatMessage"]:has([data-testid="stChatMessageAvatarAssistant"]) {{
    background: {P["surface"]};
    width: 100%;
}}
[data-testid="stChatMessage"]:has([data-testid="stChatMessageAvatarUser"]) {{
    background: {P["raised"]};
    width: fit-content;
    max-width: 85%;
    margin-left: auto;
}}
[data-testid="stChatMessage"]:has([class*="st-key-alert-card-"]) {{
    width: 85%;
}}
[class*="st-key-role-"] [data-testid="stText"] {{
    font-size: 11px !important;
    font-weight: 500;
    letter-spacing: 0.08em;
    color: {P["muted"]} !important;
    white-space: nowrap;
    overflow: visible;
}}
[class*="st-key-role-analyst-"] [data-testid="stText"] {{
    color: {P["violet"]} !important;
}}
[class*="st-key-alert-card-"] {{
    background: {P["bg"]};
    border: 1px solid {P["border"]};
    border-radius: 10px;
    padding: 0.55rem 0.75rem;
    gap: 0.2rem;
}}
[class*="st-key-alert-card-"] [data-testid="stText"] {{
    font-size: 13px !important;
}}
[class*="st-key-alert-origin-"] [data-testid="stText"],
[class*="st-key-answer-sources-"] [data-testid="stText"] {{
    font-size: 12px !important;
    color: {P["muted"]} !important;
}}
/* Report sections: separate cards (surface, thin border, 12px). */
[data-testid="stChatMessage"] [data-testid="stExpander"] details {{
    background: {P["surface"]};
    border: 1px solid {P["border"]};
    border-radius: 10px;
    margin-top: 0.45rem;
}}
[data-testid="stChatMessage"] [data-testid="stExpander"] summary {{
    padding: 0.5rem 0.85rem;
}}
[data-testid="stChatMessage"] [data-testid="stExpander"] summary p {{
    font-size: 12px;
    font-weight: 500;
    color: {P["muted"]} !important;
}}
[data-testid="stChatMessage"] [data-testid="stExpander"] summary:hover p {{
    color: {P["text"]} !important;
}}

/* ======================= Persistent error panels ======================= */
[class*="st-key-blocking-notice-"] {{
    background: {P["error_bg"]};
    border: 1px solid {P["critical"]};
    border-left-width: 3px;
    border-radius: 9px;
    padding: 0.65rem 0.85rem;
    gap: 0.25rem;
}}
[class*="st-key-blocking-notice-"] [data-testid="stAlert"] [role="alert"] {{
    background: transparent;
    color: {P["error_text"]};
    padding: 0;
}}
[class*="st-key-blocking-notice-"] [data-testid="stAlert"] p {{
    font-weight: 650;
}}
[class*="st-key-blocking-notice-"] [data-testid="stText"],
[class*="st-key-blocking-notice-"] [data-testid="stCode"] code {{
    color: {P["error_text"]};
}}
[class*="st-key-blocking-notice-"] [data-testid="stCode"] pre {{
    background: transparent !important;
    padding: 0.2rem 0;
}}

/* ======================= Report header card ======================= */
[class*="st-key-headcard-"] {{
    border-radius: 12px;
    padding: 0.85rem 0.95rem 0.95rem 0.95rem;
    gap: 0.65rem;
    {glow("surface")}
}}
[class*="st-key-verdict-"] {{
    gap: 0.35rem;
}}
[class*="st-key-verdict-"] [data-testid="stText"] {{
    font-size: 12px !important;
    font-weight: 600;
    letter-spacing: 0.08em;
}}
[class*="st-key-vbar-"] {{
    height: 3px;
    min-height: 3px;
    border-radius: 2px;
    width: 100%;
}}
[class*="st-key-meter-"] {{
    gap: 4px;
    flex-wrap: nowrap;
}}
[class*="st-key-seg-"] {{
    flex: 1 1 0;
    height: 4px;
    min-height: 4px;
    border-radius: 2px;
    background: {P["border"]};
}}
/* KPI tiles: small muted label, larger value. */
[class*="st-key-tile-"] {{
    background: {P["raised"]};
    border: 1px solid {P["border"]};
    border-radius: 10px;
    padding: 0.6rem 0.75rem;
    gap: 0.3rem;
    height: 100%;
}}
[class*="st-key-tile-"] [data-testid="stCaptionContainer"] p {{
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.06em;
}}
[class*="st-key-tile-"] [data-testid="stText"] {{
    font-size: 15px !important;
    font-weight: 600;
    line-height: 1.3;
}}
[class*="st-key-summary-"] [data-testid="stText"] {{
    font-size: 14.5px !important;
}}

/* MITRE technique id: monospace violet tag (flat). */
[class*="st-key-mitre-"] a {{
    font-family: {MONO} !important;
    padding: 0.05rem 0.5rem;
    min-height: 0;
    border: 1px solid {rgba("violet", 0.5)};
    border-radius: 6px;
    color: {P["violet"]} !important;
    background: {rgba("violet", 0.08)};
}}
[class*="st-key-mitre-"] a:hover {{
    border-color: {P["violet"]};
}}
[class*="st-key-mitre-"] a p {{
    font-family: {MONO} !important;
    font-size: 13px;
}}

/* Light text tables (recommendations, sources). */
[class*="st-key-tbl-head-"] [data-testid="stText"] {{
    font-size: 11px !important;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: {P["muted"]} !important;
}}
[class*="st-key-tbl-"] {{
    border-bottom: 1px solid {P["border"]};
    padding: 0.35rem 0;
}}

/* ======================= Suggestions: flat chips ======================= */
[class*="st-key-suggestions-"] {{
    flex-wrap: wrap;
    gap: 0.4rem;
}}
[class*="st-key-suggestions-"] button {{
    background: {P["raised"]};
    border: 1px solid {P["border"]};
    border-radius: 999px;
    color: {P["text"]};
    min-height: 0;
    padding: 0.2rem 0.8rem;
    max-width: 100%;
}}
[class*="st-key-suggestions-"] button p {{
    font-size: 13px;
    white-space: normal;
    text-align: left;
}}
[class*="st-key-suggestions-"] button:hover:not(:disabled) {{
    border-color: {P["violet"]};
    color: {P["text"]};
}}
[class*="st-key-suggestions-"] button:disabled {{
    opacity: 0.4;
}}

/* ======================= Chat bar + status bar ======================= */
[data-testid="stBottom"] > div {{
    background: transparent;
}}
[data-testid="stBottomBlockContainer"] {{
    background: linear-gradient(180deg, transparent, {P["bg"]} 30%);
    padding-bottom: 0.35rem;
    gap: 0.25rem;
}}
[data-testid="stChatInput"] {{
    background: {P["raised"]};
    border: 1px solid {P["border"]};
    border-radius: 12px;
}}
[data-testid="stChatInput"]:focus-within {{
    {glow("raised")}
}}
[data-testid="stChatInput"] textarea {{
    background: transparent;
    font-size: 14px;
}}
/* Streamlit's attach tooltip is English-only: hide it (the placeholder says it). */
[data-testid="stChatInputFileUploadButton"] [data-testid="stTooltipHoverTarget"] + div,
[data-testid="stTooltipContent"] {{
    display: none !important;
}}
.st-key-statusbar [data-testid="stText"] {{
    font-size: 11px !important;
    color: {P["muted"]} !important;
    line-height: 1.4;
    text-align: center;
}}
/* Attached-file chip in the analyst message. */
[class*="st-key-chip-"] {{
    background: {rgba("unknown", 0.18)};
    border: 1px solid {rgba("unknown", 0.40)};
    border-radius: 999px;
    padding: 0.05rem 0.65rem;
    margin-bottom: 0.3rem;
}}
[class*="st-key-chip-"] [data-testid="stText"] {{
    font-size: 12px !important;
    line-height: 1.5;
}}

/* ======================= Sidebar: session history and preferences ======================= */
[data-testid="stSidebar"] {{
    background: {P["surface"]};
    border-right: 1px solid {P["border"]};
}}
.st-key-new-triage button {{
    min-height: 2.75rem;
    border-radius: 9px;
}}
.st-key-new-triage button p {{
    font-weight: 650;
}}
[data-testid="stSidebar"] [class*="st-key-section-"] [data-testid="stText"] {{
    margin-top: 1rem;
}}
[class*="st-key-history-card-"] {{
    position: relative;
    background: {P["bg"]};
    border: 1px solid {P["border"]};
    border-radius: 9px;
    padding: 0.55rem 0.75rem;
    gap: 0.2rem;
    transition: background-color {EASE}, border-color {EASE};
}}
[class*="st-key-history-card-"]:has(button:enabled):hover {{
    background: {P["raised"]};
    border-color: {P["muted"]};
}}
[class*="st-key-history-card-"]:has(button:active:enabled),
[class*="st-key-history-card-"][class*="-selected-"] {{
    background: {rgba("violet", 0.12)};
    border-color: {P["violet"]};
}}
[class*="st-key-history-card-"]:has(button:focus-visible) {{
    outline: 2px solid {P["violet"]};
    outline-offset: 2px;
}}
[class*="st-key-history-card-"] [data-testid="stElementContainer"],
[class*="st-key-history-card-"] [data-testid="stButton"] {{
    position: static;
}}
[class*="st-key-history-card-"] button {{
    position: static;
    background: transparent;
    border: none;
    padding: 0;
    min-height: 0;
    justify-content: flex-start;
    color: {P["text"]};
}}
[class*="st-key-history-card-"] button:is(:hover, :focus-visible, :active, :disabled) {{
    background: transparent;
    color: {P["text"]};
}}
[class*="st-key-history-card-"] button:enabled::after {{
    content: "";
    position: absolute;
    inset: 0;
}}
[class*="st-key-history-card-"] button p {{
    font-family: {MONO};
    font-size: 14px;
    font-weight: 650;
    text-align: left;
}}
[class*="st-key-history-card-"] [data-testid="stText"] {{
    font-size: 13px;
    white-space: pre-wrap;
    overflow-wrap: anywhere;
}}
[class*="st-key-history-host-"] [data-testid="stText"] {{
    font-size: 12px;
    color: {P["muted"]} !important;
}}
[class*="st-key-history-status-"] {{
    max-width: 100%;
    padding: 0.1rem 0.45rem;
    border-radius: 999px;
    background: var(--history-status-bg);
}}
[class*="st-key-history-status-"] [data-testid="stText"] {{
    color: var(--history-status-text);
    font-size: 11px;
    font-weight: 650;
}}
.st-key-history-empty [data-testid="stText"] {{
    font-size: 12px;
    color: {P["muted"]} !important;
}}
.st-key-sidebar-bottom {{
    margin-top: 1rem;
    gap: 0.5rem;
}}
[data-testid="stSidebar"] [data-testid="stExpander"] details {{
    border: 1px solid {P["border"]};
    border-radius: 9px;
    background: {P["bg"]};
}}
[data-testid="stSidebar"] [data-testid="stExpander"] summary p {{
    font-size: 13px;
    font-weight: 600;
    color: {P["text"]};
}}

/* ======================= Severity colours (last, so they win) ======================= */
{_verdict_rules()}
</style>
"""


def apply_style() -> None:
    """Inject the static stylesheet once per page run."""
    st.markdown(CSS, unsafe_allow_html=True)
