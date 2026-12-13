"""Static CSS for the SOC Assistant (calm, professional SOC product look).

Safety rule: this is the ONLY place where the UI uses unsafe_allow_html, and
the string below is a constant written by us. Alert and report content must
never be added to it.

No external fonts or files: only fonts already on the machine, and no
"@import" / "url(" / "http" (a test checks this). The one exception is the
theme toggle's inline SVG icons (TOGGLE_ICONS), embedded as base64 data URIs.

All colours come from PALETTE below. The native dark theme in
.streamlit/config.toml is the fallback for Streamlit's own overlays.

Typography: interface font everywhere; monospace only for alert data, ids,
hashes, paths and JSON. Sizes: title 18px, body 14px, labels 11-12px.

Containers created with st.container(key="xyz") get the CSS class
"st-key-xyz", which is how we target them below.
"""

import base64

import streamlit as st

# ---------------------------------------------------------------------------
# Palette: the only place where colours are written
# ---------------------------------------------------------------------------

PALETTE = {
    "dark": {
        "bg": "#0a0a0b",
        "surface": "#111113",
        "raised": "#18181b",
        "border": "#26262b",
        "input_border": "#686873",
        "text": "#f4f4f5",
        "muted": "#a1a1aa",
        "pink": "#ec4899",
        "violet": "#8b5cf6",
        "blue": "#3b82f6",
        "accent_text": "#c4b5fd",
        "primary_bg": "#6d28d9",
        "primary_text": "#ffffff",
        "critical": "#ef4444",
        "high": "#f97316",
        "medium": "#f59e0b",
        "low": "#22c55e",
        "unknown": "#71717a",
        "critical_text": "#fca5a5",
        "medium_text": "#fcd34d",
        "low_text": "#86efac",
        "unknown_text": "#d4d4d8",
        "error_bg": "#32191d",
        "error_text": "#fecaca",
        "card_shadow": "#000000",
    },
    # Light: near-white page, white cards with a thin neutral border and a soft
    # shadow. No warm or violet tints on surfaces. Text and muted text are
    # >= 4.5:1 on both #ffffff and #f7f7fa; input borders >= 3:1.
    "light": {
        "bg": "#f7f7fa",
        "surface": "#ffffff",
        "raised": "#ffffff",
        "border": "#e4e4ea",
        "input_border": "#868b98",
        "text": "#1f2430",
        "muted": "#5a6070",
        "pink": "#be185d",
        "violet": "#8b5cf6",
        "blue": "#1d4ed8",
        "accent_text": "#5b21b6",
        "primary_bg": "#6d28d9",
        "primary_text": "#ffffff",
        "critical": "#b91c1c",
        "high": "#9a3412",
        "medium": "#a0440c",
        "low": "#15803d",
        "unknown": "#52525b",
        "critical_text": "#991b1b",
        "medium_text": "#78350f",
        "low_text": "#11512b",
        "unknown_text": "#3f3f46",
        "error_bg": "#fff1f2",
        "error_text": "#881337",
        "card_shadow": "#111827",
    },
}

# Verdict key (helpers.VERDICTS) -> severity colour name in PALETTE.
VERDICT_COLORS = {
    "malicious": "critical",
    "investigate": "medium",
    "legitimate": "low",
    "insufficient": "unknown",
}


def _variables(theme: str, palette: dict[str, str]) -> str:
    declarations = "\n".join(f"    --soc-{name}: {value};" for name, value in palette.items())
    return f":root {{\n    color-scheme: {theme};\n{declarations}\n}}"


P = {name: f"var(--soc-{name})" for name in PALETTE["dark"]}


def tint(name: str, percent: int) -> str:
    return f"color-mix(in srgb, {P[name]} {percent}%, transparent)"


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
        f"    box-shadow: 0 8px 28px {tint('violet', 10)} !important;"
    )


def _severity_rules() -> str:
    """Share the severity palette across verdicts and confidence badges."""
    rules = []
    for key, color in VERDICT_COLORS.items():
        rules.append(f"""
[class*="st-key-verdict-{key}-"] [data-testid="stText"],
[class*="st-key-qstatus-{key}-"] [data-testid="stText"] {{ color: {P[f"{color}_text"]}; }}
[class*="st-key-vbar-{key}-"] {{ background: {P[color]}; }}
[class*="st-key-seg-on-{key}-"] {{ background: {P[color]}; }}
[class*="st-key-history-status-{key}-"] {{
    color: {P[f"{color}_text"]};
    background: {tint(color, 12)};
}}""")
    for badge, color in {"red": "critical", "yellow": "medium", "gray": "unknown"}.items():
        rules.append(f"""
[class*="st-key-report-confidence-{badge}-"] .stMarkdownBadge {{
    color: {P[f"{color}_text"]} !important;
    background: {tint(color, 12)} !important;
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
/* Low specificity lets local components supply their own text colours. */
:where(.stMain, [data-testid="stSidebar"], [data-testid="stBottom"])
    :is([data-testid="stText"], [data-testid="stWidgetLabel"] p) {{
    color: {P["text"]};
}}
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
    background-image: radial-gradient({tint("muted", 8)} 1px, transparent 1.3px);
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
    padding-top: 4rem;
}}
/* Use Streamlit's viewport-height main column as a frame on screen. Keep the
   header and composer at their natural heights and scroll only the transcript. */
@media screen {{
    .stMain {{
        overflow: clip;
    }}
    [data-testid="stMainBlockContainer"] {{
        display: flex;
        flex-direction: column;
        flex: 1;
        min-height: 0;
        padding-bottom: 0;
    }}
    [data-testid="stMainBlockContainer"] > [data-testid="stVerticalBlock"] {{
        flex: 1;
        min-height: 0;
    }}
    .stMain > div:has(+ [data-testid="stBottom"]) {{
        flex: none;
    }}
    [data-testid="stBottom"] {{
        flex-shrink: 0;
    }}
    [data-testid="stLayoutWrapper"]:has(> [class*="st-key-transcript-"]),
    [class*="st-key-transcript-"] {{
        flex: 1;
        height: auto !important;
        min-height: 0;
    }}
    [class*="st-key-transcript-"] {{
        overflow: auto;
    }}
}}
@media print {{
    [data-testid="stLayoutWrapper"]:has(> [class*="st-key-transcript-"]),
    [class*="st-key-transcript-"] {{
        height: auto !important;
        flex: none;
        overflow: visible;
    }}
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
/* Theme toggle placement (measured on Streamlit 1.66). Sidebar open: in the
   sidebar's top bar, 8px left of the collapse button (button x 208-233px,
   y 14-39px), anchored to the right edge of the sidebar content's padding box
   (the box the top bar is laid out in), so it follows a drag-resize. Sidebar
   collapsed: Streamlit moves the whole sidebar off-screen, so a main-area copy
   sits 8px right of the expand control (x 17-42px, y 14-39px). One copy shows
   at a time. */
.st-key-theme-toggle {{
    position: absolute;   /* containing block: the sidebar content (relative) */
    top: 9px;
    right: 52px;
    z-index: 1;
    width: auto !important;
}}
.st-key-theme-toggle-collapsed {{
    position: fixed;
    top: 9px;
    left: 50px;
    z-index: 999992;   /* above the header (999990) */
    width: auto !important;
}}
body:has([data-testid="stSidebar"][data-collapsed="true"]) .st-key-theme-toggle,
body:not(:has([data-testid="stSidebar"][data-collapsed="true"])) .st-key-theme-toggle-collapsed {{
    display: none;
}}
[class*="st-key-theme-toggle"] button {{
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 34px;
    min-width: 34px;
    height: 34px;
    min-height: 34px;
    padding: 0;
    border-radius: 8px;
    background: {P["surface"]};
    border: 1px solid {P["border"]};
    color: {P["muted"]};
}}
[class*="st-key-theme-toggle"] button::before {{
    content: "";
    flex: none;
    width: 18px;
    height: 18px;
    background-color: currentColor;   /* the icon follows the theme's text colour */
    -webkit-mask: var(--soc-toggle-icon) center / contain no-repeat;
    mask: var(--soc-toggle-icon) center / contain no-repeat;
}}
/* Icon only on screen; the label stays as the button's accessible name. */
[class*="st-key-theme-toggle"] button > div {{
    position: absolute;
    width: 1px;
    height: 1px;
    overflow: hidden;
    clip-path: inset(50%);
    white-space: nowrap;
}}
[class*="st-key-theme-toggle"] button:hover {{
    background: {P["raised"]};
    border-color: {P["violet"]};
    color: {P["accent_text"]};
}}
[class*="st-key-theme-toggle"] button:focus:not(:hover) {{
    background: {P["surface"]};   /* no native grey focus fill; the ring shows focus */
}}
[class*="st-key-theme-toggle"] button:focus-visible {{
    outline: 2px solid {P["violet"]};
    outline-offset: 2px;
}}
@media (prefers-reduced-motion: reduce) {{
    [class*="st-key-theme-toggle"] button {{
        transition: none;
    }}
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
.st-key-api-off [data-testid="stText"] {{ color: {P["critical_text"]} !important; }}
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
    color: {P["accent_text"]};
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
    color: {P["accent_text"]} !important;
}}
[data-testid="stSpinner"] [data-testid="stMarkdownContainer"] p {{
    color: {P["text"]};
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
[data-testid="stExpander"] details[open] > summary {{
    background: {P["raised"]};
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
    color: {P["error_text"]};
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
    border: 1px solid {tint("violet", 50)};
    border-radius: 6px;
    color: {P["accent_text"]} !important;
    background: {tint("violet", 8)};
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
    border: 1px solid {P["input_border"]};
    border-radius: 12px;
}}
[data-testid="stChatInput"] > div {{
    background: transparent;
}}
[data-testid="stChatInput"]:focus-within {{
    {glow("raised")}
}}
[data-testid="stChatInput"] textarea {{
    background: transparent;
    color: {P["text"]};
    font-size: 14px;
}}
[data-testid="stChatInput"] textarea::placeholder {{
    color: {P["muted"]};
}}
[data-testid="stChatInput"] button {{
    color: {P["accent_text"]};
}}
[data-testid="stChatInputSubmitButton"]:disabled {{
    background: {tint("unknown", 15)};
    color: {P["muted"]};
}}
/* Streamlit's attach tooltip is English-only: hide it (the placeholder says it). */
[data-testid="stChatInputFileUploadButton"] [data-testid="stTooltipHoverTarget"] + div,
body:has([data-testid="stChatInputFileUploadButton"]:is(:hover, :focus-within))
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
    background: {tint("unknown", 18)};
    border: 1px solid {tint("unknown", 40)};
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
.st-key-new-triage button:enabled,
[data-testid="stChatInputSubmitButton"]:enabled {{
    background: {P["primary_bg"]};
    border-color: {P["primary_bg"]};
    color: {P["primary_text"]};
}}
.st-key-new-triage button:enabled:hover,
[data-testid="stChatInputSubmitButton"]:enabled:hover {{
    background: color-mix(in srgb, {P["primary_bg"]} 85%, {P["text"]});
}}
.st-key-new-triage button:disabled {{
    background: {P["raised"]};
    border-color: {P["border"]};
    color: {P["muted"]};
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
    background: color-mix(in srgb, {P["violet"]} 12%, {P["bg"]});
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
}}
[class*="st-key-history-status-"] [data-testid="stText"] {{
    color: inherit;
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

/* ======================= Native input and code surfaces ======================= */
[data-testid="stSidebar"] [data-testid="stExpander"] summary,
[data-testid="stChatMessage"] [data-testid="stExpander"] summary,
[data-testid="stSidebarCollapseButton"] button,
[data-testid="stExpandSidebarButton"] {{
    color: {P["text"]};
}}
.st-key-sidebar-bottom [data-testid="stButton"] button {{
    color: {P["text"]};
    border-color: {P["input_border"]};
    background: {P["raised"]};
}}
[data-testid="stSelectbox"] :has(> input[role="combobox"]) {{
    background: {P["raised"]};
    border-color: {P["input_border"]};
    color: {P["text"]};
}}
[data-testid="stSelectbox"] :is(input, button),
[data-testid="stRadioOption"] [data-testid="stMarkdownContainer"] p {{
    color: {P["text"]};
}}
[data-testid="stSelectboxVirtualDropdown"] {{
    background: {P["surface"]};
    border-color: {P["input_border"]};
}}
[data-testid="stSelectboxVirtualDropdown"] [role="option"] {{
    color: {P["text"]};
}}
[data-testid="stSelectboxVirtualDropdown"] [role="option"]:is(
    [data-focused], [data-hovered], [aria-selected="true"]
) {{
    background: {P["raised"]};
}}
[data-testid="stSelectbox"] :has(> input[role="combobox"]):focus-within,
[data-testid="stRadioOption"][data-focus-visible],
.st-key-new-triage button:focus-visible {{
    outline: 2px solid {P["violet"]};
    outline-offset: 2px;
}}
[data-testid="stCode"] pre {{
    background: {P["raised"]} !important;
}}
[data-testid="stCode"] button {{
    background: {P["raised"]};
    color: {P["text"]};
}}

/* ======================= Severity colours ======================= */
{_severity_rules()}
"""

# Streamlit picks code text colours from its native theme (dark in config.toml).
# Code lines are bare text nodes in <code>, so set the colour on pre/code too.
_LIGHT_CODE = f"""
[data-testid="stCode"] :is(pre, code),
[data-testid="stCode"] code :is(span, div) {{ color: {P["text"]} !important; }}
[class*="st-key-blocking-notice-"] [data-testid="stCode"] :is(pre, code),
[class*="st-key-blocking-notice-"] [data-testid="stCode"] code :is(span, div) {{
    color: {P["error_text"]} !important;
}}
[data-testid="stCode"] pre {{
    border: 1px solid {P["border"]};
}}
[class*="st-key-blocking-notice-"] [data-testid="stCode"] pre {{
    border: none;
}}
"""

# Light surfaces: white cards on the near-white page, soft neutral shadow.
# Hover uses the page colour (raised is white here), and the selected history
# card keeps a white surface with the violet accent instead of a violet tint.
_CARD_SHADOW = f"0 1px 2px {tint('card_shadow', 6)}, 0 2px 8px {tint('card_shadow', 5)}"
_LIGHT_CARDS = f"""
[data-testid="stSidebar"] {{
    background: {P["bg"]};
}}
[data-testid="stChatMessage"],
[class*="st-key-history-card-"],
[class*="st-key-qrow-"],
[data-testid="stSidebar"] [data-testid="stExpander"] details {{
    box-shadow: {_CARD_SHADOW};
}}
[class*="st-key-history-card-"],
[class*="st-key-history-card-"]:has(button:active:enabled),
[data-testid="stSidebar"] [data-testid="stExpander"] details {{
    background: {P["surface"]};
}}
[class*="st-key-history-card-"][class*="-selected-"] {{
    background: {P["surface"]};
    border-color: {P["violet"]};
    box-shadow: inset 3px 0 0 {P["violet"]}, {_CARD_SHADOW};
}}
[class*="st-key-history-card-"]:has(button:enabled):hover,
[class*="st-key-qrow-"]:hover,
.st-key-qhead,
[data-testid="stSelectboxVirtualDropdown"] [role="option"]:is(
    [data-focused], [data-hovered], [aria-selected="true"]
) {{
    background: {P["bg"]};
}}
/* Streamlit's native :disabled:hover colour (from the dark config theme) is
   near-white; the selected history card's button is disabled. */
[class*="st-key-history-card-"] button:is(:hover, :focus-visible, :active, :disabled) {{
    color: {P["text"]} !important;
}}
[class*="st-key-mitre-"] a {{
    background: {P["surface"]};
}}
/* Sidebar collapse / expand chevrons: Streamlit colours the icon span from
   the dark config theme (near-white), unreadable on the light page. */
:is([data-testid="stSidebarCollapseButton"] button, [data-testid="stExpandSidebarButton"])
    [data-testid="stIconMaterial"] {{
    color: {P["muted"]} !important;
}}
:is([data-testid="stSidebarCollapseButton"] button, [data-testid="stExpandSidebarButton"]):hover
    [data-testid="stIconMaterial"] {{
    color: {P["accent_text"]} !important;
}}
[data-testid="stExpander"] details[open] > summary {{
    border-bottom: 1px solid {P["border"]};
}}
[data-testid="stExpander"] summary:focus-visible {{
    outline: 2px solid {P["violet"]};
    outline-offset: -2px;
}}
"""

# ---------------------------------------------------------------------------
# Theme toggle icons (the only icons in the UI, see CLAUDE.md)
# ---------------------------------------------------------------------------
# Lucide "sun" and "moon" icons, SVG shapes copied unchanged from lucide.dev.
#
# ISC License
# Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part
# of Feather (MIT). All other copyright (c) for Lucide are held by Lucide
# Contributors 2022.
# Permission to use, copy, modify, and/or distribute this software for any
# purpose with or without fee is hereby granted, provided that the above
# copyright notice and this permission notice appear in all copies.
# THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES WITH
# REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF MERCHANTABILITY
# AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT,
# INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM
# LOSS OF USE, DATA OR PROFITS, WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR
# OTHER TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR
# PERFORMANCE OF THIS SOFTWARE.
LUCIDE_SUN = (
    '<circle cx="12" cy="12" r="4"/>'
    '<path d="M12 2v2"/><path d="M12 20v2"/>'
    '<path d="m4.93 4.93 1.41 1.41"/><path d="m17.66 17.66 1.41 1.41"/>'
    '<path d="M2 12h2"/><path d="M20 12h2"/>'
    '<path d="m6.34 17.66-1.41 1.41"/><path d="m19.07 4.93-1.41 1.41"/>'
)
LUCIDE_MOON = (
    '<path d="M20.985 12.486a9 9 0 1 1-9.473-9.472c.405-.022.617.46.402.803'
    'a6 6 0 0 0 8.268 8.268c.344-.215.825-.004.803.401"/>'
)


def icon_mask(shapes: str) -> str:
    """Inline SVG as a CSS mask: only the shape is used, the colour is currentColor.

    The SVG is embedded as base64 data, so nothing is loaded from outside.
    """
    svg = (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" '
        'stroke="black" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">'
        f"{shapes}</svg>"
    )
    return f'url("data:image/svg+xml;base64,{base64.b64encode(svg.encode()).decode()}")'


# The icon shows the theme a click switches to: sun in Dark, moon in Light.
TOGGLE_ICONS = {"dark": icon_mask(LUCIDE_SUN), "light": icon_mask(LUCIDE_MOON)}


def _toggle_icon(theme: str) -> str:
    return f":root {{\n    --soc-toggle-icon: {TOGGLE_ICONS[theme]};\n}}"


STYLESHEETS = {
    theme: f"<style>\n{_variables(theme, palette)}\n{_toggle_icon(theme)}\n{CSS}\n"
    f"{_LIGHT_CODE + _LIGHT_CARDS if theme == 'light' else ''}</style>"
    for theme, palette in PALETTE.items()
}


def apply_style(theme: str) -> None:
    """Inject one prebuilt stylesheet selected by the session's appearance setting."""
    st.markdown(STYLESHEETS.get(theme, STYLESHEETS["dark"]), unsafe_allow_html=True)
