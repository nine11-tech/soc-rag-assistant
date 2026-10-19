"""Static CSS for the SOC console look (modern AI-security product style).

Safety rule: this is the ONLY place where the UI uses unsafe_allow_html, and
the string below is a constant written by us. Alert and report content must
never be added to it.

No external fonts or files: only fonts already on the machine, and no
"@import" / "url(" / "http" (a test checks this). The dotted background is
drawn with CSS gradients, not an image.

All colours come from PALETTE below (defined once). .streamlit/config.toml
repeats some of them for Streamlit's own theme; a test checks they match.

Glow (gradient border + soft shadow) is used ONLY on four key items: the
report header card, the "+ Alert" button on hover, the focused chat bar and
a suggestion chip on hover. Everything else stays flat.

Containers created with st.container(key="xyz") get the CSS class
"st-key-xyz", which is how we target them below.
"""

import streamlit as st

# ---------------------------------------------------------------------------
# Palette: the only place where colours are written
# ---------------------------------------------------------------------------

PALETTE = {
    # Neutrals
    "bg": "#0a0a0b",          # page background (near-black)
    "surface": "#111113",     # cards, assistant messages, report sections, sidebar
    "raised": "#18181b",      # analyst bubble, tiles, chat bar, menu cards
    "border": "#26262b",      # thin, subtle borders
    "text": "#f4f4f5",        # main text and big values
    "muted": "#8b8b93",       # small labels, captions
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
}

# Verdict key (helpers.VERDICTS) -> severity colour name in PALETTE.
VERDICT_COLORS = {"malicious": "critical", "investigate": "medium", "legitimate": "low", "insufficient": "unknown"}


def rgba(name: str, alpha: float) -> str:
    """A palette colour with transparency: rgba('violet', 0.1) -> 'rgba(139, 92, 246, 0.1)'."""
    value = PALETTE[name].lstrip("#")
    red, green, blue = (int(value[i:i + 2], 16) for i in (0, 2, 4))
    return f"rgba({red}, {green}, {blue}, {alpha})"


P = PALETTE
# "Inter" is used only if it is already installed; nothing is downloaded.
SANS = '"Inter", "Segoe UI", system-ui, -apple-system, Roboto, "Helvetica Neue", Arial, sans-serif'
MONO = 'ui-monospace, "Cascadia Mono", Consolas, "SFMono-Regular", Menlo, "Liberation Mono", monospace'
EASE = "150ms ease"
GRADIENT = f"linear-gradient(90deg, {P['pink']}, {P['violet']}, {P['blue']})"


def glow(fill: str) -> str:
    """Gradient border (pink -> violet -> blue) + soft shadow, on a `fill` background."""
    return (
        "border: 1px solid transparent !important;\n"
        f"    background: linear-gradient({P[fill]}, {P[fill]}) padding-box, {GRADIENT} border-box !important;\n"
        f"    box-shadow: 0 0 0 1px {rgba('violet', 0.12)}, 0 10px 36px {rgba('violet', 0.20)}, "
        f"0 0 28px {rgba('pink', 0.08)} !important;"
    )


def _verdict_rules() -> str:
    """Per verdict: label colour, thin severity bar, filled meter segments."""
    rules = []
    for key, color in VERDICT_COLORS.items():
        rules.append(f"""
[class*="st-key-verdict-{key}-"] [data-testid="stText"] {{ color: {P[color]}; }}
[class*="st-key-vbar-{key}-"] {{ background: {P[color]}; box-shadow: 0 0 10px {rgba(color, 0.45)}; }}
[class*="st-key-seg-on-{key}-"] {{ background: {P[color]}; }}
.st-key-stat-{key} [data-testid="stText"] {{ color: {P[color]}; }}""")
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
/* Line height only: the text colour comes from the theme (textColor), so the
   coloured labels below (verdict, stats, roles) are not overridden. */
.stMain [data-testid="stText"], .stMain [data-testid="stMarkdownContainer"] p {{
    line-height: 1.6;
}}
/* Subtle dotted grid on the main area (radial-gradient dots). */
[data-testid="stAppViewContainer"] {{
    background-color: {P["bg"]};
    background-image: radial-gradient({rgba("muted", 0.16)} 1px, transparent 1.3px);
    background-size: 22px 22px;
}}
[data-testid="stHeader"] {{
    background: transparent;
}}
button, a, [data-testid="stChatInput"], [class*="st-key-card-"] {{
    transition: background-color {EASE}, border-color {EASE}, box-shadow {EASE}, color {EASE};
}}
[data-testid="stCaptionContainer"], [data-testid="stCaptionContainer"] p {{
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

/* ======================= Top bar, review line, session stats ======================= */
.st-key-topbar {{
    border-bottom: 1px solid {P["border"]};
    padding: 0.2rem 0 0.7rem 0;
    align-items: center;
}}
.st-key-topbar-name [data-testid="stText"] {{
    font-size: 1.05rem;
    font-weight: 700;
    line-height: 1.3;
    letter-spacing: -0.01em;
}}
.st-key-topbar-sub [data-testid="stText"] {{
    font-size: 0.75rem;
    color: {P["muted"]} !important;
    line-height: 1.3;
}}
.st-key-topbar-left {{
    gap: 0.1rem;
}}
.st-key-review-line {{
    border-left: 2px solid {P["medium"]};
    background: {rgba("medium", 0.06)};
    border-radius: 0 6px 6px 0;
    padding: 0.2rem 0.7rem;
    margin-bottom: 0.3rem;
}}
.st-key-review-line [data-testid="stText"] {{
    color: {P["medium"]} !important;
    font-size: 0.75rem;
    line-height: 1.4;
}}
.st-key-stats {{
    flex-wrap: wrap;
    gap: 0.3rem 1.2rem;
    padding: 0.1rem 0 0.4rem 0;
}}
[class*="st-key-stat-"] [data-testid="stText"] {{
    font-size: 0.75rem;
    font-weight: 600;
    line-height: 1.4;
    white-space: nowrap;
}}
.st-key-stat-total [data-testid="stText"] {{
    color: {P["text"]};
}}

/* ======================= Small muted section labels ======================= */
[class*="st-key-section-"] [data-testid="stText"] {{
    text-transform: uppercase;
    font-size: 0.68rem;
    font-weight: 600;
    letter-spacing: 0.1em;
    color: {P["muted"]} !important;
    margin-top: 0.8rem;
}}

/* ======================= Messages as cards ======================= */
[data-testid="stChatMessageAvatarUser"],
[data-testid="stChatMessageAvatarAssistant"],
[data-testid="stChatMessageAvatarCustom"] {{
    display: none !important;
}}
[data-testid="stChatMessage"] {{
    padding: 1.1rem 1.25rem;
    margin-bottom: 0.9rem;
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
/* Assistant: card on the surface colour, full column width. */
[data-testid="stChatMessage"]:has([data-testid="stChatMessageAvatarAssistant"]) {{
    background: {P["surface"]};
    width: 100%;
}}
/* Analyst: raised bubble on the right. */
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
    font-size: 0.66rem;
    font-weight: 700;
    letter-spacing: 0.14em;
    color: {P["muted"]} !important;
    white-space: nowrap;
    overflow: visible;
}}
[class*="st-key-role-analyst-"] [data-testid="stText"] {{
    color: {P["violet"]} !important;
}}
/* Alert card in the analyst message. */
[class*="st-key-alert-card-"] {{
    background: {P["bg"]};
    border: 1px solid {P["border"]};
    border-radius: 10px;
    padding: 0.55rem 0.75rem;
    gap: 0.2rem;
}}
[class*="st-key-alert-card-"] [data-testid="stText"] {{
    font-family: {MONO};
    font-size: 0.82rem;
}}
[class*="st-key-alert-origin-"] [data-testid="stText"],
[class*="st-key-answer-sources-"] [data-testid="stText"] {{
    font-size: 0.75rem;
    color: {P["muted"]} !important;
}}
/* Report sections: separate cards (surface, thin border, 12px). */
[data-testid="stChatMessage"] [data-testid="stExpander"] details {{
    background: {P["surface"]};
    border: 1px solid {P["border"]};
    border-radius: 12px;
    margin-top: 0.5rem;
}}
[data-testid="stChatMessage"] [data-testid="stExpander"] summary {{
    padding: 0.55rem 0.9rem;
}}
[data-testid="stChatMessage"] [data-testid="stExpander"] summary p {{
    font-size: 0.74rem;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: {P["muted"]} !important;
}}
[data-testid="stChatMessage"] [data-testid="stExpander"] summary:hover p {{
    color: {P["text"]} !important;
}}

/* ======================= Report header card (GLOW) ======================= */
[class*="st-key-headcard-"] {{
    border-radius: 12px;
    padding: 0.9rem 1rem 1rem 1rem;
    gap: 0.7rem;
    {glow("surface")}
}}
[class*="st-key-verdict-"] {{
    gap: 0.35rem;
}}
[class*="st-key-verdict-"] [data-testid="stText"] {{
    font-size: 0.82rem;
    font-weight: 700;
    letter-spacing: 0.12em;
}}
/* Thin severity bars (verdict strip and confidence meter). */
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
/* KPI tiles: small muted label, big bold value. */
[class*="st-key-tile-"] {{
    background: {P["raised"]};
    border: 1px solid {P["border"]};
    border-radius: 12px;
    padding: 0.65rem 0.8rem;
    gap: 0.3rem;
    height: 100%;
}}
[class*="st-key-tile-"] [data-testid="stCaptionContainer"] p {{
    font-size: 0.64rem;
    text-transform: uppercase;
    letter-spacing: 0.1em;
}}
[class*="st-key-tile-"] [data-testid="stText"] {{
    font-size: 1.15rem;
    font-weight: 700;
    line-height: 1.25;
    letter-spacing: -0.01em;
}}
[class*="st-key-summary-"] [data-testid="stText"] {{
    color: {P["text"]};
}}

/* MITRE technique id: monospace violet tag (flat). */
[class*="st-key-mitre-"] a {{
    font-family: {MONO} !important;
    font-size: 0.82rem;
    padding: 0.05rem 0.55rem;
    min-height: 0;
    border: 1px solid {rgba("violet", 0.55)};
    border-radius: 6px;
    color: {P["violet"]} !important;
    background: {rgba("violet", 0.10)};
}}
[class*="st-key-mitre-"] a:hover {{
    border-color: {P["violet"]};
}}
[class*="st-key-mitre-"] a p {{
    font-family: {MONO} !important;
}}
[class*="st-key-mitre-tile-"] a p {{
    font-size: 1.05rem;
    font-weight: 700;
}}

/* Light text tables (recommendations, sources): rows that wrap. */
[class*="st-key-tbl-head-"] [data-testid="stText"] {{
    font-size: 0.66rem;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: {P["muted"]} !important;
}}
[class*="st-key-tbl-"] {{
    border-bottom: 1px solid {P["border"]};
    padding: 0.35rem 0;
}}

/* ======================= Welcome screen and menu cards (flat) ======================= */
.st-key-welcome {{
    text-align: center;
    padding: 2.2rem 0 0.6rem 0;
    gap: 0.3rem;
}}
.st-key-welcome-title [data-testid="stText"] {{
    font-size: 1.6rem;
    font-weight: 700;
    letter-spacing: -0.02em;
}}
.st-key-welcome-text [data-testid="stText"] {{
    color: {P["muted"]} !important;
}}
[class*="st-key-card-"] {{
    position: relative;
    background: {P["surface"]};
    border: 1px solid {P["border"]};
    border-radius: 12px;
    padding: 0.9rem 1rem;
    gap: 0.2rem;
    height: 100%;
}}
[class*="st-key-card-"]:hover {{
    border-color: {rgba("violet", 0.55)};
}}
/* The title button covers the whole card, so the full card is clickable. */
[class*="st-key-card-"] button {{
    position: static;
    background: transparent;
    border: none;
    padding: 0;
    min-height: 0;
    justify-content: flex-start;
    color: {P["text"]};
}}
[class*="st-key-card-"] button::after {{
    content: "";
    position: absolute;
    inset: 0;
    border-radius: 12px;
}}
[class*="st-key-card-"] button p {{
    font-weight: 600;
    font-size: 0.92rem;
    text-align: left;
}}
[class*="st-key-card-"] [data-testid="stText"] {{
    font-size: 0.8rem;
    color: {P["muted"]} !important;
    line-height: 1.45;
}}
[class*="st-key-card-"] [data-testid="stElementContainer"],
[class*="st-key-card-"] [data-testid="stButton"] {{
    position: static;
}}

/* ======================= Suggestions: pill chips (GLOW on hover) ======================= */
[class*="st-key-suggestions-"] {{
    flex-wrap: wrap;
    gap: 0.45rem;
}}
[class*="st-key-suggestions-"] button {{
    background: {P["raised"]};
    border: 1px solid {P["border"]};
    border-radius: 999px;
    color: {P["text"]};
    min-height: 0;
    padding: 0.25rem 0.9rem;
    max-width: 100%;
}}
[class*="st-key-suggestions-"] button p {{
    font-size: 0.8rem;
    white-space: normal;
    text-align: left;
}}
[class*="st-key-suggestions-"] button:hover:not(:disabled) {{
    color: {P["text"]};
    {glow("raised")}
}}
[class*="st-key-suggestions-"] button:disabled {{
    opacity: 0.4;
}}

/* ======================= Composer: "+ Alert" (GLOW on hover) + chat bar (GLOW on focus) ======================= */
[data-testid="stBottom"] > div {{
    background: transparent;
}}
[data-testid="stBottomBlockContainer"] {{
    background: linear-gradient(180deg, transparent, {P["bg"]} 35%);
    padding-bottom: 1rem;
}}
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
    color: {P["text"]};
    padding: 0.35rem 0.95rem;
    min-height: 0;
    white-space: nowrap;
}}
.st-key-composer [data-testid="stPopover"] button:hover:not(:disabled) {{
    {glow("raised")}
}}
.st-key-composer [data-testid="stPopover"] button p {{
    font-weight: 600;
    font-size: 0.85rem;
}}
.st-key-composer > [data-testid="stElementContainer"]:has([data-testid="stChatInput"]),
.st-key-composer [data-testid="stChatInput"] {{
    flex: 1 1 auto;
    min-width: 0;
}}
[data-testid="stChatInput"] {{
    background: {P["raised"]};
    border: 1px solid {P["border"]};
    border-radius: 14px;
    box-shadow: 0 6px 24px rgba(0, 0, 0, 0.45);
}}
[data-testid="stChatInput"]:focus-within {{
    {glow("raised")}
}}
[data-testid="stChatInput"] textarea {{
    background: transparent;
}}
/* No icons: hide the popover chevron and the uploader's upload arrow
   (only the chat bar's own attach symbol is kept). */
.st-key-composer [data-testid="stPopoverButton"] svg,
.st-key-composer [data-testid="stPopoverButton"] [data-testid="stIconMaterial"],
[data-testid="stPopoverBody"] [data-testid="stFileUploaderDropzone"] svg,
[data-testid="stPopoverBody"] [data-testid="stFileUploaderDropzone"] [data-testid="stIconMaterial"] {{
    display: none !important;
}}
[data-testid="stPopoverBody"] {{
    background: {P["surface"]};
    border: 1px solid {P["border"]};
    border-radius: 12px;
    box-shadow: 0 16px 40px rgba(0, 0, 0, 0.55);
    max-width: min(420px, 92vw);
}}
[data-testid="stPopoverBody"] [class*="st-key-card-"] {{
    background: {P["raised"]};
    padding: 0.6rem 0.8rem;
}}
[data-testid="stPopoverBody"] [data-testid="stFileUploaderDropzone"] {{
    background: {P["raised"]};
    border: 1px dashed {rgba("violet", 0.40)};
    border-radius: 12px;
}}
.st-key-menu-hint [data-testid="stText"] {{
    font-size: 0.75rem;
    color: {P["muted"]} !important;
    line-height: 1.45;
}}
/* Attached-file chip in the analyst message. */
[class*="st-key-chip-"] {{
    background: {rgba("unknown", 0.20)};
    border: 1px solid {rgba("unknown", 0.45)};
    border-radius: 999px;
    padding: 0.1rem 0.7rem;
    margin-bottom: 0.3rem;
}}
[class*="st-key-chip-"] [data-testid="stText"] {{
    font-family: {MONO};
    font-size: 0.75rem;
    line-height: 1.5;
}}

/* ======================= Sidebar: calm, flat groups ======================= */
[data-testid="stSidebar"] {{
    background: {P["surface"]};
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
    letter-spacing: 0.1em;
    color: {P["muted"]};
}}

/* ======================= Severity colours (last, so they win) ======================= */
{_verdict_rules()}
</style>
"""


def apply_style() -> None:
    """Inject the static stylesheet once per page run."""
    st.markdown(CSS, unsafe_allow_html=True)
