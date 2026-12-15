"""Helper functions for the Streamlit UI.

Nothing in this file imports Streamlit, so every function can be tested with
plain pytest. The UI only talks to our FastAPI API over HTTP (never to a
pipeline or an LLM directly).
"""

import hashlib
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Literal, TypedDict

import httpx

# Where the API runs. Can be changed with the API_URL environment variable.
DEFAULT_API_URL = "http://127.0.0.1:8000"


def _env_int(name: str, default: int) -> int:
    """Read a limit from the same environment variables as the API (src/api/settings.py)."""
    try:
        value = int(os.getenv(name, "").strip() or default)
    except ValueError:
        return default
    return value if value > 0 else default


def _env_float(name: str, default: float) -> float:
    """Same as _env_int, for a number of seconds."""
    try:
        value = float(os.getenv(name, "").strip() or default)
    except ValueError:
        return default
    return value if value > 0 else default


# Same limits as the API. The UI checks the request body it will send, so
# the analyst gets a clear message without a round trip to the API.
MAX_ALERT_BYTES = _env_int("MAX_ALERT_BYTES", 64 * 1024)  # whole POST /analyze body
MAX_CHAT_BYTES = _env_int("MAX_CHAT_BYTES", 256 * 1024)  # whole POST /chat body
MAX_JSON_DEPTH = _env_int("MAX_JSON_DEPTH", 20)  # whole JSON request body

# How long to wait for the API before giving up (seconds): a bit more than
# the API's own analysis timeout, so the API's clear 504 arrives first.
API_TIMEOUT_SECONDS = _env_float("ANALYZE_TIMEOUT_SECONDS", 30.0)
TIMEOUT_SECONDS = API_TIMEOUT_SECONDS + 5

# Refuse to even parse uploads bigger than this. The request body limit
# above is stricter; this one just protects the UI from huge files.
MAX_UPLOAD_BYTES = 1024 * 1024  # 1 MB

# Same rule as the API: T#### or T####.###
MITRE_ID_RE = re.compile(r"^T\d{4}(\.\d{3})?$")

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SAMPLES_DIR = PROJECT_ROOT / "data" / "samples"
I18N_DIR = Path(__file__).resolve().parent / "i18n"


def get_api_url() -> str:
    """Return the API base URL, without a trailing slash."""
    return os.getenv("API_URL", DEFAULT_API_URL).rstrip("/")


# ---------------------------------------------------------------------------
# UI labels (FR / EN)
# ---------------------------------------------------------------------------


def load_labels(ui_language: str) -> dict[str, str]:
    """Load the label dictionary for 'fr' or 'en' from src/ui/i18n/."""
    if ui_language not in ("fr", "en"):
        raise ValueError(f"Unknown UI language: {ui_language!r}")
    path = I18N_DIR / f"{ui_language}.json"
    labels: dict[str, str] = json.loads(path.read_text(encoding="utf-8"))
    return labels


# ---------------------------------------------------------------------------
# Building the request
# ---------------------------------------------------------------------------


def list_samples() -> list[str]:
    """File names of the sample alerts in data/samples/."""
    return sorted(p.name for p in SAMPLES_DIR.glob("*.json"))


def load_sample_alert(name: str) -> dict[str, Any]:
    """Load one sample file and return only its alert.

    Sample files are full request bodies ({source, language, alert}), so we
    take out the "alert" part; source and language come from the UI.
    """
    if name not in list_samples():  # only files that really are in the folder
        raise ValueError(f"Unknown sample: {name!r}")
    data: dict[str, Any] = json.loads((SAMPLES_DIR / name).read_text(encoding="utf-8"))
    if isinstance(data, dict) and isinstance(data.get("alert"), dict):
        alert: dict[str, Any] = data["alert"]
        return alert
    return data


ValidationCode = Literal[
    "empty",
    "too_large",
    "invalid_json",
    "not_object",
    "too_deep",
    "decoder_depth",
    "invalid_utf8",
    "unpaired_surrogate",
]


class ValidationIssue(TypedDict):
    code: ValidationCode
    params: dict[str, int]


class InputValidationError(ValueError):
    """An input error that can be displayed using only a label and numeric parameters."""

    def __init__(self, code: ValidationCode, **params: int) -> None:
        super().__init__(code)
        self.issue = ValidationIssue(code=code, params=params)


def contains_surrogate(text: str) -> bool:
    """Identify UTF-16 surrogate code points in a decoded Python string."""
    return re.search(r"[\ud800-\udfff]", text) is not None


def _line_column(text: str, position: int) -> tuple[int, int]:
    """1-based line and column of a character index, counted like json.JSONDecodeError.

    Only these two numbers are shown to the analyst, never the input itself (#127).
    """
    line = text.count("\n", 0, position) + 1
    column = position - text.rfind("\n", 0, position)  # rfind gives -1 on line 1
    return line, column


def _invalid_json_at(text: str, position: int) -> InputValidationError:
    line, column = _line_column(text, position)
    return InputValidationError("invalid_json", line=line, column=column)


# Strings and integer literals in JSON text (used only after a decoder failure).
_JSON_STRING = re.compile(r'"(?:\\.|[^"\\])*"')
_JSON_INTEGER = re.compile(r"(?:(?<=[\[:,\s])|^)-?(\d+)(?![\d.eE])")


def _too_long_integer_position(text: str) -> int:
    """Where the first integer longer than Python's digit limit starts (0 if none found).

    json.loads raises a plain ValueError, without a position, for such an
    integer. Strings are blanked (same length) so digits inside them are skipped.
    """
    limit = sys.get_int_max_str_digits()
    blanked = _JSON_STRING.sub(lambda match: " " * len(match.group()), text)
    for match in _JSON_INTEGER.finditer(blanked):
        if limit and len(match.group(1)) > limit:
            return match.start()
    return 0


def _check_json_text_depth(text: str) -> None:
    """Count containers outside strings before invoking the JSON decoder."""
    closers: list[str] = []
    closing = {"{": "}", "[": "]"}
    in_string = escaped = False
    for position, char in enumerate(text):
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
        elif char == '"':
            in_string = True
        elif char in closing:
            closers.append(closing[char])
            if len(closers) > MAX_JSON_DEPTH:
                raise InputValidationError("too_deep", limit=MAX_JSON_DEPTH)
        elif char in "}]" and (not closers or closers.pop() != char):
            raise _invalid_json_at(text, position)


def _check_json_values(value: Any, parent_depth: int) -> None:
    """Check strings and container depth without recursive Python calls."""
    pending = [(value, parent_depth)]
    while pending:
        item, depth = pending.pop()
        if isinstance(item, str):
            if contains_surrogate(item):
                raise InputValidationError("unpaired_surrogate")
        elif isinstance(item, (dict, list)):
            depth += 1
            if depth > MAX_JSON_DEPTH:
                raise InputValidationError("too_deep", limit=MAX_JSON_DEPTH)
            if isinstance(item, dict):
                pending.extend((key, depth) for key in item)
                pending.extend((value, depth) for value in item.values())
            else:
                pending.extend((value, depth) for value in item)


def _json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Keep the decoder's last-value behavior and check values it would discard."""
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            _check_json_values(obj[key], parent_depth=0)
        obj[key] = value
    return obj


def parse_alert_text(text: str | bytes) -> dict[str, Any]:
    """Turn pasted or uploaded JSON into a dict, or raise InputValidationError.

    A full request body with a source and an alert object is validated before
    extracting its alert. A raw alert is checked with room for that wrapper.
    """
    try:
        size = len(text) if isinstance(text, bytes) else len(text.encode("utf-8"))
        if size > MAX_UPLOAD_BYTES:
            raise InputValidationError("too_large", size=size, limit=MAX_UPLOAD_BYTES)
        if isinstance(text, bytes):
            text = text.decode("utf-8")
    except UnicodeDecodeError:
        raise InputValidationError("invalid_utf8") from None
    except UnicodeEncodeError:
        raise InputValidationError("unpaired_surrogate") from None
    if not text.strip():
        raise InputValidationError("empty")

    _check_json_text_depth(text)
    try:
        data: Any = json.loads(text, object_pairs_hook=_json_object)
    except InputValidationError:
        raise
    except RecursionError:
        raise InputValidationError("decoder_depth") from None
    except json.JSONDecodeError as exc:
        raise _invalid_json_at(text, exc.pos) from None
    except ValueError:
        # Only an integer over Python's digit limit gets here (no position given).
        raise _invalid_json_at(text, _too_long_integer_position(text)) from None

    if not isinstance(data, dict):
        raise InputValidationError("not_object")
    if isinstance(data.get("alert"), dict) and "source" in data:
        # The extracted alert already starts at depth 2, as in build_request().
        _check_json_values(data, parent_depth=0)
        alert: dict[str, Any] = data["alert"]
        return alert
    # Raw alerts gain one level when build_request adds the /analyze wrapper.
    _check_json_values(data, parent_depth=1)
    return data


def build_request(alert: dict[str, Any], source: str, language: str) -> dict[str, Any]:
    """Build the JSON body for POST /analyze."""
    return {"source": source, "language": language, "alert": alert}


# ---------------------------------------------------------------------------
# Talking to the API
# ---------------------------------------------------------------------------


# Error codes of the API (src/api/errors.py). Each one has an "error_<code>"
# label in src/ui/i18n/, so the message is shown in the UI language.
API_ERROR_CODES = {
    "invalid_json",
    "invalid_alert",
    "payload_too_large",
    "context_budget_exceeded",
    "unsupported_media_type",
    "analysis_busy",
    "analysis_unavailable",
    "timeout",
    "internal_error",
    "not_found",
    "method_not_allowed",
}


def encode_body(body: dict[str, Any]) -> bytes:
    """The exact bytes sent to the API (so the size we check is the size sent)."""
    return json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def api_error_code(response: httpx.Response) -> str:
    """The code of an API error {"error": {"code": ...}}, or "unknown"."""
    try:
        code = response.json()["error"]["code"]
    except (ValueError, KeyError, TypeError):
        return "unknown"
    return code if code in API_ERROR_CODES else "unknown"


def call_api(
    method: str, path: str, body: dict[str, Any] | None = None, max_bytes: int | None = None
) -> dict[str, Any]:
    """Call the API and always return a dict with the same shape:

    {"ok": True,  "data": <json>}                               on success
    {"ok": False, "error": "too_large", "size": n, "max": m}    body too big, NOT sent
    {"ok": False, "error": "timeout", "message": ...}           no answer in time
    {"ok": False, "error": "unreachable", "message": ...}       API not running
    {"ok": False, "error": "api", "code": ..., "status": n}     error returned by the API
    """
    url = get_api_url() + path
    content = headers = None
    if body is not None:
        content = encode_body(body)
        if max_bytes is not None and len(content) > max_bytes:
            return {"ok": False, "error": "too_large", "size": len(content), "max": max_bytes}
        headers = {"Content-Type": "application/json"}
    try:
        response = httpx.request(
            method, url, content=content, headers=headers, timeout=TIMEOUT_SECONDS
        )
    except httpx.TimeoutException:
        return {
            "ok": False,
            "error": "timeout",
            "message": f"{url}: no answer after {TIMEOUT_SECONDS:g} s",
        }
    except httpx.HTTPError as exc:  # connection refused, ...
        return {"ok": False, "error": "unreachable", "message": f"{url}: {exc}"}

    if response.status_code >= 400:
        # Only the code is kept: the UI shows its own FR/EN label for it.
        return {
            "ok": False,
            "error": "api",
            "code": api_error_code(response),
            "status": response.status_code,
        }
    return {"ok": True, "data": response.json()}


def get_health() -> dict[str, Any]:
    return call_api("GET", "/health")


def get_version() -> dict[str, Any]:
    return call_api("GET", "/version")


def analyze(alert: dict[str, Any], source: str, language: str) -> dict[str, Any]:
    return call_api("POST", "/analyze", build_request(alert, source, language), MAX_ALERT_BYTES)


# ---------------------------------------------------------------------------
# Chat: input detection, history, requests
# ---------------------------------------------------------------------------

# Same limits as the API (src/api/settings.py and schemas.py). The UI checks
# them first so the analyst gets a clear message instead of an API error.
MAX_QUESTION_CHARS = _env_int("MAX_QUESTION_CHARS", 1000)
MAX_HISTORY_TURNS = 10
MAX_TURN_CHARS = 2000


def detect_input(text: str) -> dict[str, Any]:
    """Decide what the analyst typed in the chat box.

    Returns one of:
      {"kind": "empty"}
      {"kind": "alert", "alert": {...}}           valid JSON object -> /analyze
      {"kind": "invalid_json", "validation": {...}}  invalid alert or Unicode
      {"kind": "too_long"}                        question over the limit
      {"kind": "question", "question": "..."}     anything else -> /chat
    """
    stripped = text.strip()
    if not stripped:
        return {"kind": "empty"}
    if stripped[0] in "{[":  # it looks like JSON: never send it as a question
        # Parse the paste as typed so every reported line/column (decoder,
        # bracket check, long integer) points into the original text (#127).
        # Leading whitespace json.loads would refuse (e.g. a no-break space)
        # becomes plain spaces of the same length; line breaks are kept.
        leading = text[: len(text) - len(text.lstrip())]
        json_text = re.sub(r"[^\r\n]", " ", leading) + stripped
        try:
            return {"kind": "alert", "alert": parse_alert_text(json_text)}
        except InputValidationError as exc:
            return {"kind": "invalid_json", "validation": exc.issue}
    if contains_surrogate(stripped):
        return {
            "kind": "invalid_json",
            "validation": ValidationIssue(code="unpaired_surrogate", params={}),
        }
    if len(stripped) > MAX_QUESTION_CHARS:
        return {"kind": "too_long"}
    return {"kind": "question", "question": stripped}


def history_from_messages(messages: list[dict[str, Any]], language: str) -> list[dict[str, str]]:
    """Turn the chat messages into short {role, text} turns for /chat.

    Alerts and full reports are NOT resent as history (the report is sent
    separately); they become short markers. Errors and notices are skipped.
    """
    lang = language if language in ("fr", "en") else "en"
    turns = []
    for message in messages:
        kind = message.get("kind")
        if kind == "alert":
            turns.append({"role": "analyst", "text": "[alert submitted]"})
        elif kind == "question":
            turns.append({"role": "analyst", "text": message["text"]})
        elif kind == "report":
            turns.append(
                {"role": "assistant", "text": "[report] " + message["report"]["summary"][lang]}
            )
        elif kind == "answer":
            turns.append({"role": "assistant", "text": message["answer"][lang]})
    return turns


def trim_history(
    turns: list[dict[str, str]],
    max_turns: int = MAX_HISTORY_TURNS,
    max_chars: int = MAX_TURN_CHARS,
) -> list[dict[str, str]]:
    """Keep only the last `max_turns` turns, each cut to `max_chars` characters."""
    recent = turns[-max_turns:] if max_turns > 0 else []
    return [{"role": t["role"], "text": t["text"][:max_chars]} for t in recent]


def build_chat_request(
    conversation_id: str,
    report: dict[str, Any],
    question: str,
    language: str,
    history: list[dict[str, str]],
) -> dict[str, Any]:
    """Build the JSON body for POST /chat (history is trimmed to the limits)."""
    return {
        "conversation_id": conversation_id,
        "report": report,
        "question": question,
        "language": language,
        "history": trim_history(history),
    }


def chat(
    conversation_id: str,
    report: dict[str, Any],
    question: str,
    language: str,
    history: list[dict[str, str]],
) -> dict[str, Any]:
    body = build_chat_request(conversation_id, report, question, language, history)
    return call_api("POST", "/chat", body, MAX_CHAT_BYTES)


# ---------------------------------------------------------------------------
# Suggested next questions
# ---------------------------------------------------------------------------
#
# Each suggestion has FR/EN text, the report topic it is about (the same
# topic the API's /chat returns for that text; a test checks this), and the
# report field it needs (no "Could it be benign?" if the report lists no
# benign alternative). "{mitre}" is replaced by the first checked MITRE id.

SUGGESTIONS: dict[str, dict[str, Any]] = {
    "why": {
        "topic": "hypotheses",
        "needs": "hypotheses",
        "en": "Why {mitre}?",
        "fr": "Pourquoi {mitre} ?",
    },
    "evidence": {
        "topic": "hypotheses",
        "needs": "hypotheses",
        "en": "Which evidence supports {mitre}?",
        "fr": "Quelles preuves soutiennent {mitre} ?",
    },
    "missing": {
        "topic": "missing",
        "needs": "missing_evidence",
        "en": "What is missing?",
        "fr": "Que manque-t-il ?",
    },
    "verify": {
        "topic": "verify",
        "needs": "missing_evidence",
        "en": "How do I check that?",
        "fr": "Comment vérifier cela ?",
    },
    "confidence": {
        "topic": "confidence",
        "needs": "hypotheses",
        "en": "Does it change the confidence?",
        "fr": "Est-ce que cela change la confiance ?",
    },
    "first": {
        "topic": "recommendations",
        "needs": "recommendations",
        "en": "What should I do first?",
        "fr": "Que faire en premier ?",
    },
    "escalate": {
        "topic": "recommendations",
        "needs": "recommendations",
        "en": "Should I escalate?",
        "fr": "Faut-il escalader ?",
    },
    "benign": {
        "topic": "benign",
        "needs": "benign_alternatives",
        "en": "Could it be benign?",
        "fr": "Est-ce que cela peut être bénin ?",
    },
    "impact": {
        "topic": "impact",
        "needs": None,
        "en": "What is the impact?",
        "fr": "Quel est l'impact ?",
    },
    # Not a question for /chat: the UI shows the current report again.
    "show_report": {
        "topic": "report",
        "needs": None,
        "action": True,
        "en": "Show the report again",
        "fr": "Afficher à nouveau le rapport",
    },
}

# "Show the report again" is offered only when the report is far enough up.
SHOW_REPORT_AFTER_MESSAGES = 3

# What makes sense next, depending on what the last answer was about.
# "report" = just after the incident report (the briefing).
NEXT_SUGGESTIONS = {
    "report": ["why", "missing", "first", "benign"],
    "summary": ["why", "missing", "first", "benign"],
    "hypotheses": ["evidence", "confidence", "missing", "benign"],
    "missing": ["verify", "confidence", "first", "benign"],
    "verify": ["confidence", "first", "escalate", "impact"],
    "confidence": ["verify", "benign", "first", "impact"],
    "benign": ["verify", "confidence", "first", "missing"],
    "recommendations": ["escalate", "impact", "verify", "missing"],
    "impact": ["first", "escalate", "why", "missing"],
}

MAX_SUGGESTIONS = 4


def _normalize(text: str) -> str:
    """Lowercase, letters and digits only: 'Why T1059.001 ?' -> 'whyt1059001'."""
    return "".join(ch for ch in text.lower() if ch.isalnum())


def suggestion_text(suggestion_id: str, report: dict[str, Any], language: str) -> str:
    """The suggestion in 'fr' or 'en', with {mitre} filled in.

    Only a MITRE id that matches T#### / T####.### is ever inserted (the text
    becomes a button label), otherwise a neutral phrase is used.
    """
    lang = language if language in ("fr", "en") else "en"
    hypotheses = report.get("hypotheses") or []
    first_id = hypotheses[0].get("mitre_id", "") if hypotheses else ""
    if MITRE_ID_RE.match(first_id):
        mitre = first_id
    else:
        mitre = "cette technique" if lang == "fr" else "this technique"
    template: str = SUGGESTIONS[suggestion_id][lang]
    return template.format(mitre=mitre)


def suggest_questions(
    report: dict[str, Any],
    messages: list[dict[str, Any]],
    context: str,
) -> list[str]:
    """Pick 3-4 suggestion ids that make sense next for THIS report and conversation.

    - `context` is the topic of the last answer ("report" after the briefing).
    - Never suggests a question already asked (same id, or same text in
      FR or EN, ignoring case and punctuation).
    - Prefers topics not answered yet; only if fewer than 3 remain, it allows
      new wording on a topic already covered.
    - Skips suggestions the report cannot answer (e.g. no benign alternative).
    """
    asked_ids = {m.get("suggestion_id") for m in messages if m.get("kind") == "question"}
    asked_texts = {_normalize(m["text"]) for m in messages if m.get("kind") == "question"}
    used_topics = {m.get("topic") for m in messages if m.get("kind") == "answer"}

    def already_asked(sid: str) -> bool:
        if sid in asked_ids:
            return True
        return any(
            _normalize(suggestion_text(sid, report, lang)) in asked_texts for lang in ("fr", "en")
        )

    def applicable(sid: str) -> bool:
        needs = SUGGESTIONS[sid]["needs"]
        return needs is None or bool(report.get(needs))

    # Preferred order: what fits the context first, then everything else.
    questions = [sid for sid in SUGGESTIONS if not SUGGESTIONS[sid].get("action")]
    candidates = list(
        dict.fromkeys(NEXT_SUGGESTIONS.get(context, NEXT_SUGGESTIONS["report"]) + questions)
    )
    allowed = [sid for sid in candidates if applicable(sid) and not already_asked(sid)]

    picked = [sid for sid in allowed if SUGGESTIONS[sid]["topic"] not in used_topics]
    if len(picked) < 3:  # top up with new wording on topics already covered
        picked += [sid for sid in allowed if sid not in picked]

    # "Show the report again" takes the last slot once the report is
    # at least SHOW_REPORT_AFTER_MESSAGES messages up (it may come back later).
    if report and messages_since_report(messages) >= SHOW_REPORT_AFTER_MESSAGES:
        return [*picked[: MAX_SUGGESTIONS - 1], "show_report"]
    return picked[:MAX_SUGGESTIONS]


def messages_since_report(messages: list[dict[str, Any]]) -> int:
    """How many messages came after the last time a report was shown."""
    for position in range(len(messages) - 1, -1, -1):
        if messages[position].get("kind") == "report":
            return len(messages) - 1 - position
    return len(messages)


def is_show_report_request(text: str) -> bool:
    """True if the analyst typed (or clicked) 'Show the report again' in FR or EN."""
    wanted = {_normalize(SUGGESTIONS["show_report"][lang]) for lang in ("fr", "en")}
    return _normalize(text) in wanted


# ---------------------------------------------------------------------------
# Compact display helpers
# ---------------------------------------------------------------------------

# Where to find each card field: Sysmon names first, then common JSON names.
CARD_FIELDS = {
    "host": ["Computer", "ComputerName", "host", "hostname", "device"],
    "process": ["Image", "SourceImage", "process", "process_name", "ProcessName"],
    "user": ["User", "SourceUser", "user", "username", "UserName", "account"],
    "time": ["UtcTime", "timestamp", "@timestamp", "time", "TimeCreated"],
}
MAX_CARD_CHARS = 80


def alert_card(alert: dict[str, Any]) -> dict[str, str]:
    """host / process / user / time read from the alert, '-' when missing.

    For the process only the file name is kept: 'C:\\...\\powershell.exe' -> 'powershell.exe'.
    """
    lowered = {str(k).lower(): v for k, v in alert.items()}
    card = {}
    for name, keys in CARD_FIELDS.items():
        value = next(
            (
                lowered[k.lower()]
                for k in keys
                if isinstance(lowered.get(k.lower()), (str, int, float))
                and str(lowered[k.lower()]).strip()
            ),
            None,
        )
        text = str(value) if value is not None else "-"
        if name == "process":
            text = text.replace("/", "\\").rsplit("\\", 1)[-1]
        card[name] = text[:MAX_CARD_CHARS]
    return card


# ---------------------------------------------------------------------------
# Report header card: verdict, confidence meter, stat tiles
# ---------------------------------------------------------------------------

# The verdict is one of these FIXED keys; the words shown come from the
# locale files (verdict_<key>), never from the report text.
VERDICTS = ("malicious", "investigate", "legitimate", "insufficient")


def verdict(report: dict[str, Any]) -> str:
    """Pick the verdict key from report fields only.

    abstained                         -> insufficient  (grey)
    top confidence high               -> malicious     (red)
    top confidence medium             -> investigate   (amber)
    low + benign alternatives listed
        + no high-priority recommendation -> legitimate (green)
    anything else (low alone, odd)    -> investigate   (amber: a human must look)

    A report that itself asks for an urgent (high-priority) check is never
    "probably legitimate", even at low confidence (review #76, LSASS access).
    """
    if report.get("abstained") or not report.get("hypotheses"):
        return "insufficient"
    order = {"low": 1, "medium": 2, "high": 3}
    top = max((h.get("confidence") for h in report["hypotheses"]), key=lambda c: order.get(c, 0))
    if top == "high":
        return "malicious"
    urgent = any(r.get("priority") == "high" for r in report.get("recommendations", []))
    if top == "low" and report.get("benign_alternatives") and not urgent:
        return "legitimate"
    return "investigate"


def confidence_segments(level: str) -> int:
    """How many of the 3 meter segments are filled: low 1, medium 2, high 3, else 0."""
    return {"low": 1, "medium": 2, "high": 3}.get(level, 0)


def report_tiles(report: dict[str, Any]) -> dict[str, str]:
    """Values for the 4 stat tiles, from report fields only ('-' when missing).

    'technique' is a MITRE id only if it passes the T####(.###) check.
    'confidence' is the raw level ('low'/'medium'/'high'); the UI maps it to
    its own words. Host / process come from the observed facts.
    """
    hypotheses = report.get("hypotheses") or []
    top = hypotheses[0] if hypotheses else {}
    technique = top.get("mitre_id", "")
    facts = {f["field"]: f["value"] for f in report.get("observed_facts", [])}
    card = alert_card(facts)
    return {
        "technique": technique if MITRE_ID_RE.match(technique) else "-",
        "confidence": top.get("confidence", "-"),
        "host": card["host"],
        "process": card["process"],
    }


# ---------------------------------------------------------------------------
# Alert queue (empty state): neutral facts only, never a verdict or MITRE id
# ---------------------------------------------------------------------------

# Sysmon event ids we name; anything else is shown as "Event <id>".
EVENT_NAMES = {
    1: {"fr": "Création de processus", "en": "Process creation"},
    3: {"fr": "Connexion réseau", "en": "Network connection"},
    10: {"fr": "Accès à un processus", "en": "Process access"},
    11: {"fr": "Création de fichier", "en": "File creation"},
}


def _lang(language: str) -> str:
    return language if language in ("fr", "en") else "en"


def alert_id(alert: dict[str, Any]) -> str:
    """A stable, short id for an alert: 'ALR-' + 4 digits from its SHA-256."""
    canonical = json.dumps(alert, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    number = int(hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:8], 16) % 9000 + 1000
    return f"ALR-{number}"


def alert_source(alert: dict[str, Any]) -> str:
    """'Sysmon' when the event comes from the Sysmon channel, else 'JSON'."""
    return "Sysmon" if "sysmon" in str(alert.get("Channel", "")).lower() else "JSON"


def event_label(alert: dict[str, Any], labels: dict[str, str], language: str) -> str:
    """'Sysmon 10 · Process access' (our own words), '-' when there is no EventID."""
    try:
        event = int(str(alert.get("EventID")))
    except (TypeError, ValueError):
        return "-"
    name = EVENT_NAMES.get(event, {}).get(_lang(language)) or f"{labels['event_unknown']} {event}"
    prefix = f"{alert_source(alert)} {event}"
    return f"{prefix} · {name}"


def queue_rows(
    triaged: dict[str, str], labels: dict[str, str], language: str
) -> list[dict[str, Any]]:
    """One row per sample alert, built ONLY from the alert's own fields.

    Before analysis the status is 'new' and nothing from a report is shown.
    `triaged` maps a sample file name to the verdict key found in this
    session; then the status becomes 'triaged' with that verdict (colour).
    """
    rows = []
    for name in list_samples():
        alert = load_sample_alert(name)
        card = alert_card(alert)
        rows.append(
            {
                "file": name,
                "id": alert_id(alert),
                "time": card["time"][:19],
                "host": card["host"],
                "user": card["user"],
                "event": event_label(alert, labels, language),
                "source": alert_source(alert),
                "status": "triaged" if name in triaged else "new",
                "verdict": triaged.get(name),
            }
        )
    return rows


def status_line(version: dict[str, Any] | None, api_url: str, labels: dict[str, str]) -> str:
    """Honest status bar.

    Example: 'Pipeline: mock · ATT&CK corpus: not loaded · Sigma: not loaded · 127.0.0.1'.

    `version` is the /version result (None when the API is offline). The fake
    pipeline reports `model`; the real runtime reports `model_alias` and
    `analysis_mode`. A corpus named 'fake-*' is not loaded.
    """
    host = api_url.split("://", 1)[-1].split("/", 1)[0].rsplit(":", 1)[0] or "-"
    if not version:
        return f"{labels['status_pipeline']}: {labels['value_offline']} · {host}"
    real_mode = version.get("analysis_mode") == "real"
    model = str(version.get("model_alias" if real_mode else "model", ""))
    corpus = str(version.get("corpus_version", ""))
    pipeline = labels["value_mock"] if not real_mode and model.startswith("none") else model[:40]
    loaded = not corpus.startswith("fake")
    corpus_text = corpus[:40] if loaded else labels["value_not_loaded"]
    sigma_text = (
        labels["value_not_evaluated"] if real_mode else labels["value_not_loaded"]
    )  # indexed rules are context; the app does not evaluate them against alerts
    return (
        f"{labels['status_pipeline']}: {pipeline} · {labels['status_attack']}: {corpus_text} · "
        f"{labels['status_sigma']}: {sigma_text} · {host}"
    )


def runtime_tag(version: dict[str, Any] | None, labels: dict[str, str]) -> str:
    """Describe the active runtime in the header, rather than implying mock mode."""
    if not version:
        return labels["version_tag_offline"]
    if version.get("analysis_mode") == "real":
        return labels["version_tag_real"]
    return labels["version_tag"]


def history_entry(
    messages: list[dict[str, Any]], labels: dict[str, str], language: str
) -> dict[str, Any] | None:
    """Sidebar summary of one conversation: last analysed alert + its verdict.

    The generated alert id can be used as a button label. The event and host
    are displayed separately as plain text.
    None when the conversation has no report yet.
    """
    report_index = next(
        (
            index
            for index in range(len(messages) - 1, -1, -1)
            if messages[index].get("kind") == "report" and not messages[index].get("replay")
        ),
        None,
    )
    if report_index is None:
        return None
    report = messages[report_index]["report"]
    # A successful analysis is stored directly after its analyst alert.
    preceding = messages[report_index - 1] if report_index else {}
    alert = preceding["alert"] if preceding.get("kind") == "alert" else None
    host = alert_card(alert)["host"] if alert is not None else report_tiles(report)["host"]
    return {
        "id": alert_id(alert) if alert is not None else "-",
        "event": event_label(alert, labels, language) if alert is not None else "-",
        "host": host,
        "verdict": verdict(report),
    }


def human_size(size: int) -> str:
    """512 -> '512 B', 2150 -> '2.1 KB', 1572864 -> '1.5 MB'."""
    if size < 1024:
        return f"{size} B"
    if size < 1024 * 1024:
        return f"{size / 1024:.1f} KB"
    return f"{size / (1024 * 1024):.1f} MB"


def file_chip(file: dict[str, Any] | None) -> str:
    """'alert.json · 2.1 KB' for an attached file ('' if there is none)."""
    if not file or not file.get("name"):
        return ""
    name = str(file["name"])[:MAX_CARD_CHARS]
    size = file.get("size")
    return f"{name} · {human_size(size)}" if isinstance(size, int) else name


SOURCE_NAMES = {"attack": "MITRE ATT&CK", "sigma": "Sigma"}


def sources_line(sources: list[dict[str, str]], labels: dict[str, str]) -> str:
    """'Source: MITRE ATT&CK T1059.001' (unverified Sigma rules are marked)."""
    items = []
    for source in sources:
        item = f"{SOURCE_NAMES.get(source['type'], source['type'])} {source['id']}"
        if source.get("version") == "unverified":
            item += f" ({labels['unverified']})"
        items.append(item)
    label = labels["source_one"] if len(items) == 1 else labels["source_many"]
    return f"{label} {' · '.join(items)}"


def sources_as_text(sources: list[dict[str, str]]) -> str:
    """Sources as aligned monospace lines: 'attack  T1059.001  fake-0'."""
    return "\n".join(f"{s['type']:<8}{s['id']:<18}{s['version']}" for s in sources)


# ---------------------------------------------------------------------------
# Formatting the report
# ---------------------------------------------------------------------------


def mitre_url(mitre_id: str) -> str | None:
    """Link to the technique page on attack.mitre.org, or None if the id is invalid.

    T1059      -> https://attack.mitre.org/techniques/T1059/
    T1059.001  -> https://attack.mitre.org/techniques/T1059/001/
    """
    if not MITRE_ID_RE.match(mitre_id):
        return None  # never build a link from an unchecked value
    return "https://attack.mitre.org/techniques/" + mitre_id.replace(".", "/") + "/"


def pick_text(bilingual: dict[str, str], language: str) -> dict[str, str]:
    """Keep only the languages to display.

    pick_text({"fr": "a", "en": "b"}, "fr")   -> {"fr": "a"}
    pick_text({"fr": "a", "en": "b"}, "both") -> {"fr": "a", "en": "b"}
    """
    wanted = ["fr", "en"] if language == "both" else [language]
    return {lang: bilingual.get(lang, "") for lang in wanted}


def bilingual_list_text(items: list[dict[str, str]], language: str, empty: str) -> str:
    """Bullet list of bilingual items (report contract v0.2) in the report language.

    'fr' / 'en' -> "- item"; 'both' -> "- item in French" + "  item in English".
    """
    if not items:
        return empty
    lines = []
    for item in items:
        texts = list(pick_text(item, language).values())
        lines.append(f"- {texts[0]}")
        lines.extend(f"  {text}" for text in texts[1:])
    return "\n".join(lines)


def facts_table(report: dict[str, Any]) -> list[dict[str, str]]:
    """Observed facts as rows for a table: [{"field": ..., "value": ...}]."""
    return [{"field": f["field"], "value": f["value"]} for f in report.get("observed_facts", [])]


def facts_as_text(report: dict[str, Any]) -> str:
    """Observed facts as aligned monospace lines, like a console:

    EventID      1
    ParentImage  C:\\...\\WINWORD.EXE
    """
    rows = facts_table(report)
    if not rows:
        return ""
    width = max(len(row["field"]) for row in rows)
    return "\n".join(f"{row['field'].ljust(width)}  {row['value']}" for row in rows)


# Badge colours for a level (confidence or priority). Only these fixed
# colours and our own label words are ever displayed, never the raw value.
# Streamlit badge colour slots; config.toml sets them to our severity colours
# (red = critical, yellow = medium amber, gray = unknown).
# Colours accepted by st.badge.
BadgeColor = Literal[
    "red", "orange", "yellow", "blue", "green", "violet", "gray", "grey", "primary"
]
LEVEL_COLORS: dict[str, BadgeColor] = {"high": "red", "medium": "yellow", "low": "gray"}


def level_badge(level: str, labels: dict[str, str]) -> tuple[str, BadgeColor]:
    """Return (label, colour) for 'high' / 'medium' / 'low'.

    level_badge("high", en_labels) -> ("HIGH", "red")
    Anything unexpected becomes ("UNKNOWN", "gray").
    """
    if level in LEVEL_COLORS:
        return labels[f"level_{level}"], LEVEL_COLORS[level]
    return labels["level_unknown"], "gray"


def recommendations_table(
    report: dict[str, Any], language: str, labels: dict[str, str]
) -> list[dict[str, Any]]:
    """Recommendations as rows for st.dataframe.

    Columns: #, action (one column per displayed language), priority,
    analyst approval. Approval always reads "required": no recommendation
    is ever carried out without an analyst.
    """
    rows = []
    for number, reco in enumerate(report.get("recommendations", []), start=1):
        row: dict[str, Any] = {"#": number}
        for lang, text in pick_text(reco["action"], language).items():
            row[f"{labels['col_action']} ({lang.upper()})"] = text
        row[labels["col_priority"]] = level_badge(reco.get("priority", ""), labels)[0]
        row[labels["col_approval"]] = labels["approval_required"]
        rows.append(row)
    return rows


def sources_table(report: dict[str, Any]) -> list[dict[str, str]]:
    """Sources as rows for a table, with a link only for valid ATT&CK ids."""
    rows = []
    for source in report.get("sources", []):
        link = mitre_url(source["id"]) if source["type"] == "attack" else None
        rows.append(
            {
                "type": source["type"],
                "id": source["id"],
                "version": source["version"],
                "link": link or "",
            }
        )
    return rows
