"""Helper functions for the Streamlit UI.

Nothing in this file imports Streamlit, so every function can be tested with
plain pytest. The UI only talks to our FastAPI API over HTTP (never to a
pipeline or an LLM directly).
"""

import json
import os
import re
from pathlib import Path
from typing import Any

import httpx

# Where the API runs. Can be changed with the API_URL environment variable.
DEFAULT_API_URL = "http://127.0.0.1:8000"

# How long to wait for the API before giving up (seconds).
TIMEOUT_SECONDS = 10.0

# Refuse to even parse uploads bigger than this. The API has its own,
# stricter 64 KB limit on the alert; this one just protects the UI.
MAX_UPLOAD_BYTES = 1024 * 1024  # 1 MB

# Same rule as the API: T#### or T####.###
MITRE_ID_RE = re.compile(r"^T\d{4}(\.\d{3})?$")

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SAMPLES_DIR = PROJECT_ROOT / "data" / "samples"
LOCALES_DIR = Path(__file__).resolve().parent / "locales"


def get_api_url() -> str:
    """Return the API base URL, without a trailing slash."""
    return os.getenv("API_URL", DEFAULT_API_URL).rstrip("/")


# ---------------------------------------------------------------------------
# UI labels (FR / EN)
# ---------------------------------------------------------------------------


def load_labels(ui_language: str) -> dict[str, str]:
    """Load the label dictionary for 'fr' or 'en' from src/ui/locales/."""
    if ui_language not in ("fr", "en"):
        raise ValueError(f"Unknown UI language: {ui_language!r}")
    path = LOCALES_DIR / f"{ui_language}.json"
    return json.loads(path.read_text(encoding="utf-8"))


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
    data = json.loads((SAMPLES_DIR / name).read_text(encoding="utf-8"))
    if isinstance(data, dict) and isinstance(data.get("alert"), dict):
        return data["alert"]
    return data


def parse_alert_text(text: str | bytes) -> dict[str, Any]:
    """Turn pasted or uploaded JSON into a dict. Raises ValueError on problems.

    If the JSON is a full request body ({"alert": {...}, ...}), only the alert
    is kept, so users can paste either form.
    """
    if isinstance(text, bytes):
        if len(text) > MAX_UPLOAD_BYTES:
            raise ValueError(f"File too large ({len(text)} bytes, max {MAX_UPLOAD_BYTES})")
        text = text.decode("utf-8")
    if len(text.encode("utf-8")) > MAX_UPLOAD_BYTES:
        raise ValueError(f"Text too large (max {MAX_UPLOAD_BYTES} bytes)")
    if not text.strip():
        raise ValueError("The alert is empty")

    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON: {exc}") from exc

    if not isinstance(data, dict):
        raise ValueError("The alert must be a JSON object ({...})")
    if isinstance(data.get("alert"), dict) and "source" in data:
        return data["alert"]
    return data


def build_request(alert: dict[str, Any], source: str, language: str) -> dict[str, Any]:
    """Build the JSON body for POST /analyze."""
    return {"source": source, "language": language, "alert": alert}


# ---------------------------------------------------------------------------
# Talking to the API
# ---------------------------------------------------------------------------


def format_validation_errors(detail: Any) -> list[str]:
    """Turn FastAPI's 422 'detail' into short readable lines.

    FastAPI sends a list like:
      [{"loc": ["body", "alert"], "msg": "Value error, alert is too large ..."}]
    which becomes:  "alert: alert is too large ..."
    """
    if not isinstance(detail, list):
        return [str(detail)]
    lines = []
    for error in detail:
        if not isinstance(error, dict):
            lines.append(str(error))
            continue
        # Drop the "body" prefix, it is the same for every error.
        location = [str(part) for part in error.get("loc", []) if part != "body"]
        message = str(error.get("msg", "invalid value")).removeprefix("Value error, ")
        lines.append(f"{'.'.join(location)}: {message}" if location else message)
    return lines


def call_api(method: str, path: str, body: dict | None = None) -> dict[str, Any]:
    """Call the API and always return a dict with the same shape:

      {"ok": True,  "data": <json>}                        on success
      {"ok": False, "error": "unreachable", "message": ...} API not running
      {"ok": False, "error": "validation", "messages": [...]} 422
      {"ok": False, "error": "http", "message": ...}         other HTTP errors
    """
    url = get_api_url() + path
    try:
        response = httpx.request(method, url, json=body, timeout=TIMEOUT_SECONDS)
    except httpx.HTTPError as exc:  # connection refused, timeout, ...
        return {"ok": False, "error": "unreachable", "message": f"{url}: {exc}"}

    if response.status_code == 422:
        try:
            detail = response.json().get("detail")
        except ValueError:
            detail = response.text
        return {"ok": False, "error": "validation", "messages": format_validation_errors(detail)}
    if response.status_code >= 400:
        return {"ok": False, "error": "http", "message": f"HTTP {response.status_code}: {response.text[:500]}"}
    return {"ok": True, "data": response.json()}


def get_health() -> dict[str, Any]:
    return call_api("GET", "/health")


def get_version() -> dict[str, Any]:
    return call_api("GET", "/version")


def analyze(alert: dict[str, Any], source: str, language: str) -> dict[str, Any]:
    return call_api("POST", "/analyze", build_request(alert, source, language))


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
LEVEL_COLORS = {"high": "red", "medium": "orange", "low": "gray"}


def level_badge(level: str, labels: dict[str, str]) -> tuple[str, str]:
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
        rows.append({
            "type": source["type"],
            "id": source["id"],
            "version": source["version"],
            "link": link or "",
        })
    return rows
