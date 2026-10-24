"""Generate the examples of docs/contracts/triage-api.md from the real API code.

The examples in the contract are never typed by hand: this script runs the
FastAPI app in memory (no server, no network) on the synthetic alerts of
data/samples/ and writes the real requests and responses into the doc.

Usage, from the repository root:
    python scripts/contract_examples.py           # print the examples
    python scripts/contract_examples.py --write   # update the doc in place

In the doc, each generated example follows a marker:
    <!-- exemple: analyze-response -->
    ```json
    ...
    ```
Generated Markdown tables sit between <!-- debut: name --> and <!-- fin: name -->.
Markers this script does not know are left as they are.
"""

import io
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
# src/ is the single import root (api, ui, ingestion). Not needed after `pip install -e .`,
# but it lets the script run in a fresh checkout too.
sys.path.insert(0, str(ROOT / "src"))

from fastapi.testclient import TestClient  # noqa: E402

from api import normalized  # noqa: E402
from api.main import app  # noqa: E402
from api.retriever import FakeRetriever  # noqa: E402
from ui import helpers  # noqa: E402  (verdict rule and FR labels, no Streamlit)

DOC = ROOT / "docs" / "contracts" / "triage-api.md"
SAMPLES_DIR = ROOT / "data" / "samples"
# Khalid's fixtures (S2-03), only read here.
NORMALIZED_FIXTURES = ROOT / "tests" / "fixtures" / "alerts"

ANALYZE_SAMPLE = "sysmon_suspicious_powershell.json"  # fills every list, ATT&CK + Sigma sources
ABSTAIN_SAMPLE = "sysmon_network_unknown.json"  # abstains: shows abstention_reason {fr, en}
CHAT_QUESTION = "Quelles preuves manquent ?"
RETRIEVE_REQUEST = {
    "query": "powershell.exe -EncodedCommand lancé par WINWORD.EXE",
    "top_k": 3,
    "sources": ["attack", "sigma"],
}

# A generated example: the marker line, then a ```json block.
EXAMPLE_RE = re.compile(
    r"<!-- exemple: (?P<name>[\w-]+) -->\n```json\n(?P<body>.*?)\n```", re.DOTALL
)


def table_re(name: str) -> re.Pattern[str]:
    """A generated Markdown table sits between <!-- debut: name --> and <!-- fin: name -->."""
    return re.compile(rf"(<!-- debut: {name} -->)(?P<body>.*?)(<!-- fin: {name} -->)", re.DOTALL)


# New on every call: kept from the doc when it already has them, so that
# running the script again only changes the doc when the code changed.
VOLATILE_FIELDS = ("report_id", "created_at")


def load_sample(name: str) -> dict[str, Any]:
    sample: dict[str, Any] = json.loads((SAMPLES_DIR / name).read_text(encoding="utf-8"))
    return sample


def load_fixture(name: str) -> dict[str, Any]:
    fixture: dict[str, Any] = json.loads((NORMALIZED_FIXTURES / name).read_text(encoding="utf-8"))
    return fixture


def build_examples(previous: dict[str, Any] | None = None) -> dict[str, Any]:
    """Every generated example, by marker name.

    `previous` holds the examples already in the doc (if any): the report_id
    and created_at of each report example are reused, everything else is new.
    """
    client = TestClient(app)
    previous = previous or {}

    def analyze(body: dict[str, Any], example_name: str) -> dict[str, Any]:
        report: dict[str, Any] = client.post("/analyze", json=body).json()
        old = previous.get(example_name)
        for field in VOLATILE_FIELDS:
            if isinstance(old, dict) and field in old:
                report[field] = old[field]
        return report

    analyze_request = load_sample(ANALYZE_SAMPLE)
    report = analyze(analyze_request, "analyze-response")
    abstained_report = analyze(load_sample(ABSTAIN_SAMPLE), "analyze-response-abstained")

    chat_request = {
        "conversation_id": "demo-conv-1",
        "report": report,
        "question": CHAT_QUESTION,
        "language": "fr",
        "history": [],
    }
    chat_response = client.post("/chat", json=chat_request).json()

    normalized_request = {
        "source": "normalized",
        "language": "fr",
        "alert": load_fixture("valid.json"),
    }
    retrieve_normalized = {"source": "normalized", "alert": load_fixture("valid.json"), "top_k": 3}

    # Two real error bodies.
    bad_language = {**analyze_request, "language": "de"}
    too_big = {"source": "json", "language": "fr", "alert": {"data": "A" * 70_000}}

    return {
        "health-response": client.get("/health").json(),
        "version-response": client.get("/version").json(),
        "analyze-request": analyze_request,
        "analyze-response": report,
        "analyze-response-abstained": abstained_report,
        "chat-request": chat_request,
        "chat-response": chat_response,
        "error-invalid_alert": client.post("/analyze", json=bad_language).json(),
        "error-payload_too_large": client.post("/analyze", json=too_big).json(),
        "retrieve-request": RETRIEVE_REQUEST,
        "retrieve-response": client.post("/retrieve", json=RETRIEVE_REQUEST).json(),
        # Both query and alert: refused. (The part after the code says which route.)
        "error-invalid_alert-retrieve": client.post(
            "/retrieve", json={"query": "powershell", "alert": {"EventID": 1}}
        ).json(),
        # Normalized alerts (S2-03): Khalid's valid and invalid fixtures.
        "normalized-alert-schema": normalized.NormalizedAlert.model_json_schema(),
        "analyze-request-normalized": normalized_request,
        "analyze-response-normalized": analyze(normalized_request, "analyze-response-normalized"),
        "error-invalid_alert-normalized": client.post(
            "/analyze",
            json={"source": "normalized", "language": "fr", "alert": load_fixture("invalid.json")},
        ).json(),
        "retrieve-request-normalized": retrieve_normalized,
        "retrieve-response-normalized": client.post("/retrieve", json=retrieve_normalized).json(),
    }


def samples_table() -> str:
    """Markdown table: what the API returns for each sample of data/samples/."""
    client = TestClient(app)
    fr = helpers.load_labels("fr")
    rows = [
        "| Échantillon | Technique(s) | Confiance | `abstained` | Verdict (règle UI) | Sources |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for path in sorted(SAMPLES_DIR.glob("*.json")):
        report = client.post("/analyze", json=load_sample(path.name)).json()
        techniques = ", ".join(h["mitre_id"] for h in report["hypotheses"]) or "—"
        confidence = ", ".join(h["confidence"] for h in report["hypotheses"]) or "—"
        sources = (
            ", ".join(f"{s['type']}:{s['id']} ({s['version']})" for s in report["sources"]) or "—"
        )
        verdict = fr[f"verdict_{helpers.verdict(report)}"]
        rows.append(
            f"| `{path.name}` | {techniques} | {confidence} | `{str(report['abstained']).lower()}` "
            f"| {verdict} | {sources} |"
        )
    return "\n".join(rows)


def corpus_table() -> str:
    """Markdown table: every document of the fake corpus (src/api/fake_corpus.py)."""
    rows = [
        "| Type | ID | Nom ou titre | Tactiques ATT&CK / étiquettes Sigma | `version` | Statut | "
        "Lien |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for doc in FakeRetriever().documents:
        status = doc["verification_status"] or "—"
        link = f"<{doc['link']}>" if doc["link"] else "—"
        rows.append(
            f"| {doc['type']} | `{doc['id']}` | {doc['title']} | {', '.join(doc['tags'])} "
            f"| `{doc['version']}` | {status} | {link} |"
        )
    return "\n".join(rows)


def normalized_fields_table() -> str:
    """Markdown table of Khalid's NormalizedAlert fields, read from his model."""
    schema = normalized.NormalizedAlert.model_json_schema()
    network = schema["$defs"]["NetworkObservation"]
    rows = [
        "| Champ | Type (JSON Schema) | Obligatoire | Nom Sysmon lu par les règles factices |",
        "| --- | --- | --- | --- |",
    ]
    for path in normalized.schema_field_paths():
        part = network if path.startswith("network.") else schema
        name = path.removeprefix("network.")
        prop = part["properties"][name]
        kinds = [
            o.get("type", o.get("$ref", "").rsplit("/", 1)[-1]) for o in prop.get("anyOf", [prop])
        ]
        detail = " ou ".join(f"`{k}`" for k in kinds if k)
        if prop.get("format") or any(o.get("format") for o in prop.get("anyOf", [])):
            fmt = prop.get("format") or next(o["format"] for o in prop["anyOf"] if o.get("format"))
            detail += f" (format `{fmt}`)"
        required = "oui" if name in part.get("required", []) else "non (`null` = absent)"
        rows.append(f"| `{path}` | {detail} | {required} | `{normalized.SYSMON_NAMES[path]}` |")
    return "\n".join(rows)


def build_tables() -> dict[str, str]:
    """Every generated table, by marker name."""
    return {
        "tableau-echantillons": samples_table(),
        "tableau-corpus": corpus_table(),
        "tableau-alerte-normalisee": normalized_fields_table(),
    }


def render(value: Any) -> str:
    return json.dumps(value, indent=2, ensure_ascii=False)


def update_doc(text: str, examples: dict[str, Any], tables: dict[str, str]) -> str:
    """Replace every known example and table; keep everything else."""

    def replace(match: re.Match[str]) -> str:
        name = match.group("name")
        if name not in examples:
            return str(match.group(0))  # unknown marker: left as written
        return f"<!-- exemple: {name} -->\n```json\n{render(examples[name])}\n```"

    text = EXAMPLE_RE.sub(replace, text)
    for name, table in tables.items():
        # table=table binds the current table (not the last one of the loop).
        def fill(match: re.Match[str], table: str = table) -> str:
            return f"{match.group(1)}\n{table}\n{match.group(3)}"

        text = table_re(name).sub(fill, text)
    return text


def doc_examples(text: str) -> dict[str, Any]:
    """The JSON examples found in the doc, by marker name."""
    return {m.group("name"): json.loads(m.group("body")) for m in EXAMPLE_RE.finditer(text)}


def main() -> None:
    text = DOC.read_text(encoding="utf-8") if DOC.exists() else ""
    examples, tables = build_examples(doc_examples(text)), build_tables()
    if "--write" in sys.argv:
        DOC.write_text(update_doc(text, examples, tables), encoding="utf-8")
        print(f"Updated {DOC.relative_to(ROOT)}")
        return
    if isinstance(sys.stdout, io.TextIOWrapper):  # print accents on the Windows console
        sys.stdout.reconfigure(encoding="utf-8")
    for name, value in examples.items():
        print(f"<!-- exemple: {name} -->\n```json\n{render(value)}\n```\n")
    for table in tables.values():
        print(table + "\n")


if __name__ == "__main__":
    main()
