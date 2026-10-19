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
Markers this script does not know (the /retrieve proposal) are left as they are.
"""

import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))  # so "src..." can be imported when run as a script

from fastapi.testclient import TestClient  # noqa: E402

from src.api.main import app  # noqa: E402
from src.ui import helpers  # noqa: E402  (verdict rule and FR labels, no Streamlit)

DOC = ROOT / "docs" / "contracts" / "triage-api.md"
SAMPLES_DIR = ROOT / "data" / "samples"

ANALYZE_SAMPLE = "sysmon_suspicious_powershell.json"  # fills every list, ATT&CK + Sigma sources
ABSTAIN_SAMPLE = "sysmon_network_unknown.json"        # abstains: shows abstention_reason {fr, en}
CHAT_QUESTION = "Quelles preuves manquent ?"

# A generated example: the marker line, then a ```json block.
EXAMPLE_RE = re.compile(r"<!-- exemple: (?P<name>[\w-]+) -->\n```json\n(?P<body>.*?)\n```", re.DOTALL)
TABLE_RE = re.compile(r"(<!-- debut: tableau-echantillons -->)(?P<body>.*?)(<!-- fin: tableau-echantillons -->)",
                      re.DOTALL)

# New on every call: kept from the doc when it already has them, so that
# running the script again only changes the doc when the code changed.
VOLATILE_FIELDS = ("report_id", "created_at")


def load_sample(name: str) -> dict[str, Any]:
    return json.loads((SAMPLES_DIR / name).read_text(encoding="utf-8"))


def build_examples(previous: dict[str, Any] | None = None) -> dict[str, Any]:
    """Every generated example, by marker name.

    `previous` holds the examples already in the doc (if any): the report_id
    and created_at of each report example are reused, everything else is new.
    """
    client = TestClient(app)
    previous = previous or {}

    def analyze(body: dict[str, Any], example_name: str) -> dict[str, Any]:
        report = client.post("/analyze", json=body).json()
        old = previous.get(example_name)
        for field in VOLATILE_FIELDS:
            if isinstance(old, dict) and field in old:
                report[field] = old[field]
        return report

    analyze_request = load_sample(ANALYZE_SAMPLE)
    report = analyze(analyze_request, "analyze-response")
    abstained_report = analyze(load_sample(ABSTAIN_SAMPLE), "analyze-response-abstained")

    chat_request = {"conversation_id": "demo-conv-1", "report": report,
                    "question": CHAT_QUESTION, "language": "fr", "history": []}
    chat_response = client.post("/chat", json=chat_request).json()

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
    }


def samples_table() -> str:
    """Markdown table: what the API returns for each sample of data/samples/."""
    client = TestClient(app)
    fr = helpers.load_labels("fr")
    rows = ["| Échantillon | Technique(s) | Confiance | `abstained` | Verdict (règle UI) | Sources |",
            "| --- | --- | --- | --- | --- | --- |"]
    for path in sorted(SAMPLES_DIR.glob("*.json")):
        report = client.post("/analyze", json=load_sample(path.name)).json()
        techniques = ", ".join(h["mitre_id"] for h in report["hypotheses"]) or "—"
        confidence = ", ".join(h["confidence"] for h in report["hypotheses"]) or "—"
        sources = ", ".join(f"{s['type']}:{s['id']} ({s['version']})" for s in report["sources"]) or "—"
        verdict = fr[f"verdict_{helpers.verdict(report)}"]
        rows.append(f"| `{path.name}` | {techniques} | {confidence} | `{str(report['abstained']).lower()}` "
                    f"| {verdict} | {sources} |")
    return "\n".join(rows)


def render(value: Any) -> str:
    return json.dumps(value, indent=2, ensure_ascii=False)


def update_doc(text: str, examples: dict[str, Any], table: str) -> str:
    """Replace every known example and the samples table; keep everything else."""
    def replace(match: re.Match) -> str:
        name = match.group("name")
        if name not in examples:
            return match.group(0)  # e.g. the /retrieve proposal: written by hand on purpose
        return f"<!-- exemple: {name} -->\n```json\n{render(examples[name])}\n```"

    text = EXAMPLE_RE.sub(replace, text)
    return TABLE_RE.sub(lambda m: f"{m.group(1)}\n{table}\n{m.group(3)}", text)


def doc_examples(text: str) -> dict[str, Any]:
    """The JSON examples found in the doc, by marker name."""
    return {m.group("name"): json.loads(m.group("body")) for m in EXAMPLE_RE.finditer(text)}


def main() -> None:
    text = DOC.read_text(encoding="utf-8") if DOC.exists() else ""
    examples, table = build_examples(doc_examples(text)), samples_table()
    if "--write" in sys.argv:
        DOC.write_text(update_doc(text, examples, table), encoding="utf-8")
        print(f"Updated {DOC.relative_to(ROOT)}")
        return
    sys.stdout.reconfigure(encoding="utf-8")
    for name, value in examples.items():
        print(f"<!-- exemple: {name} -->\n```json\n{render(value)}\n```\n")
    print(table)


if __name__ == "__main__":
    main()
