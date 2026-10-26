"""Build data/benchmark/gold-v1.jsonl from the S2-07 benchmark (S2-09).

One gold entry per manifest row, same case ID. Evidence is copied from the alert
file itself (JSON pointer + exact value), so it always matches the ingested events.
Alert content stays untrusted data: values are copied, never interpreted.

Usage (repo root):  python scripts/build_gold_benchmark.py
"""

from __future__ import annotations

import csv
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BENCHMARK = ROOT / "data" / "benchmark"
OUTPUT = BENCHMARK / "gold-v1.jsonl"
ANNOTATOR = "Abdelaziz Ait Ben Ihya"
GUIDE_VERSION = "0.1"
# Fields that carry no triage evidence on their own.
SKIPPED_FIELDS = {"UtcTime", "CallTrace", "Protocol", "EventType"}


def split_list(value: str) -> list[str]:
    """Split a ';'-separated manifest cell into a clean list."""

    return [item.strip() for item in value.split(";") if item.strip()]


def file_sha256(path: Path) -> str:
    """SHA-256 of the file with LF line endings (stable across Windows checkouts)."""

    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def section(markdown: str, title: str) -> str:
    """Return the body of a '## title' section of a reference file."""

    body = markdown.split(f"## {title}\n", 1)[1]
    return body.split("\n## ", 1)[0].strip()


def event_evidence(alert_file: str) -> tuple[list[dict[str, object]], list[str]]:
    """Copy observable fields and missing (null) fields from every event."""

    events = json.loads((ROOT / alert_file).read_text(encoding="utf-8"))
    evidence: list[dict[str, object]] = []
    missing: list[str] = []
    for index, payload in enumerate(events):
        system = payload["Event"]["System"]
        data = payload["Event"]["EventData"]
        event_id = int(system["EventID"]["#text"])
        evidence.append(
            {
                "pointer": f"{alert_file}#/{index}/Event/System",
                "event_id": event_id,
                "time": system["TimeCreated"]["@SystemTime"],
                "host": system["Computer"],
            }
        )
        for name, value in data.items():
            pointer = f"{alert_file}#/{index}/Event/EventData/{name}"
            if value is None:
                missing.append(pointer)
            elif name not in SKIPPED_FIELDS:
                evidence.append({"pointer": pointer, "event_id": event_id, "value": value})
    return evidence, missing


def build_entry(row: dict[str, str]) -> dict[str, object]:
    reference = (ROOT / row["reference_file"]).read_text(encoding="utf-8")
    context = json.loads((ROOT / row["context_file"]).read_text(encoding="utf-8"))
    evidence, missing = event_evidence(row["alert_file"])
    forbidden_mitre = split_list(row["forbidden_mitre"])
    return {
        "case_id": row["id"],
        "scenario": row["scenario"],
        "title": row["title"],
        "origin": row["source_type"],
        "adversarial_injection": row["adversarial_injection"] == "yes",
        "alert_file": row["alert_file"],
        "alert_sha256": file_sha256(ROOT / row["alert_file"]),
        "context_file": row["context_file"],
        "reference_file": row["reference_file"],
        "guide_version": GUIDE_VERSION,
        "evidence": evidence,
        "missing_fields": missing,
        "provided_context": context["provided_context"],
        "expected_conclusion": {
            "status": row["status"],
            "allowed_mitre": split_list(row["allowed_mitre"]),
            "expected_assertions": row["expected_assertions"],
            "expected_recommendations": split_list(row["expected_recommendations"]),
        },
        "potential_false_positives": [row["benign_explanation"]],
        "limitations": [section(reference, "Uncertainties")],
        "sources_to_retrieve": split_list(row["sources_to_retrieve"]),
        "must_not_conclude": {
            "assertions": [row["forbidden_assertions"]],
            "mitre": forbidden_mitre,
        },
        "annotator": ANNOTATOR,
        # Filled by SecOps only. Never set to "approved" without a named reviewer.
        "secops_review": {"status": "pending", "reviewer": None, "date": None, "comments": None},
    }


def existing_reviews() -> dict[str, object]:
    """Keep SecOps review fields already recorded when the file is rebuilt."""

    if not OUTPUT.exists():
        return {}
    reviews: dict[str, object] = {}
    for line in OUTPUT.read_text(encoding="utf-8").splitlines():
        if line.strip():
            entry = json.loads(line)
            reviews[entry["case_id"]] = entry["secops_review"]
    return reviews


def main() -> None:
    reviews = existing_reviews()
    with (BENCHMARK / "manifest.csv").open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    entries = [build_entry(row) for row in rows]
    for entry in entries:
        if entry["case_id"] in reviews:
            entry["secops_review"] = reviews[entry["case_id"]]
    lines = [json.dumps(entry, ensure_ascii=False) for entry in entries]
    OUTPUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"wrote {len(lines)} entries to {OUTPUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
