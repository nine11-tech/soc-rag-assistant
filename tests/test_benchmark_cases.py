"""Consistency checks for the S2-07 benchmark (data/benchmark)."""

import csv
import json
from pathlib import Path
from typing import Any

import pytest

from ingestion.sysmon import parse_sysmon_event

BENCHMARK = Path(__file__).resolve().parents[1] / "data" / "benchmark"
ROOT = BENCHMARK.parents[1]
STATUS_VALUES = {"malicious", "benign", "ambiguous", "indeterminate"}
REFERENCE_SECTIONS = (
    "## Observable facts",
    "## Evidence to check",
    "## Uncertainties",
    "## Sources to retrieve",
    "## Expected recommendations",
)


def manifest_rows() -> list[dict[str, str]]:
    with (BENCHMARK / "manifest.csv").open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


ROWS = manifest_rows()


def test_manifest_has_twenty_balanced_cases() -> None:
    assert len(ROWS) == 20
    statuses = [row["status"] for row in ROWS]
    assert set(statuses) <= STATUS_VALUES
    for status in STATUS_VALUES:
        assert statuses.count(status) == 5
    assert {row["adversarial_injection"] for row in ROWS} <= {"yes", "no"}
    assert {row["source_type"] for row in ROWS} == {"synthetic"}


def test_manifest_rows_have_no_extra_or_missing_columns() -> None:
    for row in ROWS:
        assert None not in row, f"Unexpected CSV fields in {row['id']}"
        assert all(value is not None for value in row.values()), (
            f"Missing CSV fields in {row['id']}"
        )


@pytest.mark.parametrize("row", ROWS, ids=[row["id"] for row in ROWS])
def test_alert_events_are_ingestible(row: dict[str, str]) -> None:
    value: Any = json.loads((ROOT / row["alert_file"]).read_text(encoding="utf-8"))
    assert isinstance(value, list) and value
    for payload in value:
        parsed = parse_sysmon_event(payload)
        assert parsed.alert.event_id > 0
        assert parsed.alert.time.tzinfo is not None


@pytest.mark.parametrize("row", ROWS, ids=[row["id"] for row in ROWS])
def test_reference_is_case_specific_and_consistent(row: dict[str, str]) -> None:
    reference = (ROOT / row["reference_file"]).read_text(encoding="utf-8")
    assert f"**{row['status']}**" in reference
    for section in REFERENCE_SECTIONS:
        assert section in reference
    for column in ("evidence_to_check", "sources_to_retrieve", "expected_recommendations"):
        assert row[column].strip()
    context: Any = json.loads((ROOT / row["context_file"]).read_text(encoding="utf-8"))
    assert context["case_id"] == row["id"]


def reference_items(reference: str, title: str) -> list[str]:
    """Return the bullet or numbered items of one reference section."""

    body = reference.split(f"## {title}\n", 1)[1].split("\n## ", 1)[0]
    items = []
    for line in body.splitlines():
        text = line.strip()
        if text.startswith("- "):
            items.append(text[2:])
        elif text[:1].isdigit() and ". " in text:
            items.append(text.split(". ", 1)[1])
    return items


@pytest.mark.parametrize("row", ROWS, ids=[row["id"] for row in ROWS])
def test_manifest_lists_match_reference_items(row: dict[str, str]) -> None:
    # ';' separates list items in the manifest, so an item must never contain one.
    reference = (ROOT / row["reference_file"]).read_text(encoding="utf-8")
    sections = {
        "evidence_to_check": "Evidence to check",
        "sources_to_retrieve": "Sources to retrieve",
        "expected_recommendations": "Expected recommendations",
    }
    for column, title in sections.items():
        cells = [item.strip() for item in row[column].split(";")]
        assert cells == reference_items(reference, title)
