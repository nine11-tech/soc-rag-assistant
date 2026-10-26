"""Checks that data/benchmark/gold-v1.jsonl annotates exactly the S2-07 cases (S2-09)."""

import csv
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

BENCHMARK = Path(__file__).resolve().parents[1] / "data" / "benchmark"
ROOT = BENCHMARK.parents[1]
REVIEW_STATUSES = {"pending", "approved", "changes_requested"}


def load_gold() -> list[dict[str, Any]]:
    lines = (BENCHMARK / "gold-v1.jsonl").read_text(encoding="utf-8").splitlines()
    return [json.loads(line) for line in lines if line.strip()]


def load_manifest() -> dict[str, dict[str, str]]:
    with (BENCHMARK / "manifest.csv").open(encoding="utf-8", newline="") as handle:
        return {row["id"]: row for row in csv.DictReader(handle)}


GOLD = load_gold()
MANIFEST = load_manifest()


def resolve(pointer: str) -> Any:
    """Follow 'file#/json/pointer' into an alert file."""

    path, fragment = pointer.split("#", 1)
    value: Any = json.loads((ROOT / path).read_text(encoding="utf-8"))
    for part in fragment.strip("/").split("/"):
        value = value[int(part)] if isinstance(value, list) else value[part]
    return value


def test_gold_covers_every_manifest_case_once() -> None:
    assert [entry["case_id"] for entry in GOLD] == list(MANIFEST)


@pytest.mark.parametrize("entry", GOLD, ids=[entry["case_id"] for entry in GOLD])
def test_gold_entry_matches_manifest_and_alert(entry: dict[str, Any]) -> None:
    row = MANIFEST[entry["case_id"]]
    assert entry["alert_file"] == row["alert_file"]
    assert entry["expected_conclusion"]["status"] == row["status"]
    alert_bytes = (ROOT / row["alert_file"]).read_bytes().replace(b"\r\n", b"\n")
    assert entry["alert_sha256"] == hashlib.sha256(alert_bytes).hexdigest()
    assert entry["evidence"]
    for item in entry["evidence"]:
        target = resolve(item["pointer"])
        if "value" in item:
            assert target == item["value"]
        else:
            assert target["Computer"] == item["host"]
    for pointer in entry["missing_fields"]:
        assert resolve(pointer) is None


@pytest.mark.parametrize("entry", GOLD, ids=[entry["case_id"] for entry in GOLD])
def test_secops_review_is_never_approved_without_a_reviewer(entry: dict[str, Any]) -> None:
    review = entry["secops_review"]
    assert review["status"] in REVIEW_STATUSES
    if review["status"] != "pending":
        assert review["reviewer"] and review["date"]
