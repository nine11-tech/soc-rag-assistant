"""Integrity checks for the S5-04 input-field audit (not model-output scoring)."""

import csv
import hashlib
import json
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[1]
BENCHMARK = ROOT / "data" / "benchmark"
REPORT = ROOT / "reports" / "mitre-field-preflight.csv"
MAPPING = ROOT / "docs" / "evaluation" / "s5-09-evidence-mapping.json"
ATTACK_MANIFEST = ROOT / "data" / "sources" / "mitre_attack" / "v20.0" / "manifest.yml"
MAPPING_GRADES = {"supported", "insufficient", "incorrect"}
NO_MAPPING_GRADE = "no_mapping_expected"
RECORD_KINDS = {"gold_mapping", "no_mapping_control"}
PREFLIGHT_QUERY_CUES = {"strong", "moderate", "weak", "none"}


def load_gold() -> dict[str, dict[str, Any]]:
    lines = (BENCHMARK / "gold-v1.jsonl").read_text(encoding="utf-8").splitlines()
    return {record["case_id"]: record for record in (json.loads(line) for line in lines if line)}


def load_review() -> list[dict[str, str]]:
    with REPORT.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def resolve_pointer(pointer: str) -> Any:
    file_name, fragment = pointer.split("#", 1)
    value: Any = json.loads((ROOT / file_name).read_text(encoding="utf-8"))
    for part in fragment.strip("/").split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        value = value[int(part)] if isinstance(value, list) else value[part]
    return value


GOLD = load_gold()
ROWS = load_review()


def test_preflight_covers_every_gold_mapping_and_unmapped_case_once() -> None:
    expected: set[tuple[str, str]] = set()
    for case_id, record in GOLD.items():
        ids = record["expected_conclusion"]["allowed_mitre"]
        expected.update((case_id, mitre_id) for mitre_id in ids)
        if not ids:
            expected.add((case_id, ""))

    observed = [(row["case_id"], row["reference_id"]) for row in ROWS]
    assert len(observed) == len(set(observed))
    assert set(observed) == expected
    assert {row["case_id"] for row in ROWS} == set(GOLD)


def test_preflight_rows_are_hash_and_pointer_bound_to_synthetic_alerts() -> None:
    for row in ROWS:
        case = GOLD[row["case_id"]]
        assert row["alert_sha256"] == case["alert_sha256"]
        alert_file = case["alert_file"]
        alert_bytes = (ROOT / alert_file).read_bytes().replace(b"\r\n", b"\n")
        assert hashlib.sha256(alert_bytes).hexdigest() == case["alert_sha256"]

        allowed_pointers = {item["pointer"] for item in case["evidence"]}
        row_pointers = row["evidence_pointers"].split(";")
        assert row_pointers and all(pointer in allowed_pointers for pointer in row_pointers)
        for pointer in row_pointers:
            resolve_pointer(pointer)


def test_preflight_csv_has_no_extra_or_missing_columns() -> None:
    expected_columns = {
        "case_id",
        "alert_sha256",
        "reference_id",
        "record_kind",
        "field_grade",
        "preflight_query_cue",
        "case_disposition",
        "evidence_pointers",
        "observed_fields",
        "claim_boundary",
        "attack_id_status",
        "comparison_candidate",
    }
    for row in ROWS:
        assert None not in row, f"Unexpected CSV fields in {row['case_id']}"
        assert all(value is not None for value in row.values())
        assert set(row) == expected_columns


def test_preflight_records_have_consistent_field_grades_and_query_cues() -> None:
    for row in ROWS:
        assert row["record_kind"] in RECORD_KINDS
        assert row["preflight_query_cue"] in PREFLIGHT_QUERY_CUES
        if row["record_kind"] == "gold_mapping":
            assert row["reference_id"]
            assert row["field_grade"] in MAPPING_GRADES
        else:
            assert not row["reference_id"]
            assert row["field_grade"] == NO_MAPPING_GRADE


def test_preflight_evidence_covers_referenced_context_fields() -> None:
    rows_by_case = {row["case_id"]: row for row in ROWS}
    assert (
        "data/benchmark/alerts/BM-001.json#/0/Event/EventData/ParentImage"
        in rows_by_case["BM-001"]["evidence_pointers"]
    )
    assert (
        "data/benchmark/alerts/BM-006.json#/0/Event/EventData/SourceUser"
        in rows_by_case["BM-006"]["evidence_pointers"]
    )
    assert "signed" not in rows_by_case["BM-006"]["observed_fields"].lower()
    assert "analyst-provided context" in rows_by_case["BM-006"]["claim_boundary"]


def test_bm014_maintenance_window_is_context_not_an_observed_field() -> None:
    row = next(row for row in ROWS if row["case_id"] == "BM-014")
    context_path = BENCHMARK / "context" / "BM-014.json"
    context = json.loads(context_path.read_text(encoding="utf-8"))
    maintenance_context = context["provided_context"][0]

    assert "BASTION-01" in row["observed_fields"]
    assert maintenance_context.casefold() not in row["observed_fields"].casefold()
    assert "analyst-provided context" in row["claim_boundary"].casefold()
    assert "maintenance window" in row["claim_boundary"].casefold()
    assert "data/benchmark/context/" not in row["evidence_pointers"]


def test_review_case_dispositions_match_the_pinned_evidence_inventory() -> None:
    mapping = json.loads(MAPPING.read_text(encoding="utf-8"))
    for row in ROWS:
        assert row["case_disposition"] == mapping["cases"][row["case_id"]]["decision"]


def test_legacy_gold_ids_remain_separate_from_v20_comparison_candidates() -> None:
    expected = {
        "T1562": ("revoked_legacy", "T1685;case comparison only"),
        "T1070.001": ("revoked_legacy", "T1685.005;case comparison only"),
    }
    for row in ROWS:
        if row["reference_id"] in expected:
            assert (row["attack_id_status"], row["comparison_candidate"]) == expected[
                row["reference_id"]
            ]
        elif row["reference_id"]:
            assert row["attack_id_status"] == "active"


def test_audit_is_pinned_to_the_declared_attack_release() -> None:
    manifest = yaml.safe_load(ATTACK_MANIFEST.read_text(encoding="utf-8"))
    assert manifest["version"] == "20.0"
    assert manifest["artifacts"][0]["sha256"] == (
        "2339a3c36353d5ee2c07e98af3fafbf00761e0e3979ede06402657445b7b4278"
    )
