"""Evidence identity and report repeatability through the public API (S3-09)."""

import hashlib
import json
import re
from copy import deepcopy
from datetime import timedelta
from pathlib import Path
from typing import Any
from uuid import UUID

from fastapi.testclient import TestClient

from api.schemas import IncidentReport, PipelineVersion


def _expected_digest(alert: dict[str, Any]) -> str:
    """Independent oracle: hash only the submitted alert, never its envelope."""
    canonical = json.dumps(alert, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _analyze(client: TestClient, alert: dict[str, Any]) -> IncidentReport:
    response = client.post(
        "/analyze", json={"source": "normalized", "language": "both", "alert": alert}
    )
    assert response.status_code == 200, response.text
    return IncidentReport.model_validate(response.json())


def test_canonical_sha256_ignores_alert_key_order(
    integration_client: TestClient, powershell_alert: dict[str, Any]
) -> None:
    alert = powershell_alert
    reordered = dict(reversed(list(alert.items())))
    assert alert == reordered and list(alert) != list(reordered)
    assert {"missing_fields", "completeness", "Event"}.isdisjoint(alert)

    expected = _expected_digest(alert)
    first = _analyze(integration_client, alert)
    second = _analyze(integration_client, reordered)
    assert re.fullmatch(r"[0-9a-f]{64}", expected)
    for report in (first, second):
        assert re.fullmatch(r"[0-9a-f]{64}", report.input_hash)
        assert report.input_hash == expected


def test_changed_observable_changes_hash_without_mutating_fixture(
    integration_client: TestClient, powershell_alert: dict[str, Any]
) -> None:
    fixture_path = Path(__file__).resolve().parents[1] / "fixtures" / "sysmon" / "powershell.json"
    fixture_before = fixture_path.read_bytes()
    original = deepcopy(powershell_alert)
    changed = deepcopy(original)
    changed["user"] = "LAB\\reviewer"

    first = _analyze(integration_client, original)
    modified = _analyze(integration_client, changed)
    repeated = _analyze(integration_client, original)

    assert first.input_hash == repeated.input_hash == _expected_digest(original)
    assert modified.input_hash == _expected_digest(changed)
    assert modified.input_hash != first.input_hash
    assert {fact.field: fact.value for fact in modified.observed_facts}["user"] == changed["user"]
    assert powershell_alert == original
    assert fixture_path.read_bytes() == fixture_before


def test_report_identity_is_fresh_but_stable_content_repeats(
    integration_client: TestClient, powershell_alert: dict[str, Any]
) -> None:
    first = _analyze(integration_client, powershell_alert)
    second = _analyze(integration_client, powershell_alert)
    response = integration_client.get("/version")
    assert response.status_code == 200, response.text
    version = PipelineVersion.model_validate(response.json())

    for report in (first, second):
        assert UUID(report.report_id).version == 4
        assert report.created_at.tzinfo is not None
        assert report.created_at.utcoffset() == timedelta(0)
        assert report.pipeline_version == version
        assert report.input_hash == _expected_digest(powershell_alert)
    assert first.report_id != second.report_id
    volatile = {"report_id", "created_at"}
    assert first.model_dump(mode="json", exclude=volatile) == second.model_dump(
        mode="json", exclude=volatile
    )
