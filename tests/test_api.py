"""Tests for the API skeleton (fake pipeline).

Run from the project root with:  pytest
"""

import json
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from api.main import app
from api.schemas import Hypothesis, IncidentReport, Recommendation

client = TestClient(app)

SAMPLES_DIR = Path(__file__).resolve().parent.parent / "data" / "samples"
SAMPLE_FILES = sorted(SAMPLES_DIR.glob("*.json"))


def load_sample(name: str) -> dict[str, Any]:
    result: dict[str, Any] = json.loads((SAMPLES_DIR / name).read_text(encoding="utf-8"))
    return result


def test_health() -> None:
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_version() -> None:
    response = client.get("/version")
    assert response.status_code == 200
    assert set(response.json()) == {"model", "prompt_version", "corpus_version"}


def test_analyze_returns_valid_report() -> None:
    response = client.post("/analyze", json=load_sample("sysmon_suspicious_powershell.json"))
    assert response.status_code == 200

    # Re-validating the JSON with the Pydantic model proves it follows the contract.
    report = IncidentReport.model_validate(response.json())
    assert report.hypotheses[0].mitre_id == "T1059.001"
    assert len(report.input_hash) == 64  # SHA-256 in hex


@pytest.mark.parametrize("sample_file", SAMPLE_FILES, ids=lambda p: p.name)
def test_every_sample_is_accepted(sample_file: Path) -> None:
    payload = json.loads(sample_file.read_text(encoding="utf-8"))
    assert client.post("/analyze", json=payload).status_code == 200


def test_invalid_mitre_id_is_rejected() -> None:
    for bad_id in ["T105", "T1059.1", "t1059", "TA0002", "T1059.001; rm -rf"]:
        with pytest.raises(ValidationError):
            Hypothesis(
                mitre_id=bad_id,
                mitre_name="x",
                confidence="low",
                justification={"fr": "x", "en": "x"},
                evidence=[],
            )


def test_too_large_alert_is_rejected() -> None:
    big_alert = {"data": "A" * (65 * 1024)}  # a bit more than 64 KB
    response = client.post(
        "/analyze", json={"source": "json", "language": "en", "alert": big_alert}
    )
    assert response.status_code == 413
    assert response.json()["error"]["code"] == "payload_too_large"


def test_too_deep_alert_is_rejected() -> None:
    deep_alert: dict[str, Any] = {}
    current = deep_alert
    for _ in range(20):  # 21 levels in the alert, 22 in the whole body (max 20)
        current["child"] = {}
        current = current["child"]
    response = client.post(
        "/analyze", json={"source": "json", "language": "en", "alert": deep_alert}
    )
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid_alert"


def test_unknown_source_is_rejected() -> None:
    response = client.post("/analyze", json={"source": "csv", "language": "en", "alert": {}})
    assert response.status_code == 422


def test_requires_analyst_approval_is_always_true() -> None:
    # 1) Every recommendation returned by the API requires approval.
    response = client.post("/analyze", json=load_sample("sysmon_benign_admin.json"))
    recommendations = response.json()["recommendations"]
    assert recommendations, "the report should contain recommendations"
    assert all(r["requires_analyst_approval"] is True for r in recommendations)

    # 2) The model itself refuses False.
    with pytest.raises(ValidationError):
        Recommendation(
            action={"fr": "x", "en": "x"},
            priority="low",
            requires_analyst_approval=False,
        )
