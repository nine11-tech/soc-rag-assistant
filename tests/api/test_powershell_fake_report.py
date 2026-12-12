"""#124 (R1-F3): the fake PowerShell report must not claim unverified impact or execution.

The potential impact is a hypothesis the alert does not establish, and the first
recommendation asks for static, text-only decoding, never executing the payload.
"""

from typing import Any

import pytest
from fastapi.testclient import TestClient

from api.main import app

client = TestClient(app)

ENCODED = {
    "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "ParentImage": "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE",
    "CommandLine": "powershell.exe -NoP -W Hidden -EncodedCommand SQBFAFgAIAAoAE4AZQB3AA==",
}
PLAIN = {**ENCODED, "CommandLine": "powershell.exe -NoP -W Hidden -Command Get-Date"}


def report(alert: dict[str, str]) -> dict[str, Any]:
    body = {"source": "json", "language": "both", "alert": alert}
    response = client.post("/analyze", json=body)
    assert response.status_code == 200
    data: dict[str, Any] = response.json()
    return data


@pytest.mark.parametrize("alert", [ENCODED, PLAIN])
def test_impact_is_an_unverified_hypothesis(alert: dict[str, str]) -> None:
    impact = report(alert)["potential_impact"]
    assert impact["fr"].startswith("Hypothèse non établie par les preuves")
    assert impact["en"].startswith("Hypothesis not established by the evidence")
    assert "ni l'exécution effective" in impact["fr"]
    assert "not that this content ran" in impact["en"]
    assert not impact["en"].startswith("Arbitrary code execution")


@pytest.mark.parametrize("alert", [ENCODED, PLAIN])
def test_first_recommendation_is_static_text_only(alert: dict[str, str]) -> None:
    action = report(alert)["recommendations"][0]["action"]
    assert "sans jamais l'exécuter" in action["fr"]
    assert "without ever executing it" in action["en"]
    assert "comme texte uniquement" in action["fr"]
    assert "as text only" in action["en"]
    for text in (action["fr"], action["en"]):
        assert "isolé" not in text and "isolated" not in text


def test_encoded_command_names_the_static_decoding() -> None:
    action = report(ENCODED)["recommendations"][0]["action"]
    assert "Base64, UTF-16LE" in action["fr"] and "Base64, UTF-16LE" in action["en"]


def test_plain_command_does_not_ask_to_decode() -> None:
    action = report(PLAIN)["recommendations"][0]["action"]
    assert "Base64" not in action["fr"] and "Base64" not in action["en"]
