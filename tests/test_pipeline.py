"""Tests for FakePipeline: the report must match the kind of alert."""

import json
import re
from pathlib import Path
from typing import Any

import pytest

from api.chat import FakeChat
from api.pipeline import FakePipeline, classify_alert
from api.schemas import IncidentReport

SAMPLES = Path(__file__).resolve().parent.parent / "data" / "samples"


def sample_alert(name: str) -> dict[str, Any]:
    result: dict[str, Any] = json.loads((SAMPLES / name).read_text(encoding="utf-8"))["alert"]
    return result


def analyze(alert: dict[str, Any]) -> IncidentReport:
    return FakePipeline().analyze(alert, "both")


def test_suspicious_powershell_from_word() -> None:
    alert = sample_alert("sysmon_suspicious_powershell.json")
    assert classify_alert(alert) == "office_powershell"
    report = analyze(alert)
    assert not report.abstained
    assert report.hypotheses[0].mitre_id == "T1059.001"
    assert report.hypotheses[0].confidence == "medium"
    assert "WINWORD.EXE" in report.summary.en
    # Facts come from the real alert, not a fixed list.
    facts = {f.field: f.value for f in report.observed_facts}
    assert facts["Computer"] == "WS-LAB-042.lab.local"
    assert "-EncodedCommand" in facts["CommandLine"]


def test_benign_admin_script_from_task_scheduler() -> None:
    alert = sample_alert("sysmon_benign_admin.json")
    assert classify_alert(alert) == "admin_script"
    report = analyze(alert)
    assert not report.abstained
    assert report.hypotheses[0].confidence == "low"
    assert "probably legitimate admin activity" in report.summary.en
    assert "activité d'administration légitime" in report.summary.fr
    assert report.benign_alternatives
    actions = " ".join(r.action.en for r in report.recommendations)
    assert "Get-DiskReport.ps1" in actions and "LAB\\adm-it01" in actions
    # Nothing from the Office template may leak into this report.
    everything = report.model_dump_json()
    assert "Office" not in everything and "WINWORD" not in everything


def test_lsass_access_is_only_a_low_confidence_hypothesis() -> None:
    """Review #76: access to lsass.exe is a fact; a dump is NOT confirmed."""
    alert = sample_alert("sysmon_lsass_access.json")
    assert classify_alert(alert) == "lsass_access"
    report = analyze(alert)
    top = report.hypotheses[0]
    assert (top.mitre_id, top.mitre_name, top.confidence) == (
        "T1003.001",
        "OS Credential Dumping: LSASS Memory",
        "low",
    )
    assert "Possible credential-access activity" in top.justification.en
    assert "CallTrace" not in top.evidence  # the call trace is not interpreted
    # The summary states the access and says it does not prove a dump.
    assert (
        "rundll32.exe accessed the lsass.exe process with GrantedAccess 0x1010" in report.summary.en
    )
    assert "does not prove a memory dump" in report.summary.en
    for word in ("credential theft", "matches", "comsvcs.dll"):
        assert word not in report.summary.en
    facts = {f.field: f.value for f in report.observed_facts}
    assert facts["TargetImage"].endswith("lsass.exe") and facts["GrantedAccess"] == "0x1010"
    # What would confirm it (Khalid's review): dump behaviour, active rights, call trace, dump file.
    missing = " ".join(m.en for m in report.missing_evidence)
    for needed in ("Confirmed dump behaviour", "really active", "Call trace", "Dump file"):
        assert needed in missing
    # No Sigma rule is cited as matched; no direct containment action.
    assert [(s.type, s.id) for s in report.sources] == [("attack", "T1003.001")]
    actions = " ".join(r.action.en for r in report.recommendations)
    assert "Isolate" not in actions and "Reset the credentials" not in actions
    assert report.recommendations[0].priority == "high"  # collect telemetry first
    assert all(r.requires_analyst_approval for r in report.recommendations)


def test_lsass_justification_fr_names_only_the_recorded_source_process() -> None:
    """#129 R1-O1: the alert never says the source is "non-system"; only name it."""
    report = analyze(sample_alert("sysmon_lsass_access.json"))
    justification = report.hypotheses[0].justification.fr
    assert "le processus source enregistré (rundll32.exe) a accédé à lsass.exe" in justification
    assert "non système" not in justification.lower()
    assert "non-système" not in justification.lower()


def test_lsass_justification_en_names_only_the_recorded_source_process() -> None:
    """#129 R1-O1: the alert never says the source is "non-system"; only name it."""
    report = analyze(sample_alert("sysmon_lsass_access.json"))
    justification = report.hypotheses[0].justification.en
    assert "the recorded source process (rundll32.exe) accessed lsass.exe" in justification
    assert "non-system" not in justification.lower()
    assert "non system" not in justification.lower()


def test_lsass_opened_by_a_system_process_is_not_flagged() -> None:
    alert = {
        "EventID": 10,
        "SourceImage": "C:\\Windows\\System32\\svchost.exe",
        "TargetImage": "C:\\Windows\\System32\\lsass.exe",
        "GrantedAccess": "0x1010",
    }
    assert classify_alert(alert) == "unknown"


def test_lsass_with_a_harmless_access_mask_is_not_flagged() -> None:
    alert = {
        "EventID": 10,
        "SourceImage": "C:\\Tools\\monitor.exe",
        "TargetImage": "C:\\Windows\\System32\\lsass.exe",
        "GrantedAccess": "0x1000",
        "CallTrace": "C:\\Windows\\SYSTEM32\\ntdll.dll+9d204",
    }
    assert classify_alert(alert) == "unknown"


def test_network_sample_abstains() -> None:
    report = analyze(sample_alert("sysmon_network_unknown.json"))
    assert report.abstained is True
    facts = {f.field for f in report.observed_facts}
    assert {"DestinationIp", "DestinationPort", "Image"} <= facts


@pytest.mark.parametrize("name", sorted(p.name for p in SAMPLES.glob("*.json")))
def test_lists_are_bilingual_for_every_sample(name: str) -> None:
    """Contract v0.2: missing_evidence and benign_alternatives are {fr, en} items."""
    report = analyze(sample_alert(name))
    for item in report.missing_evidence + report.benign_alternatives:
        assert item.fr.strip() and item.en.strip()
        assert item.fr != item.en, f"not translated: {item.en!r}"
    assert report.missing_evidence, "every template lists missing evidence"
    dumped = report.model_dump(mode="json")
    assert all(
        set(i) == {"fr", "en"} for i in dumped["missing_evidence"] + dumped["benign_alternatives"]
    )


def test_unknown_alert_abstains_with_a_reason() -> None:
    report = analyze({"EventID": 3, "DestinationIp": "203.0.113.7", "Image": "C:\\Tools\\app.exe"})
    assert report.abstained is True
    # Bilingual like the other text fields: two non-empty, different texts.
    reason = report.abstention_reason
    assert reason is not None
    assert reason.fr.strip() and reason.en.strip() and reason.fr != reason.en
    assert " / " not in reason.fr and " / " not in reason.en  # no longer one "FR / EN" string
    assert report.hypotheses == []
    assert all(r.requires_analyst_approval for r in report.recommendations)


def test_encoded_powershell_without_office_is_still_suspicious() -> None:
    alert = {
        "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        "CommandLine": "powershell -enc SQBFAFgA",
        "ParentImage": "C:\\Windows\\explorer.exe",
    }
    report = analyze(alert)
    assert classify_alert(alert) == "office_powershell"
    assert "Office" not in report.summary.en  # the text adapts to the real parent


def test_execution_policy_flag_is_not_mistaken_for_encoding() -> None:
    alert = {
        "Image": "powershell.exe",
        "CommandLine": "powershell -ExecutionPolicy Bypass -File C:\\Scripts\\x.ps1",
        "ParentImage": "C:\\Windows\\System32\\svchost.exe",
        "ParentCommandLine": "svchost.exe -k netsvcs -s Schedule",
    }
    assert classify_alert(alert) == "admin_script"


def test_non_sysmon_json_keeps_simple_fields_as_facts() -> None:
    report = analyze(
        {"host": "srv-01", "event": "login_failed", "_comment": "skip me", "nested": {"a": 1}}
    )
    assert {f.field for f in report.observed_facts} == {"host", "event"}


# ---------------------------------------------------------------------------
# #128 R1-F2: an abstention never lists an observed field as missing evidence
# ---------------------------------------------------------------------------


def _named_fields(text: str, fields: set[str]) -> list[str]:
    """Observed field names that appear as whole words in a text."""
    return sorted(field for field in fields if re.search(rf"\b{re.escape(field)}\b", text))


@pytest.mark.parametrize("language", ["fr", "en"])
def test_network_abstention_does_not_list_its_observed_image(language: str) -> None:
    report = analyze(sample_alert("sysmon_network_unknown.json"))
    assert report.abstained
    observed = {fact.field for fact in report.observed_facts}
    assert {"Image", "Computer", "User"} <= observed
    gaps = [getattr(item, language) for item in report.missing_evidence]
    assert not [gap for gap in gaps if _named_fields(gap, observed)]
    process_image = {"fr": "Image du processus", "en": "Process image"}[language]
    assert not [gap for gap in gaps if process_image in gap]
    # Still missing from this alert: the command line and the parent process.
    assert any("(CommandLine," in gap for gap in gaps)
    assert any("(ParentImage, ParentCommandLine)" in gap for gap in gaps)


@pytest.mark.parametrize("language", ["fr", "en"])
def test_abstention_lists_every_field_the_alert_lacks(language: str) -> None:
    report = analyze({"EventID": 3, "DestinationIp": "10.0.0.5"})
    assert report.abstained
    gaps = "\n".join(getattr(item, language) for item in report.missing_evidence)
    for field in ("(Image,", "(CommandLine,", "(ParentImage,", "(Computer)", "(User)"):
        assert field in gaps
    assert len(report.missing_evidence) == 6  # 5 field gaps + the context to decide


@pytest.mark.parametrize("language", ["fr", "en"])
def test_abstention_with_every_listed_field_keeps_the_context_gap(language: str) -> None:
    """Everything listed is present: the list stays non-empty and names no field."""
    alert = {
        "EventID": 5,
        "Computer": "WS-LAB-001.lab.local",
        "User": "LAB\\analyst",
        "Image": "C:\\Tools\\app.exe",
        "CommandLine": "app.exe --check",
        "ParentImage": "C:\\Windows\\explorer.exe",
    }
    report = analyze(alert)
    assert report.abstained
    observed = {fact.field for fact in report.observed_facts}
    assert len(report.missing_evidence) == 1
    gap = report.missing_evidence[0]
    assert {"fr": "nécessaire pour décider", "en": "needed to decide"}[language] in getattr(
        gap, language
    )
    assert not _named_fields(gap.fr + "\n" + gap.en, observed)


@pytest.mark.parametrize(
    ("language", "question"),
    [("fr", "Quelles preuves manquent ?"), ("en", "What evidence is missing?")],
)
def test_missing_evidence_follow_up_names_no_observed_field(language: str, question: str) -> None:
    report = analyze(sample_alert("sysmon_network_unknown.json"))
    response = FakeChat().answer(report, question, [], language)
    assert response.topic == "missing"
    text = getattr(response.answer, language)
    observed = {fact.field for fact in report.observed_facts}
    assert _named_fields(text, observed) == []
    assert {"fr": "Image et ligne de commande", "en": "Process image and command line"}[
        language
    ] not in text
    assert "(CommandLine," in text  # what really is missing is still listed
