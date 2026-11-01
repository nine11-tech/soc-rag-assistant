"""S3-05 candidate-mapping tests for the five documented SOC scenarios.

These tests deliberately stop at candidate retrieval.  Observed alert fields,
Sigma rule metadata, and ATT&CK hypotheses stay separate; no assertion in this
module treats a retrieved rule or its ATT&CK tags as a confirmed detection.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
import yaml

from ingestion.query_builder import build_retrieval_query
from ingestion.sysmon import parse_sysmon_event
from knowledge_base.linker import link_sigma_hit

ROOT = Path(__file__).resolve().parents[2]
SIGMA_MANIFEST = ROOT / "data" / "sigma" / "manifest.yml"
ATTACK_FIXTURE = ROOT / "tests" / "fixtures" / "synthetic_attack_index_stix.json"
SYSMON_FIXTURES = ROOT / "tests" / "fixtures" / "sysmon"


@dataclass(frozen=True)
class ScenarioCase:
    scenario_id: str
    fixture: str
    rule_id: str
    candidate_techniques: tuple[str, ...]
    current_fixture_result: str
    observed_terms: tuple[str, ...]


SCENARIOS = (
    ScenarioCase(
        "SC-01",
        "powershell.json",
        "ca2092a1-c273-4878-9b4b-0d60115bf5ea",
        ("T1059.001",),
        "not_evaluated_as_match",
        ("powershell.exe", "inventory.ps1"),
    ),
    ScenarioCase(
        "SC-02",
        "lsass_access.json",
        "a18dd26b-6450-46de-8c91-9659150cf088",
        ("T1003.001",),
        "known_non_match",
        ("lsass.exe", "0x1010"),
    ),
    ScenarioCase(
        "SC-03",
        "scheduled_task.json",
        "92626ddd-662c-49e3-ac59-f6535f12d189",
        ("T1053.005",),
        "known_non_match",
        ("schtasks.exe", "/Query"),
    ),
    ScenarioCase(
        "SC-04",
        "remote_service.json",
        "586a8d6b-6bfe-4ad9-9d78-888cd2fe50c3",
        ("T1021.002",),
        "incompatible_logsource",
        ("event_id=3", "network.destination_port=445"),
    ),
    ScenarioCase(
        "SC-05",
        "defense_impairment.json",
        "cc36992a-4671-4f21-a91d-6c2b72a2edf5",
        ("T1685.001", "T1685.005"),
        "known_non_match",
        ("sc.exe", "query"),
    ),
)


def _load_mapping(path: Path) -> dict[str, Any]:
    value = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(value, dict)
    return value


def _attack_ids() -> set[str]:
    bundle = json.loads(ATTACK_FIXTURE.read_text(encoding="utf-8"))
    return {
        reference["external_id"]
        for item in bundle["objects"]
        if item.get("type") == "attack-pattern"
        for reference in item.get("external_references", [])
        if reference.get("source_name") == "mitre-attack" and "external_id" in reference
    }


def _manifest_rules() -> dict[str, dict[str, Any]]:
    manifest = _load_mapping(SIGMA_MANIFEST)
    return {rule["scenario_id"]: rule for rule in manifest["rules"]}


@pytest.mark.parametrize("case", SCENARIOS, ids=lambda case: case.scenario_id)
def test_current_fixture_is_not_promoted_from_candidate_to_detection(case: ScenarioCase) -> None:
    """A relevant candidate remains metadata when its rule did not match."""

    raw_event = json.loads((SYSMON_FIXTURES / case.fixture).read_text(encoding="utf-8"))
    parsed = parse_sysmon_event(raw_event)
    query = build_retrieval_query(parsed.alert)
    rule = _manifest_rules()[case.scenario_id]
    hit = link_sigma_hit(case.rule_id, associated_event_ids=(case.fixture,))

    assert all(term.lower() in query.text.lower() for term in case.observed_terms)
    assert rule["rule_id"] == case.rule_id
    assert rule["current_fixture_result"] == case.current_fixture_result
    assert tuple(rule["upstream_attack_technique_ids"]) == case.candidate_techniques
    assert set(case.candidate_techniques) <= _attack_ids()

    # ATT&CK IDs come only from verified rule metadata, not fabricated alert artifacts.
    assert hit.tags == case.candidate_techniques
    assert not any(technique in query.text for technique in case.candidate_techniques)
    assert hit.detection_status == "rule_evaluation_required"
    assert "not proof" in hit.evidence_notice


@pytest.mark.parametrize("case", SCENARIOS, ids=lambda case: case.scenario_id)
def test_candidate_mapping_keeps_observations_hypotheses_and_gaps_separate(
    case: ScenarioCase,
) -> None:
    """The mapping report exposes facts, hypotheses, and missing proof separately."""

    raw_event = json.loads((SYSMON_FIXTURES / case.fixture).read_text(encoding="utf-8"))
    alert = parse_sysmon_event(raw_event).alert
    query = build_retrieval_query(alert)
    hit = link_sigma_hit(case.rule_id)

    report = {
        "observed": {artifact.field: artifact.value for artifact in query.artifacts},
        "candidate_techniques": hit.tags,
        "candidate_rule_id": hit.rule_id,
        "status": hit.detection_status,
        "missing_evidence": hit.limitations,
    }

    assert report["observed"]
    assert report["candidate_techniques"] == case.candidate_techniques
    assert report["status"] == "not_evaluated"
    assert report["missing_evidence"]
    assert "matched" not in report["status"]
    assert set(report) == {
        "observed",
        "candidate_techniques",
        "candidate_rule_id",
        "status",
        "missing_evidence",
    }


def test_scenario_matrix_covers_exactly_the_five_planned_scenarios() -> None:
    assert {case.scenario_id for case in SCENARIOS} == {
        "SC-01",
        "SC-02",
        "SC-03",
        "SC-04",
        "SC-05",
    }
    assert set(_manifest_rules()) == {case.scenario_id for case in SCENARIOS}
