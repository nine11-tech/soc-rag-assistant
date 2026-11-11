"""Normalized alerts (S2-03, Khalid's schema) through /analyze and /retrieve.

His model (src/ingestion/models.py) and his fixtures (tests/fixtures/alerts/)
are only READ here, never changed.
"""

import importlib
import json
import re
import sys
from pathlib import Path
from typing import Any

import httpx2
import pytest
from fastapi.testclient import TestClient

from api import main, normalized
from api.pipeline import FakePipeline
from api.retriever import FakeRetriever, build_query_from_alert
from api.schemas import RetrieveResponse
from api.settings import Settings, get_settings
from api.triage_orchestrator import triage
from ingestion.query_builder import build_retrieval_query
from ingestion.sysmon import parse_sysmon_event

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "tests" / "fixtures" / "alerts"
SAMPLES = sorted((ROOT / "data" / "samples").glob("*.json"))
client = TestClient(main.app)


def fixture(name: str) -> dict[str, Any]:
    result: dict[str, Any] = json.loads((FIXTURES / f"{name}.json").read_text(encoding="utf-8"))
    return result


def analyze(alert: dict[str, Any], source: str = "normalized") -> httpx2.Response:
    result: httpx2.Response = client.post(
        "/analyze", json={"source": source, "language": "en", "alert": alert}
    )
    return result


def retrieve(alert: dict[str, Any], source: str = "normalized", top_k: int = 5) -> httpx2.Response:
    result: httpx2.Response = client.post(
        "/retrieve", json={"source": source, "alert": alert, "top_k": top_k}
    )
    return result


# ---------------------------------------------------------------------------
# His 3 fixtures through /analyze
# ---------------------------------------------------------------------------


def test_valid_fixture_is_analyzed() -> None:
    response = analyze(fixture("valid"))
    assert response.status_code == 200
    report = response.json()
    # PowerShell running a plain -File script: the admin-script rule (low confidence).
    assert [(h["mitre_id"], h["confidence"]) for h in report["hypotheses"]] == [
        ("T1059.001", "low")
    ]
    assert report["abstained"] is False and report["benign_alternatives"]
    # Complete alert: no extra "missing fields" item.
    assert not any("normalized alert" in m["en"] for m in report["missing_evidence"])


def test_facts_keep_his_field_names_and_exact_values() -> None:
    alert = fixture("valid")
    facts = {f["field"]: f["value"] for f in analyze(alert).json()["observed_facts"]}
    assert list(facts) == [path for path, _ in normalized.present_fields(alert)]
    assert facts["command_line"] == alert["command_line"]
    assert facts["time"] == alert["time"]  # as sent, not reformatted
    assert facts["parent_command_line"] == alert["parent_command_line"]
    assert "CommandLine" not in facts and "Image" not in facts  # no Sysmon names


def test_incomplete_fixture_abstains_and_lists_his_missing_fields() -> None:
    response = analyze(fixture("incomplete"))
    assert response.status_code == 200
    report = response.json()
    assert report["abstained"] is True and report["hypotheses"] == [] and report["sources"] == []
    expected = ", ".join(normalized.missing_fields(fixture("incomplete")))
    assert expected == "user, target_image, granted_access, call_trace"
    item = report["missing_evidence"][-1]
    assert item["en"] == f"Fields missing from the normalized alert: {expected}"
    assert item["fr"] == f"Champs absents de l'alerte normalisée : {expected}"
    assert [f["field"] for f in report["observed_facts"]] == ["host", "time", "event_id", "image"]


def test_invalid_fixture_is_refused_without_echo() -> None:
    alert = fixture("invalid")
    response = analyze(alert)
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid_alert"
    for text in ("999.51.100.10", "must not be accepted", "unexpected_field", "SOC-LAB-03"):
        assert text not in response.text


@pytest.mark.parametrize(
    "change",
    [
        {"time": "2026-10-19T14:30:00"},  # no UTC offset
        {"event_id": "1"},  # not a real integer
        {"event_id": 0},
        {"user": "   "},  # blank text
        {"network": {}},  # network without any value
        {"network": {"destination_port": 70000}},
        {"extra": "x"},  # unknown field
    ],
)
def test_his_rules_are_enforced(change: dict[str, Any]) -> None:
    assert analyze({**fixture("valid"), **change}).status_code == 422


def test_time_and_event_id_are_required() -> None:
    alert = fixture("valid")
    for field in ("time", "event_id"):
        assert analyze({k: v for k, v in alert.items() if k != field}).status_code == 422


def test_same_fixtures_as_free_json_are_unchanged() -> None:
    """source "json" stays free JSON: even invalid.json is accepted (as before S2-03)."""
    for name in ("valid", "incomplete", "invalid"):
        assert analyze(fixture(name), source="json").status_code == 200


# ---------------------------------------------------------------------------
# His 3 fixtures through /retrieve
# ---------------------------------------------------------------------------


def test_valid_fixture_is_searched_with_his_names() -> None:
    response = retrieve(fixture("valid"))
    assert response.status_code == 200
    data = response.json()
    # S3-04 query (field=JSON literal), built by the triage orchestrator.
    assert data["query_used"].startswith('image="C:\\\\Windows\\\\System32\\\\WindowsPowerShell')
    assert 'command_line="powershell.exe -NoProfile -File' in data["query_used"]
    assert 'parent_image="C:\\\\Windows\\\\explorer.exe"' in data["query_used"]
    ids = [r["id"] for r in data["results"]]
    assert ids == ["T1059.001"]


def test_normalized_retrieve_goes_through_the_triage_orchestrator() -> None:
    data = retrieve(fixture("valid"), top_k=20).json()
    triaged = triage(fixture("valid"), "normalized", FakeRetriever(), top_k=20)
    assert data["query_used"] == triaged.query_text
    assert data["results"] == [r.model_dump() for r in triaged.results]
    assert set(data) == {
        "query_used",
        "corpus_version",
        "attack_version",
        "results",
        "omitted_artifacts",
    }
    assert data["omitted_artifacts"] == []
    assert data["results"][0]["score"] == pytest.approx(0.62)


def test_normalized_retrieve_respects_sources_and_top_k() -> None:
    sigma_only = client.post(
        "/retrieve", json={"source": "normalized", "alert": fixture("valid"), "sources": ["sigma"]}
    )
    assert sigma_only.status_code == 200 and sigma_only.json()["results"] == []
    one = retrieve(fixture("valid"), top_k=1).json()["results"]
    assert len(one) == 1


@pytest.mark.parametrize("oversized_field", ["image", "parent_image"])
def test_retrieve_skips_oversized_artifact_and_searches_later_command(
    oversized_field: str,
) -> None:
    marker = "SECRET-OMITTED-IMAGE-41c2"
    alert = fixture("valid")
    alert[oversized_field] = marker * 100
    response = retrieve(alert)
    assert response.status_code == 200
    data = response.json()
    RetrieveResponse.model_validate(data)
    assert data["omitted_artifacts"] == [oversized_field]
    assert marker not in response.text
    assert len(data["query_used"]) <= get_settings().max_query_chars
    assert f"command_line={json.dumps(alert['command_line'])}" in data["query_used"]
    assert [r["id"] for r in data["results"]] == ["T1059.001"]
    expected = build_retrieval_query(normalized.validate_normalized(alert))
    # Reassemble whole artifacts without splitting on separators inside untrusted values.
    assert data["query_used"] == " | ".join(
        f"{a.field}={json.dumps(a.value, ensure_ascii=False)}"
        for a in expected.artifacts
        if a.field != oversized_field
    )


def test_retrieve_all_artifacts_omitted_still_reports_names(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("api.triage_orchestrator.get_settings", lambda: Settings(max_query_chars=5))
    alert = fixture("valid")
    response = retrieve(alert)
    assert response.status_code == 200
    data = response.json()
    RetrieveResponse.model_validate(data)
    assert data["query_used"] == "" and data["results"] == []
    assert data["omitted_artifacts"] == [
        "image",
        "parent_image",
        "command_line",
        "parent_command_line",
        "event_id",
        "user",
        "host",
    ]
    assert alert["command_line"] not in response.text


@pytest.mark.parametrize(
    ("scenario", "fixture_name", "expected"),
    [
        ("SC-01", "powershell.json", [("T1059.001", 0.62)]),
        ("SC-02", "lsass_access.json", [("T1003.001", 0.40)]),
        ("SC-03", "scheduled_task.json", [("T1053.005", 0.43)]),
        ("SC-04", "remote_service.json", [("T1021", 0.09)]),
        ("SC-05", "defense_impairment.json", []),
    ],
    ids=["SC-01", "SC-02", "SC-03", "SC-04", "SC-05"],
)
@pytest.mark.parametrize(
    ("sources", "top_k"),
    [(["attack", "sigma"], 20), (["attack"], 20), (["attack"], 1), (["sigma"], 20)],
)
def test_five_scenarios_through_normalized_retrieve(
    scenario: str,
    fixture_name: str,
    expected: list[tuple[str, float]],
    sources: list[str],
    top_k: int,
) -> None:
    raw = json.loads((ROOT / "tests" / "fixtures" / "sysmon" / fixture_name).read_text())
    alert = parse_sysmon_event(raw).alert
    payload = alert.model_dump(
        mode="json", exclude={"missing_fields", "completeness"}, exclude_none=True
    )
    response = client.post(
        "/retrieve",
        json={"source": "normalized", "alert": payload, "sources": sources, "top_k": top_k},
    )
    assert response.status_code == 200
    data = response.json()
    RetrieveResponse.model_validate(data)
    assert set(data) == {
        "query_used",
        "corpus_version",
        "attack_version",
        "results",
        "omitted_artifacts",
    }
    assert data["corpus_version"] == "fake-0" and data["attack_version"] is None
    assert data["omitted_artifacts"] == []
    assert data["query_used"] == build_retrieval_query(alert).text
    assert data["query_used"].startswith('image="') and "event_id=" in data["query_used"]
    assert not re.search(r"T\d{4}", data["query_used"])
    assert "matched" not in response.text.lower() and "confirmed" not in response.text.lower()
    expected = expected[:top_k] if "attack" in sources else []
    results = data["results"]
    assert [(r["rank"], r["type"], r["id"]) for r in results] == [
        (rank, "attack", technique) for rank, (technique, _) in enumerate(expected, start=1)
    ]
    assert [r["score"] for r in results] == pytest.approx([score for _, score in expected])
    assert len(results) <= top_k and all(r["type"] in sources for r in results)
    if scenario == "SC-05":
        assert data["query_used"] and results == []  # searched; no candidate invented


def test_report_sources_are_found_by_retrieve_for_the_valid_fixture() -> None:
    report = analyze(fixture("valid")).json()
    results = retrieve(fixture("valid"), top_k=20).json()["results"]
    found = {(r["type"], r["id"], r["version"]) for r in results}
    assert {(s["type"], s["id"], s["version"]) for s in report["sources"]} <= found


def test_incomplete_fixture_searches_only_what_exists() -> None:
    data = retrieve(fixture("incomplete")).json()
    assert data["query_used"] == (
        'image="C:\\\\Tools\\\\synthetic-diagnostic.exe" | event_id=10 | host="SOC-LAB-02"'
    )
    assert data["results"] == []


def test_invalid_fixture_is_refused_by_retrieve() -> None:
    response = retrieve(fixture("invalid"))
    assert response.status_code == 422 and response.json()["error"]["code"] == "invalid_alert"
    assert "999.51.100.10" not in response.text


def test_retrieve_source_is_optional_and_ignored_with_query() -> None:
    assert (
        client.post("/retrieve", json={"query": "powershell", "source": "normalized"}).status_code
        == 200
    )
    assert (
        client.post("/retrieve", json={"query": "powershell", "source": "csv"}).status_code == 422
    )


def test_flat_query_builder_ignores_letter_case_like_the_pipeline() -> None:
    assert (
        build_query_from_alert({"image": "a.exe", "COMMANDLINE": "x"})
        == "Image: a.exe | CommandLine: x"
    )


# ---------------------------------------------------------------------------
# The bridge stays in sync with his model
# ---------------------------------------------------------------------------


def test_every_field_of_his_model_has_a_sysmon_name() -> None:
    assert set(normalized.SYSMON_NAMES) == set(normalized.schema_field_paths())


def test_mapping_lets_the_old_rules_read_a_normalized_alert() -> None:
    flat = normalized.to_sysmon_fields(fixture("valid"))
    assert flat["Image"].endswith("powershell.exe") and flat["CommandLine"].startswith(
        "powershell.exe"
    )
    assert flat["ParentCommandLine"] == "C:\\Windows\\explorer.exe"
    assert "network" not in flat


def test_pipeline_interface_keeps_its_default_source() -> None:
    """Callers that pass only (alert, language) still get the Sysmon behaviour."""
    body = json.loads(SAMPLES[0].read_text(encoding="utf-8"))
    report = FakePipeline().analyze(body["alert"], "en")
    assert report.observed_facts and report.observed_facts[0].field == "EventID"


@pytest.mark.parametrize("sample", SAMPLES, ids=lambda p: p.name)
def test_our_4_samples_are_unchanged_in_sysmon_format(sample: Path) -> None:
    """The UI sends source "sysmon": same results as before S2-03."""
    body = json.loads(sample.read_text(encoding="utf-8"))
    assert analyze(body["alert"], source="sysmon").status_code == 200
    assert retrieve(body["alert"], source="sysmon").status_code == 200


# ---------------------------------------------------------------------------
# Import rule: his model is always `ingestion.models`, never `src.ingestion`
# ---------------------------------------------------------------------------


# "from src.ingestion...", "import src.ingestion...", or a relative "from ..ingestion".
FORBIDDEN_IMPORT = re.compile(
    r"^\s*(from\s+(src\.ingestion|\.\.+ingestion)\b|import\s+src\.ingestion\b)", re.MULTILINE
)


def test_no_file_in_src_api_imports_src_ingestion() -> None:
    for path in sorted((ROOT / "src" / "api").rglob("*.py")):
        found = FORBIDDEN_IMPORT.search(path.read_text(encoding="utf-8"))
        assert not found, f"{path.name} imports {found.group(0).strip()!r}: use 'ingestion.models'"


def test_import_guard_catches_the_forbidden_forms() -> None:
    for line in (
        "from src.ingestion.models import NormalizedAlert",
        "import src.ingestion.models",
        "    from src.ingestion import models",
        "from ..ingestion.models import X",
    ):
        assert FORBIDDEN_IMPORT.search(line), line
    for line in ("from ingestion.models import NormalizedAlert", "# never src.ingestion.models"):
        assert not FORBIDDEN_IMPORT.search(line), line


# Any import through the old "src" package: "from src.api ...", "import src.ui ...".
SRC_PREFIX_IMPORT = re.compile(r"^\s*(from|import)\s+src\.", re.MULTILINE)


def test_single_import_root_src() -> None:
    """Review #76: src/ is the only import root; nothing imports through "src."."""
    assert not (ROOT / "src" / "__init__.py").exists()
    files = sorted((ROOT / "src").rglob("*.py")) + sorted((ROOT / "tests").rglob("*.py"))
    files += sorted((ROOT / "scripts").rglob("*.py"))
    found = [
        str(p.relative_to(ROOT))
        for p in files
        if SRC_PREFIX_IMPORT.search(p.read_text(encoding="utf-8"))
    ]
    assert found == []


def test_the_api_uses_the_ingestion_models_module() -> None:
    importlib.import_module("api.main")
    assert not [name for name in sys.modules if name == "src" or name.startswith("src.")]
    from ingestion.models import NormalizedAlert

    assert normalized.NormalizedAlert is NormalizedAlert  # one single class
