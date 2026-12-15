"""Check the fake analyze path against the offline ATT&CK test corpus."""

import json
from collections.abc import Iterator
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from api import main
from api.pipeline import get_pipeline
from api.schemas import BilingualText, Hypothesis, IncidentReport, Source
from api.settings import load_settings
from guardrails.mitre_ids import TechniqueValidator
from knowledge_base.paths import MITRE_SOURCE, MITRE_SOURCE_MANIFEST
from knowledge_base.sources import sha256_file

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "tests" / "fixtures"
SAMPLES = sorted((ROOT / "data" / "samples").glob("*.json"))
assert SAMPLES, "No bundled sample alerts found in data/samples"


@pytest.fixture(scope="module")
def corpus(tmp_path_factory: pytest.TempPathFactory) -> TechniqueValidator:
    """Stage tracked STIX fixtures under a checksum-verified local manifest."""
    directory = tmp_path_factory.mktemp("fake-pipeline-corpus")
    bundle = json.loads((FIXTURES / "synthetic_attack_index_stix.json").read_text(encoding="utf-8"))
    contract_bundle = json.loads(
        (FIXTURES / "synthetic_attack_stix.json").read_text(encoding="utf-8")
    )
    bundle["objects"].extend(
        record
        for record in contract_bundle["objects"]
        if record.get("revoked") or record.get("x_mitre_deprecated")
    )
    artifact = directory / MITRE_SOURCE.name
    artifact.write_text(json.dumps(bundle), encoding="utf-8")
    manifest = yaml.safe_load(MITRE_SOURCE_MANIFEST.read_text(encoding="utf-8"))
    manifest["artifacts"][0].update(
        sha256=sha256_file(artifact), size_bytes=artifact.stat().st_size
    )
    manifest_path = directory / "manifest.yml"
    manifest_path.write_text(yaml.safe_dump(manifest), encoding="utf-8")
    return TechniqueValidator.from_pinned_corpus(manifest_path)


@pytest.fixture
def client(monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    monkeypatch.setenv("PIPELINE", "fake")
    monkeypatch.setenv("RETRIEVER", "fake")
    monkeypatch.setenv("ANALYSIS_MODE", "fake")
    monkeypatch.setattr(main, "pipeline", get_pipeline())
    settings = load_settings()
    monkeypatch.setattr(main, "get_settings", lambda: settings)
    with TestClient(main.app) as test_client:
        yield test_client


def collect_mitre_ids(hypotheses: list[Hypothesis], sources: list[Source]) -> dict[str, str]:
    ids = {
        f"hypotheses[{index}].mitre_id": hypothesis.mitre_id
        for index, hypothesis in enumerate(hypotheses)
    }
    ids.update(
        (f"sources[{index}].id", source.id)
        for index, source in enumerate(sources)
        if source.type == "attack"
    )
    return ids


def test_collect_mitre_ids_includes_hypotheses_and_attack_citations() -> None:
    hypothesis = Hypothesis(
        mitre_id="T1059.001",
        mitre_name="PowerShell",
        confidence="low",
        justification=BilingualText(fr="Exemple", en="Example"),
        evidence=["CommandLine"],
    )
    sources = [
        Source(type="sigma", id="synthetic-rule", version="test"),
        Source(type="attack", id="T1003.001", version="test"),
    ]
    assert collect_mitre_ids([hypothesis], sources) == {
        "hypotheses[0].mitre_id": "T1059.001",
        "sources[1].id": "T1003.001",
    }


@pytest.mark.parametrize("sample", SAMPLES, ids=lambda sample: sample.name)
def test_fake_sample_mitre_ids_are_valid(
    sample: Path, client: TestClient, corpus: TechniqueValidator
) -> None:
    body = json.loads(sample.read_text(encoding="utf-8"))
    response = client.post("/analyze", json=body)
    assert response.status_code == 200, f"{sample.name}: {response.text}"
    report = IncidentReport.model_validate(response.json())
    assert report.pipeline_version.model == "none-fake"

    ids = collect_mitre_ids(report.hypotheses, report.sources)
    for field, mitre_id in ids.items():
        status = corpus.check(mitre_id)
        assert status == "valid", f"{sample.name}: {field} ID {mitre_id} is {status}"

    if sample.name == "sysmon_network_unknown.json":
        assert report.abstained and not ids, f"{sample.name}: expected abstention without MITRE IDs"
    else:
        assert ids, f"{sample.name}: expected at least one MITRE ID"
