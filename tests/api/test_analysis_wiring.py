"""Grounded wiring with a checksum-pinned synthetic corpus and offline dependencies."""

import json
from pathlib import Path
from typing import Any
from unittest.mock import Mock

import pytest
import yaml
from fastapi.testclient import TestClient
from httpx2 import Response

from api import analysis_wiring, main
from api.analysis_wiring import build_grounded_analysis
from api.analyze import GroundedAnalysis
from api.errors import error_body
from api.schemas import AnalyzeRequest
from guardrails.mitre_ids import TechniqueRecord, TechniqueStatus, TechniqueValidator
from guardrails.provenance import check_report_provenance
from knowledge_base import paths
from knowledge_base.indexing.store import SearchHit
from knowledge_base.sources import SourceError, sha256_file
from retrieval import dense
from tests.api.test_analyze import expected_input_hash
from tests.generation.test_report import ALERT, SIGMA_REFERENCE, FakeProvider, supported_output
from tests.retrieval.test_dense import RecordingIndex, StubEmbedder, attack_metadata, sigma_metadata

TECHNIQUE_NAME = "Synthetic Child Technique"
NORMALIZED_ALERT = {
    "event_id": 1,
    "time": "2026-11-01T01:00:00+01:00",
    "host": "poste-équipe",
    "image": ALERT["Image"],
    "command_line": ALERT["CommandLine"],
    "user": None,
}


class RecordingEmbedder(StubEmbedder):
    def __init__(self) -> None:
        super().__init__()
        self.measured: list[str] = []

    def count_tokens(self, text: str) -> int:
        self.measured.append(text)
        return super().count_tokens(text) + 2  # Model special tokens.


class OfflineWiring:
    def __init__(self, root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        self.monkeypatch = monkeypatch
        corpus_dir = root / "corpus"
        corpus_dir.mkdir()
        fixture = Path(__file__).parents[1] / "fixtures" / "synthetic_attack_stix.json"
        self.corpus = corpus_dir / paths.MITRE_SOURCE.name
        self.corpus.write_bytes(fixture.read_bytes())
        source_manifest = yaml.safe_load(paths.MITRE_SOURCE_MANIFEST.read_text(encoding="utf-8"))
        checksum = sha256_file(self.corpus)
        source_manifest["artifacts"][0].update(
            sha256=checksum, size_bytes=self.corpus.stat().st_size
        )
        self.corpus_manifest = corpus_dir / "manifest.yml"
        self.corpus_manifest.write_text(yaml.safe_dump(source_manifest), encoding="utf-8")

        self.embedder = RecordingEmbedder()
        output = supported_output()
        output["hypotheses"][0]["mitre_name"] = TECHNIQUE_NAME
        self.provider = FakeProvider(output)
        self.index = RecordingIndex(
            [
                SearchHit(
                    "attack",
                    "T1059.001",
                    0.05,
                    attack_metadata(title=f"{TECHNIQUE_NAME} PowerShell"),
                    "PowerShell runs commands or scripts, often hidden or encoded.",
                )
            ]
        )
        self.opened: list[tuple[Path, str]] = []
        self.active_path = root / "ACTIVE.json"
        self.index_dir = root / "selected"
        self.index_dir.mkdir()
        self.manifest_path = self.index_dir / "manifest.json"
        self.manifest: dict[str, Any] = {
            "index_version": "selected",
            "chunk_schema_version": "1",
            "status": "active_full",
            "embedding": {"model_id": self.embedder.model_id, "dimension": self.embedder.dimension},
            "vector_store": {"collection": "collection", "distance": "cosine", "count": 1},
            "sources": {
                "mitre_attack_enterprise": {"source_version": "20.0", "source_sha256": checksum},
                "sigmahq_sigma": {"rule_count": 5},
            },
            "smoke_tests": {"passed": True},
            "sigma_content": {"status": "full", "full_count": 5, "rule_count": 5},
        }
        self.active_path.write_text(
            json.dumps({"index_version": "selected", "collection": "collection"}), encoding="utf-8"
        )
        monkeypatch.setattr(paths, "index_dir", lambda version: root / version)
        monkeypatch.setattr(dense, "ChromaIndex", self.open_index)

    def open_index(self, location: Path, collection: str, **options: Any) -> RecordingIndex:
        self.opened.append((location, collection))
        assert options["must_exist"] is True
        self.monkeypatch.setattr(
            self.index, "metadata", {**options, "distance": "cosine"}, raising=False
        )
        self.monkeypatch.setattr(
            self.index, "configuration", {"hnsw": {"space": "cosine"}}, raising=False
        )
        return self.index

    def write_index_manifest(self) -> None:
        self.manifest_path.write_text(json.dumps(self.manifest), encoding="utf-8")

    def make_partial(self) -> None:
        self.manifest["status"] = "active_partial"
        self.manifest["sigma_content"] = {"status": "partial", "full_count": 2, "rule_count": 5}

    def build(self) -> GroundedAnalysis:
        self.write_index_manifest()
        return build_grounded_analysis(
            active_path=self.active_path,
            corpus_manifest_path=self.corpus_manifest,
            embedder=self.embedder,
            provider=self.provider,
            timeout_seconds=5,
        )

    def post(self, alert: dict[str, Any] = ALERT, source: str = "json") -> Response:
        service = self.build()
        self.monkeypatch.setattr(main, "get_analysis_service", lambda: service)
        with TestClient(main.app) as client:
            return client.post(
                "/analyze", json={"alert": alert, "source": source, "language": "both"}
            )


@pytest.fixture
def wiring(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> OfflineWiring:
    return OfflineWiring(tmp_path, monkeypatch)


@pytest.mark.parametrize("source", ["json", "sysmon", "normalized"])
def test_grounded_report(wiring: OfflineWiring, source: str) -> None:
    alert = ALERT
    if source == "normalized":
        alert = NORMALIZED_ALERT
        wiring.provider.output["observed_facts"] = [
            {"field": field, "value": alert[field]} for field in ("image", "command_line", "time")
        ]
        wiring.provider.output["hypotheses"][0]["evidence"] = ["command_line"]
    response = wiring.post(alert, source)
    assert response.status_code == 200
    report = response.json()
    assert report["abstained"] is False
    assert report["input_hash"] == expected_input_hash(alert)
    assert report["pipeline_version"]["corpus_version"] == "20.0"
    assert report["sources"] == [{"type": "attack", "id": "T1059.001", "version": "20.0"}]
    assert report["hypotheses"][0]["mitre_name"] == TECHNIQUE_NAME
    assert len(wiring.provider.calls) == 1
    assert wiring.provider.calls[0]["data"]["observed_facts"] == alert
    assert len(wiring.embedder.texts) == 1
    assert wiring.embedder.texts[0] in wiring.embedder.measured
    assert_provenance_notice(report)


def assert_provenance_notice(report: dict[str, Any]) -> None:
    assert any(
        "ne vérifie pas toutes les affirmations en texte libre" in gap["fr"]
        and "Une revue par un analyste reste nécessaire" in gap["fr"]
        and "does not verify every free-text claim" in gap["en"]
        and "Analyst review remains necessary" in gap["en"]
        for gap in report["missing_evidence"]
    )


@pytest.mark.parametrize("partial", [False, True])
@pytest.mark.parametrize("abstain", [False, True])
def test_server_limitations(wiring: OfflineWiring, partial: bool, abstain: bool) -> None:
    if partial:
        wiring.make_partial()
    wiring.provider.output["missing_evidence"] = []
    alert = {"DestinationHostname": "powershell"} if abstain else ALERT
    response = wiring.post(alert)
    assert response.status_code == 200
    report = response.json()
    assert report["abstained"] is abstain
    assert report["input_hash"] == expected_input_hash(alert)
    assert len(wiring.provider.calls) == int(not abstain)
    if abstain:
        assert report["hypotheses"] == report["sources"] == []
        assert report["pipeline_version"]["model"] == "none-deterministic"
    assert_provenance_notice(report)
    coverage = [gap for gap in report["missing_evidence"] if "Partial Sigma" in gap["en"]]
    if partial:
        assert len(coverage) == 1
        assert "Couverture Sigma partielle" in coverage[0]["fr"]
        assert "2 règles sur 5" in coverage[0]["fr"]
        assert "2 of 5 rules" in coverage[0]["en"]
    else:
        assert coverage == []


@pytest.mark.parametrize(
    ("failure", "value"),
    [
        pytest.param("id", "t1059.001", id="malformed-technique"),
        pytest.param("citation", {"id": "T1059.001", "version": "19.0"}, id="citation-version"),
        pytest.param("citation", {"id": "T1059.999", "version": "20.0"}, id="citation-id"),
        pytest.param("sigma", SIGMA_REFERENCE, id="unevaluated-sigma"),
    ],
)
def test_rejected_reports(wiring: OfflineWiring, failure: str, value: Any) -> None:
    output = wiring.provider.output
    output["summary"]["en"] = "private provider output"
    if failure == "id":
        output["hypotheses"][0]["mitre_id"] = value
        output["sources"][0]["id"] = value
    elif failure == "citation":
        output["sources"][0].update(value)
    else:
        citation = {key: value[key] for key in ("type", "id", "version")}
        metadata = sigma_metadata(citation["id"], version=citation["version"])
        wiring.index.hits.append(
            SearchHit("sigma", citation["id"], 0.1, metadata, value["snippet"])
        )
        wiring.manifest["vector_store"]["count"] = 2
        output["sources"].append(citation)
    response = wiring.post()
    assert response.status_code == 500
    assert response.json() == error_body("internal_error")
    assert len(wiring.provider.calls) == 1
    for private in (ALERT["CommandLine"], "private provider output"):
        assert private not in response.text


@pytest.mark.parametrize(
    ("mitre_id", "expected_status"),
    [
        pytest.param("T9999", "unknown", id="unknown"),
        pytest.param("T1105", "inactive", id="inactive"),
    ],
)
def test_pinned_validator_rejects_technique_with_matching_reference(
    wiring: OfflineWiring, mitre_id: str, expected_status: TechniqueStatus
) -> None:
    title = "PowerShell"
    wiring.index.hits[0] = SearchHit(
        "attack",
        mitre_id,
        0.05,
        attack_metadata(mitre_id, title=title),
        "PowerShell runs commands or scripts, often hidden or encoded.",
    )
    citation = {"type": "attack", "id": mitre_id, "version": "20.0"}
    output = wiring.provider.output
    output["summary"]["en"] = "private provider output"
    output["hypotheses"][0].update(mitre_id=mitre_id, mitre_name=title)
    output["sources"] = [citation]

    lookups: list[tuple[str, TechniqueStatus, TechniqueRecord | None]] = []
    lookup = TechniqueValidator.technique

    def record_lookup(validator: TechniqueValidator, technique_id: str) -> TechniqueRecord | None:
        record = lookup(validator, technique_id)
        lookups.append((technique_id, validator.check(technique_id), record))
        return record

    wiring.monkeypatch.setattr(TechniqueValidator, "technique", record_lookup)
    response = wiring.post()

    assert len(wiring.provider.calls) == 1
    references = wiring.provider.calls[0]["data"]["retrieved_references"]
    assert len(references) == 1
    assert {key: references[0][key] for key in citation} == citation
    assert lookups == [(mitre_id, expected_status, None)]
    assert response.status_code == 500
    assert response.json() == error_body("internal_error")
    for private in (ALERT["CommandLine"], "private provider output", mitre_id):
        assert private not in response.text


def test_real_provenance_rejects_duplicate_verbatim_fact(wiring: OfflineWiring) -> None:
    checker = Mock(wraps=check_report_provenance)
    wiring.monkeypatch.setattr(analysis_wiring, "check_report_provenance", checker)
    output = wiring.provider.output
    output["summary"]["en"] = "private provider output"
    output["observed_facts"].append(output["observed_facts"][0].copy())

    response = wiring.post()

    checker.assert_called_once()
    findings = check_report_provenance(*checker.call_args.args, **checker.call_args.kwargs)
    assert [finding.code for finding in findings] == ["duplicate_fact"]
    assert response.status_code == 500
    assert response.json() == error_body("internal_error")
    for private in (ALERT["CommandLine"], "private provider output", "duplicate_fact"):
        assert private not in response.text


@pytest.mark.parametrize("tampered", [False, True])
def test_missing_or_tampered_corpus(wiring: OfflineWiring, tampered: bool) -> None:
    if tampered:
        wiring.corpus.write_bytes(wiring.corpus.read_bytes().replace(b"T1059", b"T9998"))
    else:
        wiring.corpus.unlink()
    with pytest.raises(SourceError, match="SHA-256 mismatch" if tampered else "Missing artifact"):
        wiring.build()
    assert not wiring.opened and not wiring.provider.calls


@pytest.mark.parametrize(
    ("key", "value"),
    [
        pytest.param("source_version", None, id="missing-version"),
        pytest.param("source_version", 20.0, id="malformed-version"),
        pytest.param("source_version", "20.0 ", id="padded-version"),
        pytest.param("source_version", "19.0", id="version-mismatch"),
        pytest.param("source_sha256", None, id="missing-checksum"),
        pytest.param("source_sha256", "invalid", id="malformed-checksum"),
        pytest.param("source_sha256", "a" * 64, id="same-version-checksum-mismatch"),
    ],
)
def test_invalid_attack_metadata(wiring: OfflineWiring, key: str, value: object) -> None:
    source = wiring.manifest["sources"]["mitre_attack_enterprise"]
    if value is None:
        del source[key]
    else:
        source[key] = value
    with pytest.raises(dense.DenseRetrievalError, match="ATT&CK"):
        wiring.build()
    assert wiring.opened == []


@pytest.mark.parametrize("smoke", [None, {}, {"passed": False}, {"passed": 1}, {"passed": "true"}])
def test_invalid_smoke_result(wiring: OfflineWiring, smoke: object) -> None:
    if smoke is None:
        del wiring.manifest["smoke_tests"]
    else:
        wiring.manifest["smoke_tests"] = smoke
    with pytest.raises(dense.DenseRetrievalError, match="smoke-tested"):
        wiring.build()
    assert wiring.opened == []


def test_unverified_index(wiring: OfflineWiring) -> None:
    wiring.manifest["status"] = "unverified"
    with pytest.raises(dense.DenseRetrievalError, match="smoke-tested"):
        wiring.build()
    assert wiring.opened == []


@pytest.mark.parametrize(
    "coverage",
    [
        None,
        {"status": "partial"},
        {"status": "full", "full_count": 2, "rule_count": 5},
        {"status": "partial", "full_count": 5, "rule_count": 5},
        {"status": "partial", "full_count": 7, "rule_count": 5},
        {"status": "partial", "full_count": -1, "rule_count": 5},
        {"status": "partial", "full_count": True, "rule_count": 5},
        {"status": "partial", "full_count": 2, "rule_count": 4},
    ],
)
def test_undocumented_or_inconsistent_partial(wiring: OfflineWiring, coverage: object) -> None:
    wiring.make_partial()
    if coverage is None:
        del wiring.manifest["sigma_content"]
    else:
        wiring.manifest["sigma_content"] = coverage
    with pytest.raises(dense.DenseRetrievalError, match="Sigma"):
        wiring.build()
    assert wiring.opened == []


def test_full_index_with_documented_partial_coverage_is_rejected(wiring: OfflineWiring) -> None:
    wiring.manifest["sigma_content"] = {"status": "partial", "full_count": 2, "rule_count": 5}
    with pytest.raises(dense.DenseRetrievalError, match="inconsistent Sigma content coverage"):
        wiring.build()
    assert not wiring.opened and not wiring.provider.calls


def test_selected_index_is_validated_and_opened_once(wiring: OfflineWiring) -> None:
    load = dense.load_active_index
    validate = analysis_wiring._index_limitations
    selected: list[dense.ActiveIndex] = []
    validated: list[dense.ActiveIndex] = []

    def load_once(path: Path) -> dense.ActiveIndex:
        active = load(path)
        selected.append(active)
        return active

    def validate_and_replace(
        active: dense.ActiveIndex, corpus: TechniqueValidator
    ) -> list[analysis_wiring.BilingualText]:
        limitations = validate(active, corpus)
        validated.append(active)
        wiring.active_path.write_text(
            json.dumps({"index_version": "other", "collection": "other-collection"}),
            encoding="utf-8",
        )
        return limitations

    wiring.monkeypatch.setattr(dense, "load_active_index", load_once)
    wiring.monkeypatch.setattr(analysis_wiring, "_index_limitations", validate_and_replace)
    service = wiring.build()
    assert len(selected) == len(validated) == 1 and selected[0] is validated[0]
    assert wiring.opened == [(selected[0].chroma_dir, selected[0].collection)]
    assert isinstance(service.corpus, TechniqueValidator)
    assert service.check_provenance is check_report_provenance
    assert selected[0].attack_version == service.corpus.version
    assert selected[0].attack_sha256 == service.corpus.corpus_sha256
    assert selected[0].status == "active_full" and selected[0].smoke_passed is True


def test_dense_without_callback_accepts_legacy_metadata(wiring: OfflineWiring) -> None:
    wiring.manifest["status"] = "unverified"
    for key in ("sources", "sigma_content", "smoke_tests"):
        del wiring.manifest[key]
    wiring.write_index_manifest()
    retriever = dense.DenseRetriever.from_active_index(wiring.active_path, embedder=wiring.embedder)
    result = retriever.retrieve("powershell", 1, ["attack"])
    assert result[0].id == "T1059.001"
    assert retriever.attack_version is None
    assert wiring.embedder.texts == ["powershell"]
    assert wiring.embedder.measured == []


def test_exact_token_budget_accepts_field_and_skips_whole_overflow(wiring: OfflineWiring) -> None:
    image_query = f"Image: {ALERT['Image']}"
    wiring.embedder.max_tokens = len(image_query.split()) + 2
    wiring.provider.output["hypotheses"][0]["evidence"] = ["Image"]
    response = wiring.post()
    assert response.status_code == 200
    report = response.json()
    assert report["abstained"] is False
    assert wiring.embedder.measured == [
        image_query,
        f"{image_query} | CommandLine: {ALERT['CommandLine']}",
    ]
    assert wiring.embedder.texts == [image_query]
    assert report["input_hash"] == expected_input_hash(ALERT)
    assert any(
        "CommandLine" in gap["en"] and "omitted" in gap["en"] and "exclus" in gap["fr"]
        for gap in report["missing_evidence"]
    )


@pytest.mark.parametrize("source", ["json", "sysmon", "normalized"])
def test_fitted_evidence_fields_keep_only_original_behavior_paths(
    wiring: OfflineWiring, source: str
) -> None:
    service = wiring.build()
    if source == "normalized":
        alert = {
            **NORMALIZED_ALERT,
            "event_id": 3,
            "network": {"destination_ip": "192.0.2.1", "destination_hostname": "example.test"},
        }
        command = "command_line="
        omitted = ("command_line",)
        fitted = ("image", "network.destination_ip")
    else:
        alert = {
            "IMAGE": ALERT["Image"],
            "commandLINE": ALERT["CommandLine"],
            "destinationIP": "192.0.2.1",
            "DestinationHostname": "example.test",
            "EventID": 3,
        }
        command = "CommandLine:"
        omitted = ("CommandLine",)
        fitted = ("IMAGE", "destinationIP")

    service.fits_embedding = lambda text: command not in text
    request = AnalyzeRequest.model_validate({"alert": alert, "source": source})
    context = service._search(request)

    assert context.omitted == omitted
    assert context.fitted_evidence_fields == fitted
    assert "example.test" in wiring.embedder.texts[-1]
    assert command not in wiring.embedder.texts[-1]
