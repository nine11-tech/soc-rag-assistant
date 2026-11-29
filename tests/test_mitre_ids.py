from pathlib import Path

import pytest
import yaml

from generation.report import CorpusRegistry
from guardrails.mitre_ids import TechniqueValidator
from knowledge_base.paths import MITRE_SOURCE, MITRE_SOURCE_MANIFEST
from knowledge_base.sources import SourceError, sha256_file


@pytest.fixture
def corpus_manifest(tmp_path: Path) -> Path:
    fixture = Path(__file__).parent / "fixtures" / "synthetic_attack_stix.json"
    corpus = tmp_path / MITRE_SOURCE.name
    corpus.write_bytes(fixture.read_bytes())
    manifest = yaml.safe_load(MITRE_SOURCE_MANIFEST.read_text(encoding="utf-8"))
    manifest["artifacts"][0].update(sha256=sha256_file(corpus), size_bytes=corpus.stat().st_size)
    path = tmp_path / "manifest.yml"
    path.write_text(yaml.safe_dump(manifest), encoding="utf-8")
    return path


def test_checks_report_ids_against_corpus(corpus_manifest: Path) -> None:
    validator = TechniqueValidator.from_pinned_corpus(corpus_manifest)
    assert validator.version == "20.0"
    assert validator.technique("T1059.001") is not None
    assert validator.technique("T1059.999") is None
    assert validator.technique("T1105") is None
    assert validator.check_all(
        ["T1059", "T1059.001", "T1059.999", "T9999", "T1105", "T1197", "t1059", None, "TA0002"]
    ) == (
        "valid",
        "valid",
        "unknown",
        "unknown",
        "inactive",
        "inactive",
        "malformed",
        "malformed",
        "malformed",
    )
    with pytest.raises(TypeError, match="collection"):
        validator.check_all("T1059")


def test_validator_satisfies_report_corpus_registry(corpus_manifest: Path) -> None:
    registry: CorpusRegistry = TechniqueValidator.from_pinned_corpus(corpus_manifest)
    technique = registry.technique("T1059.001")
    assert technique is not None
    assert (technique.id, technique.name, technique.version) == (
        "T1059.001",
        "Synthetic Child Technique",
        registry.version,
    )


def test_refuses_tampered_corpus(corpus_manifest: Path) -> None:
    corpus = corpus_manifest.parent / MITRE_SOURCE.name
    corpus.write_bytes(corpus.read_bytes().replace(b"T1059", b"T9998"))
    with pytest.raises(SourceError, match="SHA-256 mismatch"):
        TechniqueValidator.from_pinned_corpus(corpus_manifest)


def test_refuses_missing_corpus(corpus_manifest: Path) -> None:
    (corpus_manifest.parent / MITRE_SOURCE.name).unlink()
    with pytest.raises(SourceError, match="Missing artifact"):
        TechniqueValidator.from_pinned_corpus(corpus_manifest)
