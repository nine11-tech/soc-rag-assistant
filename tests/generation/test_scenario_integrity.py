"""No subprocess, network or model: controlled input/provenance regressions."""

import hashlib
import io
import json
import tarfile
from pathlib import Path
from typing import Any

import pytest
import yaml

from generation.provider import ErrorCode, ProviderError
from scripts import generate_scenario_reports as runner
from scripts import scenario_integrity as integrity
from tests.generation.test_scenario_reports import case, output, run


@pytest.mark.parametrize(
    "raw",
    [
        b'{"a":1,"a":2}',
        b'{"a":{"b":1,"b":2}}',
        b'{"a":NaN}',
        b'{"a":Infinity}',
        b'{"a":1e999}',
    ],
)
def test_input_snapshot_rejects_duplicate_or_nonfinite_json(tmp_path: Path, raw: bytes) -> None:
    path = tmp_path / "input.json"
    path.write_bytes(raw)
    with pytest.raises(ValueError):
        integrity.json_snapshot(path)


def test_hash_and_parser_use_one_read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "input.json"
    raw = b'{"value":"original"}'
    calls = []

    def read(self: Path) -> bytes:
        calls.append(self)
        assert len(calls) == 1
        return raw

    monkeypatch.setattr(Path, "read_bytes", read)
    value, digest = integrity.json_snapshot(path)
    assert value == {"value": "original"}
    assert digest == hashlib.sha256(raw).hexdigest()


@pytest.mark.parametrize("error", ["timeout", "unavailable", "invalid_response", "invalid_output"])
def test_provider_failure_never_admits_next_case(tmp_path: Path, error: ErrorCode) -> None:
    directory = tmp_path / "run"
    code, provider = run(directory, [ProviderError(error), output()], [case("one"), case("two")])
    manifest = json.loads((directory / "manifest.json").read_text())
    assert code == 1 and len(provider.calls) == 1
    assert manifest["status"] == "stopped_provider_error"
    assert manifest["complete"] is False and manifest["recovery_required"] is True
    assert manifest["case_count"] == 1 and manifest["cases_selected"] == 2
    assert not (directory / "two").exists()


def test_source_commit_rejects_changed_executing_code(tmp_path: Path) -> None:
    for name in (
        "pyproject.toml",
        "requirements.txt",
        "requirements-dev.txt",
        "constraints.txt",
        "docs/evaluation/scenario-report-coverage/contexts.json",
        "tests/generation/evaluation_cases.json",
        "data/sources/mitre_attack/v20.0/manifest.yml",
    ):
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"committed\n")
    (tmp_path / "src").mkdir()
    (tmp_path / "src/module.py").write_bytes(b"modified\n")
    with pytest.raises(ValueError, match="differs"):
        integrity.source_fingerprints(tmp_path, "a" * 40, lambda *_: b"committed\n")


def test_generation_survives_report_write_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    original = runner.write_document

    def write(path: Path, document: dict[str, Any], *, reserve: bool = False) -> None:
        if path.name == "report.json":
            assert (path.parent / "generated-output.json").exists()
            raise OSError("simulated interruption")
        original(path, document, reserve=reserve)

    monkeypatch.setattr(runner, "write_document", write)
    with pytest.raises(OSError, match="simulated"):
        run(tmp_path / "run", [output()])
    assert json.loads((tmp_path / "run/one/generated-output.json").read_text()) == output()
    assert json.loads((tmp_path / "run/manifest.json").read_text())["complete"] is False


def corpus_pin(tmp_path: Path, raw: bytes) -> tuple[Path, Path]:
    corpus = tmp_path / "enterprise-attack.json"
    corpus.write_bytes(raw)
    manifest = yaml.safe_load(runner.CORPUS_MANIFEST.read_text())
    manifest["artifacts"][0].update(sha256=hashlib.sha256(raw).hexdigest(), size_bytes=len(raw))
    pin = tmp_path / "manifest.yml"
    pin.write_text(yaml.safe_dump(manifest))
    return corpus, pin


@pytest.mark.parametrize(
    "raw",
    [b'{"type":"bundle","objects":[],"objects":[]}', b'{"type":"bundle","objects":[],"x":NaN}'],
)
def test_corpus_rejects_ambiguous_json_even_with_matching_hash(tmp_path: Path, raw: bytes) -> None:
    corpus, pin = corpus_pin(tmp_path, raw)
    with pytest.raises(ValueError):
        runner.FrozenCorpus.load(corpus, pin)


def test_corpus_hash_and_normalizer_use_identical_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    raw = (Path(__file__).parents[1] / "fixtures/synthetic_attack_stix.json").read_bytes()
    corpus, pin = corpus_pin(tmp_path, raw)
    original = Path.read_bytes
    reads = []

    def read(path: Path) -> bytes:
        if path == corpus:
            reads.append(path)
            assert len(reads) == 1
            corpus.write_bytes(raw.replace(b"T1059", b"T9998"))
            return raw
        return original(path)

    monkeypatch.setattr(Path, "read_bytes", read)
    result = runner.FrozenCorpus.load(corpus, pin)
    assert result.technique("T1059.001") is not None
    assert result.digest == hashlib.sha256(raw).hexdigest()


def test_durable_sources_preserve_recorded_runtime_fingerprints() -> None:
    root = Path(__file__).parents[2] / "docs/evaluation/scenario-report-coverage"
    archive_root = root / "source-snapshots"
    manifest = json.loads((archive_root / "manifest.json").read_text())
    runs = {
        json.loads((p / "manifest.json").read_text())["metadata"]["source_commit"]: p
        for p in root.glob("run-*")
    }
    for entry in manifest["archives"]:
        raw = (archive_root / entry["archive"]).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == entry["sha256"]
        recorded = json.loads((runs[entry["commit"]] / "manifest.json").read_text())
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
            for name, digest in recorded["metadata"]["source_files"].items():
                stream = archive.extractfile(name)
                assert stream is not None
                assert hashlib.sha256(stream.read()).hexdigest() == digest
            assert archive.getmember("pyproject.toml").isfile()
