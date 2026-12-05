"""No subprocess, network or model: controlled input/provenance regressions."""

import hashlib
import io
import json
import tarfile
from pathlib import Path
from types import ModuleType, SimpleNamespace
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
        integrity.source_fingerprints(
            tmp_path,
            "a" * 40,
            lambda *_: b"committed\n",
            revision_reader=lambda *_: b"commit",
        )


@pytest.mark.parametrize("kind", [b"tree", b"blob", b"tag"])
def test_source_revision_must_be_commit_object(tmp_path: Path, kind: bytes) -> None:
    def read(*_: Any) -> bytes:
        pytest.fail("Non-commit revisions must fail before reading source files")

    with pytest.raises(ValueError, match="commit object"):
        integrity.source_fingerprints(tmp_path, "a" * 40, read, revision_reader=lambda *_: kind)


@pytest.mark.parametrize(
    "module_name, filename",
    [
        ("generation.prompts.report", "src/generation/prompts/report.py"),
        ("ui", "src/ui/__init__.py"),
        ("ui.helpers", "src/ui/helpers.py"),
        ("observability", "src/observability/__init__.py"),
        ("observability.tracing", "src/observability/tracing.py"),
        ("future_package.module", "src/future_package/module.py"),
        ("standalone", "src/standalone.py"),
        ("scripts.new_tool", "scripts/new_tool.py"),
    ],
)
@pytest.mark.parametrize("location", ["alternative", "outside", "changed", "correct", "missing"])
def test_loaded_module_is_bound_to_its_verified_file(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    location: str,
    module_name: str,
    filename: str,
) -> None:
    tracked = tmp_path / filename
    tracked.parent.mkdir(parents=True)
    tracked.write_bytes(b"verified prompt")
    fingerprints = {filename: hashlib.sha256(tracked.read_bytes()).hexdigest()}
    loaded = tracked
    if location in {"alternative", "outside"}:
        loaded = tmp_path / location / "report.py"
        loaded.parent.mkdir()
        loaded.write_bytes(b"modified prompt")
    elif location == "changed":
        tracked.write_bytes(b"changed after verification")
    module = ModuleType(module_name)
    if location != "missing":
        module.__file__ = str(loaded)
    monkeypatch.setattr(integrity.sys, "modules", {module.__name__: module})
    monkeypatch.setattr(integrity.importlib.metadata, "distributions", lambda: [])
    monkeypatch.setattr(integrity.platform, "platform", lambda: "offline-test")
    if location == "correct":
        assert integrity.execution_environment(tmp_path, fingerprints)["dependencies"] == {}
    else:
        with pytest.raises(ValueError, match="verified source file"):
            integrity.execution_environment(tmp_path, fingerprints)


def test_main_module_resolves_through_its_script_spec(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from importlib.machinery import ModuleSpec

    path = tmp_path / "scripts/tool.py"
    path.parent.mkdir()
    path.write_bytes(b"verified")
    module = ModuleType("__main__")
    module.__file__ = str(path)
    module.__spec__ = ModuleSpec("scripts.tool", loader=None)
    monkeypatch.setattr(integrity.sys, "modules", {"__main__": module})
    monkeypatch.setattr(integrity.platform, "platform", lambda: "offline-test")
    monkeypatch.setattr(integrity.importlib.metadata, "distributions", lambda: [])
    fingerprints = {"scripts/tool.py": hashlib.sha256(path.read_bytes()).hexdigest()}
    assert integrity.execution_environment(tmp_path, fingerprints)["dependencies"] == {}
    path.write_bytes(b"changed")
    with pytest.raises(ValueError, match="verified source file"):
        integrity.execution_environment(tmp_path, fingerprints)


def test_uninventoried_local_module_is_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "src/unverified.py"
    path.parent.mkdir()
    path.write_bytes(b"not verified")
    module = ModuleType("unverified")
    module.__file__ = str(path)
    monkeypatch.setattr(integrity.sys, "modules", {module.__name__: module})
    with pytest.raises(ValueError, match="verified source file"):
        integrity.execution_environment(tmp_path, {})


def test_verified_manifest_snapshot_survives_path_replacement(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    raw = (Path(__file__).parents[1] / "fixtures/synthetic_attack_stix.json").read_bytes()
    corpus, pin = corpus_pin(tmp_path, raw)
    name = "data/sources/mitre_attack/v20.0/manifest.yml"
    tracked = tmp_path / name
    tracked.parent.mkdir(parents=True)
    tracked.write_bytes(pin.read_bytes())
    committed = {name: tracked.read_bytes()}
    for filename in (
        "pyproject.toml",
        "requirements.txt",
        "requirements-dev.txt",
        "constraints.txt",
        "docs/evaluation/scenario-report-coverage/contexts.json",
        "tests/generation/evaluation_cases.json",
    ):
        path = tmp_path / filename
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"{}")
        committed[filename] = b"{}"
    snapshots: dict[str, bytes] = {}
    fingerprints = integrity.source_fingerprints(
        tmp_path,
        "a" * 40,
        lambda _, __, filename: committed[filename],
        revision_reader=lambda *_: b"commit",
        snapshots=snapshots,
    )
    replacement = yaml.safe_load(pin.read_bytes())
    replacement["artifacts"][0]["sha256"] = "0" * 64
    tracked.write_text(yaml.safe_dump(replacement))

    def no_reopen(path: Path) -> bytes:
        assert path != tracked, "Verified manifest must not be reopened"
        return raw

    monkeypatch.setattr(Path, "read_bytes", no_reopen)
    result = runner.FrozenCorpus.load(corpus, tracked, manifest_bytes=snapshots[name])
    assert result.technique("T1059.001") is not None
    assert hashlib.sha256(snapshots[name]).hexdigest() == fingerprints[name]


def test_replacement_manifest_cannot_authorize_replacement_corpus(tmp_path: Path) -> None:
    raw = (Path(__file__).parents[1] / "fixtures/synthetic_attack_stix.json").read_bytes()
    corpus, pin = corpus_pin(tmp_path, raw)
    verified = pin.read_bytes()
    changed = raw.replace(b"T1059", b"T9998")
    corpus_pin(tmp_path, changed)
    with pytest.raises(runner.SourceError, match="SHA-256 mismatch"):
        runner.FrozenCorpus.load(corpus, pin, manifest_bytes=verified)


def test_cli_consumes_verified_manifest_despite_replacement(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    raw = (Path(__file__).parents[1] / "fixtures/synthetic_attack_stix.json").read_bytes()
    corpus, pin = corpus_pin(tmp_path, raw)
    verified = pin.read_bytes()
    monkeypatch.setattr(runner, "ROOT", tmp_path)
    monkeypatch.setattr(runner, "CORPUS_MANIFEST", pin)

    def verify(root: Path, commit: str, *, snapshots: dict[str, bytes]) -> dict[str, str]:
        name = pin.relative_to(root).as_posix()
        snapshots[name] = verified
        corpus_pin(tmp_path, raw.replace(b"T1059", b"T9998"))
        return {name: hashlib.sha256(verified).hexdigest()}

    monkeypatch.setattr(runner, "source_fingerprints", verify)
    monkeypatch.setattr(runner, "execution_environment", lambda *_: {})
    monkeypatch.setattr(runner, "sha256", lambda _: runner.MODEL_SHA256)
    monkeypatch.setattr(
        runner, "load_settings_with_timeout", lambda _: SimpleNamespace(provider="llama_cpp")
    )
    monkeypatch.setattr(
        integrity.sys,
        "argv",
        [
            "generate_scenario_reports",
            "--corpus",
            str(corpus),
            "--model-file",
            "model.gguf",
            "--source-commit",
            "a" * 40,
            "--runtime-version",
            "synthetic",
            "--runtime-image",
            "synthetic",
        ],
    )
    with pytest.raises(runner.SourceError, match="SHA-256 mismatch"):
        runner.main()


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
