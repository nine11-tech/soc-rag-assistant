"""Offline tests for pinned source manifests and atomic artifact fetching."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import yaml
from jsonschema import Draft202012Validator, FormatChecker

from knowledge_base import paths
from knowledge_base.sources import (
    Artifact,
    SourceError,
    check_source,
    default_manifest_paths,
    fetch_artifact,
    load_source_manifest,
    sha256_file,
)

SIGMA_REVISION = "f083329893e4f44869bf7d283c7aa001ad86a0cd"
RULE_PATH = "rules/windows/process_creation/example.yml"
RULE_BYTES = b"title: Example\ndetection:\n  condition: selection\n"


def artifact_payload(
    path: str = RULE_PATH,
    content: bytes = RULE_BYTES,
    **overrides: Any,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "path": path,
        "url": f"https://raw.githubusercontent.com/SigmaHQ/sigma/{SIGMA_REVISION}/{path}",
        "sha256": hashlib.sha256(content).hexdigest(),
    }
    payload.update(overrides)
    return payload


def manifest_payload(
    *,
    artifacts: list[dict[str, Any]] | None = None,
    **overrides: Any,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "manifest_schema_version": 1,
        "source_id": "sigmahq_sigma",
        "source_name": "Test Sigma source",
        "version": f"commit:{SIGMA_REVISION}",
        "source_revision": SIGMA_REVISION,
        "retrieval_date": "2026-10-26",
        "license": {
            "identifier": "DRL-1.1",
            "url": f"https://github.com/SigmaHQ/sigma/blob/{SIGMA_REVISION}/LICENSE",
        },
        "artifacts": artifacts if artifacts is not None else [artifact_payload()],
        "verification_status": "test",
    }
    payload.update(overrides)
    return payload


def write_manifest(path: Path, payload: dict[str, Any]) -> Path:
    path.write_text(yaml.safe_dump(payload, sort_keys=False), encoding="utf-8")
    return path


def fake_downloader(
    content: bytes,
    calls: list[str] | None = None,
) -> Callable[[str, Path, float], Path]:
    def download(url: str, destination_dir: Path, timeout: float) -> Path:
        if calls is not None:
            calls.append(url)
        path = destination_dir / ".fetch-test"
        path.write_bytes(content)
        return path

    return download


def test_valid_manifest_loads(tmp_path: Path) -> None:
    source = load_source_manifest(write_manifest(tmp_path / "manifest.yml", manifest_payload()))

    assert source.source_id == "sigmahq_sigma"
    assert source.version == f"commit:{SIGMA_REVISION}"
    assert source.destination_root == tmp_path
    assert source.artifacts[0].path == RULE_PATH


@pytest.mark.parametrize(
    "bad_path",
    ["/etc/passwd", "../escape.yml", "rules/../../x.yml", "rules\\x.yml", ""],
)
def test_manifest_rejects_unsafe_paths(tmp_path: Path, bad_path: str) -> None:
    payload = manifest_payload(artifacts=[artifact_payload(path=bad_path)])
    with pytest.raises(SourceError):
        load_source_manifest(write_manifest(tmp_path / "manifest.yml", payload))


def test_manifest_rejects_bad_hashes(tmp_path: Path) -> None:
    for bad_hash in ("ABC", "a" * 63, "A" * 64):
        payload = manifest_payload(artifacts=[artifact_payload(sha256=bad_hash)])
        with pytest.raises(SourceError, match="SHA-256"):
            load_source_manifest(write_manifest(tmp_path / "manifest.yml", payload))


@pytest.mark.parametrize(
    "bad_url",
    ["http://raw.githubusercontent.com/x", "https://evil.example/x"],
)
def test_manifest_rejects_untrusted_urls(tmp_path: Path, bad_url: str) -> None:
    payload = manifest_payload(artifacts=[artifact_payload(url=bad_url)])
    with pytest.raises(SourceError, match="https"):
        load_source_manifest(write_manifest(tmp_path / "manifest.yml", payload))


def test_manifest_rejects_duplicate_paths(tmp_path: Path) -> None:
    payload = manifest_payload(
        artifacts=[
            artifact_payload(content=b"one"),
            artifact_payload(content=b"two"),
        ]
    )
    with pytest.raises(SourceError, match="duplicated"):
        load_source_manifest(write_manifest(tmp_path / "manifest.yml", payload))


def test_manifest_rejects_missing_artifacts(tmp_path: Path) -> None:
    payload = manifest_payload(artifacts=[])
    with pytest.raises(SourceError, match="non-empty"):
        load_source_manifest(write_manifest(tmp_path / "manifest.yml", payload))


def test_manifest_rejects_invalid_size(tmp_path: Path) -> None:
    payload = manifest_payload(artifacts=[artifact_payload(size_bytes=0)])
    with pytest.raises(SourceError, match="size_bytes"):
        load_source_manifest(write_manifest(tmp_path / "manifest.yml", payload))


def test_sha256_file(tmp_path: Path) -> None:
    path = tmp_path / "payload.bin"
    path.write_bytes(b"abc")
    assert sha256_file(path) == hashlib.sha256(b"abc").hexdigest()


def test_fetch_artifact_writes_and_is_idempotent(tmp_path: Path) -> None:
    digest = hashlib.sha256(RULE_BYTES).hexdigest()
    artifact = Artifact(
        path=RULE_PATH,
        url=f"https://raw.githubusercontent.com/SigmaHQ/sigma/{SIGMA_REVISION}/{RULE_PATH}",
        sha256=digest,
    )
    calls: list[str] = []

    assert "fetched" in fetch_artifact(
        artifact, tmp_path, downloader=fake_downloader(RULE_BYTES, calls)
    )
    assert (tmp_path / RULE_PATH).read_bytes() == RULE_BYTES
    assert calls == [artifact.url]

    def fail(url: str, destination_dir: Path, timeout: float) -> Path:
        raise AssertionError("must not download an existing verified artifact")

    assert "verified" in fetch_artifact(artifact, tmp_path, downloader=fail)


def test_fetch_artifact_mismatch_leaves_no_partial_file(tmp_path: Path) -> None:
    artifact = Artifact(
        path=RULE_PATH,
        url=f"https://raw.githubusercontent.com/SigmaHQ/sigma/{SIGMA_REVISION}/{RULE_PATH}",
        sha256=hashlib.sha256(b"expected").hexdigest(),
    )
    with pytest.raises(SourceError, match="SHA-256 mismatch"):
        fetch_artifact(artifact, tmp_path, downloader=fake_downloader(b"wrong"))

    assert not (tmp_path / RULE_PATH).exists()
    assert list(tmp_path.rglob(".fetch-*")) == []


def test_check_source_reports_missing_then_ok(tmp_path: Path) -> None:
    source = load_source_manifest(write_manifest(tmp_path / "manifest.yml", manifest_payload()))
    with pytest.raises(SourceError, match="Missing artifact"):
        check_source(source)

    target = tmp_path / RULE_PATH
    target.parent.mkdir(parents=True)
    target.write_bytes(RULE_BYTES)
    assert check_source(source) == [f"ok        {RULE_PATH}"]


def test_real_version_manifests_match_schema_and_loader() -> None:
    schema_path = paths.ROOT / "docs/schemas/source-version-manifest.schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    validator = Draft202012Validator(schema, format_checker=FormatChecker())

    manifest_paths = default_manifest_paths()
    assert len(manifest_paths) == 2
    for manifest_path in manifest_paths:
        payload = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
        validator.validate(payload)
        load_source_manifest(manifest_path)


def test_sigma_version_manifest_matches_selection() -> None:
    selection = yaml.safe_load(paths.LEGACY_SIGMA_MANIFEST.read_text(encoding="utf-8"))
    revision = selection["source"]["revision"]
    version_path = paths.sigma_source_dir(revision) / paths.SIGMA_SOURCE_MANIFEST_NAME
    version = load_source_manifest(version_path)

    expected = {rule["source_path"]: rule["source_sha256"] for rule in selection["rules"]}
    actual = {
        artifact.path: artifact.sha256
        for artifact in version.artifacts
        if artifact.path.endswith(".yml")
    }
    assert actual == expected

    license_artifact = next(
        artifact for artifact in version.artifacts if artifact.path == "LICENSE"
    )
    assert license_artifact.sha256 == selection["source"]["license_sha256"]


def test_catalog_points_to_version_manifests() -> None:
    catalog = yaml.safe_load(paths.SOURCE_CATALOG.read_text(encoding="utf-8"))
    sources = {source["source_id"]: source for source in catalog["sources"]}

    mitre = sources["mitre_attack_enterprise"]
    assert mitre["version_manifest"] == str(paths.MITRE_SOURCE_MANIFEST.relative_to(paths.ROOT))
    assert (
        mitre["checksum"]["official_release_asset_digest"]
        == load_source_manifest(paths.MITRE_SOURCE_MANIFEST).artifacts[0].sha256
    )
    sigma_selection = yaml.safe_load(paths.LEGACY_SIGMA_MANIFEST.read_text(encoding="utf-8"))
    assert (
        sigma_selection["attack_tag_validation"]["corpus_sha256"]
        == mitre["checksum"]["official_release_asset_digest"]
    )

    sigma = sources["sigmahq_sigma"]
    revision = sigma["source_revision"].rsplit(" ", 1)[-1]
    sigma_manifest = paths.sigma_source_dir(revision) / paths.SIGMA_SOURCE_MANIFEST_NAME
    assert sigma["version_manifest"] == str(sigma_manifest.relative_to(paths.ROOT))
