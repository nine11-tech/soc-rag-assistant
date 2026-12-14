"""Offline checks for the proposed evaluation snapshot."""

from __future__ import annotations

import hashlib
import importlib.util
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "check_eval_manifest", ROOT / "scripts/check_eval_manifest.py"
)
assert SPEC and SPEC.loader
module = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(module)


def test_proposal_matches_repository() -> None:
    assert module.check(ROOT / "reports/eval-manifest.yml") == []


def test_stale_mapping_digest_is_rejected(tmp_path: Path) -> None:
    data = yaml.safe_load((ROOT / "reports/eval-manifest.yml").read_text(encoding="utf-8"))
    data["endpoint_candidate"]["mapping_sha256_exact"] = "0" * 64
    manifest = tmp_path / "manifest.yml"
    manifest.write_text(yaml.safe_dump(data), encoding="utf-8")
    assert any("mapping_sha256_exact" in error for error in module.check(manifest))


def test_mapping_exact_blob_and_checkout_conventions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    blob = b'{"example": true}\n'
    target = tmp_path / module.MAPPING_PATH
    target.parent.mkdir(parents=True)
    scope = {"file": module.MAPPING_PATH, "byte_convention": "git_blob_lf_from_uniform_checkout"}
    candidate = {
        "mapping_sha256_exact": hashlib.sha256(blob).hexdigest(),
        "mapping_identity_scope": scope,
    }
    monkeypatch.setattr(module, "ROOT", tmp_path)
    target.write_bytes(blob)
    assert module.check_mapping_identity(candidate) == []
    target.write_bytes(blob.replace(b"\n", b"\r\n"))
    assert module.check_mapping_identity(candidate) == []
    candidate["mapping_sha256_exact"] = hashlib.sha256(target.read_bytes()).hexdigest()
    assert any("hash mismatch" in error for error in module.check_mapping_identity(candidate))
    candidate["mapping_sha256_exact"] = hashlib.sha256(blob).hexdigest()
    target.write_bytes(b"changed\r\n")
    assert any("hash mismatch" in error for error in module.check_mapping_identity(candidate))
    target.write_bytes(b"one\r\ntwo\n")
    assert any("mixed" in error for error in module.check_mapping_identity(candidate))
    scope["byte_convention"] = "checkout"
    assert any("designate" in error for error in module.check_mapping_identity(candidate))


def test_tampering_and_unapproved_freeze_are_rejected(tmp_path: Path) -> None:
    data = yaml.safe_load((ROOT / "reports/eval-manifest.yml").read_text(encoding="utf-8"))
    data["files"]["data/benchmark/manifest.csv"] = "0" * 64
    data["status"] = "frozen"
    manifest = tmp_path / "manifest.yml"
    manifest.write_text(yaml.safe_dump(data), encoding="utf-8")
    errors = module.check(manifest)
    assert any("hash mismatch" in error for error in errors)
    assert any("only proposed" in error for error in errors)


def test_valid_proposal_is_not_freeze_ready() -> None:
    manifest = ROOT / "reports/eval-manifest.yml"
    assert module.check(manifest) == []
    blockers = module.freeze_blockers(manifest)
    assert any("gold_policy: pending" in blocker for blocker in blockers)
    assert any("actual_runtime_and_assets: pending" in blocker for blocker in blockers)
    assert any("independent verification" in blocker for blocker in blockers)


def test_missing_obligation_and_claimed_verification_fail_closed(tmp_path: Path) -> None:
    data = yaml.safe_load((ROOT / "reports/eval-manifest.yml").read_text(encoding="utf-8"))
    manifest = tmp_path / "manifest.yml"
    del data["freeze_requirements"]["gold_policy"]
    manifest.write_text(yaml.safe_dump(data), encoding="utf-8")
    assert any("gold_policy" in error for error in module.check(manifest))
    data = yaml.safe_load((ROOT / "reports/eval-manifest.yml").read_text(encoding="utf-8"))
    for requirement in data["freeze_requirements"].values():
        requirement["status"] = "verified"
    manifest.write_text(yaml.safe_dump(data), encoding="utf-8")
    assert module.check(manifest) == []
    assert any("independent verification" in error for error in module.freeze_blockers(manifest))
