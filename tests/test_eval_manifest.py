"""Offline checks for the proposed evaluation snapshot."""

from __future__ import annotations

import importlib.util
from pathlib import Path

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


def test_tampering_and_unapproved_freeze_are_rejected(tmp_path: Path) -> None:
    data = yaml.safe_load((ROOT / "reports/eval-manifest.yml").read_text(encoding="utf-8"))
    data["files"]["data/benchmark/manifest.csv"] = "0" * 64
    data["status"] = "frozen"
    manifest = tmp_path / "manifest.yml"
    manifest.write_text(yaml.safe_dump(data), encoding="utf-8")
    errors = module.check(manifest)
    assert any("hash mismatch" in error for error in errors)
    assert any("only proposed" in error for error in errors)
