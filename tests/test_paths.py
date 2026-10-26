"""Path constants and ignore-rule invariants for the dataset migration."""

from __future__ import annotations

from pathlib import Path

import pytest

from knowledge_base import paths

ROOT = Path(__file__).resolve().parents[1]


def test_repository_root_is_detected() -> None:
    assert paths.ROOT == ROOT
    assert (paths.ROOT / "pyproject.toml").is_file()


def test_all_static_paths_are_under_the_repository_root() -> None:
    candidates = [
        paths.SOURCE_CATALOG,
        paths.SMOKE_QUERIES,
        paths.CHUNK_SCHEMA,
        paths.SIGMA_RECORD_SCHEMA,
        paths.LEGACY_SIGMA_MANIFEST,
        paths.LEGACY_MITRE_SOURCE,
        paths.LEGACY_NORMALIZED_ATTACK,
        paths.LEGACY_CHUNKS,
        paths.LEGACY_INDEX_MANIFEST,
        paths.LEGACY_CHROMA,
        paths.MITRE_SOURCE_DIR,
        paths.MITRE_SOURCE,
        paths.MITRE_SOURCE_MANIFEST,
        paths.SIGMA_SOURCE_ROOT,
        paths.NORMALIZED_MITRE,
        paths.NORMALIZED_SIGMA,
        paths.ATTACK_CHUNKS,
        paths.SIGMA_CHUNKS,
        paths.INDEX,
        paths.ACTIVE_INDEX,
    ]
    for path in candidates:
        assert path.is_relative_to(paths.ROOT)


def test_legacy_and_target_paths_are_distinct() -> None:
    pairs = [
        (paths.LEGACY_MITRE_SOURCE, paths.MITRE_SOURCE),
        (paths.LEGACY_NORMALIZED_ATTACK, paths.NORMALIZED_MITRE),
        (paths.LEGACY_CHUNKS, paths.ATTACK_CHUNKS),
        (paths.LEGACY_INDEX_MANIFEST, paths.INDEX),
        (paths.LEGACY_CHROMA, paths.INDEX),
    ]
    for legacy, target in pairs:
        assert legacy != target


def test_sigma_source_dir_requires_full_commit() -> None:
    revision = "f083329893e4f44869bf7d283c7aa001ad86a0cd"
    assert paths.sigma_source_dir(revision) == paths.SIGMA_SOURCE_ROOT / revision
    for bad in ("master", "f083329", "../escape", ""):
        with pytest.raises(ValueError):
            paths.sigma_source_dir(bad)


def test_index_dir_rejects_unsafe_versions() -> None:
    assert paths.index_dir("idx-abc123") == paths.INDEX / "idx-abc123"
    for bad in ("", ".", "..", "../escape", "a/b"):
        with pytest.raises(ValueError):
            paths.index_dir(bad)


def test_gitignore_keeps_manifests_and_licence_only() -> None:
    patterns = {
        line.strip()
        for line in (paths.ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    }
    assert {
        "data/sources/**/*.json",
        "data/sources/**/*.yml",
        "data/normalized/**/*.jsonl",
        "data/chunks/**/*.jsonl",
        "data/index/**",
        "!data/sources/**/manifest.yml",
        "!data/sources/**/LICENSE",
    } <= patterns
    # The active pointer is generated locally: never re-include it in Git.
    assert "!data/index/ACTIVE.json" not in patterns
