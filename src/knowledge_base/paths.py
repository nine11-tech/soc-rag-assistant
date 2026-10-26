"""Canonical repository paths for the knowledge-base pipeline.

Phase 1 centralizes path strings without changing any default behaviour: the
legacy locations stay active until the new dataset layout is verified. Target
constants are defined here so later phases can switch one default at a time.
"""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / "data"

# Stable, versioned files.
SOURCE_CATALOG = DATA / "manifest.yml"
SMOKE_QUERIES = DATA / "indexing" / "smoke_queries.yml"
CHUNK_SCHEMA = ROOT / "docs" / "schemas" / "knowledge-chunk.schema.json"
SIGMA_RECORD_SCHEMA = ROOT / "docs" / "schemas" / "sigma-rule-record.schema.json"

# Current locations kept during the migration and for rollback.
LEGACY_SIGMA_MANIFEST = DATA / "sigma" / "manifest.yml"
LEGACY_MITRE_SOURCE = DATA / "external" / "mitre" / "enterprise-attack-v20.0.json"
LEGACY_NORMALIZED_ATTACK = DATA / "processed" / "mitre_enterprise_active.jsonl"
LEGACY_CHUNKS = DATA / "processed" / "knowledge_chunks.jsonl"
LEGACY_INDEX_MANIFEST = DATA / "processed" / "knowledge_index_manifest.json"
LEGACY_CHROMA = DATA / "processed" / "chroma"

# Target layout (phases 2 to 5).
SOURCES = DATA / "sources"
MITRE_VERSION = "20.0"
MITRE_SOURCE_DIR = SOURCES / "mitre_attack" / f"v{MITRE_VERSION}"
MITRE_SOURCE = MITRE_SOURCE_DIR / "enterprise-attack.json"
MITRE_SOURCE_MANIFEST = MITRE_SOURCE_DIR / "manifest.yml"

SIGMA_SOURCE_ROOT = SOURCES / "sigma"
SIGMA_SOURCE_MANIFEST_NAME = "manifest.yml"
SIGMA_LICENSE_NAME = "LICENSE"

NORMALIZED = DATA / "normalized"
NORMALIZED_MITRE = NORMALIZED / "mitre" / "techniques.jsonl"
NORMALIZED_SIGMA = NORMALIZED / "sigma" / "rules.jsonl"

CHUNKS = DATA / "chunks"
ATTACK_CHUNKS = CHUNKS / "attack_chunks.jsonl"
SIGMA_CHUNKS = CHUNKS / "sigma_chunks.jsonl"

INDEX = DATA / "index"
ACTIVE_INDEX = INDEX / "ACTIVE.json"

_SIGMA_REVISION_RE = re.compile(r"^[0-9a-f]{40}$")
_INDEX_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


def sigma_source_dir(revision: str) -> Path:
    """Return the pinned source directory for one full Sigma Git commit."""
    if not _SIGMA_REVISION_RE.fullmatch(revision):
        raise ValueError(f"Sigma revision must be a 40-character Git commit: {revision!r}")
    return SIGMA_SOURCE_ROOT / revision


def index_dir(index_version: str) -> Path:
    """Return the artifact directory for one index version."""
    if not _INDEX_VERSION_RE.fullmatch(index_version) or index_version in {".", ".."}:
        raise ValueError(f"Invalid index version: {index_version!r}")
    return INDEX / index_version
