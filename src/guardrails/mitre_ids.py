"""Check generated technique IDs against the pinned Enterprise ATT&CK corpus."""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Literal

from knowledge_base.ingest import ATTACK_ID_RE, load_stix_bundle, normalize_attack_patterns
from knowledge_base.paths import MITRE_SOURCE, MITRE_SOURCE_MANIFEST
from knowledge_base.sources import SourceError, load_source_manifest, verify_artifact

TechniqueStatus = Literal["valid", "malformed", "unknown", "inactive"]


@dataclass(frozen=True)
class TechniqueRecord:
    """Official technique metadata compatible with the report corpus registry."""

    id: str
    name: str
    version: str


@dataclass(frozen=True)
class TechniqueValidator:
    """Reusable corpus lookup with the version and digest used for validation."""

    corpus_version: str
    corpus_sha256: str
    active_ids: frozenset[str]
    inactive_ids: frozenset[str]
    techniques: Mapping[str, TechniqueRecord]

    @property
    def version(self) -> str:
        """Version expected by the structured report generator."""
        return self.corpus_version

    @classmethod
    def from_pinned_corpus(
        cls, manifest_path: Path = MITRE_SOURCE_MANIFEST
    ) -> "TechniqueValidator":
        """Load a local corpus once. A missing or unverifiable corpus raises an error."""
        source = load_source_manifest(manifest_path)
        artifact = next(
            (entry for entry in source.artifacts if entry.path == MITRE_SOURCE.name), None
        )
        if source.source_id != "mitre_attack_enterprise" or artifact is None:
            raise SourceError("Expected a pinned Enterprise ATT&CK STIX artifact")
        corpus_path = source.destination_root / artifact.path
        verify_artifact(artifact, corpus_path)
        records = normalize_attack_patterns(
            load_stix_bundle(corpus_path),
            version=source.version,
            dataset_url=artifact.url,
            include_inactive=True,
        )
        active = frozenset(record["attack_id"] for record in records if record["active"])
        if not active:
            raise SourceError("Pinned Enterprise ATT&CK corpus contains no active techniques")
        inactive = frozenset(record["attack_id"] for record in records if not record["active"])
        techniques = MappingProxyType(
            {
                record["attack_id"]: TechniqueRecord(
                    id=record["attack_id"], name=record["name"], version=source.version
                )
                for record in records
                if record["active"]
            }
        )
        return cls(source.version, artifact.sha256, active, inactive, techniques)

    def technique(self, mitre_id: str) -> TechniqueRecord | None:
        """Return an active official technique, or None for an invalid ID."""
        if self.check(mitre_id) != "valid":
            return None
        return self.techniques[mitre_id]

    def check(self, technique_id: object) -> TechniqueStatus:
        """Classify the exact value without rewriting it or inferring a technique."""
        if not isinstance(technique_id, str) or not ATTACK_ID_RE.fullmatch(technique_id):
            return "malformed"
        if technique_id in self.active_ids:
            return "valid"
        if technique_id in self.inactive_ids:
            return "inactive"
        return "unknown"

    def check_all(self, technique_ids: Iterable[object]) -> tuple[TechniqueStatus, ...]:
        """Return one status per report value in its original order."""
        if isinstance(technique_ids, (str, bytes, bytearray)):
            raise TypeError("Expected a collection of technique IDs")
        return tuple(self.check(technique_id) for technique_id in technique_ids)
