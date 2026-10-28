"""Link verified knowledge-source metadata without asserting detections.

Sigma manifests describe candidate rules and their upstream metadata.  A search
hit therefore exposes provenance and ATT&CK tags as references only.  It never
means that a rule matched an alert, nor that a technique occurred.  Callers
must supply observed event identifiers and perform a rule evaluation before
they can make a detection claim.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_SIGMA_MANIFEST = ROOT / "data" / "sigma" / "manifest.yml"
SIGMA_REPOSITORY_HOST = "github.com"
SIGMA_REPOSITORY_PATH = "/SigmaHQ/sigma/"
MITRE_TECHNIQUE_URL = "https://attack.mitre.org/techniques/{technique_id}/"
ATTACK_ID_RE = re.compile(r"^T[0-9]{4}(?:\.[0-9]{3})?$")
GIT_COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
VERIFIED_RULE_STATUS = "verified_candidate_not_executed"
SUPPORTED_RULE_STATUSES = frozenset({"stable", "test"})


class LinkerError(ValueError):
    """Raised when verified metadata cannot be safely linked."""


@dataclass(frozen=True)
class PermittedLink:
    """A link whose origin and revision were verified by the manifest."""

    label: str
    url: str


@dataclass(frozen=True)
class SigmaSearchHit:
    """Verified Sigma metadata presented for one retrieved rule.

    ``detection_status`` deliberately never reports a match.  With no linked
    events it is ``not_evaluated``; with event identifiers it is
    ``rule_evaluation_required``.  The caller still needs the rule content and
    an evaluation result before treating the rule as a detection.
    """

    rule_id: str
    title: str
    scenario_id: str
    tags: tuple[str, ...]
    source_id: str
    source_revision: str
    source_version: str
    rule_status: str
    rule_level: str
    verification_status: str
    limitations: tuple[str, ...]
    attack_tag_corpus: str
    attack_tag_corpus_version: str
    permitted_links: tuple[PermittedLink, ...]
    associated_event_ids: tuple[str, ...]
    detection_status: str
    evidence_notice: str

    def as_dict(self) -> dict[str, Any]:
        """Return JSON-ready metadata while retaining the safety fields."""

        return asdict(self)


def _read_manifest(path: Path) -> Mapping[str, Any]:
    try:
        value = yaml.safe_load(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise LinkerError(f"Cannot read Sigma manifest {path}: {exc}") from exc
    except yaml.YAMLError as exc:
        raise LinkerError(f"Invalid YAML in Sigma manifest {path}: {exc}") from exc
    if not isinstance(value, Mapping):
        raise LinkerError("Sigma manifest must be a mapping")
    return value


def _required_mapping(value: object, field: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise LinkerError(f"Sigma manifest {field} must be a mapping")
    return value


def _required_text(value: object, field: str) -> str:
    if not isinstance(value, str) or not value:
        raise LinkerError(f"Sigma manifest {field} must be non-empty text")
    return value


def _required_text_list(value: object, field: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not value:
        raise LinkerError(f"Sigma manifest {field} must be a non-empty array")
    return tuple(_required_text(item, f"{field} item") for item in value)


def _permitted_source_url(source_url: str, revision: str, source_path: str) -> bool:
    parsed = urlparse(source_url)
    expected_path = f"{SIGMA_REPOSITORY_PATH}blob/{revision}/{source_path}"
    return (
        parsed.scheme == "https"
        and parsed.netloc == SIGMA_REPOSITORY_HOST
        and parsed.path == expected_path
        and not parsed.params
        and not parsed.query
        and not parsed.fragment
    )


def _permitted_license_url(license_url: str, revision: str) -> bool:
    parsed = urlparse(license_url)
    return (
        parsed.scheme == "https"
        and parsed.netloc == SIGMA_REPOSITORY_HOST
        and parsed.path == f"{SIGMA_REPOSITORY_PATH}blob/{revision}/LICENSE"
        and not parsed.params
        and not parsed.query
        and not parsed.fragment
    )


def _attack_links(technique_ids: Sequence[str]) -> tuple[PermittedLink, ...]:
    links: list[PermittedLink] = []
    for technique_id in technique_ids:
        if not ATTACK_ID_RE.fullmatch(technique_id):
            raise LinkerError(f"Invalid MITRE ATT&CK technique ID {technique_id!r}")
        links.append(
            PermittedLink(
                label=f"MITRE ATT&CK {technique_id}",
                url=MITRE_TECHNIQUE_URL.format(technique_id=technique_id.replace(".", "/")),
            )
        )
    return tuple(links)


def link_sigma_hit(
    rule_id: str,
    *,
    associated_event_ids: Sequence[str] = (),
    manifest_path: Path = DEFAULT_SIGMA_MANIFEST,
) -> SigmaSearchHit:
    """Expose a verified Sigma candidate rule and permitted source links.

    The returned object is safe to show with a retrieval result.  It is not a
    detection result: empty ``associated_event_ids`` produce ``not_evaluated``;
    non-empty identifiers only express the need to evaluate the rule.
    """

    if not isinstance(rule_id, str) or not rule_id:
        raise LinkerError("rule_id must be non-empty text")
    if isinstance(associated_event_ids, str):
        raise LinkerError("associated_event_ids must be a sequence of IDs, not a string")
    event_ids = tuple(associated_event_ids)
    if any(not isinstance(event_id, str) or not event_id for event_id in event_ids):
        raise LinkerError("associated_event_ids must contain non-empty text")

    manifest = _read_manifest(manifest_path)
    source = _required_mapping(manifest.get("source"), "source")
    validation = _required_mapping(manifest.get("attack_tag_validation"), "attack_tag_validation")
    revision = _required_text(source.get("revision"), "source.revision")
    if source.get("revision_type") != "git_commit" or not GIT_COMMIT_RE.fullmatch(revision):
        raise LinkerError("Sigma source must use a pinned 40-character Git commit revision")
    source_url = _required_text(source.get("repository_url"), "source.repository_url")
    license_url = _required_text(source.get("license_url"), "source.license_url")
    if source_url != "https://github.com/SigmaHQ/sigma":
        raise LinkerError("Sigma source repository is not permitted")
    if not _permitted_license_url(license_url, revision):
        raise LinkerError("Sigma license URL is not a permitted pinned source link")

    rules = manifest.get("rules")
    if not isinstance(rules, list):
        raise LinkerError("Sigma manifest rules must be an array")
    matching_rules = [
        rule for rule in rules if isinstance(rule, Mapping) and rule.get("rule_id") == rule_id
    ]
    if len(matching_rules) != 1:
        raise LinkerError(f"Expected exactly one Sigma rule with id {rule_id!r}")
    rule = matching_rules[0]
    rule_source_url = _required_text(rule.get("source_url"), "rule.source_url")
    rule_source_path = _required_text(rule.get("source_path"), "rule.source_path")
    if not _permitted_source_url(rule_source_url, revision, rule_source_path):
        raise LinkerError("Sigma rule URL is not a permitted pinned source link")
    if rule.get("attack_tags_are_evidence") is not False:
        raise LinkerError("Sigma attack tags must be explicitly marked as non-evidence")
    verification_status = _required_text(
        rule.get("verification_status"), "rule.verification_status"
    )
    if verification_status != VERIFIED_RULE_STATUS:
        raise LinkerError("Sigma rule is not a verified candidate")
    rule_status = _required_text(rule.get("status"), "rule.status")
    if rule_status not in SUPPORTED_RULE_STATUSES:
        raise LinkerError(f"Unsupported Sigma rule status {rule_status!r}")

    technique_ids = rule.get("upstream_attack_technique_ids")
    tags = _required_text_list(technique_ids, "rule upstream_attack_technique_ids")
    links = (
        PermittedLink(label="Sigma rule source", url=rule_source_url),
        PermittedLink(label="Sigma repository license", url=license_url),
        *_attack_links(tags),
    )
    detection_status = "rule_evaluation_required" if event_ids else "not_evaluated"
    return SigmaSearchHit(
        rule_id=rule_id,
        title=_required_text(rule.get("title"), "rule.title"),
        scenario_id=_required_text(rule.get("scenario_id"), "rule.scenario_id"),
        tags=tags,
        source_id=_required_text(source.get("source_id"), "source.source_id"),
        source_revision=revision,
        source_version=f"commit:{revision}",
        rule_status=rule_status,
        rule_level=_required_text(rule.get("level"), "rule.level"),
        verification_status=verification_status,
        limitations=_required_text_list(rule.get("limitations"), "rule.limitations"),
        attack_tag_corpus=_required_text(validation.get("corpus"), "attack_tag_validation.corpus"),
        attack_tag_corpus_version=_required_text(
            validation.get("corpus_version"), "attack_tag_validation.corpus_version"
        ),
        permitted_links=links,
        associated_event_ids=event_ids,
        detection_status=detection_status,
        evidence_notice=(
            "This Sigma search hit is verified rule metadata and is not proof that the rule "
            "matched, that a detection occurred, or that an ATT&CK technique occurred."
        ),
    )
