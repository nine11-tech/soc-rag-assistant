"""Tests for exposing verified Sigma retrieval metadata safely."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from knowledge_base.linker import LinkerError, link_sigma_hit

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "data" / "sigma" / "manifest.yml"


def test_sigma_hit_exposes_verified_metadata_tags_versions_and_pinned_links() -> None:
    hit = link_sigma_hit("ca2092a1-c273-4878-9b4b-0d60115bf5ea")

    assert hit.title == "Suspicious Encoded PowerShell Command Line"
    assert hit.tags == ("T1059.001",)
    assert hit.source_revision == "f083329893e4f44869bf7d283c7aa001ad86a0cd"
    assert hit.source_version == f"commit:{hit.source_revision}"
    assert hit.attack_tag_corpus_version == "20.0"
    assert hit.verification_status == "verified_candidate_not_executed"
    assert hit.limitations
    assert [link.label for link in hit.permitted_links] == [
        "Sigma rule source",
        "Sigma repository license",
        "MITRE ATT&CK T1059.001",
    ]
    assert all(hit.source_revision in link.url for link in hit.permitted_links[:2])
    assert hit.permitted_links[2].url == "https://attack.mitre.org/techniques/T1059/001/"


def test_sigma_hit_without_events_is_never_presented_as_a_detection() -> None:
    hit = link_sigma_hit("a18dd26b-6450-46de-8c91-9659150cf088")

    assert hit.associated_event_ids == ()
    assert hit.detection_status == "not_evaluated"
    assert "not proof" in hit.evidence_notice


def test_associated_events_require_evaluation_instead_of_claiming_a_match() -> None:
    hit = link_sigma_hit("92626ddd-662c-49e3-ac59-f6535f12d189", associated_event_ids=("event-42",))

    assert hit.associated_event_ids == ("event-42",)
    assert hit.detection_status == "rule_evaluation_required"
    assert "not proof" in hit.evidence_notice


def test_rejects_unpinned_or_unpermitted_rule_links(tmp_path: Path) -> None:
    manifest = yaml.safe_load(MANIFEST.read_text(encoding="utf-8"))
    manifest["rules"][0]["source_url"] = "https://example.com/rule.yml"
    path = tmp_path / "manifest.yml"
    path.write_text(yaml.safe_dump(manifest), encoding="utf-8")

    with pytest.raises(LinkerError, match="permitted pinned source link"):
        link_sigma_hit("ca2092a1-c273-4878-9b4b-0d60115bf5ea", manifest_path=path)


def test_rejects_rule_tags_if_the_manifest_labels_them_as_evidence(tmp_path: Path) -> None:
    manifest = yaml.safe_load(MANIFEST.read_text(encoding="utf-8"))
    manifest["rules"][0]["attack_tags_are_evidence"] = True
    path = tmp_path / "manifest.yml"
    path.write_text(yaml.safe_dump(manifest), encoding="utf-8")

    with pytest.raises(LinkerError, match="non-evidence"):
        link_sigma_hit("ca2092a1-c273-4878-9b4b-0d60115bf5ea", manifest_path=path)


def test_rejects_missing_non_evidence_tag_marker(tmp_path: Path) -> None:
    manifest = yaml.safe_load(MANIFEST.read_text(encoding="utf-8"))
    del manifest["rules"][0]["attack_tags_are_evidence"]
    path = tmp_path / "manifest.yml"
    path.write_text(yaml.safe_dump(manifest), encoding="utf-8")

    with pytest.raises(LinkerError, match="non-evidence"):
        link_sigma_hit("ca2092a1-c273-4878-9b4b-0d60115bf5ea", manifest_path=path)


def test_rejects_branch_revisions_and_wrong_revision_types(tmp_path: Path) -> None:
    manifest = yaml.safe_load(MANIFEST.read_text(encoding="utf-8"))
    manifest["source"]["revision"] = "master"
    path = tmp_path / "manifest.yml"
    path.write_text(yaml.safe_dump(manifest), encoding="utf-8")

    with pytest.raises(LinkerError, match="pinned 40-character Git commit"):
        link_sigma_hit("ca2092a1-c273-4878-9b4b-0d60115bf5ea", manifest_path=path)

    manifest["source"]["revision"] = "f083329893e4f44869bf7d283c7aa001ad86a0cd"
    manifest["source"]["revision_type"] = "branch"
    path.write_text(yaml.safe_dump(manifest), encoding="utf-8")

    with pytest.raises(LinkerError, match="pinned 40-character Git commit"):
        link_sigma_hit("ca2092a1-c273-4878-9b4b-0d60115bf5ea", manifest_path=path)


def test_rejects_invalid_attack_id_and_unverified_rule(tmp_path: Path) -> None:
    manifest = yaml.safe_load(MANIFEST.read_text(encoding="utf-8"))
    manifest["rules"][0]["upstream_attack_technique_ids"] = ["../../evil?x=1"]
    path = tmp_path / "manifest.yml"
    path.write_text(yaml.safe_dump(manifest), encoding="utf-8")

    with pytest.raises(LinkerError, match="Invalid MITRE ATT&CK technique ID"):
        link_sigma_hit("ca2092a1-c273-4878-9b4b-0d60115bf5ea", manifest_path=path)

    manifest["rules"][0]["upstream_attack_technique_ids"] = ["T1059.001"]
    manifest["rules"][0]["verification_status"] = "unverified"
    path.write_text(yaml.safe_dump(manifest), encoding="utf-8")

    with pytest.raises(LinkerError, match="not a verified candidate"):
        link_sigma_hit("ca2092a1-c273-4878-9b4b-0d60115bf5ea", manifest_path=path)


def test_rejects_unsupported_rule_status_and_string_event_ids(tmp_path: Path) -> None:
    with pytest.raises(LinkerError, match="not a string"):
        link_sigma_hit("ca2092a1-c273-4878-9b4b-0d60115bf5ea", associated_event_ids="event-1")

    manifest = yaml.safe_load(MANIFEST.read_text(encoding="utf-8"))
    manifest["rules"][0]["status"] = "deprecated"
    path = tmp_path / "manifest.yml"
    path.write_text(yaml.safe_dump(manifest), encoding="utf-8")

    with pytest.raises(LinkerError, match="Unsupported Sigma rule status"):
        link_sigma_hit("ca2092a1-c273-4878-9b4b-0d60115bf5ea", manifest_path=path)
