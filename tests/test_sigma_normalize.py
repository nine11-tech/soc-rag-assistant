"""Unit and integration tests for Sigma rule normalization."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from knowledge_base import paths
from knowledge_base.sigma import (
    SigmaError,
    main,
    normalize_source,
    serialize_records,
    validate_records,
)

REVISION = "a" * 40
RULE_ID = "11111111-1111-4111-8111-111111111111"
RULE_PATH = "rules/windows/process_creation/synthetic.yml"
RULE_URL = f"https://github.com/SigmaHQ/sigma/blob/{REVISION}/{RULE_PATH}"
DOWNLOAD_URL = f"https://raw.githubusercontent.com/SigmaHQ/sigma/{REVISION}/{RULE_PATH}"

RULE_YAML = f"""title: Synthetic Encoded PowerShell
id: {RULE_ID}
status: test
description: |
  Detects a synthetic encoded command.
references:
  - https://example.org/rule
author: Test Author
date: 2024-01-02
modified: 2025-03-04
tags:
  - attack.execution
  - attack.t1059.001
  - car.2024-01-001
logsource:
  product: windows
  category: process_creation
detection:
  selection_img:
    - Image|endswith:
        - '\\powershell.exe'
    - OriginalFileName: 'PowerShell.EXE'
  selection_cli:
    # synthetic comment kept as source data
    CommandLine|contains: ' -enc'
  filter_signed:
    Signed: true
  condition: selection_img and selection_cli and not filter_signed
falsepositives:
  - Synthetic false positive.
level: high
related:
  - id: 22222222-2222-4222-8222-222222222222
    type: derived
"""


def selection_rule(**overrides: Any) -> dict[str, Any]:
    rule: dict[str, Any] = {
        "scenario_id": "SC-01",
        "scenario": "suspicious_powershell",
        "rule_id": RULE_ID,
        "title": "Synthetic Encoded PowerShell",
        "source_path": RULE_PATH,
        "source_url": RULE_URL,
        "source_sha256": hashlib.sha256(RULE_YAML.encode("utf-8")).hexdigest(),
        "status": "test",
        "level": "high",
        "logsource": {"product": "windows", "category": "process_creation"},
        "required_fields": ["CommandLine"],
        "alternative_fields": [["Image", "OriginalFileName"]],
        "filter_only_fields": ["Signed"],
        "upstream_attack_technique_ids": ["T1059.001"],
        "verification_status": "verified_candidate_not_executed",
        "scenario_fit": "Synthetic fit.",
        "limitations": ["Synthetic limitation."],
    }
    rule.update(overrides)
    return rule


def write_fixture(
    tmp_path: Path,
    *,
    rule_text: str = RULE_YAML,
    rules: list[dict[str, Any]] | None = None,
) -> tuple[Path, Path]:
    source_dir = tmp_path / "source"
    rule_path = source_dir / RULE_PATH
    rule_path.parent.mkdir(parents=True)
    rule_path.write_text(rule_text, encoding="utf-8", newline="\n")
    digest = hashlib.sha256(rule_path.read_bytes()).hexdigest()

    version = {
        "manifest_schema_version": 1,
        "source_id": "sigmahq_sigma",
        "source_name": "SigmaHQ main rule repository",
        "version": f"commit:{REVISION}",
        "source_revision": REVISION,
        "retrieval_date": "2026-10-26",
        "license": {
            "identifier": "DRL-1.1",
            "url": f"https://github.com/SigmaHQ/sigma/blob/{REVISION}/LICENSE",
        },
        "artifacts": [
            {
                "path": RULE_PATH,
                "url": DOWNLOAD_URL,
                "sha256": digest,
            }
        ],
        "verification_status": "test",
    }
    (source_dir / "manifest.yml").write_text(
        yaml.safe_dump(version, sort_keys=False), encoding="utf-8"
    )

    selection = {
        "manifest_schema_version": 1,
        "ticket": "S2-05",
        "selection_date": "2026-10-26",
        "purpose": "Synthetic test selection.",
        "source": {
            "source_id": "sigmahq_sigma",
            "repository_url": "https://github.com/SigmaHQ/sigma",
            "revision": REVISION,
            "revision_type": "git_commit",
            "inherited_license": "DRL-1.1",
            "license_url": f"https://github.com/SigmaHQ/sigma/blob/{REVISION}/LICENSE",
            "license_sha256": "b" * 64,
            "individual_rule_license_present": False,
            "verification_status": "verified_exact_checkout",
        },
        "attack_tag_validation": {
            "corpus": "Synthetic ATT&CK",
            "corpus_version": "20.0",
            "corpus_sha256": "c" * 64,
            "status": "all_selected_technique_tags_exist_in_frozen_corpus",
            "warning": "Synthetic warning.",
        },
        "selection_policy": {
            "allowed_statuses": ["stable", "test"],
            "rule_content_committed": False,
            "match_claim_requires_rule_evaluation": True,
            "technique_claim_requires_independent_alert_evidence": True,
        },
        "rules": rules if rules is not None else [selection_rule()],
    }
    selection_path = tmp_path / "selection.yml"
    selection_path.write_text(yaml.safe_dump(selection, sort_keys=False), encoding="utf-8")
    return selection_path, source_dir


def test_normalizes_fields_and_preserves_detection(tmp_path: Path) -> None:
    selection_path, source_dir = write_fixture(tmp_path)
    records = normalize_source(selection_path, source_dir=source_dir)
    assert len(records) == 1
    record = records[0]

    assert record["rule_id"] == RULE_ID
    assert record["title"] == "Synthetic Encoded PowerShell"
    assert record["status"] == "test"
    assert record["level"] == "high"
    assert record["author"] == "Test Author"
    assert record["date"] == "2024-01-02"
    assert record["modified"] == "2025-03-04"
    assert record["logsource"] == {"product": "windows", "category": "process_creation"}
    assert record["tags"] == [
        "attack.execution",
        "attack.t1059.001",
        "car.2024-01-001",
    ]
    assert record["upstream_attack_technique_ids"] == ["T1059.001"]
    assert record["falsepositives"] == ["Synthetic false positive."]
    assert record["references"] == ["https://example.org/rule"]
    assert record["related"] == [{"id": "22222222-2222-4222-8222-222222222222", "type": "derived"}]
    assert record["required_fields"] == ["CommandLine"]
    assert record["alternative_fields"] == [["Image", "OriginalFileName"]]
    assert record["filter_only_fields"] == ["Signed"]
    assert record["detected_fields"] == ["CommandLine", "Image", "OriginalFileName", "Signed"]
    assert record["scenario_id"] == "SC-01"
    assert record["content_completeness"] == "full"
    assert record["source_version"] == f"commit:{REVISION}"
    assert record["source_sha256"] == hashlib.sha256(RULE_YAML.encode("utf-8")).hexdigest()
    assert (
        record["rule_content_sha256"]
        == hashlib.sha256(record["detection_raw"].encode("utf-8")).hexdigest()
    )
    assert "synthetic comment kept as source data" in record["detection_raw"]
    assert record["condition"] == ("selection_img and selection_cli and not filter_signed")
    validate_records(records)


def test_serialization_is_deterministic(tmp_path: Path) -> None:
    selection_path, source_dir = write_fixture(tmp_path)
    first = normalize_source(selection_path, source_dir=source_dir)
    second = normalize_source(selection_path, source_dir=source_dir)
    assert serialize_records(first) == serialize_records(second)


def test_missing_condition_is_rejected(tmp_path: Path) -> None:
    broken = RULE_YAML.replace(
        "  condition: selection_img and selection_cli and not filter_signed\n", ""
    )
    selection_path, source_dir = write_fixture(tmp_path, rule_text=broken)
    with pytest.raises(SigmaError, match="condition"):
        normalize_source(selection_path, source_dir=source_dir)


def test_unknown_condition_selection_is_rejected(tmp_path: Path) -> None:
    broken = RULE_YAML.replace(
        "condition: selection_img and selection_cli and not filter_signed",
        "condition: missing_selection",
    )
    selection_path, source_dir = write_fixture(tmp_path, rule_text=broken)
    with pytest.raises(SigmaError, match="unknown selection"):
        normalize_source(selection_path, source_dir=source_dir)


def test_condition_wildcard_without_match_is_rejected(tmp_path: Path) -> None:
    broken = RULE_YAML.replace(
        "condition: selection_img and selection_cli and not filter_signed",
        "condition: missing_*",
    )
    selection_path, source_dir = write_fixture(tmp_path, rule_text=broken)
    with pytest.raises(SigmaError, match="no selection matches"):
        normalize_source(selection_path, source_dir=source_dir)


def test_curated_field_mismatch_is_rejected(tmp_path: Path) -> None:
    selection_path, source_dir = write_fixture(
        tmp_path, rules=[selection_rule(required_fields=["NotPresent"])]
    )
    with pytest.raises(SigmaError, match="absent from positive selections"):
        normalize_source(selection_path, source_dir=source_dir)


def test_filter_only_field_mismatch_is_rejected(tmp_path: Path) -> None:
    selection_path, source_dir = write_fixture(
        tmp_path, rules=[selection_rule(filter_only_fields=["Image"])]
    )
    with pytest.raises(SigmaError, match="absent from filter selections"):
        normalize_source(selection_path, source_dir=source_dir)


def test_yaml_id_mismatch_is_rejected(tmp_path: Path) -> None:
    selection_path, source_dir = write_fixture(
        tmp_path,
        rules=[selection_rule(rule_id="33333333-3333-4333-8333-333333333333")],
    )
    with pytest.raises(SigmaError, match="does not match the manifest"):
        normalize_source(selection_path, source_dir=source_dir)


def test_title_mismatch_is_rejected(tmp_path: Path) -> None:
    selection_path, source_dir = write_fixture(
        tmp_path, rules=[selection_rule(title="Different title")]
    )
    with pytest.raises(SigmaError, match="does not match"):
        normalize_source(selection_path, source_dir=source_dir)


def test_logsource_mismatch_is_rejected(tmp_path: Path) -> None:
    selection_path, source_dir = write_fixture(
        tmp_path,
        rules=[
            selection_rule(
                logsource={
                    "product": "windows",
                    "category": "process_creation",
                    "service": "security",
                }
            )
        ],
    )
    with pytest.raises(SigmaError, match="logsource"):
        normalize_source(selection_path, source_dir=source_dir)


def test_attack_tag_mismatch_is_rejected(tmp_path: Path) -> None:
    selection_path, source_dir = write_fixture(
        tmp_path,
        rules=[selection_rule(upstream_attack_technique_ids=["T9999"])],
    )
    with pytest.raises(SigmaError, match="ATT&CK tags"):
        normalize_source(selection_path, source_dir=source_dir)


def test_source_hash_mismatch_is_rejected(tmp_path: Path) -> None:
    selection_path, source_dir = write_fixture(tmp_path)
    (source_dir / RULE_PATH).write_text(
        RULE_YAML.replace("level: high", "level: medium"),
        encoding="utf-8",
        newline="\n",
    )
    with pytest.raises(SigmaError, match="SHA-256 mismatch"):
        normalize_source(selection_path, source_dir=source_dir)


def test_duplicate_rule_ids_are_rejected(tmp_path: Path) -> None:
    rule = selection_rule()
    selection_path, source_dir = write_fixture(tmp_path, rules=[rule, dict(rule)])
    with pytest.raises(SigmaError, match="duplicate Sigma rule ID"):
        normalize_source(selection_path, source_dir=source_dir)


def test_cli_writes_normalized_output(tmp_path: Path) -> None:
    selection_path, source_dir = write_fixture(tmp_path)
    output = tmp_path / "rules.jsonl"
    assert (
        main(
            [
                "--selection-manifest",
                str(selection_path),
                "--source-dir",
                str(source_dir),
                "--output",
                str(output),
            ]
        )
        == 0
    )
    lines = output.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    record = json.loads(lines[0])
    assert record["rule_id"] == RULE_ID


def test_real_selected_rules_normalize() -> None:
    selection = yaml.safe_load(paths.LEGACY_SIGMA_MANIFEST.read_text(encoding="utf-8"))
    revision = selection["source"]["revision"]
    source_dir = paths.sigma_source_dir(revision)
    rule_files = [source_dir / rule["source_path"] for rule in selection["rules"]]
    if not any(rule_file.is_file() for rule_file in rule_files):
        pytest.skip("pinned Sigma sources not fetched; run scripts/fetch_sources.py")

    records = normalize_source(
        paths.LEGACY_SIGMA_MANIFEST,
        source_dir=source_dir,
    )
    assert len(records) == 5
    assert {record["scenario_id"] for record in records} == {
        "SC-01",
        "SC-02",
        "SC-03",
        "SC-04",
        "SC-05",
    }
    assert {record["rule_id"] for record in records} == {
        rule["rule_id"] for rule in selection["rules"]
    }
    for record in records:
        assert record["content_completeness"] == "full"
        assert record["detection_raw"].startswith("detection:\n")
        assert record["upstream_attack_technique_ids"]
        assert record["source_sha256"]
        assert record["rule_content_sha256"]
    validate_records(records)
