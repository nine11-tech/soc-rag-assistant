"""Validation tests for the S2-05 verified Sigma selection."""

import copy
import json
from pathlib import Path
from typing import Any

import pytest
import yaml
from jsonschema import Draft202012Validator, FormatChecker, ValidationError

from knowledge_base import paths

ROOT = Path(__file__).resolve().parents[1]
MANIFEST_PATH = paths.LEGACY_SIGMA_MANIFEST
SCHEMA_PATH = ROOT / "docs" / "schemas" / "sigma-rule-manifest.schema.json"
SIGMA_REVISION = "f083329893e4f44869bf7d283c7aa001ad86a0cd"


def load_manifest() -> dict[str, Any]:
    """Load the manifest as data without executing rule content."""

    value: object = yaml.safe_load(MANIFEST_PATH.read_text(encoding="utf-8"))
    assert isinstance(value, dict)
    return value


def load_validator() -> Draft202012Validator:
    """Build the manifest validator with date and URI format checks enabled."""

    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    return Draft202012Validator(schema, format_checker=FormatChecker())


def test_sigma_manifest_matches_schema() -> None:
    load_validator().validate(load_manifest())


@pytest.mark.parametrize(
    ("object_name", "key", "bad_value"),
    [
        ("source", "revision", 123),
        ("attack_tag_validation", "corpus_sha256", "not-a-sha256"),
        ("selection_policy", "unexpected_key", True),
    ],
)
def test_malformed_nested_metadata_is_rejected(
    object_name: str, key: str, bad_value: object
) -> None:
    manifest = copy.deepcopy(load_manifest())
    manifest[object_name][key] = bad_value

    with pytest.raises(ValidationError):
        load_validator().validate(manifest)


def test_exactly_one_verified_rule_covers_each_scenario() -> None:
    rules = load_manifest()["rules"]

    assert {rule["scenario_id"] for rule in rules} == {
        "SC-01",
        "SC-02",
        "SC-03",
        "SC-04",
        "SC-05",
    }
    assert len(rules) == 5
    assert len({rule["rule_id"] for rule in rules}) == 5


def test_sources_are_immutable_and_tags_are_not_evidence() -> None:
    manifest = load_manifest()

    assert manifest["source"]["revision"] == SIGMA_REVISION
    assert SIGMA_REVISION in manifest["source"]["license_url"]
    assert manifest["source"]["license_sha256"] == (
        "4213ed7e21d9435b0aa0aa7d11016e6ab3e4664fa71738ff507306fadce79597"
    )
    for rule in manifest["rules"]:
        assert SIGMA_REVISION in rule["source_url"]
        assert rule["attack_tags_are_evidence"] is False
        assert rule["verification_status"] == "verified_candidate_not_executed"
        assert rule["limitations"]


def test_known_fixture_mismatches_are_explicit() -> None:
    results = {
        rule["scenario_id"]: rule["current_fixture_result"] for rule in load_manifest()["rules"]
    }

    assert results == {
        "SC-01": "not_evaluated_as_match",
        "SC-02": "known_non_match",
        "SC-03": "known_non_match",
        "SC-04": "incompatible_logsource",
        "SC-05": "known_non_match",
    }


def test_detection_fields_distinguish_alternatives_and_filters() -> None:
    rules = {rule["scenario_id"]: rule for rule in load_manifest()["rules"]}

    assert rules["SC-01"]["required_fields"] == ["CommandLine"]
    assert rules["SC-01"]["alternative_fields"] == [["Image", "OriginalFileName"]]
    assert rules["SC-05"]["filter_only_fields"] == ["ParentImage"]
    assert "0x1010 is commented out" in rules["SC-02"]["limitations"][1]
