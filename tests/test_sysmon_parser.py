"""Tests for the S2-04 Windows Event JSON parser."""

import json
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from ingestion.models import AlertCompleteness
from ingestion.sysmon import SysmonParseError, parse_sysmon_event

FIXTURES = Path(__file__).parent / "fixtures" / "sysmon"


def load_payload(name: str) -> dict[str, Any]:
    """Load a sanitized fixture while keeping its values in the data path."""

    value: object = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
    assert isinstance(value, dict)
    return value


@pytest.mark.parametrize(
    "fixture_name",
    [
        "powershell.json",
        "lsass_access.json",
        "scheduled_task.json",
        "remote_service.json",
        "defense_impairment.json",
    ],
)
def test_five_scenario_fixtures_normalize(fixture_name: str) -> None:
    result = parse_sysmon_event(load_payload(fixture_name))

    assert result.alert.time.tzinfo is not None
    assert result.alert.event_id > 0
    assert result.alert.host == "SOC-LAB-01"
    assert result.source_event_data


def test_valid_network_event_maps_typed_values() -> None:
    result = parse_sysmon_event(load_payload("remote_service.json"))

    assert result.alert.network is not None
    assert str(result.alert.network.destination_ip) == "198.51.100.20"
    assert result.alert.network.destination_port == 445
    assert result.alert.network.initiated is True


def test_incomplete_event_is_accepted_and_reports_missing_values() -> None:
    result = parse_sysmon_event(load_payload("incomplete.json"))

    assert result.alert.completeness is AlertCompleteness.INCOMPLETE
    assert result.alert.missing_fields == (
        "user",
        "image",
        "target_image",
        "parent_image",
        "parent_command_line",
        "command_line",
        "granted_access",
        "call_trace",
        "network",
    )


def test_event_data_is_preserved_including_status_and_target_fields() -> None:
    result = parse_sysmon_event(load_payload("lsass_access.json"))

    target_image = result.source_event_data["TargetImage"]
    assert target_image is not None
    assert target_image.endswith("\\lsass.exe")
    assert result.source_event_data["GrantedAccess"] == "0x1010"
    assert result.alert.image is not None
    assert result.alert.image.endswith("\\synthetic-access-test.exe")
    assert result.alert.target_image == target_image
    assert result.alert.granted_access == "0x1010"
    assert result.alert.call_trace == "synthetic-module+0x1234"


def test_xml_converted_data_list_is_supported() -> None:
    result = parse_sysmon_event(load_payload("scheduled_task.json"))

    assert result.alert.event_id == 1
    assert result.alert.user == "LAB\\analyst"
    assert result.alert.parent_command_line == "cmd.exe /d /c synthetic-task.cmd"
    assert result.source_event_data["RuleName"] == "-"


def test_invalid_fixture_is_rejected() -> None:
    with pytest.raises(SysmonParseError, match="DestinationPort must be an integer"):
        parse_sysmon_event(load_payload("invalid.json"))


def test_unknown_top_level_shape_is_rejected() -> None:
    with pytest.raises(SysmonParseError, match="Event must be an object"):
        parse_sysmon_event({"event": {}})


def test_naive_timestamp_remains_invalid() -> None:
    payload = load_payload("incomplete.json")
    payload["Event"]["System"]["TimeCreated"] = {"@SystemTime": "2026-10-20T08:00:00"}

    with pytest.raises(ValidationError, match="time must include a UTC offset"):
        parse_sysmon_event(payload)
