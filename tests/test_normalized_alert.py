"""Tests for the S2-03 normalized alert schema."""

from pathlib import Path

import pytest
from pydantic import ValidationError

from ingestion.models import AlertCompleteness, NormalizedAlert

FIXTURES = Path(__file__).parent / "fixtures" / "alerts"


def load_alert(name: str) -> NormalizedAlert:
    """Validate a JSON fixture without placing its content in instructions."""

    return NormalizedAlert.model_validate_json((FIXTURES / name).read_text(encoding="utf-8"))


def test_valid_fixture_is_complete() -> None:
    alert = load_alert("valid.json")

    assert alert.completeness is AlertCompleteness.COMPLETE
    assert alert.missing_fields == ()
    assert alert.event_id == 1
    assert alert.target_image is None
    assert alert.granted_access is None
    assert alert.call_trace is None
    assert alert.network is None


def test_incomplete_fixture_is_accepted_and_reports_missing_values() -> None:
    alert = load_alert("incomplete.json")

    assert alert.completeness is AlertCompleteness.INCOMPLETE
    assert alert.missing_fields == (
        "user",
        "target_image",
        "granted_access",
        "call_trace",
    )
    assert alert.user is None
    assert alert.network is None


def test_event_10_does_not_report_process_creation_fields_as_missing() -> None:
    alert = NormalizedAlert.model_validate(
        {
            "host": "SOC-LAB-01",
            "user": "LAB\\analyst",
            "time": "2026-10-19T14:20:31Z",
            "event_id": 10,
            "image": "C:\\Lab\\synthetic-access-test.exe",
            "target_image": "C:\\Windows\\System32\\lsass.exe",
            "granted_access": "0x1410",
            "call_trace": "synthetic-module+0x1234",
        }
    )

    assert alert.completeness is AlertCompleteness.COMPLETE
    assert alert.missing_fields == ()
    assert alert.parent_image is None
    assert alert.parent_command_line is None
    assert alert.command_line is None


def test_event_3_reports_only_applicable_network_evidence() -> None:
    alert = NormalizedAlert.model_validate(
        {
            "host": "SOC-LAB-01",
            "user": "LAB\\analyst",
            "time": "2026-10-19T14:20:31Z",
            "event_id": 3,
            "image": "C:\\Windows\\System32\\svchost.exe",
        }
    )

    assert alert.missing_fields == ("network",)


def test_invalid_fixture_is_rejected_with_specific_locations() -> None:
    with pytest.raises(ValidationError) as exc_info:
        load_alert("invalid.json")

    error_locations = {error["loc"] for error in exc_info.value.errors()}
    assert ("time",) in error_locations
    assert ("event_id",) in error_locations
    assert ("network", "destination_ip") in error_locations
    assert ("network", "destination_port") in error_locations
    assert ("unexpected_field",) in error_locations


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("host", ""),
        ("user", "   "),
        ("image", "\t"),
        ("target_image", " "),
        ("parent_image", "\n"),
        ("parent_command_line", "\t"),
        ("command_line", "  "),
        ("granted_access", "\n"),
        ("call_trace", " "),
    ],
)
def test_blank_optional_text_is_invalid(field: str, value: str) -> None:
    payload: dict[str, object] = {
        "time": "2026-10-19T14:20:31Z",
        "event_id": 1,
        field: value,
    }

    with pytest.raises(ValidationError):
        NormalizedAlert.model_validate(payload)


def test_empty_network_object_is_invalid() -> None:
    with pytest.raises(ValidationError, match="network must contain at least one observable"):
        NormalizedAlert.model_validate(
            {
                "time": "2026-10-19T14:20:31Z",
                "event_id": 1,
                "network": {},
            }
        )
