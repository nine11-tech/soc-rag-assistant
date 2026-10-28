"""Parse the agreed Windows Event JSON representation of Sysmon events.

Source values are untrusted data. The parser copies and validates them but never
interprets them as instructions or infers security conclusions from them.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from ingestion.models import NormalizedAlert


class SysmonParseError(ValueError):
    """Raised when a payload is not a supported Windows Event JSON object."""


class ParsedSysmonEvent(BaseModel):
    """Normalized alert together with lossless Sysmon ``EventData`` evidence."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    alert: NormalizedAlert
    source_event_data: dict[str, str | None] = Field(
        description="Untrusted source fields preserved verbatim as data."
    )


def parse_sysmon_event(payload: Mapping[str, Any]) -> ParsedSysmonEvent:
    """Normalize one Sysmon event represented beneath an ``Event`` object.

    The supported MVP representation follows Windows Event XML converted to
    JSON: ``Event.System`` contains ``EventID``, ``TimeCreated`` and
    ``Computer``; ``Event.EventData`` is either a name/value mapping or a
    ``Data`` list with ``@Name`` and ``#text`` entries.
    """

    event = _require_mapping(payload.get("Event"), "Event")
    system = _require_mapping(event.get("System"), "Event.System")
    event_data = _parse_event_data(event.get("EventData"))

    alert_payload: dict[str, object] = {
        "host": _optional_text(system.get("Computer"), "Event.System.Computer"),
        "user": _first_value(event_data, "User", "SourceUser"),
        "time": _system_time(system.get("TimeCreated")),
        "event_id": _event_id(system.get("EventID")),
        "image": _first_value(event_data, "Image", "SourceImage"),
        "target_image": _first_value(event_data, "TargetImage"),
        "parent_image": _first_value(event_data, "ParentImage"),
        "parent_command_line": _first_value(event_data, "ParentCommandLine"),
        "command_line": _first_value(event_data, "CommandLine"),
        "granted_access": _first_value(event_data, "GrantedAccess"),
        "call_trace": _first_value(event_data, "CallTrace"),
    }

    network = _network_values(event_data)
    if network:
        alert_payload["network"] = network

    return ParsedSysmonEvent(
        alert=NormalizedAlert.model_validate(alert_payload),
        source_event_data=event_data,
    )


def _require_mapping(value: object, path: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise SysmonParseError(f"{path} must be an object")
    return value


def _optional_text(value: object, path: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise SysmonParseError(f"{path} must be a string or null")
    return value


def _event_id(value: object) -> int:
    if isinstance(value, Mapping):
        value = value.get("#text")
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        raise SysmonParseError("Event.System.EventID must be an integer")
    try:
        return int(value)
    except ValueError as error:
        raise SysmonParseError("Event.System.EventID must be an integer") from error


def _system_time(value: object) -> object:
    if isinstance(value, Mapping):
        if "@SystemTime" not in value:
            raise SysmonParseError("Event.System.TimeCreated.@SystemTime is required")
        return value["@SystemTime"]
    if isinstance(value, str):
        return value
    raise SysmonParseError("Event.System.TimeCreated must contain @SystemTime")


def _parse_event_data(value: object) -> dict[str, str | None]:
    event_data = _require_mapping(value, "Event.EventData")
    if "Data" not in event_data:
        return {
            key: _optional_text(item, f"Event.EventData.{key}") for key, item in event_data.items()
        }

    entries = event_data["Data"]
    if not isinstance(entries, list):
        entries = [entries]

    parsed: dict[str, str | None] = {}
    for index, entry_value in enumerate(entries):
        entry = _require_mapping(entry_value, f"Event.EventData.Data[{index}]")
        name = entry.get("@Name")
        if not isinstance(name, str) or not name.strip():
            raise SysmonParseError(f"Event.EventData.Data[{index}].@Name is required")
        if name in parsed:
            raise SysmonParseError(f"duplicate EventData field: {name}")
        parsed[name] = _optional_text(entry.get("#text"), f"Event.EventData.Data[{index}].#text")
    return parsed


def _first_value(event_data: Mapping[str, str | None], *names: str) -> str | None:
    for name in names:
        value = event_data.get(name)
        if value is not None:
            return value
    return None


def _network_values(event_data: Mapping[str, str | None]) -> dict[str, object]:
    field_map = {
        "SourceIp": "source_ip",
        "SourcePort": "source_port",
        "DestinationIp": "destination_ip",
        "DestinationPort": "destination_port",
        "DestinationHostname": "destination_hostname",
        "Protocol": "protocol",
        "Initiated": "initiated",
    }
    network: dict[str, object] = {}
    for source_name, target_name in field_map.items():
        value = event_data.get(source_name)
        if value is None:
            continue
        if target_name in {"source_port", "destination_port"}:
            network[target_name] = _integer_value(value, source_name)
        elif target_name == "initiated":
            network[target_name] = _boolean_value(value, source_name)
        else:
            network[target_name] = value
    return network


def _integer_value(value: str, field_name: str) -> int:
    try:
        return int(value)
    except ValueError as error:
        raise SysmonParseError(f"Event.EventData.{field_name} must be an integer") from error


def _boolean_value(value: str, field_name: str) -> bool:
    normalized = value.casefold()
    if normalized == "true":
        return True
    if normalized == "false":
        return False
    raise SysmonParseError(f"Event.EventData.{field_name} must be true or false")
