"""Bridge between Khalid's normalized alert schema (S2-03) and the API.

The schema itself lives in src/ingestion/models.py (SecOps team) and is the
source of truth; this file never changes it. It is imported as
`ingestion.models` (never `src.ingestion.models`): src/ is the single import
root, made importable once with `pip install -e .`.

What this module does for `source: "normalized"`:
- validate an alert with NormalizedAlert (invalid -> 422 in the API);
- list its fields with HIS names, for observed_facts and query_used;
- map his names to the Sysmon names the fake rules already understand.
"""

from typing import Any

try:
    from ingestion.models import NetworkObservation, NormalizedAlert
except ModuleNotFoundError as error:  # the project is not installed
    raise ModuleNotFoundError(
        "Cannot import 'ingestion.models' (normalized alert schema, S2-03). "
        "Install the project once from the repository root:  pip install -e ."
    ) from error

# His field path -> the Sysmon field name used by FakePipeline / FakeRetriever.
# A test checks that every field of his model is listed here.
SYSMON_NAMES = {
    "host": "Computer",
    "user": "User",
    "time": "UtcTime",
    "event_id": "EventID",
    "image": "Image",
    "target_image": "TargetImage",
    "parent_image": "ParentImage",
    "parent_command_line": "ParentCommandLine",
    "command_line": "CommandLine",
    "granted_access": "GrantedAccess",
    "call_trace": "CallTrace",
    "network.source_ip": "SourceIp",
    "network.source_port": "SourcePort",
    "network.destination_ip": "DestinationIp",
    "network.destination_port": "DestinationPort",
    "network.destination_hostname": "DestinationHostname",
    "network.protocol": "Protocol",
    "network.initiated": "Initiated",
}


def schema_field_paths() -> list[str]:
    """Every input field of his model, in his order: 'host', ..., 'network.initiated'."""
    paths = []
    for name in NormalizedAlert.model_fields:
        if name == "network":
            paths += [f"network.{sub}" for sub in NetworkObservation.model_fields]
        else:
            paths.append(name)
    return paths


def validate_normalized(alert: dict[str, Any]) -> NormalizedAlert:
    """Check an alert against his model. Raises ValueError (-> HTTP 422) if invalid.

    The message is fixed: nothing from the alert is copied into it.
    """
    try:
        return NormalizedAlert.model_validate(alert)
    except ValueError:  # pydantic's ValidationError is a ValueError
        raise ValueError("alert does not match the normalized alert schema (S2-03)") from None


def present_fields(alert: dict[str, Any]) -> list[tuple[str, Any]]:
    """(path, value) of every field that has a value, in his order, values as sent."""
    raw_network = alert.get("network")
    network: dict[str, Any] = raw_network if isinstance(raw_network, dict) else {}
    found = []
    for path in schema_field_paths():
        value = (
            network.get(path.removeprefix("network."))
            if path.startswith("network.")
            else alert.get(path)
        )
        if value is not None:
            found.append((path, value))
    return found


def as_text(value: Any) -> str:
    """A field value as text, like in JSON: True -> 'true', 443 -> '443'."""
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def to_sysmon_fields(alert: dict[str, Any]) -> dict[str, Any]:
    """The same alert with Sysmon names, so the existing fake rules can read it."""
    return {SYSMON_NAMES[path]: value for path, value in present_fields(alert)}


def missing_fields(alert: dict[str, Any]) -> tuple[str, ...]:
    """His own list of unavailable observables (validated alert only)."""
    return NormalizedAlert.model_validate(alert).missing_fields
