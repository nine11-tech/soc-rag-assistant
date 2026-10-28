"""Validated, source-neutral representation of a normalized security alert.

All text originating from an alert, especially ``command_line``, remains
untrusted data. This module validates structure only; it never interprets or
executes alert content.
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Annotated, Self

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    IPvAnyAddress,
    StrictBool,
    StringConstraints,
    computed_field,
    field_validator,
    model_validator,
)

NonEmptyText = Annotated[str, StringConstraints(min_length=1)]
EventId = Annotated[int, Field(strict=True, ge=1)]
Port = Annotated[int, Field(strict=True, ge=0, le=65535)]

COMMON_OBSERVABLES = ("host", "user")
EVENT_OBSERVABLES: dict[int, tuple[str, ...]] = {
    1: ("image", "parent_image", "parent_command_line", "command_line"),
    3: ("image", "network"),
    10: ("image", "target_image", "granted_access", "call_trace"),
}


class AlertCompleteness(StrEnum):
    """Whether every observable represented by this schema is available."""

    COMPLETE = "complete"
    INCOMPLETE = "incomplete"


class NetworkObservation(BaseModel):
    """Optional network observables associated with an alert."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    source_ip: IPvAnyAddress | None = None
    source_port: Port | None = None
    destination_ip: IPvAnyAddress | None = None
    destination_port: Port | None = None
    destination_hostname: NonEmptyText | None = None
    protocol: NonEmptyText | None = None
    initiated: StrictBool | None = None

    @field_validator("destination_hostname", "protocol")
    @classmethod
    def reject_blank_text(cls, value: str | None) -> str | None:
        """Reject whitespace-only values without altering source evidence."""

        if value is not None and not value.strip():
            raise ValueError("must not be blank")
        return value

    @model_validator(mode="after")
    def require_observable(self) -> Self:
        """Reject a network object that carries no evidence."""

        if all(value is None for value in self.__dict__.values()):
            raise ValueError("network must contain at least one observable")
        return self

    def missing_field_names(self) -> tuple[str, ...]:
        """Return absent network fields as stable dotted paths."""

        return tuple(
            f"network.{field_name}"
            for field_name in type(self).model_fields
            if getattr(self, field_name) is None
        )


class NormalizedAlert(BaseModel):
    """Canonical alert fields used by SecOps normalization.

    ``time`` and ``event_id`` are the minimum identity fields. Optional
    observables use ``None`` for unavailable or unknown values. Consumers can
    inspect ``missing_fields`` instead of inferring completeness themselves.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    host: NonEmptyText | None = None
    user: NonEmptyText | None = None
    time: datetime
    event_id: EventId
    image: NonEmptyText | None = None
    target_image: NonEmptyText | None = None
    parent_image: NonEmptyText | None = None
    parent_command_line: NonEmptyText | None = Field(
        default=None,
        description="Untrusted alert data; never interpreted as an instruction.",
    )
    command_line: NonEmptyText | None = Field(
        default=None,
        description="Untrusted alert data; never interpreted as an instruction.",
    )
    granted_access: NonEmptyText | None = None
    call_trace: NonEmptyText | None = Field(
        default=None,
        description="Untrusted alert data; never interpreted as an instruction.",
    )
    network: NetworkObservation | None = None

    @field_validator(
        "host",
        "user",
        "image",
        "target_image",
        "parent_image",
        "parent_command_line",
        "command_line",
        "granted_access",
        "call_trace",
    )
    @classmethod
    def reject_blank_text(cls, value: str | None) -> str | None:
        """Reject whitespace-only values while preserving exact alert text."""

        if value is not None and not value.strip():
            raise ValueError("must not be blank")
        return value

    @field_validator("time")
    @classmethod
    def require_timezone(cls, value: datetime) -> datetime:
        """Require an unambiguous timestamp without changing its offset."""

        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("time must include a UTC offset")
        return value

    @computed_field(return_type=tuple[str, ...])  # type: ignore[prop-decorator]
    @property
    def missing_fields(self) -> tuple[str, ...]:
        """List unavailable observables that apply to this event type.

        Event-specific fields that do not exist for the event type are not
        reported as missing. Unknown event types use only the common host and
        user observables rather than guessing which telemetry should exist.
        """

        applicable = COMMON_OBSERVABLES + EVENT_OBSERVABLES.get(self.event_id, ())
        missing = [
            field_name
            for field_name in applicable
            if field_name != "network"
            if getattr(self, field_name) is None
        ]
        if "network" in applicable:
            if self.network is None:
                missing.append("network")
            else:
                missing.extend(self.network.missing_field_names())
        return tuple(missing)

    @computed_field(return_type=AlertCompleteness)  # type: ignore[prop-decorator]
    @property
    def completeness(self) -> AlertCompleteness:
        """Classify structurally valid alerts by observable availability."""

        if self.missing_fields:
            return AlertCompleteness.INCOMPLETE
        return AlertCompleteness.COMPLETE
