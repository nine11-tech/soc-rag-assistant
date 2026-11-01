"""Build explainable retrieval queries from normalized alert artifacts (S3-04).

Alert values are untrusted data.  This module only labels and serializes
validated observables; it never treats their text as instructions and never
adds ATT&CK techniques, Sigma rules, verdicts, or other inferred artifacts.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from enum import StrEnum
from ipaddress import IPv4Address, IPv6Address

from ingestion.models import NormalizedAlert


class ArtifactKind(StrEnum):
    """Stable groups that explain why an alert value entered the query."""

    EVENT = "event"
    PROCESS = "process"
    COMMAND = "command"
    IDENTITY = "identity"
    ACCESS = "access"
    NETWORK = "network"


@dataclass(frozen=True)
class QueryArtifact:
    """One exact normalized-alert value used as untrusted query data."""

    field: str
    kind: ArtifactKind
    value: str | int | bool


@dataclass(frozen=True)
class RetrievalQuery:
    """Rendered query plus its auditable source fields and applicable gaps."""

    text: str
    artifacts: tuple[QueryArtifact, ...]
    missing_fields: tuple[str, ...]


def _artifact(field: str, kind: ArtifactKind, value: object) -> QueryArtifact | None:
    if value is None:
        return None
    if isinstance(value, (IPv4Address, IPv6Address)):
        value = str(value)
    if isinstance(value, bool):
        return QueryArtifact(field=field, kind=kind, value=value)
    if isinstance(value, (str, int)):
        return QueryArtifact(field=field, kind=kind, value=value)
    raise TypeError(f"unsupported normalized artifact type for {field}")


def _render(artifact: QueryArtifact) -> str:
    """Use JSON literals so delimiters inside untrusted values stay unambiguous."""

    return f"{artifact.field}={json.dumps(artifact.value, ensure_ascii=False)}"


def build_retrieval_query(alert: NormalizedAlert) -> RetrievalQuery:
    """Create a deterministic query using only observables present in ``alert``.

    The order prioritizes behavior-bearing process and command artifacts while
    retaining event, identity, host, access, and network evidence required by
    the ticket. Missing or non-applicable values never create placeholder
    terms. ``missing_fields`` comes from the normalized schema, so it reports
    only gaps applicable to the event type.
    """

    candidates: list[tuple[str, ArtifactKind, object]] = [
        ("image", ArtifactKind.PROCESS, alert.image),
        ("target_image", ArtifactKind.PROCESS, alert.target_image),
        ("parent_image", ArtifactKind.PROCESS, alert.parent_image),
        ("command_line", ArtifactKind.COMMAND, alert.command_line),
        ("parent_command_line", ArtifactKind.COMMAND, alert.parent_command_line),
        ("granted_access", ArtifactKind.ACCESS, alert.granted_access),
        ("call_trace", ArtifactKind.ACCESS, alert.call_trace),
        ("event_id", ArtifactKind.EVENT, alert.event_id),
        ("user", ArtifactKind.IDENTITY, alert.user),
        ("host", ArtifactKind.IDENTITY, alert.host),
    ]
    if alert.network is not None:
        candidates.extend(
            (f"network.{field}", ArtifactKind.NETWORK, getattr(alert.network, field))
            for field in type(alert.network).model_fields
        )

    artifacts = tuple(
        artifact
        for field, kind, value in candidates
        if (artifact := _artifact(field, kind, value)) is not None
    )
    return RetrievalQuery(
        text=" | ".join(_render(artifact) for artifact in artifacts),
        artifacts=artifacts,
        missing_fields=alert.missing_fields,
    )
