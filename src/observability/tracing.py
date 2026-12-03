"""Allowlisted JSON events; never serialize request objects or exceptions."""

from __future__ import annotations

import hashlib
import json
import logging
import re
import uuid
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from datetime import UTC, datetime
from time import perf_counter_ns
from typing import Any, Literal

Stage = Literal[
    "analyze",
    "normalization",
    "query_build",
    "retrieval",
    "generation",
    "validation",
    "serialization",
    "initialization",
]
STAGES = frozenset(
    {
        "analyze",
        "normalization",
        "query_build",
        "retrieval",
        "generation",
        "validation",
        "serialization",
        "initialization",
    }
)
FIELDS = frozenset(
    {
        "schema_version",
        "correlation_id",
        "alert_id",
        "stage",
        "status",
        "duration_ms",
        "references",
        "versions",
        "error_code",
        "timestamp",
    }
)
VERSION_FIELDS = frozenset({"model", "prompt_version", "corpus_version", "attack_version"})
LOGGER = logging.getLogger("soc_assistant.trace")


def fingerprint(value: str) -> str:
    """Opaque version identity; arbitrary backend labels cannot leak secrets."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


class Trace:
    """One operation, with generated IDs unrelated to user-controlled identifiers.

    The alert ID is an ephemeral ingestion ID, not a hash of alert contents.
    Versions are SHA-256 fingerprints; resolve them using the deployment manifest.
    """

    def __init__(
        self, versions: Mapping[str, str | None], *, events: list[dict[str, Any]] | None = None
    ) -> None:
        self.correlation_id = str(uuid.uuid4())
        self.alert_id = str(uuid.uuid4())
        self.versions = {
            key: fingerprint(value)
            for key, value in versions.items()
            if key in VERSION_FIELDS and value is not None
        }
        self.references: list[dict[str, str]] = []
        # Optional operation-local sink for evaluation; the same privacy allowlist
        # applies to captured events and normal logging. Existing callers opt out.
        self._events = events

    def set_references(self, references: Sequence[tuple[str, str, str]]) -> None:
        """Keep only canonical ATT&CK IDs / Sigma UUIDs and version fingerprints."""
        safe = []
        for kind, identifier, version in references:
            if kind == "attack" and re.fullmatch(r"T[0-9]{4}(?:\.[0-9]{3})?", identifier):
                safe.append({"type": kind, "id": identifier, "version": fingerprint(version)})
            elif kind == "sigma":
                try:
                    canonical = str(uuid.UUID(identifier))
                except ValueError:
                    continue
                safe.append({"type": kind, "id": canonical, "version": fingerprint(version)})
        self.references = safe

    @contextmanager
    def stage(self, stage: Stage) -> Iterator[None]:
        if stage not in STAGES:
            raise ValueError("Unknown trace stage")
        start = perf_counter_ns()
        status, error_code = "ok", None
        try:
            yield
        except BaseException as exc:
            status = "error"
            error_code = "timeout" if isinstance(exc, TimeoutError) else "execution_error"
            raise
        finally:
            event = {
                "schema_version": 1,
                "timestamp": datetime.now(UTC).isoformat(),
                "correlation_id": self.correlation_id,
                "alert_id": self.alert_id,
                "stage": stage,
                "status": status,
                "duration_ms": (perf_counter_ns() - start) / 1_000_000,
                "references": self.references,
                "versions": self.versions,
                "error_code": error_code,
            }
            safe_event = {key: event[key] for key in FIELDS}
            if self._events is not None:
                self._events.append(safe_event)
            LOGGER.info(json.dumps(safe_event, sort_keys=True))
