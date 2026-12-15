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

from .errors import TraceableError

Stage = Literal[
    "analyze",
    "pipeline",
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
        "pipeline",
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
        "abstained",
        "timestamp",
    }
)
VERSION_FIELDS = frozenset(
    {
        "model",
        "prompt_version",
        "corpus_version",
        "attack_version",
        "analysis_mode",
        "index_version",
        "code_revision",
    }
)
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
        self.versions: dict[str, str] = {}
        self.set_versions(versions)
        self.references: list[dict[str, str]] = []
        self._events = events
        self.intervals: list[tuple[str, int, int]] = []
        self.abstained: bool | None = None

    def set_versions(self, versions: Mapping[str, str | None]) -> None:
        self.versions.update(
            (key, fingerprint(value))
            for key, value in versions.items()
            if key in VERSION_FIELDS and value is not None
        )

    def set_abstained(self, value: bool) -> None:
        """Record only the validated report boolean, never its reason or content."""
        if type(value) is not bool:
            raise TypeError("abstained must be a boolean")
        self.abstained = value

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
    def interval(self, stage: Stage) -> Iterator[None]:
        """Capture operation-local timing without adding a separate log event."""
        if stage not in STAGES:
            raise ValueError("Unknown trace stage")
        start = perf_counter_ns()
        try:
            yield
        finally:
            self.intervals.append((stage, start, perf_counter_ns()))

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
            if isinstance(exc, TimeoutError):
                error_code = "timeout"
            elif isinstance(exc, TraceableError) and getattr(exc, "code", None) in (
                "analysis_busy",
                "analysis_unavailable",
                "context_budget_exceeded",
            ):
                error_code = exc.code
            else:
                error_code = "execution_error"
            raise
        finally:
            end = perf_counter_ns()
            self.intervals.append((stage, start, end))
            event = {
                "schema_version": 1,
                "timestamp": datetime.now(UTC).isoformat(),
                "correlation_id": self.correlation_id,
                "alert_id": self.alert_id,
                "stage": stage,
                "status": status,
                "duration_ms": (end - start) / 1_000_000,
                "references": self.references,
                "versions": self.versions,
                "error_code": error_code,
                "abstained": self.abstained if stage == "analyze" and status == "ok" else None,
            }
            safe_event = {key: event[key] for key in FIELDS}
            if self._events is not None:
                self._events.append(safe_event)
            LOGGER.info(json.dumps(safe_event, sort_keys=True))
