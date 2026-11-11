"""Function-scoped fixtures for offline integration contract workflows."""

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from api import main, settings
from api.chat import FakeChat
from api.pipeline import FakePipeline
from api.retriever import FakeRetriever
from ingestion.sysmon import ParsedSysmonEvent, parse_sysmon_event

SYSMON_FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "sysmon"


@pytest.fixture
def raw_sysmon_events() -> dict[str, dict[str, Any]]:
    """Read fresh Windows Event wrappers; never write to the existing fixtures."""
    return {
        name: json.loads((SYSMON_FIXTURES / f"{name}.json").read_text(encoding="utf-8"))
        for name in ("powershell", "incomplete")
    }


@pytest.fixture
def parsed_sysmon_events(
    raw_sysmon_events: dict[str, dict[str, Any]],
) -> dict[str, ParsedSysmonEvent]:
    return {name: parse_sysmon_event(raw) for name, raw in raw_sysmon_events.items()}


@pytest.fixture
def normalized_sysmon_alerts(
    parsed_sysmon_events: dict[str, ParsedSysmonEvent],
) -> dict[str, dict[str, Any]]:
    """Only model input fields enter the API and the evidence hash."""
    return {
        name: parsed.alert.model_dump(
            mode="json", exclude={"missing_fields", "completeness"}, exclude_none=True
        )
        for name, parsed in parsed_sysmon_events.items()
    }


@pytest.fixture
def powershell_alert(normalized_sysmon_alerts: dict[str, dict[str, Any]]) -> dict[str, Any]:
    return normalized_sysmon_alerts["powershell"]


@pytest.fixture
def integration_client(monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    """Restore application components/settings and close client threads after each test."""
    pipeline = FakePipeline()
    pipeline.version = pipeline.version.model_copy(deep=True)
    monkeypatch.setattr(main, "pipeline", pipeline)
    monkeypatch.setattr(main, "retriever", FakeRetriever())
    monkeypatch.setattr(main, "chat_engine", FakeChat())
    monkeypatch.setattr(settings, "_current", settings.Settings())
    with TestClient(main.app) as client:
        yield client
