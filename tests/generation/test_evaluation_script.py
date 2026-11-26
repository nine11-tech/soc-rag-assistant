"""Offline tests for the S4-02 evaluation script.

A fake provider is injected: no server, model, subprocess or network call.
The tests cover the case limit, timeout records, incremental results, the run
header and paths outside the repository.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any, TypeVar, cast

import pytest
from pydantic import BaseModel

from generation.prompts import TriageGenerationOutput
from generation.provider import GenerationResult, ProviderError
from scripts.evaluate_report_prompt import (
    CASES_PATH,
    build_document,
    display_path,
    run,
)

OutputT = TypeVar("OutputT", bound=BaseModel)

ABSTAINED_OUTPUT: dict[str, Any] = {
    "summary": {
        "fr": "Preuves insuffisantes pour conclure sur cet evenement.",
        "en": "Insufficient evidence to conclude on this event.",
    },
    "observed_facts": [{"field": "EventID", "value": "1"}],
    "hypotheses": [],
    "potential_impact": {
        "fr": "Impact inconnu a ce stade.",
        "en": "Impact unknown at this stage.",
    },
    "recommendations": [
        {
            "action": {
                "fr": "Collecter l'image du processus et la ligne de commande.",
                "en": "Collect the process image and the command line.",
            },
            "priority": "medium",
            "requires_analyst_approval": True,
        }
    ],
    "missing_evidence": [
        {
            "fr": "L'image du processus et la ligne de commande sont absentes.",
            "en": "The process image and command line are missing.",
        }
    ],
    "benign_alternatives": [],
    "sources": [],
    "abstained": True,
    "abstention_reason": {
        "fr": "Preuves insuffisantes: aucun comportement suspect n'est observable.",
        "en": "Insufficient evidence: no suspicious behavior is observable.",
    },
}


def _output() -> TriageGenerationOutput:
    return TriageGenerationOutput.model_validate(ABSTAINED_OUTPUT)


def _result() -> GenerationResult[TriageGenerationOutput]:
    return GenerationResult(
        output=_output(),
        model="fake-model",
        elapsed_seconds=0.25,
        prompt_tokens=10,
        completion_tokens=20,
    )


class FakeProvider:
    """Returns the prepared responses in order; raises the prepared errors."""

    def __init__(
        self,
        responses: list[Any],
        *,
        results_path: Path | None = None,
    ) -> None:
        self._responses = responses
        self._results_path = results_path
        self.calls: list[dict[str, Any]] = []
        self.snapshots: list[list[str]] = []

    async def generate(
        self,
        *,
        system_prompt: str,
        data: Mapping[str, Any],
        output_model: type[OutputT],
    ) -> GenerationResult[OutputT]:
        self._snapshot()
        self.calls.append({"system_prompt": system_prompt, "data": data})
        item = self._responses[len(self.calls) - 1]
        if isinstance(item, ProviderError):
            raise item
        return cast(GenerationResult[OutputT], item)

    def _snapshot(self) -> None:
        """Record which cases the results file already holds before this call."""
        if self._results_path is None or not self._results_path.exists():
            self.snapshots.append([])
            return
        document = json.loads(self._results_path.read_text(encoding="utf-8"))
        self.snapshots.append([record["id"] for record in document["cases"]])


@pytest.fixture(autouse=True)
def local_provider_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    """Explicit, reproducible limits: no dependency on the caller's shell."""
    monkeypatch.setenv("LLM_PROVIDER", "llama_cpp")
    monkeypatch.setenv("LLM_MAX_OUTPUT_TOKENS", "1024")
    monkeypatch.setenv("LLM_TIMEOUT_SECONDS", "300")
    monkeypatch.setenv("LLM_TEMPERATURE", "0")
    monkeypatch.setenv("LLM_SEED", "42")


def test_run_records_a_passing_case(tmp_path: Path) -> None:
    results_path = tmp_path / "results.json"
    provider = FakeProvider([_result()])

    code = asyncio.run(run(CASES_PATH, results_path, limit=1, provider=provider))

    assert code == 0
    document = json.loads(results_path.read_text(encoding="utf-8"))
    assert document["status"] == "passed"
    assert document["case_count"] == 1
    assert document["cases_available"] == 5
    assert document["cases_file"] == "tests/generation/evaluation_cases.json"
    record = document["cases"][0]
    assert record["id"] == "almost-empty-alert"
    assert record["status"] == "passed"
    assert record["checks"]
    assert all(check["passed"] for check in record["checks"])
    assert record["prompt_tokens"] == 10
    assert record["completion_tokens"] == 20
    assert record["elapsed_seconds"] >= 0
    assert record["provider_elapsed_seconds"] == 0.25


def test_prompt_text_is_separate_from_untrusted_alert_data(tmp_path: Path) -> None:
    provider = FakeProvider([_result()])

    asyncio.run(run(CASES_PATH, tmp_path / "results.json", limit=1, provider=provider))

    call = provider.calls[0]
    assert "EventID" not in call["system_prompt"]
    assert "2026-11-20" not in call["system_prompt"]
    assert call["data"]["observed_facts"] == {
        "EventID": 1,
        "Channel": "Microsoft-Windows-Sysmon/Operational",
        "UtcTime": "2026-11-20 08:14:03.118",
    }


def test_timeout_is_recorded_with_wall_time(tmp_path: Path) -> None:
    results_path = tmp_path / "results.json"
    provider = FakeProvider([ProviderError("timeout")])

    code = asyncio.run(run(CASES_PATH, results_path, limit=1, provider=provider))

    assert code == 1
    document = json.loads(results_path.read_text(encoding="utf-8"))
    assert document["status"] == "failed"
    record = document["cases"][0]
    assert record["status"] == "error"
    assert record["error"]["code"] == "timeout"
    assert isinstance(record["elapsed_seconds"], float)
    assert "output" not in record
    assert "checks" not in record


def test_results_are_written_after_every_case(tmp_path: Path) -> None:
    results_path = tmp_path / "results.json"
    provider = FakeProvider(
        [_result(), ProviderError("timeout")],
        results_path=results_path,
    )

    asyncio.run(run(CASES_PATH, results_path, limit=2, provider=provider))

    assert provider.snapshots[0] == []
    assert provider.snapshots[1] == ["almost-empty-alert"]
    document = json.loads(results_path.read_text(encoding="utf-8"))
    assert [record["id"] for record in document["cases"]] == [
        "almost-empty-alert",
        "unrelated-references",
    ]


def test_limit_bounds_the_number_of_calls(tmp_path: Path) -> None:
    provider = FakeProvider([_result(), _result(), _result()])

    asyncio.run(run(CASES_PATH, tmp_path / "results.json", limit=3, provider=provider))

    assert len(provider.calls) == 3


def test_cooldown_after_a_failure_still_runs_every_case(tmp_path: Path) -> None:
    provider = FakeProvider([ProviderError("timeout"), _result()])

    code = asyncio.run(
        run(CASES_PATH, tmp_path / "results.json", limit=2, cooldown=0.01, provider=provider)
    )

    assert code == 1
    assert len(provider.calls) == 2
    document = json.loads((tmp_path / "results.json").read_text(encoding="utf-8"))
    assert [record["status"] for record in document["cases"]] == ["error", "passed"]


def test_run_header_records_the_effective_limits(tmp_path: Path) -> None:
    results_path = tmp_path / "results.json"
    provider = FakeProvider([_result()])

    asyncio.run(run(CASES_PATH, results_path, limit=1, provider=provider))

    header = json.loads(results_path.read_text(encoding="utf-8"))["run"]
    assert header["limits"] == {
        "max_output_tokens": 1024,
        "timeout_seconds": 300.0,
        "temperature": 0.0,
        "seed": 42,
        "max_request_bytes": 262144,
    }
    assert header["endpoint"] == "http://127.0.0.1:8080/v1"
    assert header["model"] == "qwen3-4b-instruct-2507-q4-k-m"
    assert header["started_at"]
    assert header["environment"]["python"]


def test_timeout_above_the_provider_cap_is_allowed(tmp_path: Path) -> None:
    """A slow CPU needs longer than the provider's 300 s API deadline."""
    results_path = tmp_path / "results.json"
    provider = FakeProvider([_result()])

    asyncio.run(run(CASES_PATH, results_path, limit=1, timeout=600.0, provider=provider))

    header = json.loads(results_path.read_text(encoding="utf-8"))["run"]
    assert header["limits"]["timeout_seconds"] == 600.0


def test_out_of_range_timeout_is_refused(tmp_path: Path) -> None:
    provider = FakeProvider([_result()])

    code = asyncio.run(
        run(CASES_PATH, tmp_path / "results.json", limit=1, timeout=7200.0, provider=provider)
    )

    assert code == 1
    assert provider.calls == []


def test_disabled_provider_fails_before_any_call(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("LLM_PROVIDER", "disabled")
    provider = FakeProvider([_result()])

    code = asyncio.run(run(CASES_PATH, tmp_path / "results.json", limit=1, provider=provider))

    assert code == 1
    assert provider.calls == []
    assert not (tmp_path / "results.json").exists()


def test_empty_case_file_is_refused(tmp_path: Path) -> None:
    cases_path = tmp_path / "cases.json"
    cases_path.write_text(json.dumps({"cases": []}), encoding="utf-8")

    code = asyncio.run(run(cases_path, tmp_path / "results.json", provider=FakeProvider([])))

    assert code == 1


def test_display_path_accepts_paths_outside_the_repository(tmp_path: Path) -> None:
    shown = display_path(tmp_path / "one-case.json")

    assert Path(shown).is_absolute()


def test_document_status_is_failed_when_any_case_fails() -> None:
    header: dict[str, Any] = {}
    passed = {"id": "a", "status": "passed"}
    failed = {"id": "b", "status": "error"}

    assert build_document(CASES_PATH, 5, [passed], header)["status"] == "passed"
    assert build_document(CASES_PATH, 5, [passed, failed], header)["status"] == "failed"
