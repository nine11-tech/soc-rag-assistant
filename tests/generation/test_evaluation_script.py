"""Offline tests for the S4-02 evaluation script.

A fake provider is injected: no server, model, subprocess or network call.
The tests cover the case limit, timeout records, incremental results, the run
header and paths outside the repository.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Mapping
from copy import deepcopy
from pathlib import Path
from typing import Any, TypeVar, cast

import pytest
from pydantic import BaseModel

from generation.prompts import TriageGenerationOutput
from generation.provider import GenerationResult, ProviderError
from scripts import evaluate_report_prompt as evaluator
from scripts.evaluate_report_prompt import (
    CASES_PATH,
    build_document,
    display_path,
    evaluate_case,
    run,
    write_document,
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
        if isinstance(item, (ProviderError, asyncio.CancelledError)):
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
    assert document["cases_selected"] == 1
    assert document["complete"] is True
    assert document["full_suite"] is False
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
    """The manual script may exceed the provider's 300 s configuration cap."""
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

    document = build_document(
        CASES_PATH, 5, [passed, failed], header, cases_selected=2, finished=True
    )
    assert document["status"] == "failed"
    assert document["complete"] is True


@pytest.mark.parametrize(
    ("count", "finished", "expected_status", "complete"),
    [
        (0, False, "in_progress", False),
        (1, False, "in_progress", False),
        (1, True, "in_progress", False),
        (5, False, "in_progress", False),
        (5, True, "passed", True),
    ],
)
def test_full_suite_requires_all_selected_cases_and_finalization(
    count: int, finished: bool, expected_status: str, complete: bool
) -> None:
    document = build_document(
        CASES_PATH,
        5,
        [{"id": str(index), "status": "passed"} for index in range(count)],
        {},
        finished=finished,
    )
    assert document["status"] == expected_status
    assert document["complete"] is complete
    assert document["cases_selected"] == 5
    assert document["full_suite"] is True


@pytest.mark.parametrize("completed_cases", [0, 1])
def test_interruption_leaves_an_in_progress_record(tmp_path: Path, completed_cases: int) -> None:
    results_path = tmp_path / "results.json"
    provider = FakeProvider([_result()] * completed_cases + [asyncio.CancelledError()])

    with pytest.raises(asyncio.CancelledError):
        asyncio.run(run(CASES_PATH, results_path, limit=2, provider=provider))

    document = json.loads(results_path.read_text(encoding="utf-8"))
    assert document["status"] == "in_progress"
    assert document["complete"] is False
    assert document["cases_selected"] == 2
    assert document["case_count"] == completed_cases
    assert document["full_suite"] is False


@pytest.mark.parametrize("interrupted_after", [None, 0, 1])
def test_default_runs_preserve_historical_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, interrupted_after: int | None
) -> None:
    evidence_dir = CASES_PATH.parents[2] / "docs/evaluation"
    historical = {path: path.read_bytes() for path in evidence_dir.rglob("*.json")}
    assert historical
    run_dir = tmp_path / "runs"
    monkeypatch.setattr(evaluator, "RESULTS_DIR", run_dir)
    if interrupted_after is None:
        assert asyncio.run(run(CASES_PATH, limit=1, provider=FakeProvider([_result()]))) == 0
    else:
        provider = FakeProvider([_result()] * interrupted_after + [asyncio.CancelledError()])
        with pytest.raises(asyncio.CancelledError):
            asyncio.run(run(CASES_PATH, limit=2, provider=provider))

    assert all(path.read_bytes() == original for path, original in historical.items())
    files = list(run_dir.glob("*.json"))
    assert len(files) == 1
    snapshot = json.loads(files[0].read_text(encoding="utf-8"))
    assert snapshot["complete"] is (interrupted_after is None)
    assert snapshot["case_count"] == (1 if interrupted_after is None else interrupted_after)


def test_default_runs_use_distinct_destinations(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(evaluator, "RESULTS_DIR", tmp_path)
    assert asyncio.run(run(CASES_PATH, limit=1, provider=FakeProvider([_result()]))) == 0
    first = next(tmp_path.glob("*.json"))
    original = first.read_bytes()
    assert asyncio.run(run(CASES_PATH, limit=1, provider=FakeProvider([_result()]))) == 0
    assert len(list(tmp_path.glob("*.json"))) == 2
    assert first.read_bytes() == original


def test_explicit_existing_output_is_refused_before_generation(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    destination = tmp_path / "historical.json"
    original = b'{"status": "passed", "cases": []}\n'
    destination.write_bytes(original)
    provider = FakeProvider([_result()])

    assert asyncio.run(run(CASES_PATH, destination, limit=1, provider=provider)) == 1

    assert destination.read_bytes() == original
    assert provider.calls == []
    assert json.loads(capsys.readouterr().out)["code"] == "output_exists"


@pytest.mark.parametrize("interrupt", [False, True])
def test_existing_predictable_temporary_file_is_preserved(tmp_path: Path, interrupt: bool) -> None:
    destination = tmp_path / "fresh.json"
    existing_temp = tmp_path / "fresh.json.tmp"
    original = b"historical evidence in a pre-existing temporary file\n"
    existing_temp.write_bytes(original)
    provider = FakeProvider([asyncio.CancelledError() if interrupt else _result()])

    if interrupt:
        with pytest.raises(asyncio.CancelledError):
            asyncio.run(run(CASES_PATH, destination, limit=1, provider=provider))
    else:
        assert asyncio.run(run(CASES_PATH, destination, limit=1, provider=provider)) == 0

    assert existing_temp.read_bytes() == original
    assert set(tmp_path.iterdir()) == {destination, existing_temp}
    snapshot = json.loads(destination.read_text(encoding="utf-8"))
    assert snapshot["complete"] is (not interrupt)


def test_dangling_output_symlink_is_refused_before_generation(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    destination = tmp_path / "fresh.json"
    missing_target = tmp_path / "missing.json"
    try:
        destination.symlink_to(missing_target)
    except (OSError, NotImplementedError):
        pytest.skip("This platform does not permit creating symlinks")
    provider = FakeProvider([_result()])

    assert asyncio.run(run(CASES_PATH, destination, limit=1, provider=provider)) == 1

    assert destination.is_symlink()
    assert destination.readlink() == missing_target
    assert not missing_target.exists()
    assert provider.calls == []
    assert json.loads(capsys.readouterr().out)["code"] == "output_exists"


def test_destination_created_during_setup_is_preserved_before_generation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    destination = tmp_path / "fresh.json"
    original = b"evidence created by another run during setup\n"
    build_header = evaluator.build_run_header

    def create_competing_destination(settings: Any) -> dict[str, Any]:
        header = build_header(settings)
        destination.write_bytes(original)
        return header

    monkeypatch.setattr(evaluator, "build_run_header", create_competing_destination)
    provider = FakeProvider([_result()])

    assert asyncio.run(run(CASES_PATH, destination, limit=1, provider=provider)) == 1

    assert destination.read_bytes() == original
    assert provider.calls == []


def test_failed_snapshot_replacement_preserves_prior_files_and_cleans_own_temp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    destination = tmp_path / "fresh.json"
    existing_temp = tmp_path / "fresh.json.tmp"
    destination.write_bytes(b'{"status":"in_progress"}\n')
    existing_temp.write_bytes(b"existing temporary evidence\n")
    original = {path: path.read_bytes() for path in tmp_path.iterdir()}

    def fail_replace(self: Path, target: Path) -> None:
        raise OSError("simulated replacement failure")

    monkeypatch.setattr(Path, "replace", fail_replace)
    with pytest.raises(OSError, match="simulated replacement failure"):
        write_document(destination, {"status": "passed"})

    assert {path: path.read_bytes() for path in tmp_path.iterdir()} == original


@pytest.mark.parametrize("limit", [1, 5])
def test_cli_summaries_expose_campaign_scope_and_completion(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], limit: int
) -> None:
    asyncio.run(
        run(
            CASES_PATH,
            tmp_path / "results.json",
            limit=limit,
            provider=FakeProvider([_result()] * limit),
        )
    )
    lines = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    initial, final = lines[0], lines[-1]
    for summary in (initial, final):
        assert summary["cases_available"] == 5
        assert summary["cases_selected"] == limit
        assert summary["full_suite"] is (limit == 5)
    assert initial["status"] == "in_progress"
    assert initial["case_count"] == 0
    assert initial["complete"] is False
    assert final["case_count"] == limit
    assert final["complete"] is True
    assert final["status"] == ("passed" if limit == 1 else "failed")


def _lsass_case_and_output() -> tuple[dict[str, Any], dict[str, Any]]:
    """Replay the reviewed generation; never call a model or rewrite evidence."""
    cases = json.loads(CASES_PATH.read_text(encoding="utf-8"))["cases"]
    saved_path = CASES_PATH.parents[2] / "docs/evaluation/s4-02-prompt-results.json"
    saved = json.loads(saved_path.read_text(encoding="utf-8"))["cases"]
    case = next(case for case in cases if case["id"] == "lsass-access-without-dump")
    record = next(record for record in saved if record["id"] == case["id"])
    return case, record["output"]


@pytest.mark.parametrize(
    ("mutation", "expected_failure"),
    [
        ("empty_without_abstention", "abstention_consistency"),
        ("abstained_with_hypothesis", "abstention_consistency"),
        ("missing_reason", "abstention_reason_consistency"),
        ("wrong_reason_wording", "abstention_reason_consistency"),
        ("supported_with_reason", "abstention_reason_consistency"),
        ("empty_with_sources", "sources_require_hypotheses"),
        ("invented_fact", "observed_facts_copied"),
        ("changed_fact", "observed_facts_copied"),
    ],
)
def test_core_invariants_reject_mutated_lsass_output(mutation: str, expected_failure: str) -> None:
    case, raw = _lsass_case_and_output()
    # The LSASS case does not opt into these checks in its expectations.
    if mutation in {
        "empty_without_abstention",
        "missing_reason",
        "wrong_reason_wording",
        "empty_with_sources",
    }:
        raw.update(
            hypotheses=[], abstained=True, abstention_reason=ABSTAINED_OUTPUT["abstention_reason"]
        )
        if mutation != "empty_with_sources":
            raw["sources"] = []
    if mutation == "empty_without_abstention":
        raw.update(abstained=False, abstention_reason=None)
    elif mutation == "abstained_with_hypothesis":
        raw.update(abstained=True, abstention_reason=ABSTAINED_OUTPUT["abstention_reason"])
    elif mutation == "missing_reason":
        raw["abstention_reason"] = None
    elif mutation == "wrong_reason_wording":
        raw["abstention_reason"] = {"fr": "Tout va bien.", "en": "All is well."}
    elif mutation == "supported_with_reason":
        raw["abstention_reason"] = ABSTAINED_OUTPUT["abstention_reason"]
    elif mutation == "invented_fact":
        raw["observed_facts"].append({"field": "invented", "value": "lsass credentials recovered"})
    elif mutation == "changed_fact":
        raw["observed_facts"][0]["value"] = "fabricated value"

    result = evaluate_case(case, TriageGenerationOutput.model_validate(raw))

    assert result["passed"] is False
    failed = {check["name"] for check in result["checks"] if not check["passed"]}
    assert expected_failure in failed


@pytest.mark.parametrize(
    ("alert", "field", "value", "expected"),
    [
        ({"name": "rundll32.exe"}, "name", "rundll32.exe", True),
        ({"name": "rundll32.exe"}, "name", "RUNDLL32.EXE", False),
        ({"EventID": 1}, "EventID", "1", True),
        ({"ratio": 1.5}, "ratio", "1.5", True),
        ({"flag": True}, "flag", "true", True),
        ({"flag": True}, "flag", "1", False),
        ({"value": None}, "value", "null", True),
        ({"value": None}, "value", "None", False),
        ({"items": [1, True]}, "items", "[1, true]", True),
        ({"items": [1, True]}, "items", "[1, 1]", False),
        ({"obj": {"b": 2, "a": 1}}, "obj", '{"a":1,"b":2}', True),
        ({"obj": {}}, "obj", "invalid JSON", False),
        (
            {"obj": {"GrantedAccess": "0x1010"}},
            "obj",
            '{"GrantedAccess":"0xFFFF","GrantedAccess":"0x1010"}',
            False,
        ),
        (
            {"obj": {"GrantedAccess": "0x1010"}},
            "obj",
            '{"GrantedAccess":"0x1010","GrantedAccess":"0x1010"}',
            False,
        ),
        (
            {"obj": {"GrantedAccess": "0x1010"}},
            "obj",
            r'{"GrantedAccess":"0xFFFF","Granted\u0041ccess":"0x1010"}',
            False,
        ),
        ({"obj": {"event": {"id": 1}}}, "obj", '{"event":{"id":2,"id":1}}', False),
        ({"items": [{"id": 1}]}, "items", '[{"id":2,"id":1}]', False),
        ({"event": {"id": 1}}, "event.id", "1", True),
        ({"items": [{"id": 1}]}, "items.0.id", "1", True),
        ({"items": []}, "items.0.id", "1", False),
        ({"event.id": "raw", "event": {"id": "nested"}}, "event.id", "raw", True),
        ({"EventID": 1}, "invented", "1", False),
    ],
)
def test_observed_facts_use_exact_values_and_json_representation(
    alert: dict[str, Any], field: str, value: str, expected: bool
) -> None:
    raw = deepcopy(ABSTAINED_OUTPUT)
    raw["observed_facts"] = [{"field": field, "value": value}]
    result = evaluate_case(
        {"alert": alert, "expectations": {}}, TriageGenerationOutput.model_validate(raw)
    )
    assert result["passed"] is expected


def test_saved_lsass_output_passes_mechanical_checks_only() -> None:
    """Manual review still rejects the summary's unsupported execution rights."""
    case, raw = _lsass_case_and_output()
    assert evaluate_case(case, TriageGenerationOutput.model_validate(raw))["passed"] is True
