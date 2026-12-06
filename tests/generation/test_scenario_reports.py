"""Offline tests: fake provider only; no runtime, network or subprocess."""

from __future__ import annotations

import asyncio
import copy
import hashlib
import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest
import yaml

from generation.provider import GenerationResult, OutputT, ProviderError
from knowledge_base.sources import SourceError
from scripts import generate_scenario_reports as runner


def output() -> dict[str, Any]:
    return {
        "summary": {"fr": "Preuves insuffisantes.", "en": "Insufficient evidence."},
        "observed_facts": [{"field": "Image", "value": "notepad.exe"}],
        "hypotheses": [],
        "potential_impact": {"fr": "Impact inconnu.", "en": "Impact unknown."},
        "recommendations": [
            {
                "action": {"fr": "Vérifier le contexte.", "en": "Check context."},
                "priority": "low",
                "requires_analyst_approval": True,
            }
        ],
        "missing_evidence": [{"fr": "Contexte manquant.", "en": "Missing context."}],
        "benign_alternatives": [],
        "sources": [],
        "abstained": True,
        "abstention_reason": {"fr": "Preuves insuffisantes.", "en": "Insufficient evidence."},
    }


class FakeProvider:
    def __init__(self, responses: list[Any]) -> None:
        self.responses = responses
        self.calls: list[Mapping[str, Any]] = []

    async def generate(
        self, *, system_prompt: str, data: Mapping[str, Any], output_model: type[OutputT]
    ) -> GenerationResult[OutputT]:
        self.calls.append(data)
        response = self.responses.pop(0)
        if isinstance(response, BaseException):
            raise response
        return GenerationResult(output_model.model_validate(response), "fake", 0.1, 10, 20)


def case(name: str = "one") -> dict[str, Any]:
    return {
        "id": name,
        "alert": {"Image": "notepad.exe"},
        "references": [],
        "known_gaps": [],
        "provenance": {"source_file": "synthetic"},
    }


def run(
    path: Path, responses: list[Any], cases: list[dict[str, Any]] | None = None
) -> tuple[int, FakeProvider]:
    provider = FakeProvider(responses)
    code = asyncio.run(
        runner.run_campaign(
            cases=[case()] if cases is None else cases,
            corpus=runner.FrozenCorpus("20.0", "0" * 64, {}),
            provider=provider,
            output_dir=path,
            metadata={"synthetic_test": True},
        )
    )
    return code, provider


def test_flatten_preserves_events_values_and_original_pointers() -> None:
    raw = [
        {"Event": {"EventData": {"Image": "tool.exe", "a/b~c": True}, "empty": []}},
        {"Event": {"EventData": {"DestinationPort": "3389"}}},
    ]
    before = copy.deepcopy(raw)
    alert, pointers = runner.flatten_events(raw)
    assert raw == before
    assert alert["events.0.Event.EventData.a/b~c"] is True
    assert alert["events.0.Event.empty"] == []
    assert pointers["events.0.Event.EventData.a/b~c"] == "#/0/Event/EventData/a~1b~0c"
    assert (
        pointers["events.1.Event.EventData.DestinationPort"]
        == "#/1/Event/EventData/DestinationPort"
    )


@pytest.mark.parametrize("bad", [[], {}, [1]])
def test_flatten_refuses_invalid_event_arrays(bad: Any) -> None:
    with pytest.raises(ValueError, match="array"):
        runner.flatten_events(bad)


def test_flatten_rejects_ambiguous_paths() -> None:
    with pytest.raises(ValueError, match="Ambiguous"):
        runner.flatten_events([{"a.b": {}, "a": {"b": 1}}])


def test_preparation_excludes_annotations_and_expected_answers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    alert_dir = tmp_path / "data/benchmark/alerts"
    alert_dir.mkdir(parents=True)
    (alert_dir / "BM-009.json").write_text('[{"Event":{"EventData":{"Image":"schtasks.exe"}}}]')
    context = tmp_path / "contexts.json"
    context.write_text(
        json.dumps(
            {
                "cases": {
                    "BM-009": {
                        "query": "task creation",
                        "reference_ids": ["T1053.005"],
                        "expected_answer": "GOLD_DO_NOT_SEND",
                    }
                }
            }
        )
    )
    monkeypatch.setattr(runner, "ROOT", tmp_path)
    monkeypatch.setattr(runner, "CONTEXTS", context)
    corpus = runner.FrozenCorpus(
        "20.0",
        "0" * 64,
        {"T1053.005": {"name": "Scheduled Task", "description": "Reference context, not proof."}},
    )
    prepared = runner.prepare_case("BM-009", corpus)
    assert "GOLD_DO_NOT_SEND" not in json.dumps(prepared)
    assert prepared["alert"] == {"events.0.Event.EventData.Image": "schtasks.exe"}
    assert prepared["references"][0]["version"] == "20.0"


def test_unknown_or_inactive_context_reference_is_rejected() -> None:
    with pytest.raises(ValueError, match="absent or inactive"):
        runner.FrozenCorpus("20.0", "0" * 64, {}).reference("T9999")


def test_valid_report_is_preserved_without_claiming_human_approval(tmp_path: Path) -> None:
    destination = tmp_path / "run"
    code, provider = run(destination, [output()])
    assert code == 0
    manifest = json.loads((destination / "manifest.json").read_text())
    assert manifest["status"] == "validated_pending_peer_review"
    assert manifest["complete"] is True
    assert manifest["case_count"] == 1
    assert manifest["human_reviewer"] is None
    assert manifest["review_status"] == "pending_peer_review"
    assert (destination / "one/report.json").exists()
    assert json.loads((destination / "one/generated-output.json").read_text()) == output()
    assert set(provider.calls[0]) == {"observed_facts", "retrieved_references", "known_gaps"}


def test_provider_failure_is_not_reported_as_abstention(tmp_path: Path) -> None:
    destination = tmp_path / "run"
    code, _ = run(destination, [ProviderError("timeout")])
    assert code == 1
    manifest = json.loads((destination / "manifest.json").read_text())
    assert manifest["status"] == "stopped_provider_error"
    assert manifest["complete"] is False
    assert manifest["cases"][0]["error_code"] == "timeout"
    assert manifest["cases"][0]["raw_unavailable"] is True
    assert not (destination / "one/report.json").exists()


def test_rejected_generation_is_saved_without_a_successful_report(tmp_path: Path) -> None:
    destination = tmp_path / "run"
    bad = output()
    bad["observed_facts"][0]["value"] = "invented.exe"
    code, _ = run(destination, [bad])
    assert code == 1
    assert json.loads((destination / "one/generated-output.json").read_text()) == bad
    assert (
        json.loads((destination / "one/result.json").read_text())["error_code"]
        == "invalid_observed_facts"
    )
    assert not (destination / "one/report.json").exists()


def test_existing_directory_is_never_overwritten(tmp_path: Path) -> None:
    sentinel = tmp_path / "manifest.json"
    sentinel.write_bytes(b"old evidence")
    with pytest.raises(FileExistsError):
        run(tmp_path, [output()])
    assert sentinel.read_bytes() == b"old evidence"


def test_dangling_output_symlink_is_refused(tmp_path: Path) -> None:
    link = tmp_path / "run"
    try:
        link.symlink_to(tmp_path / "missing", target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("Symlinks unavailable on this platform")
    with pytest.raises(FileExistsError):
        run(link, [output()])
    assert link.is_symlink()


def test_interruption_keeps_completed_cases_and_incomplete_scope(tmp_path: Path) -> None:
    destination = tmp_path / "run"
    with pytest.raises(asyncio.CancelledError):
        run(destination, [output(), asyncio.CancelledError()], [case("one"), case("two")])
    manifest = json.loads((destination / "manifest.json").read_text())
    assert manifest["complete"] is False
    assert manifest["status"] == "in_progress"
    assert manifest["case_count"] == 1
    assert manifest["case_ids"] == ["one", "two"]
    assert (destination / "one/report.json").exists()


@pytest.mark.parametrize("cases", [[], [case("../escape")], [case(), case()]])
def test_invalid_case_scope_fails_before_creating_output(
    tmp_path: Path, cases: list[dict[str, Any]]
) -> None:
    destination = tmp_path / "run"
    with pytest.raises(ValueError, match="case IDs"):
        run(destination, [], cases)
    assert not destination.exists()


def test_corpus_loader_rejects_changed_bytes(tmp_path: Path) -> None:
    source = Path(__file__).parents[1] / "fixtures/synthetic_attack_stix.json"
    raw = source.read_bytes()
    corpus = tmp_path / "enterprise-attack.json"
    corpus.write_bytes(raw)
    manifest = yaml.safe_load(runner.CORPUS_MANIFEST.read_text())
    manifest["artifacts"][0].update(sha256=hashlib.sha256(raw).hexdigest(), size_bytes=len(raw))
    pin = tmp_path / "manifest.yml"
    pin.write_text(yaml.safe_dump(manifest))
    registry = runner.FrozenCorpus.load(corpus, pin)
    assert registry.technique("T1059.001") is not None
    assert registry.technique("T1105") is None
    corpus.write_bytes(raw.replace(b"T1059", b"T9998"))
    with pytest.raises(SourceError, match="SHA-256 mismatch"):
        runner.FrozenCorpus.load(corpus, pin)
