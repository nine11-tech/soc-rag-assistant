"""S3-08: end-to-end triage without LLM generation, on the five scenarios SC-01..SC-05.

Raw Windows Event JSON -> NormalizedAlert -> S3-04 query -> FakeRetriever.
The expected results are honest: SC-04 only gets a weak parent technique and
SC-05 gets nothing (no candidate is invented).
"""

import json
import re
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from api.retriever import FakeRetriever
from api.settings import Settings, get_settings, reload_settings
from api.triage_orchestrator import (
    NOTICE,
    OMITTED_LIMITATION,
    QUERY_SEPARATOR,
    SIGMA_LIMITATION,
    TriageResult,
    fit_query,
    render_artifact,
    triage,
)
from ingestion.query_builder import ArtifactKind, QueryArtifact, build_retrieval_query
from ingestion.sysmon import parse_sysmon_event

ROOT = Path(__file__).resolve().parents[2]
SYSMON = ROOT / "tests" / "fixtures" / "sysmon"
MARKER = "SECRET-TRIAGE-MARKER-7f3a"

# scenario -> (fixture, expected ranked (technique, score)); scores of the fake keyword corpus.
SCENARIOS: dict[str, tuple[str, list[tuple[str, float]]]] = {
    "SC-01": ("powershell.json", [("T1059.001", 0.62)]),
    "SC-02": ("lsass_access.json", [("T1003.001", 0.40)]),
    "SC-03": ("scheduled_task.json", [("T1053.005", 0.43)]),
    # Only the port 445 keyword of the parent technique: a weak signal, not lateral movement.
    "SC-04": ("remote_service.json", [("T1021", 0.09)]),
    # "sc.exe query" impairs nothing: no candidate (abstention).
    "SC-05": ("defense_impairment.json", []),
}
ATTACK_ID = re.compile(r"T\d{4}")


def windows_event(name: str) -> dict[str, Any]:
    result: dict[str, Any] = json.loads((SYSMON / name).read_text(encoding="utf-8"))
    return result


def run(name: str) -> TriageResult:
    return triage(windows_event(name), "windows_event", FakeRetriever())


@pytest.fixture
def env_settings(monkeypatch: pytest.MonkeyPatch) -> Iterator[Callable[..., Settings]]:
    def apply(**values: Any) -> Settings:
        for name, value in values.items():
            monkeypatch.setenv(name, str(value))
        return reload_settings()

    yield apply
    monkeypatch.undo()
    reload_settings()


# ---------------------------------------------------------------------------
# The five scenarios
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("scenario", SCENARIOS)
def test_scenario_ranked_candidates(scenario: str) -> None:
    fixture, expected = SCENARIOS[scenario]
    result = run(fixture)
    got = [(c.mitre_id, c.score) for c in result.candidate_techniques]
    assert [mitre_id for mitre_id, _ in got] == [mitre_id for mitre_id, _ in expected]
    for (_, score), (_, want) in zip(got, expected, strict=True):
        assert score == pytest.approx(want)
    assert [r.id for r in result.results] == [c.mitre_id for c in result.candidate_techniques]


def test_sc05_abstains() -> None:
    result = run("defense_impairment.json")
    assert result.candidate_techniques == () and result.results == ()
    assert result.query_text  # something was searched; nothing was found


@pytest.mark.parametrize("scenario", SCENARIOS)
def test_sigma_is_never_cited_and_limits_are_stated(scenario: str) -> None:
    result = run(SCENARIOS[scenario][0])
    assert result.sigma_candidates == ()
    assert all(r.type == "attack" for r in result.results)
    assert SIGMA_LIMITATION in result.limitations
    assert result.notice == NOTICE and "not proof" in result.notice
    assert result.omitted_artifacts == ()  # every fixture fits in MAX_QUERY_CHARS
    assert OMITTED_LIMITATION not in result.limitations


@pytest.mark.parametrize("scenario", SCENARIOS)
def test_query_text_never_contains_an_attack_id(scenario: str) -> None:
    assert not ATTACK_ID.search(run(SCENARIOS[scenario][0]).query_text)


@pytest.mark.parametrize("scenario", SCENARIOS)
def test_output_never_claims_a_match_or_a_confirmation(scenario: str) -> None:
    text = repr(run(SCENARIOS[scenario][0])).lower()
    assert "matched" not in text and "confirmed" not in text


@pytest.mark.parametrize("scenario", SCENARIOS)
def test_query_is_the_s3_04_query_when_everything_fits(scenario: str) -> None:
    payload = windows_event(SCENARIOS[scenario][0])
    expected = build_retrieval_query(parse_sysmon_event(payload).alert)
    result = triage(payload, "windows_event", FakeRetriever())
    assert result.query_text == expected.text
    assert result.observed_artifacts == expected.artifacts


def test_missing_evidence_comes_from_the_normalized_alert() -> None:
    assert run("powershell.json").missing_evidence == ("parent_command_line",)
    assert run("lsass_access.json").missing_evidence == ()


def test_both_sources_give_the_same_triage() -> None:
    payload = windows_event("remote_service.json")
    alert = parse_sysmon_event(payload).alert
    as_normalized = alert.model_dump(
        mode="json", exclude={"missing_fields", "completeness"}, exclude_none=True
    )
    from_event = triage(payload, "windows_event", FakeRetriever())
    from_normalized = triage(as_normalized, "normalized", FakeRetriever())
    assert from_event == from_normalized


@pytest.mark.parametrize(
    "payload, source",
    [
        (windows_event("invalid.json"), "windows_event"),
        ({"event_id": "1", "time": "2026-10-19T14:30:00", "extra": MARKER}, "normalized"),
    ],
)
def test_invalid_input_raises_value_error_without_echo(
    payload: dict[str, Any], source: Any
) -> None:
    with pytest.raises(ValueError) as error:
        triage(payload, source, FakeRetriever())
    assert MARKER not in str(error.value)


# ---------------------------------------------------------------------------
# MAX_QUERY_CHARS: whole artifacts only, omitted field names listed
# ---------------------------------------------------------------------------


def long_alert() -> dict[str, Any]:
    return {
        "time": "2026-10-20T08:10:00Z",
        "event_id": 1,
        "host": "SOC-LAB-01",
        "user": "LAB\\analyst",
        "image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        "parent_image": "C:\\Windows\\explorer.exe",
        # Quotes and the separator inside the value: a cut here would break the JSON literal.
        "command_line": 'powershell.exe -c "' + f'{MARKER} | x="y" ' * 60 + '"',
    }


def test_over_length_alert_omits_whole_artifacts() -> None:
    result = triage(long_alert(), "normalized", FakeRetriever())
    kept = [a for a in result.observed_artifacts if a.field != "command_line"]
    assert result.query_text == QUERY_SEPARATOR.join(render_artifact(a) for a in kept)
    assert len(result.query_text) <= get_settings().max_query_chars
    # Smaller artifacts after the oversized command still fit, in builder order.
    assert result.omitted_artifacts == ("command_line",)
    assert MARKER not in result.query_text
    assert OMITTED_LIMITATION in result.limitations
    assert [c.mitre_id for c in result.candidate_techniques] == ["T1059.001"]


def test_omitted_artifacts_are_field_names_never_values() -> None:
    result = triage(long_alert(), "normalized", FakeRetriever())
    fields = {a.field for a in result.observed_artifacts}
    assert set(result.omitted_artifacts) <= fields
    assert not any(MARKER in name for name in result.omitted_artifacts)


def test_nothing_fits_gives_an_empty_search(env_settings: Callable[..., Settings]) -> None:
    env_settings(MAX_QUERY_CHARS=5)
    result = run("powershell.json")
    assert result.query_text == "" and result.results == () and result.candidate_techniques == ()
    assert result.omitted_artifacts == tuple(a.field for a in result.observed_artifacts)


def test_fit_query_counts_the_separator() -> None:
    artifacts = (
        QueryArtifact("image", ArtifactKind.PROCESS, "powershell.exe"),
        QueryArtifact("event_id", ArtifactKind.EVENT, 1),
    )
    first, second = (render_artifact(a) for a in artifacts)
    exact = len(first) + len(QUERY_SEPARATOR) + len(second)
    text, omitted = fit_query(artifacts, exact)
    assert text == first + QUERY_SEPARATOR + second
    assert omitted == ()
    text, omitted = fit_query(artifacts, exact - 1)
    assert text == first
    assert omitted == ("event_id",)


def test_oversized_image_does_not_hide_later_powershell_command() -> None:
    payload = {
        "time": "2026-10-20T08:10:00Z",
        "event_id": 1,
        "image": MARKER * 100,
        "command_line": "powershell.exe -NoProfile -File inventory.ps1",
    }
    result = triage(payload, "normalized", FakeRetriever())
    assert result.query_text == (
        'command_line="powershell.exe -NoProfile -File inventory.ps1" | event_id=1'
    )
    assert result.omitted_artifacts == ("image",)
    assert MARKER not in result.query_text
    assert OMITTED_LIMITATION in result.limitations
    assert [c.mitre_id for c in result.candidate_techniques] == ["T1059.001"]


def test_fit_query_preserves_escaped_literals_and_continues_after_a_misfit() -> None:
    value = 'powershell.exe -c "synthetic | x=\\path\\file"\nnext'
    artifacts = (
        QueryArtifact("image", ArtifactKind.PROCESS, MARKER * 100),
        QueryArtifact("command_line", ArtifactKind.COMMAND, value),
        QueryArtifact("host", ArtifactKind.IDENTITY, MARKER * 100),
        QueryArtifact("event_id", ArtifactKind.EVENT, 1),
    )
    command = render_artifact(artifacts[1])
    event = render_artifact(artifacts[3])
    exact = len(command) + len(QUERY_SEPARATOR) + len(event)
    text, omitted = fit_query(artifacts, exact)
    assert text == command + QUERY_SEPARATOR + event
    assert len(text) == exact
    assert json.loads(command.split("=", 1)[1]) == value
    assert omitted == ("image", "host")
    text, omitted = fit_query(artifacts, len(command) - 1)
    assert text == event  # no fragment of the command and no leading separator
    assert omitted == ("image", "command_line", "host")


def test_orchestrator_does_not_depend_on_fastapi() -> None:
    source = (ROOT / "src" / "api" / "triage_orchestrator.py").read_text(encoding="utf-8")
    assert "fastapi" not in source.lower()
