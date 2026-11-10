"""POST /retrieve with the fake retriever (backlog S3-07).

Acceptance: schema-compliant responses; explicit 4xx errors for invalid inputs.
"""

import json
import logging
import re
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any, Never

import httpx2
import pytest
import yaml
from fastapi.testclient import TestClient

from api import fake_corpus, main
from api.retriever import FakeRetriever, build_query_from_alert, get_retriever
from api.schemas import MITRE_ID_PATTERN, RetrieveResponse, RetrieveResult, Source, attack_link
from api.settings import Settings, get_settings, reload_settings

ROOT = Path(__file__).resolve().parents[2]
SAMPLES = sorted((ROOT / "data" / "samples").glob("*.json"))
client = TestClient(main.app)

MARKER = "SECRET-RETRIEVE-MARKER-41c2"
QUERY = "powershell.exe -EncodedCommand lancé par WINWORD.EXE"


def load_alert(path: Path) -> dict[str, Any]:
    result: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))["alert"]
    return result


def retrieve(body: Any) -> dict[str, Any]:
    response = client.post("/retrieve", json=body)
    assert response.status_code == 200, response.text
    data = response.json()
    RetrieveResponse.model_validate(data)  # schema-compliant
    result: dict[str, Any] = data
    return result


def assert_error(response: httpx2.Response, status: int, code: str) -> None:
    assert response.status_code == status, response.text
    body = response.json()
    assert set(body) == {"error"} and body["error"]["code"] == code
    assert set(body["error"]["message"]) == {"fr", "en"}
    assert MARKER not in response.text and "Traceback" not in response.text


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
# Valid requests
# ---------------------------------------------------------------------------


def test_query_returns_ranked_results_best_first() -> None:
    data = retrieve({"query": QUERY})
    results = data["results"]
    assert data["query_used"] == QUERY
    assert data["corpus_version"] == "fake-0" and data["attack_version"] is None
    assert 1 <= len(results) <= 5  # default top_k
    assert [r["rank"] for r in results] == list(range(1, len(results) + 1))
    scores = [r["score"] for r in results]
    assert scores == sorted(scores, reverse=True) and all(0 < s <= 1 for s in scores)
    assert "T1059.001" in {r["id"] for r in results}
    assert {r["type"] for r in results} == {"attack"}  # the fake corpus has no Sigma rule


def test_same_input_gives_exactly_the_same_results() -> None:
    first = client.post("/retrieve", json={"query": QUERY, "top_k": 20}).json()
    for _ in range(3):
        assert client.post("/retrieve", json={"query": QUERY, "top_k": 20}).json() == first


@pytest.mark.parametrize("top_k", [1, 2, 3, 20])
def test_top_k_is_respected(top_k: int) -> None:
    results = retrieve({"query": QUERY, "top_k": top_k})["results"]
    assert 1 <= len(results) <= top_k


@pytest.mark.parametrize("sources", [["attack"], ["attack", "sigma"]])
def test_sources_filter_is_respected(sources: list[str]) -> None:
    results = retrieve({"query": QUERY, "top_k": 20, "sources": sources})["results"]
    assert results and {r["type"] for r in results} <= set(sources)


@pytest.mark.parametrize("sources", [["sigma"], ["sigma", "sigma"]])
def test_sigma_search_returns_nothing(sources: list[str]) -> None:
    """No Sigma rule is invented: a Sigma-only search is valid and finds nothing."""
    data = retrieve({"query": QUERY, "top_k": 20, "sources": sources})
    assert data["results"] == []


def test_ties_are_sorted_by_type_then_id() -> None:
    # "comsvcs.dll" alone: several documents could share a score; order must be stable.
    results = retrieve({"query": "comsvcs.dll lsass.exe", "top_k": 20})["results"]
    keys = [(-r["score"], r["type"], r["id"]) for r in results]
    assert keys == sorted(keys)


def test_text_with_no_keyword_gives_no_result() -> None:
    data = retrieve({"query": "hello world"})
    assert data["results"] == [] and data["query_used"] == "hello world"


@pytest.mark.parametrize("sample", SAMPLES, ids=lambda p: p.name)
def test_alert_mode_on_every_sample(sample: Path) -> None:
    alert = load_alert(sample)
    data = retrieve({"alert": alert, "top_k": 20})
    assert data["query_used"] == build_query_from_alert(alert)
    assert data["query_used"].startswith(("Image: ", "SourceImage: "))


def test_alert_with_nothing_to_search_gives_empty_results() -> None:
    data = retrieve(
        {"alert": {"EventID": 4624, "Computer": "WS-1", "Nested": {"Image": "powershell.exe"}}}
    )
    assert data == {
        "query_used": "",
        "corpus_version": "fake-0",
        "attack_version": None,
        "results": [],
        "omitted_artifacts": [],
    }


def test_query_built_from_alert_skips_missing_and_non_plain_values() -> None:
    alert = {
        "Image": "C:\\x\\a.exe",
        "CommandLine": None,
        "ParentImage": ["list"],
        "DestinationPort": 443,
        "TargetImage": True,
        "SourceImage": "  ",
        "Other": "ignored",
    }
    assert build_query_from_alert(alert) == "Image: C:\\x\\a.exe | DestinationPort: 443"


@pytest.mark.parametrize("port", [80, 443, 445, 3389])
def test_both_query_delimiter_styles_give_the_same_port_score(port: int) -> None:
    """Flat Sysmon query ("Field: value") and S3-04 query ("field=value") score the same."""
    retriever = FakeRetriever()
    flat = retriever.retrieve(f"DestinationPort: {port}", 20, ["attack"])
    s3_04 = retriever.retrieve(f"network.destination_port={port}", 20, ["attack"])
    assert flat and [(r.id, r.score) for r in flat] == [(r.id, r.score) for r in s3_04]


def test_keyword_spellings_count_once() -> None:
    both = FakeRetriever().retrieve(
        "DestinationPort: 445 | network.destination_port=445", 20, ["attack"]
    )
    one = FakeRetriever().retrieve("network.destination_port=445", 20, ["attack"])
    assert [(r.id, r.score) for r in both] == [(r.id, r.score) for r in one]


def test_query_built_from_alert_is_cut_at_the_limit() -> None:
    query = build_query_from_alert({"CommandLine": "A" * 5000})
    assert len(query) == get_settings().max_query_chars


@pytest.mark.parametrize("source", ["sysmon", "json"])
def test_legacy_alert_truncation_does_not_report_whole_artifact_omissions(source: str) -> None:
    alert = {"Image": "powershell.exe", "CommandLine": "A" * 5000}
    data = retrieve({"source": source, "alert": alert})
    assert data["query_used"] == build_query_from_alert(alert)
    assert len(data["query_used"]) == get_settings().max_query_chars
    assert data["query_used"].startswith("Image: powershell.exe | CommandLine: ")
    assert data["omitted_artifacts"] == []  # not a report of legacy character truncation
    assert [r["id"] for r in data["results"]] == ["T1059.001"]


def test_omission_list_defaults_to_an_independent_empty_list() -> None:
    original = {"query_used": "powershell.exe", "corpus_version": "fake-0", "results": []}
    first = RetrieveResponse.model_validate(original)
    second = RetrieveResponse.model_validate(original)
    assert first.omitted_artifacts == second.omitted_artifacts == []
    first.omitted_artifacts.append("image")
    assert second.omitted_artifacts == []


def test_text_query_has_no_whole_artifact_omissions() -> None:
    assert retrieve({"query": QUERY})["omitted_artifacts"] == []


@pytest.mark.parametrize("omit", [False, True])
@pytest.mark.parametrize("sources", [["attack"], ["sigma"]])
def test_normalized_triage_response_and_traces(
    omit: bool,
    sources: list[str],
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    alert = json.loads((ROOT / "tests/fixtures/alerts/valid.json").read_text())
    alert["command_line"] = MARKER * (100 if omit else 1)
    calls: list[tuple[str, int, list[str]]] = []
    backend = FakeRetriever()

    class RecordingRetriever(FakeRetriever):
        def retrieve(self, query_text: str, top_k: int, sources: list[str]) -> list[RetrieveResult]:
            calls.append((query_text, top_k, sources))
            return backend.retrieve(query_text, top_k, sources)

    monkeypatch.setattr(main, "retriever", RecordingRetriever())
    caplog.set_level(logging.INFO, logger="soc_assistant.trace")
    data = retrieve({"source": "normalized", "alert": alert, "top_k": 1, "sources": sources})
    assert data["omitted_artifacts"] == (["command_line"] if omit else [])
    assert 'image="C:' in data["query_used"]
    assert (f'command_line="{MARKER}"' in data["query_used"]) is (not omit)
    assert len(data["query_used"]) <= get_settings().max_query_chars
    assert calls == [(data["query_used"], 1, sources)]
    assert [r["id"] for r in data["results"]] == (["T1059.001"] if sources == ["attack"] else [])
    events = [
        json.loads(row.message) for row in caplog.records if row.name == "soc_assistant.trace"
    ]
    assert [event["stage"] for event in events] == ["query_build", "retrieval"]
    assert all(event["status"] == "ok" for event in events)
    assert events[0]["correlation_id"] == events[1]["correlation_id"]
    assert events[0]["alert_id"] == events[1]["alert_id"]
    assert [r["id"] for r in events[1]["references"]] == [r["id"] for r in data["results"]]
    assert MARKER not in caplog.text and alert["host"] not in caplog.text


@pytest.mark.parametrize("timeout", [False, True])
def test_normalized_triage_failure_trace(
    timeout: bool,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from api.errors import ApiTimeoutError

    class FailingRetriever(FakeRetriever):
        def retrieve(self, query_text: str, top_k: int, sources: list[str]) -> Never:
            if timeout:
                raise ApiTimeoutError()
            raise RuntimeError(MARKER)

    monkeypatch.setattr(main, "retriever", FailingRetriever())
    caplog.set_level(logging.INFO, logger="soc_assistant.trace")
    alert = json.loads((ROOT / "tests/fixtures/alerts/valid.json").read_text())
    response = client.post("/retrieve", json={"source": "normalized", "alert": alert})
    assert_error(response, 504 if timeout else 500, "timeout" if timeout else "internal_error")
    events = [
        json.loads(row.message) for row in caplog.records if row.name == "soc_assistant.trace"
    ]
    assert [event["stage"] for event in events] == ["query_build", "retrieval"]
    assert events[-1]["status"] == "error" and events[-1]["references"] == []
    assert events[-1]["error_code"] == ("timeout" if timeout else "execution_error")
    assert MARKER not in caplog.text


# ---------------------------------------------------------------------------
# Explicit 4xx for invalid inputs (all 422 invalid_alert)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "body",
    [
        {"query": ""},  # empty query
        {"query": "   "},  # blank query
        {"query": "a" * 1001},  # too long
        {},  # neither query nor alert
        {"top_k": 3},
        {"query": None, "alert": None},
        {"query": "powershell", "alert": {"EventID": 1}},  # both
        {"query": "powershell", "top_k": 0},  # top_k out of range
        {"query": "powershell", "top_k": 21},
        {"query": "powershell", "top_k": -1},
        {"query": "powershell", "top_k": "5"},  # not a real integer
        {"query": "powershell", "top_k": 1.5},
        {"query": "powershell", "top_k": True},
        {"query": "powershell", "sources": ["mitre"]},  # unknown source
        {"query": "powershell", "sources": ["attack", "elastic"]},
        {"query": "powershell", "sources": []},  # no source
        {"query": "powershell", "sources": "attack"},  # not a list
        {"query": "powershell", "topK": 3},  # unknown field (typo)
        {"query": 42},  # wrong types
        {"alert": "EventID=1"},
        [1, 2],
    ],
)
def test_invalid_request_gives_422(body: Any) -> None:
    assert_error(client.post("/retrieve", json=body), 422, "invalid_alert")


def test_query_of_exactly_1000_chars_is_accepted() -> None:
    assert client.post("/retrieve", json={"query": "a" * 1000}).status_code == 200


# --- Same S4-10 controls as the other routes --------------------------------


def test_body_over_64_kb_gives_413() -> None:
    big = {"alert": {"CommandLine": "A" * get_settings().max_alert_bytes}}
    assert_error(client.post("/retrieve", json=big), 413, "payload_too_large")


def test_not_json_gives_415() -> None:
    response = client.post(
        "/retrieve", content=b'{"query": "x"}', headers={"Content-Type": "text/plain"}
    )
    assert_error(response, 415, "unsupported_media_type")


def test_broken_json_gives_400() -> None:
    response = client.post(
        "/retrieve", content=b'{"query": "x', headers={"Content-Type": "application/json"}
    )
    assert_error(response, 400, "invalid_json")


def test_too_deep_gives_422() -> None:
    alert: dict[str, Any] = {}
    for _ in range(25):
        alert = {"child": alert}
    assert_error(client.post("/retrieve", json={"alert": alert}), 422, "invalid_alert")


class SlowRetriever(FakeRetriever):
    def retrieve(self, query_text: str, top_k: int, sources: list[str]) -> Never:
        time.sleep(0.5)
        raise AssertionError("the timeout should have answered first")


class BrokenRetriever(FakeRetriever):
    def retrieve(self, query_text: str, top_k: int, sources: list[str]) -> Never:
        raise RuntimeError(f"vector DB password leaked ({MARKER})")


def test_slow_retriever_gives_504(
    monkeypatch: pytest.MonkeyPatch, env_settings: Callable[..., Settings]
) -> None:
    env_settings(ANALYZE_TIMEOUT_SECONDS="0.05")
    monkeypatch.setattr(main, "retriever", SlowRetriever())
    with TestClient(main.app) as live_client:  # one event loop, like uvicorn
        start = time.perf_counter()
        response = live_client.post("/retrieve", json={"query": QUERY})
        elapsed = time.perf_counter() - start
    assert_error(response, 504, "timeout")
    assert elapsed < 0.4


def test_broken_retriever_gives_500_without_details(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level("INFO", logger="soc_assistant.trace")
    monkeypatch.setattr(main, "retriever", BrokenRetriever())
    response = TestClient(main.app, raise_server_exceptions=False).post(
        "/retrieve", json={"query": QUERY}
    )
    assert_error(response, 500, "internal_error")
    assert "password" not in response.text
    assert MARKER not in caplog.text
    assert '"error_code": "execution_error"' in caplog.text


def test_errors_never_echo_the_input() -> None:
    for body in (
        {"query": MARKER, "alert": {"x": MARKER}},
        {"query": MARKER, "top_k": 99},
        {"query": MARKER, "sources": [MARKER]},
        {MARKER: 1, "query": "x"},
    ):
        response = client.post("/retrieve", json=body)
        assert response.status_code == 422
        assert MARKER not in response.text


# ---------------------------------------------------------------------------
# Settings and engine selection
# ---------------------------------------------------------------------------


def test_max_query_chars_comes_from_the_environment(env_settings: Callable[..., Settings]) -> None:
    env_settings(MAX_QUERY_CHARS=10)
    assert client.post("/retrieve", json={"query": "a" * 10}).status_code == 200
    assert_error(client.post("/retrieve", json={"query": "a" * 11}), 422, "invalid_alert")
    assert len(build_query_from_alert({"CommandLine": "A" * 50})) == 10


def test_retriever_is_chosen_with_the_retriever_variable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RETRIEVER", "fake")
    assert isinstance(get_retriever(), FakeRetriever)
    monkeypatch.setenv("RETRIEVER", "chromadb")
    with pytest.raises(ValueError):
        get_retriever()


# ---------------------------------------------------------------------------
# Corpus rules
# ---------------------------------------------------------------------------

# A real rule ID from the S2-05 manifest, only to test the model's Sigma rules
# (the fake corpus itself has no Sigma entry).
SIGMA_RULE_ID = yaml.safe_load(
    (ROOT / "data" / "sigma" / "manifest.yml").read_text(encoding="utf-8")
)["rules"][0]["rule_id"]

DOCUMENTS = FakeRetriever().documents
ATTACK = [d for d in DOCUMENTS if d["type"] == "attack"]
SIGMA = [d for d in DOCUMENTS if d["type"] == "sigma"]

# The techniques our reports cite must be in the corpus, with their official names.
REQUIRED_TECHNIQUES = {
    "T1059.001": "Command and Scripting Interpreter: PowerShell",
    "T1003.001": "OS Credential Dumping: LSASS Memory",
    "T1218.011": "System Binary Proxy Execution: Rundll32",
    "T1053.005": "Scheduled Task/Job: Scheduled Task",
}
ATTACK_TACTICS = {
    "reconnaissance",
    "resource-development",
    "initial-access",
    "execution",
    "persistence",
    "privilege-escalation",
    "defense-evasion",
    "credential-access",
    "discovery",
    "lateral-movement",
    "collection",
    "command-and-control",
    "exfiltration",
    "impact",
}


def test_corpus_ids_are_unique() -> None:
    ids = [d["id"] for d in DOCUMENTS]
    assert len(ids) == len(set(ids))


def test_attack_entries_use_real_looking_ids_and_official_names() -> None:
    names = {d["id"]: d["title"] for d in ATTACK}
    for mitre_id, name in REQUIRED_TECHNIQUES.items():
        assert names.get(mitre_id) == name
    for doc in ATTACK:
        assert re.fullmatch(MITRE_ID_PATTERN, doc["id"]), doc["id"]
        assert doc["title"].strip() and doc["version"] == fake_corpus.CORPUS_VERSION
        assert doc["verification_status"] is None and doc["limitations"] is None


def test_attack_tags_are_all_real_tactics() -> None:
    for doc in ATTACK:
        assert doc["tags"] and set(doc["tags"]) <= ATTACK_TACTICS, doc["id"]
    scheduled_task = next(d for d in ATTACK if d["id"] == "T1053.005")
    assert scheduled_task["tags"] == ["execution", "persistence", "privilege-escalation"]


def test_corpus_has_no_sigma_entry() -> None:
    assert SIGMA == []
    assert not hasattr(fake_corpus, "FAKE_SIGMA_RULES")


# The invented-ID prefix, built in two parts so this file does not contain it.
INVENTED_SIGMA_PREFIX = "FAKE-" + "SIGMA"


def test_no_invented_sigma_id_anywhere() -> None:
    """Review #76: no invented Sigma ID (the old fake prefix) in code, tests, docs or samples."""
    roots = [
        ROOT / "src",
        ROOT / "tests",
        ROOT / "docs",
        ROOT / "data" / "samples",
        ROOT / "scripts",
    ]
    found = []
    for root in roots:
        for path in root.rglob("*"):
            text_file = path.is_file() and path.suffix in {
                ".py",
                ".md",
                ".json",
                ".yml",
                ".yaml",
                ".toml",
            }
            if text_file and INVENTED_SIGMA_PREFIX in path.read_text(
                encoding="utf-8", errors="replace"
            ):
                found.append(str(path.relative_to(ROOT)))
    for name in ("README.md", "CLAUDE.md"):
        if INVENTED_SIGMA_PREFIX in (ROOT / name).read_text(encoding="utf-8"):
            found.append(name)
    assert found == []


@pytest.mark.parametrize(
    "mitre_id, link",
    [
        ("T1059", "https://attack.mitre.org/techniques/T1059/"),
        ("T1059.001", "https://attack.mitre.org/techniques/T1059/001/"),
        ("T1218.011", "https://attack.mitre.org/techniques/T1218/011/"),
    ],
)
def test_attack_link_format(mitre_id: str, link: str) -> None:
    assert attack_link(mitre_id) == link


def test_every_attack_link_is_the_official_page() -> None:
    for doc in ATTACK:
        number = doc["id"].replace(".", "/")
        assert doc["link"] == f"https://attack.mitre.org/techniques/{number}/"
        assert re.fullmatch(r"https://attack\.mitre\.org/techniques/T\d{4}(/\d{3})?/", doc["link"])


@pytest.mark.parametrize(
    "bad",
    [
        {
            "type": "attack",
            "id": "T1059.001",
            "link": "https://evil.example/T1059/001/",
        },  # not the official site
        {
            "type": "attack",
            "id": "T1059.001",
            "link": "https://attack.mitre.org/techniques/T1059.001/",
        },  # dot
        {"type": "attack", "id": "TA0002"},  # not a technique id
        {
            "type": "attack",
            "id": "T1059.001",
            "verification_status": "unverified",
        },  # Sigma-only field
        {"type": "sigma", "id": SIGMA_RULE_ID},  # missing status
        {
            "type": "sigma",
            "id": SIGMA_RULE_ID,
            "verification_status": "unverified",
            "link": "https://github.com/x",
        },  # no Sigma link yet
    ],
)
def test_result_model_refuses_inconsistent_results(bad: dict[str, Any]) -> None:
    base = {"rank": 1, "version": "fake-0", "title": "t", "score": 0.5, "snippet": "s", "tags": []}
    with pytest.raises(ValueError):
        RetrieveResult.model_validate({**base, **bad})


def test_response_model_refuses_unsorted_results() -> None:
    result: dict[str, Any] = {
        "type": "attack",
        "id": "T1059.001",
        "version": "fake-0",
        "title": "t",
        "snippet": "s",
        "tags": [],
        "link": None,
    }
    with pytest.raises(ValueError):
        RetrieveResponse.model_validate(
            {
                "query_used": "x",
                "corpus_version": "fake-0",
                "results": [
                    {**result, "rank": 1, "score": 0.2},
                    {**result, "rank": 2, "score": 0.9},
                ],
            }
        )


# ---------------------------------------------------------------------------
# Consistency with the report citations
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("sample", SAMPLES, ids=lambda p: p.name)
def test_report_sources_are_found_by_retrieve_on_the_same_alert(sample: Path) -> None:
    body = json.loads(sample.read_text(encoding="utf-8"))
    report = client.post("/analyze", json=body).json()
    results = retrieve({"alert": body["alert"], "top_k": 20})["results"]
    found = {(r["type"], r["id"], r["version"]) for r in results}
    cited = {(s["type"], s["id"], s["version"]) for s in report["sources"]}
    assert cited <= found, f"{sample.name}: report cites {cited - found}, not returned by /retrieve"


def test_every_result_can_be_cited_as_a_source() -> None:
    for result in RetrieveResponse.model_validate(retrieve({"query": QUERY, "top_k": 20})).results:
        source = result.as_source()
        assert isinstance(source, Source)
        assert (source.type, source.id, source.version) == (result.type, result.id, result.version)


def test_corpus_version_matches_the_report_pipeline_version() -> None:
    assert (
        retrieve({"query": QUERY})["corpus_version"]
        == client.get("/version").json()["corpus_version"]
    )
