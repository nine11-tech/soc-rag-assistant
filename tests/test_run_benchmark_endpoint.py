"""Offline tests of the S5-09 endpoint mode: HTTP adapter, request builder, per-case
artifacts, SHA256SUMS and export.

No real server, subprocess or network call: requests go to an httpx.MockTransport,
which either answers directly or forwards in process to the fake API (TestClient).
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from api.main import app
from api.pipeline import hash_alert
from api.schemas import AnalyzeRequest
from scripts import check_claim_annotations as checker
from scripts import run_benchmark as runner

BASELINE_SHA = "85f081ba8e5312ad15a48e24eded7a6c115d2ec0"
ORIGIN = "http://127.0.0.1:8000"
# Planted in every gold-bearing input. It must never reach a request.
CANARY = "CANARY-GOLD-7f3a9c"
MULTI_EVENT = ("BM-005", "BM-013", "BM-017")
SENT = sorted(runner.CASE_IDS - set(MULTI_EVENT))
# Gold and descriptive columns of data/benchmark/manifest.csv (all but id and file paths).
GOLD_COLUMNS = (
    "scenario",
    "scenario_name",
    "title",
    "status",
    "source_type",
    "adversarial_injection",
    "allowed_mitre",
    "forbidden_mitre",
    "min_evidence",
    "benign_explanation",
    "expected_assertions",
    "forbidden_assertions",
    "evidence_to_check",
    "sources_to_retrieve",
    "expected_recommendations",
    "notes",
)

Handler = Callable[[httpx.Request], httpx.Response]


def _event(case_id: str, suffix: str = "") -> dict[str, Any]:
    """A synthetic Sysmon process-creation event in the benchmark's Windows Event JSON."""
    return {
        "Event": {
            "System": {
                "Provider": {"@Name": "Microsoft-Windows-Sysmon"},
                "EventID": {"#text": "1"},
                "TimeCreated": {"@SystemTime": "2026-01-12T09:14:22Z"},
                "Channel": "Microsoft-Windows-Sysmon/Operational",
                "Computer": f"WKS-{case_id}",
            },
            "EventData": {
                "Image": "C:\\Windows\\System32\\cmd.exe",
                "CommandLine": f"cmd.exe /c echo {case_id}{suffix}",
                "User": "LAB\\synthetic",
                "ParentImage": "C:\\Windows\\explorer.exe",
            },
        }
    }


@pytest.fixture(autouse=True)
def runner_git(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fake the runner provenance Git calls: no test starts a real subprocess."""
    monkeypatch.setattr(runner, "_runner_git", lambda root, *args: None)


@pytest.fixture
def checkout(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Synthetic benchmark checkout; every gold value and context carries the canary."""
    blobs: dict[str, bytes] = {}
    rows = io.StringIO()
    writer = csv.writer(rows, lineterminator="\n")
    writer.writerow(["id", *GOLD_COLUMNS[:6], "alert_file", "context_file", "reference_file"])
    gold_lines = []
    for number in range(1, 21):
        case_id = f"BM-{number:03d}"
        alert = f"data/benchmark/alerts/{case_id}.json"
        context = f"data/benchmark/context/{case_id}.json"
        reference = f"data/benchmark/reference/{case_id}.md"
        gold_cells = [f"{CANARY} {column}" for column in GOLD_COLUMNS[:6]]
        writer.writerow([case_id, *gold_cells, alert, context, reference])
        events = [_event(case_id)]
        if case_id in MULTI_EVENT:
            events.append(_event(case_id, " second"))
        blobs[alert] = json.dumps(events, indent=2).encode() + b"\n"
        analyst_context = {"case_id": case_id, "provided_context": [CANARY]}
        blobs[context] = json.dumps(analyst_context).encode() + b"\n"
        blobs[reference] = f"# {case_id}\n\nGold reference {CANARY}\n".encode()
        gold = {"id": case_id, **{column: f"{CANARY} {column}" for column in GOLD_COLUMNS}}
        gold_lines.append(json.dumps(gold))
    # The real manifest also has the remaining gold columns after the file paths.
    header, *body = rows.getvalue().splitlines()
    extra = GOLD_COLUMNS[6:]
    lines = [header + "," + ",".join(extra)]
    lines += [line + "," + ",".join(f'"{CANARY} {column}"' for column in extra) for line in body]
    blobs["data/benchmark/manifest.csv"] = ("\n".join(lines) + "\n").encode()
    blobs["data/benchmark/gold-v1.jsonl"] = ("\n".join(gold_lines) + "\n").encode()

    root = tmp_path / "checkout"
    for relative, content in blobs.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)

    def read_baseline(repo: Path, *args: str, failure: str) -> bytes:
        if args[:3] == ("rev-parse", "--verify", "--end-of-options"):
            return f"{BASELINE_SHA}\n".encode("ascii")
        assert args[:2] == ("cat-file", "blob")
        relative = args[2].split(":", 1)[1]
        if relative not in blobs:
            raise runner.BenchmarkError(failure)
        return blobs[relative]

    monkeypatch.setattr(runner, "_git", read_baseline)
    monkeypatch.setattr(runner, "ROOT", root)
    return root


@pytest.fixture
def benchmark(checkout: Path) -> runner.Benchmark:
    return runner.load_cases(checkout)


@pytest.fixture
def fake_api() -> Iterator[TestClient]:
    with TestClient(app) as client:
        yield client


class Recorder:
    """MockTransport that records every request and forwards it to the fake API,
    unless a per-case override answers first."""

    def __init__(self, api: TestClient) -> None:
        self.api = api
        self.requests: list[httpx.Request] = []
        self.overrides: dict[str, Handler] = {}

    def case_id(self, request: httpx.Request) -> str:
        command_line = json.loads(request.content)["alert"]["command_line"]
        return str(command_line).rsplit(" ", 1)[-1]

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        override = self.overrides.get(self.case_id(request))
        if override is not None:
            return override(request)
        response = self.api.post(
            request.url.path,
            content=request.content,
            headers={"Content-Type": request.headers["Content-Type"]},
        )
        return httpx.Response(
            response.status_code, headers=response.headers, content=response.content
        )

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handle)


@pytest.fixture
def recorder(fake_api: TestClient) -> Recorder:
    return Recorder(fake_api)


def _run(
    benchmark: runner.Benchmark, recorder: Recorder, run_dir: Path, *, timeout_s: float = 5.0
) -> dict[str, Any]:
    return runner.run_benchmark(
        benchmark,
        runner.HttpAdapter(ORIGIN, transport=recorder.transport()),
        run_dir=run_dir,
        timeout_s=timeout_s,
        adapter_name="http_endpoint",
        inputs_are_synthetic=True,
        case_artifacts=True,
    )


def _records(run_dir: Path) -> dict[str, dict[str, Any]]:
    lines = (run_dir / "executions.jsonl").read_bytes().splitlines()
    return {record["case_id"]: record for record in map(json.loads, lines)}


def test_fake_runtime_run_sends_17_blocks_3_and_keeps_every_byte(
    benchmark: runner.Benchmark, recorder: Recorder, tmp_path: Path
) -> None:
    run_dir = tmp_path / "run"
    summary = _run(benchmark, recorder, run_dir)

    assert len(recorder.requests) == 17
    assert [recorder.case_id(request) for request in recorder.requests] == SENT
    for request in recorder.requests:
        assert request.method == "POST"
        assert str(request.url) == f"{ORIGIN}/analyze"
        assert request.headers["Content-Type"] == "application/json"
    assert summary["requests_sent"] == 17
    assert summary["cases_blocked"] == 3
    assert summary["blocked_case_ids"] == list(MULTI_EVENT)
    assert summary["status_counts"]["ok"] == 17
    assert summary["status_counts"]["blocked"] == 3
    assert summary["execution_completed"] is summary["execution_successful"] is True
    # Blocked cases sent nothing: they are neither latencies nor failures.
    assert summary["latency"]["n"] == 17
    assert summary["latency"]["failed"] == 0

    manifest = json.loads((run_dir / "manifest.json").read_bytes())
    plan = manifest["request_plan"]
    assert (plan["planned_sent"], plan["planned_blocked"]) == (17, 3)
    assert plan["blocked_case_ids"] == list(MULTI_EVENT)
    assert set(plan["blocked_reasons"].values()) == {runner.MULTI_EVENT_REASON}
    assert manifest["endpoint"]["origin"] == ORIGIN
    assert manifest["endpoint"]["request_source"] == "normalized"
    assert manifest["endpoint"]["follow_redirects"] is manifest["endpoint"]["trust_env"] is False
    assert manifest["endpoint"]["attempts_per_case"] == 1
    assert manifest["automatic_retries"] == 0
    assert manifest["evaluation_ready"] is False
    assert manifest["runtime_identity"] == "unverified"

    records = _records(run_dir)
    sent = {recorder.case_id(request): request.content for request in recorder.requests}
    for case_id in SENT:
        case_dir = run_dir / case_id
        assert sorted(path.name for path in case_dir.iterdir()) == [
            "report.json",
            "request.json",
            "response-body.bin",
            "response-meta.json",
        ]
        request_bytes = (case_dir / "request.json").read_bytes()
        assert request_bytes == sent[case_id]
        assert plan["request_sha256"][case_id] == hashlib.sha256(request_bytes).hexdigest()
        body = (case_dir / "response-body.bin").read_bytes()
        assert (case_dir / "report.json").read_bytes() == body
        report = json.loads(body)
        record = records[case_id]
        assert record["status"] == "ok"
        assert record["requests_sent"] == 1
        assert record["http_status"] == 200
        assert record["response_sha256"] == hashlib.sha256(body).hexdigest()
        assert record["raw_response"] == body.decode("utf-8")
        # The report is tied to the exact alert that was sent.
        sent_alert = AnalyzeRequest.model_validate_json(request_bytes).alert
        assert report["input_hash"] == hash_alert(sent_alert) == record["alert_input_hash"]
        meta = json.loads((case_dir / "response-meta.json").read_bytes())
        assert meta["status"] == "ok"
        assert meta["response_complete"] is True
        assert ["content-type", "application/json"] in meta["response_headers"]


def test_multi_event_cases_are_blocked_with_zero_requests(
    benchmark: runner.Benchmark, recorder: Recorder, tmp_path: Path
) -> None:
    run_dir = tmp_path / "run"
    _run(benchmark, recorder, run_dir)
    records = _records(run_dir)
    assert len(records) == 20  # blocked cases are recorded, never dropped
    for case_id in MULTI_EVENT:
        record = records[case_id]
        assert record["status"] == "blocked"
        assert record["blocked_reason"] == runner.MULTI_EVENT_REASON
        assert record["error"] == {"code": "blocked", "reason": runner.MULTI_EVENT_REASON}
        assert record["requests_sent"] == 0
        assert record["request_sha256"] is record["raw_response"] is record["http_status"] is None
        assert sorted(path.name for path in (run_dir / case_id).iterdir()) == ["response-meta.json"]
    assert not {recorder.case_id(request) for request in recorder.requests} & set(MULTI_EVENT)

    # The adapter itself refuses before any network access.
    adapter = runner.HttpAdapter(ORIGIN, transport=recorder.transport())
    before = len(recorder.requests)
    case = next(case for case in benchmark.cases if case.case_id == "BM-005")
    with pytest.raises(runner.RequestBlocked) as blocked:
        adapter(runner.ExecutionInput(case.case_id, case.events), timeout_s=1.0)
    assert blocked.value.reason == runner.MULTI_EVENT_REASON
    assert len(recorder.requests) == before


def test_no_gold_or_context_value_reaches_a_request(
    checkout: Path, benchmark: runner.Benchmark, recorder: Recorder, tmp_path: Path
) -> None:
    # The canary is really present in every gold-bearing input of the checkout.
    benchmark_dir = checkout / "data/benchmark"
    manifest = (benchmark_dir / "manifest.csv").read_text(encoding="utf-8")
    for column in GOLD_COLUMNS:
        assert f"{CANARY} {column}" in manifest
        assert f"{CANARY} {column}" in (benchmark_dir / "gold-v1.jsonl").read_text("utf-8")
    assert CANARY in (benchmark_dir / "context/BM-001.json").read_text(encoding="utf-8")
    assert CANARY in (benchmark_dir / "reference/BM-001.md").read_text(encoding="utf-8")
    assert all(CANARY in json.dumps(case.analyst_context) for case in benchmark.cases)

    _run(benchmark, recorder, tmp_path / "run")
    assert len(recorder.requests) == 17
    canary = CANARY.encode()
    for request in recorder.requests:
        assert canary not in request.content
        assert canary not in str(request.url).encode()
        assert all(canary not in value for _, value in request.headers.raw)
    for plan in runner.plan_requests(benchmark.cases):
        assert plan.body is None or canary not in plan.body


def test_non_200_responses_are_kept_verbatim_and_do_not_stop_the_run(
    benchmark: runner.Benchmark, recorder: Recorder, tmp_path: Path
) -> None:
    busy = json.dumps({"error": {"code": "analysis_busy", "message": {"fr": "x", "en": "y"}}})
    unknown = b'{"error": {"code": "made_up_code"}}'
    not_utf8 = b"\xff\xfe internal failure \x00"
    recorder.overrides = {
        "BM-001": lambda request: httpx.Response(503, content=busy.encode()),
        "BM-002": lambda request: httpx.Response(500, content=not_utf8),
        "BM-003": lambda request: httpx.Response(422, content=unknown),
        "BM-004": lambda request: httpx.Response(200, content=b"not a report"),
    }
    run_dir = tmp_path / "run"
    summary = _run(benchmark, recorder, run_dir)

    assert len(recorder.requests) == 17  # every other case was still sent
    records = _records(run_dir)
    assert records["BM-001"]["status"] == "http_error"
    assert records["BM-001"]["error"] == {
        "code": "http_error",
        "http_status": 503,
        "api_error_code": "analysis_busy",
    }
    assert records["BM-001"]["raw_response"] == busy
    assert records["BM-002"]["error"]["api_error_code"] is None
    assert records["BM-002"]["raw_response"] is None
    assert records["BM-002"]["raw_response_base64"] == "//4gaW50ZXJuYWwgZmFpbHVyZSAA"
    # An unknown error code is not copied into the record (the body keeps it).
    assert records["BM-003"]["error"]["api_error_code"] is None
    assert records["BM-004"]["status"] == "invalid_output"
    for case_id, expected in (("BM-001", busy.encode()), ("BM-002", not_utf8)):
        case_dir = run_dir / case_id
        assert (case_dir / "response-body.bin").read_bytes() == expected
        assert not (case_dir / "report.json").exists()
        assert (case_dir / "request.json").is_file()
    assert summary["status_counts"]["ok"] == 13
    assert summary["status_counts"]["http_error"] == 3
    assert summary["execution_completed"] is True
    assert summary["execution_successful"] is False
    assert runner.verify_receipt(run_dir) == []


def test_timeouts_504_and_transport_errors_are_classified(
    benchmark: runner.Benchmark,
    recorder: Recorder,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    timeout_body = json.dumps({"error": {"code": "timeout"}}).encode()

    def read_timeout(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("synthetic timeout", request=request)

    def refused(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("synthetic refusal", request=request)

    recorder.overrides = {
        "BM-001": read_timeout,
        "BM-002": lambda request: httpx.Response(504, content=timeout_body),
        "BM-003": refused,
    }
    run_dir = tmp_path / "run"
    summary = _run(benchmark, recorder, run_dir)
    records = _records(run_dir)
    assert records["BM-001"]["status"] == "timeout"
    assert records["BM-001"]["http_status"] is None
    assert records["BM-001"]["requests_sent"] == 1
    assert records["BM-001"]["response_complete"] is False
    assert records["BM-002"]["status"] == "timeout"
    assert records["BM-002"]["error"]["api_error_code"] == "timeout"
    assert (run_dir / "BM-002/response-body.bin").read_bytes() == timeout_body
    assert records["BM-003"]["status"] == "execution_error"
    assert records["BM-003"]["error"] == {"code": "transport_error"}
    assert summary["status_counts"]["ok"] == 14
    assert len(recorder.requests) == 17


def test_timeout_bounds_the_whole_body_download(
    benchmark: runner.Benchmark, recorder: Recorder, monkeypatch: pytest.MonkeyPatch
) -> None:
    recorder.overrides = {
        "BM-001": lambda request: httpx.Response(200, content=iter([b"first ", b"second"]))
    }
    clock = iter([0.0, 10.0, 10.0, 10.0])
    monkeypatch.setattr(runner, "monotonic", lambda: next(clock))
    adapter = runner.HttpAdapter(ORIGIN, transport=recorder.transport())
    case = benchmark.cases[0]
    envelope = adapter(runner.ExecutionInput(case.case_id, case.events), timeout_s=5.0)
    assert envelope.error_class == "timeout"
    assert envelope.status_code == 200
    assert envelope.body == b"first "  # what arrived before the deadline is kept
    assert runner.classify_envelope(envelope)[0] == "timeout"


def test_redirect_is_refused_and_not_followed(
    benchmark: runner.Benchmark, recorder: Recorder, tmp_path: Path
) -> None:
    recorder.overrides = {
        "BM-001": lambda request: httpx.Response(
            307, headers={"Location": "http://127.0.0.1:9/analyze"}, content=b"moved"
        )
    }
    run_dir = tmp_path / "run"
    _run(benchmark, recorder, run_dir)
    assert len(recorder.requests) == 17  # the Location was never requested
    assert all(request.url.port == 8000 for request in recorder.requests)
    record = _records(run_dir)["BM-001"]
    assert record["status"] == "http_error"
    assert record["error"]["code"] == "redirect_refused"
    assert record["http_status"] == 307
    assert ["location", "http://127.0.0.1:9/analyze"] in record["response_headers"]
    assert (run_dir / "BM-001/response-body.bin").read_bytes() == b"moved"


@pytest.mark.parametrize(
    "endpoint",
    [
        "http://localhost:8000",
        "http://10.0.0.5:8000",
        "http://example.com",
        "http://0.0.0.0:8000",
        "https://8.8.8.8",
        "http://127.0.0.1:8000/analyze",
        "http://127.0.0.1:8000/?debug=1",
        "http://127.0.0.1:8000/#x",
        "http://user:secret@127.0.0.1:8000",
        "ftp://127.0.0.1",
        "127.0.0.1:8000",
        "",
    ],
)
def test_non_loopback_or_unsafe_endpoint_is_refused(endpoint: str) -> None:
    with pytest.raises(runner.BenchmarkError, match="loopback IP"):
        runner.HttpAdapter(endpoint)


@pytest.mark.parametrize(
    ("endpoint", "origin"),
    [
        ("http://127.0.0.1:8000", "http://127.0.0.1:8000"),
        ("http://127.0.0.1:8000/", "http://127.0.0.1:8000"),
        ("http://127.0.0.2", "http://127.0.0.2"),
        ("http://[::1]:8000", "http://[::1]:8000"),
    ],
)
def test_loopback_endpoint_is_accepted(endpoint: str, origin: str) -> None:
    assert runner.HttpAdapter(endpoint).origin == origin


def test_request_body_follows_the_contract(benchmark: runner.Benchmark) -> None:
    case = benchmark.cases[0]
    body = runner.build_analyze_request(case.events)
    request = AnalyzeRequest.model_validate_json(body)
    assert request.source == "normalized"
    assert request.language == "both"
    assert request.alert["host"] == "WKS-BM-001"
    assert request.alert["command_line"] == "cmd.exe /c echo BM-001"
    assert "missing_fields" not in request.alert  # computed, not part of the input
    assert body == runner.build_analyze_request(case.events)  # deterministic bytes
    with pytest.raises(runner.RequestBuildError):
        runner.build_analyze_request([{"not": "a Sysmon event"}])
    with pytest.raises(runner.RequestBlocked):
        runner.build_analyze_request([])


def test_unbuildable_case_stops_the_run_before_anything_is_written(
    benchmark: runner.Benchmark, recorder: Recorder, tmp_path: Path
) -> None:
    broken = runner.BenchmarkCase("BM-001", [{"not": "a Sysmon event"}], {}, {})
    cases = (broken, *benchmark.cases[1:])
    with pytest.raises(runner.BenchmarkError, match="BM-001: alert event cannot be converted"):
        _run(runner.Benchmark(BASELINE_SHA, "0" * 64, cases), recorder, tmp_path / "run")
    assert not (tmp_path / "run").exists()
    assert recorder.requests == []


def test_receipt_verifies_detects_changes_and_matches_the_checker(
    benchmark: runner.Benchmark, recorder: Recorder, tmp_path: Path
) -> None:
    run_dir = tmp_path / "run"
    _run(benchmark, recorder, run_dir)
    assert runner.verify_receipt(run_dir) == []
    listed = checker.read_receipt(run_dir / runner.RECEIPT_NAME)
    files = sorted(
        path.relative_to(run_dir).as_posix()
        for path in run_dir.rglob("*")
        if path.is_file() and path.name != runner.RECEIPT_NAME
    )
    assert sorted(listed) == files
    assert "BM-001/report.json" in listed
    for name, digest in listed.items():
        assert hashlib.sha256((run_dir / name).read_bytes()).hexdigest() == digest

    report = run_dir / "BM-001/report.json"
    report.write_bytes(report.read_bytes() + b" ")
    (run_dir / "BM-002/extra.txt").write_bytes(b"x")
    (run_dir / "BM-003/request.json").unlink()
    assert runner.verify_receipt(run_dir) == [
        "BM-003/request.json is listed but missing",
        "BM-002/extra.txt is not listed in SHA256SUMS",
        "BM-001/report.json does not match its digest",
    ]


def test_export_copies_a_verified_run_where_the_checker_reads_it(
    benchmark: runner.Benchmark, recorder: Recorder, tmp_path: Path
) -> None:
    run_dir = tmp_path / "artifacts/evaluation/development-run"
    _run(benchmark, recorder, run_dir)
    repo = tmp_path / "repo"
    destination = runner.export_run(run_dir, repo / runner.EXPORT_DIR)
    assert destination == repo / "reports/evaluation-runs/development-run"
    assert runner.verify_receipt(destination) == []
    assert (destination / "BM-001/report.json").read_bytes() == (
        run_dir / "BM-001/report.json"
    ).read_bytes()

    # The claim-annotation checker (#43) accepts the exported report as is.
    relative = "reports/evaluation-runs/development-run/BM-001/report.json"
    row = {
        "run_id": "development-run",
        "case_id": "BM-001",
        "report_path": relative,
        "report_sha256": hashlib.sha256((repo / relative).read_bytes()).hexdigest(),
    }
    found = checker.Report()
    context = checker.Context(root=repo, gold={}, manifest={})
    assert checker.check_report(row, 2, context, found) == (repo / relative).resolve()
    assert found.errors == []

    with pytest.raises(runner.BenchmarkError, match="already exists"):
        runner.export_run(run_dir, repo / runner.EXPORT_DIR)
    (run_dir / "metrics.json").write_bytes(b"{}\n")
    with pytest.raises(runner.BenchmarkError, match="does not verify"):
        runner.export_run(run_dir, tmp_path / "other")
    assert not (tmp_path / "other").exists()


def test_fixture_adapter_is_unchanged_through_the_envelope(
    benchmark: runner.Benchmark, tmp_path: Path
) -> None:
    raw = '{"not": "checked here"}'
    fixture = tmp_path / "fixture.json"
    fixture.write_text(json.dumps(dict.fromkeys(sorted(runner.CASE_IDS), raw)), "utf-8")
    adapter = runner.FixtureAdapter.load(fixture)
    envelope = adapter(runner.ExecutionInput("BM-005", []), timeout_s=1.0)
    assert envelope == runner.ResponseEnvelope(body=raw)

    run_dir = tmp_path / "run"
    summary = runner.run_benchmark(
        benchmark,
        adapter,
        run_dir=run_dir,
        timeout_s=1.0,
        adapter_name="offline_fixture",
        inputs_are_synthetic=True,
    )
    # A replay sends nothing and blocks nothing, even for multi-event cases.
    assert summary["requests_sent"] == summary["cases_blocked"] == 0
    assert summary["recorded_attempts"] == 20
    assert sorted(path.name for path in run_dir.iterdir()) == [
        "SHA256SUMS",
        "executions.jsonl",
        "manifest.json",
        "metrics.json",
    ]
    manifest = json.loads((run_dir / "manifest.json").read_bytes())
    assert manifest["request_plan"] is None
    assert "endpoint" not in manifest
    assert all(record["raw_response"] == raw for record in _records(run_dir).values())
    assert runner.verify_receipt(run_dir) == []


def test_cli_endpoint_mode_needs_both_confirmations_and_runs_offline(
    checkout: Path,
    recorder: Recorder,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    output = checkout / "artifacts/evaluation"
    base = ["--endpoint", ORIGIN, "--run-id", "cli"]
    assert runner.main([*base, "--confirm-live-endpoint"]) == 1
    assert "--inputs-are-synthetic" in capsys.readouterr().err
    assert runner.main([*base, "--inputs-are-synthetic"]) == 1
    assert "--confirm-live-endpoint" in capsys.readouterr().err
    flags = ["--inputs-are-synthetic", "--confirm-live-endpoint"]
    assert runner.main(["--endpoint", "http://10.0.0.5:8000", *flags]) == 1
    assert "loopback IP" in capsys.readouterr().err
    assert not output.exists()
    assert recorder.requests == []

    transport_options: list[dict[str, Any]] = []
    client_options: list[dict[str, Any]] = []
    real_client = httpx.Client

    def transport(**options: Any) -> httpx.BaseTransport:
        transport_options.append(options)
        return recorder.transport()

    def client(**options: Any) -> httpx.Client:
        client_options.append(options)
        return real_client(**options)

    monkeypatch.setattr(runner.httpx, "HTTPTransport", transport)
    monkeypatch.setattr(runner.httpx, "Client", client)
    assert runner.main([*base, *flags, "--timeout", "7"]) == 0
    assert "17 successful, 17 requests sent, 3 blocked" in capsys.readouterr().out
    assert len(recorder.requests) == 17
    assert transport_options == [{"retries": 0, "trust_env": False}] * 17
    for options in client_options:
        assert options["trust_env"] is options["follow_redirects"] is False
        assert options["timeout"] == httpx.Timeout(7.0)
        assert options["base_url"] == ORIGIN
    assert runner.verify_receipt(output / "cli") == []


def test_help_documents_endpoint_limits(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        runner.main(["--help"])
    text = " ".join(capsys.readouterr().out.split())
    for phrase in (
        "--endpoint URL",
        "loopback IP only",
        "--confirm-live-endpoint",
        "one attempt, no retry, no redirect",
        'reason "multi_event_unsupported_by_contract" and zero requests',
        "BM-005, BM-013 and BM-017",
        "waits for the S5-01 freeze (#134) and the model/settings approvals (#64)",
        "depend on #143",
        "--export-run",
        "Whether run results are committed is a team decision",
        "analyst context, references and gold labels never are",
    ):
        assert phrase in text
