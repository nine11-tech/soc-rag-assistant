"""Offline tests of the S5-09 endpoint mode: evidence mapping and blocked cases, HTTP
adapter (whole-operation deadline, dispatch states, completeness), counters, per-case
artifacts, SHA256SUMS and export.

No real server, subprocess or network call: requests go to an httpx.MockTransport,
which either answers directly or forwards in process to the fake API
(httpx.ASGITransport).
"""

from __future__ import annotations

import asyncio
import csv
import dataclasses
import hashlib
import io
import json
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from pathlib import Path
from typing import Any

import httpx
import pytest

from api.main import app
from api.pipeline import hash_alert
from api.schemas import AnalyzeRequest
from scripts import check_claim_annotations as checker
from scripts import run_benchmark as runner

REPO = Path(__file__).resolve().parents[1]
BASELINE_SHA = "85f081ba8e5312ad15a48e24eded7a6c115d2ec0"
ORIGIN = "http://127.0.0.1:8000"
# Planted in every gold-bearing input and in the mapping basis. It must never reach
# a request.
CANARY = "CANARY-GOLD-7f3a9c"
MULTI_EVENT = ("BM-005", "BM-013", "BM-017")
# Synthetic registry event whose evidence (TargetObject, Details) is not submitted.
EVIDENCE_LOSS = ("BM-018",)
REGISTRY_EVIDENCE = ["EventData.Details", "EventData.TargetObject"]
ELIGIBLE = sorted(runner.CASE_IDS - set(MULTI_EVENT) - set(EVIDENCE_LOSS))
BLOCKED = {
    runner.MULTI_EVENT_REASON: list(MULTI_EVENT),
    runner.EVIDENCE_LOSS_REASON: list(EVIDENCE_LOSS),
}
# Budget and tolerance of the whole-operation deadline tests.
BUDGET_S = 0.2
TOLERANCE_S = 0.15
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

Handler = Callable[[httpx.Request], httpx.Response | Awaitable[httpx.Response]]


def _event(case_id: str, suffix: str = "") -> dict[str, Any]:
    """A synthetic Sysmon event in the benchmark's Windows Event JSON."""
    system = {
        "Provider": {"@Name": "Microsoft-Windows-Sysmon"},
        "EventID": {"#text": "1"},
        "TimeCreated": {"@SystemTime": "2026-01-12T09:14:22Z"},
        "Channel": "Microsoft-Windows-Sysmon/Operational",
        "Computer": f"WKS-{case_id}",
    }
    if case_id in EVIDENCE_LOSS:
        system["EventID"] = {"#text": "13"}
        data = {
            "EventType": "SetValue",
            "TargetObject": "HKLM\\SOFTWARE\\Synthetic\\DisableFeature",
            "Details": "DWORD (0x00000001)",
            "User": "LAB\\synthetic",
        }
    else:
        data = {
            "Image": "C:\\Windows\\System32\\cmd.exe",
            "CommandLine": f"cmd.exe /c echo {case_id}{suffix}",
            "User": "LAB\\synthetic",
            "ParentImage": "C:\\Windows\\explorer.exe",
            "IntegrityLevel": "Medium",
        }
    return {"Event": {"System": system, "EventData": data}}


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
def mapping(benchmark: runner.Benchmark, checkout: Path) -> runner.EvidenceMapping:
    """Reviewed mapping of the synthetic checkout, also written where the CLI reads it."""
    essential = {case_id: (REGISTRY_EVIDENCE, f"basis {CANARY}") for case_id in EVIDENCE_LOSS}
    data = runner.build_evidence_mapping(
        benchmark.cases, essential, baseline_sha=benchmark.baseline_sha
    )
    path = checkout / runner.EVIDENCE_MAPPING_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return runner.EvidenceMapping.load(path)


class Recorder:
    """MockTransport that records every request and forwards it in process to the fake
    API, unless a per-case override answers first."""

    def __init__(self) -> None:
        self.api = httpx.ASGITransport(app=app)
        self.requests: list[httpx.Request] = []
        self.overrides: dict[str, Handler] = {}

    def case_id(self, request: httpx.Request) -> str:
        command_line = json.loads(request.content)["alert"]["command_line"]
        return str(command_line).rsplit(" ", 1)[-1]

    async def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        override = self.overrides.get(self.case_id(request))
        if override is not None:
            response = override(request)
            return await response if isinstance(response, Awaitable) else response
        return await self.api.handle_async_request(request)

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handle)


@pytest.fixture
def recorder() -> Recorder:
    return Recorder()


def _run(
    benchmark: runner.Benchmark,
    recorder: Recorder,
    run_dir: Path,
    mapping: runner.EvidenceMapping,
    *,
    timeout_s: float = 5.0,
) -> dict[str, Any]:
    return runner.run_benchmark(
        benchmark,
        runner.HttpAdapter(ORIGIN, transport=recorder.transport()),
        run_dir=run_dir,
        timeout_s=timeout_s,
        adapter_name="http_endpoint",
        inputs_are_synthetic=True,
        case_artifacts=True,
        evidence_mapping=mapping,
    )


def _records(run_dir: Path) -> dict[str, dict[str, Any]]:
    lines = (run_dir / "executions.jsonl").read_bytes().splitlines()
    return {record["case_id"]: record for record in map(json.loads, lines)}


def _case(benchmark: runner.Benchmark, case_id: str) -> runner.BenchmarkCase:
    return next(case for case in benchmark.cases if case.case_id == case_id)


async def _chunks(*parts: bytes | float | Exception) -> AsyncIterator[bytes]:
    """Body stream: bytes are sent, numbers are delays in seconds, exceptions raised."""
    for part in parts:
        if isinstance(part, bytes):
            yield part
        elif isinstance(part, Exception):
            raise part
        else:
            await asyncio.sleep(part)


def _real_cases() -> list[runner.BenchmarkCase]:
    """The repository's 20 cases, read from disk without Git (no subprocess)."""
    cases = []
    with (REPO / runner.MANIFEST_PATH).open(encoding="utf-8", newline="") as handle:
        for row in csv.DictReader(handle):
            hashes = {
                row[field]: hashlib.sha256(
                    (REPO / row[field]).read_bytes().replace(b"\r\n", b"\n")
                ).hexdigest()
                for field in ("alert_file", "reference_file")
            }
            content = (REPO / row["alert_file"]).read_bytes().replace(b"\r\n", b"\n")
            cases.append(
                runner.BenchmarkCase(
                    row["id"],
                    json.loads(content),
                    {},
                    hashes,
                    row["alert_file"],
                    row["reference_file"],
                    row["min_evidence"],
                )
            )
    return cases


# --- Evidence mapping of the repository (Khalid's review) ---------------------------


def test_repository_mapping_covers_all_20_cases_and_matches_the_conversion() -> None:
    mapping = runner.EvidenceMapping.load(REPO / runner.EVIDENCE_MAPPING_PATH)
    cases = _real_cases()
    # Raises if stale, including a reference or min_evidence change.
    entries = runner.check_evidence_mapping(mapping, cases, baseline_sha=runner.BASELINE_REF)
    assert set(entries) == runner.CASE_IDS
    for case in cases:
        entry = entries[case.case_id]
        assert len(entry["events"]) == len(case.events)
        if len(case.events) > 1:
            assert entry["decision"] == "blocked_multi_event"
        elif entry["essential_omitted"]:
            assert entry["decision"] == "blocked_evidence_loss"
            assert entry["essential_basis"]
        else:
            assert entry["decision"] == "eligible"
    # BM-018: the registry evidence of its reference is never received by the endpoint.
    bm018 = entries["BM-018"]
    assert bm018["decision"] == "blocked_evidence_loss"
    assert set(REGISTRY_EVIDENCE) <= set(bm018["essential_omitted"])
    assert set(REGISTRY_EVIDENCE) <= set(bm018["events"][0]["omitted"])
    body = runner.build_analyze_request(_case_of(cases, "BM-018").events)
    assert b"DisableAntiSpyware" not in body
    assert "EventData.IntegrityLevel" in entries["BM-001"]["essential_omitted"]

    plans = runner.plan_requests(cases, mapping, baseline_sha=runner.BASELINE_REF)
    blocked = runner._blocked_by_reason(plans)
    assert blocked[runner.EVIDENCE_LOSS_REASON] == sorted(
        case_id
        for case_id, entry in entries.items()
        if entry["decision"] == "blocked_evidence_loss"
    )
    assert blocked[runner.MULTI_EVENT_REASON] == sorted(
        case.case_id for case in cases if len(case.events) > 1
    )
    eligible = [plan for plan in plans if plan.blocked_reason is None]
    assert len(eligible) == len(cases) - sum(len(ids) for ids in blocked.values())
    assert all(plan.body is not None for plan in eligible)


def _case_of(cases: list[runner.BenchmarkCase], case_id: str) -> runner.BenchmarkCase:
    return next(case for case in cases if case.case_id == case_id)


def test_inventory_document_matches_the_mapping() -> None:
    mapping = json.loads((REPO / runner.EVIDENCE_MAPPING_PATH).read_text(encoding="utf-8"))
    document = (REPO / "docs/evaluation/s5-09-evidence-inventory.md").read_text("utf-8")
    block = document.split("<!-- inventory:start -->\n", 1)[1].split("<!-- inventory:end -->")[0]
    assert block == runner.render_evidence_inventory(mapping)


@pytest.mark.parametrize(
    "change",
    [
        "missing_case",
        "omitted",
        "decision",
        "alert_hash",
        "essential_not_omitted",
        "no_basis",
        "reference_hash",
        "reference_file",
        "min_evidence",
        "baseline_sha",
    ],
)
def test_stale_or_inconsistent_mapping_stops_the_run_before_dispatch(
    benchmark: runner.Benchmark,
    mapping: runner.EvidenceMapping,
    recorder: Recorder,
    tmp_path: Path,
    change: str,
) -> None:
    data = json.loads(json.dumps(mapping.data))
    entry = data["cases"]["BM-018"]
    if change == "missing_case":
        del data["cases"]["BM-001"]
    elif change == "omitted":
        entry["events"][0]["omitted"].remove("EventData.TargetObject")
    elif change == "decision":
        entry["decision"] = "eligible"
    elif change == "alert_hash":
        entry["alert_sha256"] = "0" * 64
    elif change == "essential_not_omitted":
        entry["essential_omitted"].append("EventData.User")
    elif change == "no_basis":
        entry["essential_basis"] = ""
    # Hamza's review: the mapping is bound to the reference and gold it was reviewed
    # against, and to the pinned baseline.
    elif change == "reference_hash":
        entry["reference_sha256"] = "0" * 64
    elif change == "reference_file":
        entry["reference_file"] = "data/benchmark/reference/BM-001.md"
    elif change == "min_evidence":
        entry["min_evidence"] += " (edited)"
    else:
        data["baseline_sha"] = "0" * 40
    with pytest.raises(runner.BenchmarkError, match=r"evidence mapping|essential_omitted"):
        _run(benchmark, recorder, tmp_path / "run", runner.EvidenceMapping.from_data(data))
    assert not (tmp_path / "run").exists()
    assert recorder.requests == []


@pytest.mark.parametrize("change", ["reference_hash", "min_evidence"])
def test_reference_or_gold_change_after_review_makes_the_mapping_stale(
    benchmark: runner.Benchmark, mapping: runner.EvidenceMapping, change: str
) -> None:
    cases = list(benchmark.cases)
    index = next(i for i, case in enumerate(cases) if case.case_id == "BM-018")
    case = cases[index]
    if change == "reference_hash":
        hashes = {**case.input_sha256, case.reference_file: "f" * 64}
        cases[index] = dataclasses.replace(case, input_sha256=hashes)
    else:
        cases[index] = dataclasses.replace(case, min_evidence=case.min_evidence + " edited")
    runner.check_evidence_mapping(mapping, benchmark.cases, baseline_sha=benchmark.baseline_sha)
    with pytest.raises(runner.BenchmarkError, match="BM-018 is stale"):
        runner.check_evidence_mapping(mapping, cases, baseline_sha=benchmark.baseline_sha)


# --- Runs against the fake runtime ---------------------------------------------------


def test_fake_runtime_run_counts_and_keeps_every_byte(
    benchmark: runner.Benchmark,
    mapping: runner.EvidenceMapping,
    recorder: Recorder,
    tmp_path: Path,
) -> None:
    run_dir = tmp_path / "run"
    summary = _run(benchmark, recorder, run_dir, mapping)

    assert [recorder.case_id(request) for request in recorder.requests] == ELIGIBLE
    for request in recorder.requests:
        assert request.method == "POST"
        assert str(request.url) == f"{ORIGIN}/analyze"
        assert request.headers["Content-Type"] == "application/json"
    assert summary["counters"] == {
        "planned": 20,
        "blocked": {reason: len(ids) for reason, ids in BLOCKED.items()},
        "blocked_total": len(MULTI_EVENT) + len(EVIDENCE_LOSS),
        "eligible": len(ELIGIBLE),
        "client_request_started": len(ELIGIBLE),
        "response_headers_received": len(ELIGIBLE),
        "no_response_headers": 0,
        "connect_failed": 0,
        "recorded_outcomes": 20,
        "successes": len(ELIGIBLE),
        "interrupted": 0,
    }
    assert summary["blocked_case_ids"] == BLOCKED
    assert summary["attempted_cases"] == summary["recorded_attempts"] == len(ELIGIBLE)
    assert summary["status_counts"]["blocked"] == len(MULTI_EVENT) + len(EVIDENCE_LOSS)
    assert summary["execution_completed"] is summary["execution_successful"] is True
    # Blocked cases sent nothing: they are neither latencies nor failures.
    assert summary["latency"]["n"] == len(ELIGIBLE)
    assert summary["latency"]["failed"] == 0

    manifest = json.loads((run_dir / "manifest.json").read_bytes())
    plan = manifest["request_plan"]
    assert (plan["planned"], plan["eligible"]) == (20, len(ELIGIBLE))
    assert plan["blocked_case_ids"] == BLOCKED
    assert plan["evidence_mapping"]["sha256"] == mapping.sha256
    assert plan["cases"]["BM-018"]["decision"] == "blocked_evidence_loss"
    assert plan["cases"]["BM-018"]["essential_evidence_dropped"] == REGISTRY_EVIDENCE
    assert set(REGISTRY_EVIDENCE) <= set(plan["cases"]["BM-018"]["dropped_fields"])
    assert "EventData.IntegrityLevel" in plan["cases"]["BM-001"]["dropped_fields"]
    assert manifest["endpoint"]["origin"] == ORIGIN
    assert manifest["endpoint"]["request_source"] == "normalized"
    assert manifest["endpoint"]["follow_redirects"] is manifest["endpoint"]["trust_env"] is False
    assert manifest["endpoint"]["attempts_per_case"] == 1
    assert manifest["automatic_retries"] == 0
    assert manifest["evaluation_ready"] is False
    assert manifest["runtime_identity"] == "unverified"

    records = _records(run_dir)
    sent = {recorder.case_id(request): request.content for request in recorder.requests}
    for case_id in ELIGIBLE:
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
        record = records[case_id]
        assert record["status"] == "ok"
        assert record["client_request_started"] is True
        assert record["dispatch"] == "response_headers_received"
        assert record["http_status"] == 200
        assert record["response_complete"] is True
        assert record["response_sha256"] == hashlib.sha256(body).hexdigest()
        assert record["raw_response"] == body.decode("utf-8")
        # The report is tied to the exact alert that was sent.
        sent_alert = AnalyzeRequest.model_validate_json(request_bytes).alert
        assert json.loads(body)["input_hash"] == hash_alert(sent_alert)
        assert record["alert_input_hash"] == hash_alert(sent_alert)
        meta = json.loads((case_dir / "response-meta.json").read_bytes())
        assert meta["status"] == "ok"
        assert meta["evidence"]["submitted_fields"]
        assert ["content-type", "application/json"] in meta["response_headers"]


def test_blocked_cases_have_zero_requests_and_record_dropped_fields(
    benchmark: runner.Benchmark,
    mapping: runner.EvidenceMapping,
    recorder: Recorder,
    tmp_path: Path,
) -> None:
    run_dir = tmp_path / "run"
    _run(benchmark, recorder, run_dir, mapping)
    records = _records(run_dir)
    assert len(records) == 20  # blocked cases are recorded, never dropped
    sent_ids = {recorder.case_id(request) for request in recorder.requests}
    for reason, case_ids in BLOCKED.items():
        for case_id in case_ids:
            record = records[case_id]
            assert case_id not in sent_ids
            assert record["status"] == "blocked"
            assert record["blocked_reason"] == reason
            assert record["error"] == {"code": "blocked", "reason": reason}
            assert record["client_request_started"] is False
            assert record["dispatch"] == "not_started"
            assert record["request_sha256"] is None
            assert record["raw_response"] is record["http_status"] is None
            meta_path = run_dir / case_id / "response-meta.json"
            assert sorted(path.name for path in (run_dir / case_id).iterdir()) == [meta_path.name]
            assert json.loads(meta_path.read_bytes())["evidence"] == record["evidence"]
    bm018 = records["BM-018"]["evidence"]
    assert bm018["essential_evidence_dropped"] == REGISTRY_EVIDENCE
    assert set(REGISTRY_EVIDENCE) <= set(bm018["dropped_fields"])
    assert "EventData.TargetObject" not in bm018["submitted_fields"]

    # The adapter itself also refuses a multi-event case before any network access.
    adapter = runner.HttpAdapter(ORIGIN, transport=recorder.transport())
    before = len(recorder.requests)
    case = _case(benchmark, "BM-005")
    with pytest.raises(runner.RequestBlocked) as blocked:
        adapter(runner.ExecutionInput(case.case_id, case.events), timeout_s=1.0)
    assert blocked.value.reason == runner.MULTI_EVENT_REASON
    assert len(recorder.requests) == before


def test_no_gold_or_context_value_reaches_a_request(
    checkout: Path,
    benchmark: runner.Benchmark,
    mapping: runner.EvidenceMapping,
    recorder: Recorder,
    tmp_path: Path,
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
    assert CANARY in json.dumps(mapping.data)

    _run(benchmark, recorder, tmp_path / "run", mapping)
    assert len(recorder.requests) == len(ELIGIBLE)
    canary = CANARY.encode()
    for request in recorder.requests:
        assert canary not in request.content
        assert canary not in str(request.url).encode()
        assert all(canary not in value for _, value in request.headers.raw)
    for plan in runner.plan_requests(benchmark.cases, mapping, baseline_sha=benchmark.baseline_sha):
        assert plan.body is None or canary not in plan.body


def test_non_200_responses_are_kept_verbatim_and_do_not_stop_the_run(
    benchmark: runner.Benchmark,
    mapping: runner.EvidenceMapping,
    recorder: Recorder,
    tmp_path: Path,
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
    summary = _run(benchmark, recorder, run_dir, mapping)

    assert len(recorder.requests) == len(ELIGIBLE)  # every other case was still sent
    records = _records(run_dir)
    assert records["BM-001"]["status"] == "http_error"
    assert records["BM-001"]["error"] == {
        "code": "http_error",
        "http_status": 503,
        "api_error_code": "analysis_busy",
    }
    assert records["BM-001"]["raw_response"] == busy
    assert records["BM-001"]["dispatch"] == "response_headers_received"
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
    assert summary["counters"]["successes"] == len(ELIGIBLE) - 4
    assert summary["counters"]["response_headers_received"] == len(ELIGIBLE)
    assert summary["status_counts"]["http_error"] == 3
    assert summary["execution_completed"] is True
    assert summary["execution_successful"] is False
    assert runner.verify_receipt(run_dir) == []


def test_timeouts_and_transport_errors_set_the_dispatch_state(
    benchmark: runner.Benchmark,
    mapping: runner.EvidenceMapping,
    recorder: Recorder,
    tmp_path: Path,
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
    summary = _run(benchmark, recorder, run_dir, mapping)
    records = _records(run_dir)
    assert records["BM-001"]["status"] == "timeout"
    assert records["BM-001"]["http_status"] is None
    assert records["BM-001"]["client_request_started"] is True
    assert records["BM-001"]["dispatch"] == "no_response_headers"  # started, no headers
    assert records["BM-001"]["response_complete"] is False
    assert records["BM-002"]["status"] == "timeout"
    assert records["BM-002"]["error"]["api_error_code"] == "timeout"
    assert records["BM-002"]["dispatch"] == "response_headers_received"
    assert (run_dir / "BM-002/response-body.bin").read_bytes() == timeout_body
    assert records["BM-003"]["status"] == "execution_error"
    assert records["BM-003"]["error"] == {"code": "transport_error"}
    assert records["BM-003"]["dispatch"] == "connect_failed"
    counters = summary["counters"]
    assert counters["client_request_started"] == len(ELIGIBLE)
    assert counters["no_response_headers"] == 1
    assert counters["connect_failed"] == 1
    assert counters["response_headers_received"] == len(ELIGIBLE) - 2
    assert counters["successes"] == len(ELIGIBLE) - 3


def test_interrupted_request_is_counted_without_response_headers(
    benchmark: runner.Benchmark,
    mapping: runner.EvidenceMapping,
    recorder: Recorder,
    tmp_path: Path,
) -> None:
    def interrupt(request: httpx.Request) -> httpx.Response:
        raise KeyboardInterrupt

    interrupted_id = ELIGIBLE[3]
    recorder.overrides = {interrupted_id: interrupt}
    run_dir = tmp_path / "run"
    summary = _run(benchmark, recorder, run_dir, mapping)

    before = [case.case_id for case in benchmark.cases if case.case_id < interrupted_id]
    assert summary["interrupted"] is True
    assert summary["interrupted_case_id"] == interrupted_id
    assert summary["interrupted_dispatch"] == "no_response_headers"
    counters = summary["counters"]
    assert counters["interrupted"] == 1
    assert counters["recorded_outcomes"] == len(before)
    # Blocked cases before the interruption are recorded but never attempted.
    attempted_before = [case_id for case_id in before if case_id in ELIGIBLE]
    assert counters["client_request_started"] == len(attempted_before) + 1
    assert counters["response_headers_received"] == len(attempted_before)
    assert counters["no_response_headers"] == 1
    assert counters["successes"] == len(attempted_before)
    assert summary["attempted_cases"] == len(attempted_before) + 1
    assert summary["execution_completed"] is summary["execution_successful"] is False
    assert runner.verify_receipt(run_dir) == []


def test_interrupted_blocked_case_is_not_counted_as_attempted(
    benchmark: runner.Benchmark,
    mapping: runner.EvidenceMapping,
    recorder: Recorder,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # BM-005 is the first blocked case of the synthetic checkout (multi-event); the
    # interruption hits while its blocked record is built, with zero adapter calls.
    blocked_id = MULTI_EVENT[0]
    real_blocked_record = runner._blocked_record

    def blocked_record(case: runner.BenchmarkCase, reason: str) -> runner.ExecutionRecord:
        if case.case_id == blocked_id:
            raise KeyboardInterrupt
        return real_blocked_record(case, reason)

    monkeypatch.setattr(runner, "_blocked_record", blocked_record)
    run_dir = tmp_path / "run"
    summary = _run(benchmark, recorder, run_dir, mapping)

    before = [case_id for case_id in ELIGIBLE if case_id < blocked_id]
    assert summary["interrupted"] is True
    assert summary["interrupted_case_id"] == blocked_id
    assert summary["interrupted_dispatch"] is None
    assert summary["attempted_cases"] == summary["recorded_attempts"] == len(before)
    assert summary["counters"]["client_request_started"] == len(recorder.requests) == len(before)
    assert summary["counters"]["no_response_headers"] == 0
    assert blocked_id in summary["blocked_case_ids"][runner.MULTI_EVENT_REASON]
    assert blocked_id in summary["unattempted_case_ids"]
    assert blocked_id not in _records(run_dir)
    assert runner.verify_receipt(run_dir) == []


def test_eligible_case_interrupted_before_the_adapter_is_not_attempted(
    benchmark: runner.Benchmark,
    mapping: runner.EvidenceMapping,
    recorder: Recorder,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    interrupted_id = ELIGIBLE[3]
    real_input = runner.ExecutionInput

    def execution_input(case_id: str, events: list[dict[str, Any]]) -> runner.ExecutionInput:
        # Built in _execute just before the adapter is entered.
        if case_id == interrupted_id:
            raise KeyboardInterrupt
        return real_input(case_id, events)

    monkeypatch.setattr(runner, "ExecutionInput", execution_input)
    run_dir = tmp_path / "run"
    summary = _run(benchmark, recorder, run_dir, mapping)

    before = [case_id for case_id in ELIGIBLE if case_id < interrupted_id]
    assert summary["interrupted"] is True
    assert summary["interrupted_case_id"] == interrupted_id
    assert summary["interrupted_dispatch"] is None
    assert summary["attempted_cases"] == summary["recorded_attempts"] == len(before)
    assert summary["counters"]["client_request_started"] == len(recorder.requests) == len(before)
    assert interrupted_id in summary["unattempted_case_ids"]
    assert all(interrupted_id not in ids for ids in summary["blocked_case_ids"].values())
    assert runner.verify_receipt(run_dir) == []


# --- Whole-operation deadline and completeness (Hamza's and Khalid's review) ---------


def _timed_call(
    benchmark: runner.Benchmark, recorder: Recorder, handler: Handler
) -> tuple[runner.ResponseEnvelope, float]:
    recorder.overrides = {"BM-001": handler}
    adapter = runner.HttpAdapter(ORIGIN, transport=recorder.transport())
    case = _case(benchmark, "BM-001")
    started = time.monotonic()
    envelope = adapter(runner.ExecutionInput(case.case_id, case.events), timeout_s=BUDGET_S)
    return envelope, time.monotonic() - started


def test_deadline_covers_delayed_headers(benchmark: runner.Benchmark, recorder: Recorder) -> None:
    async def slow_headers(request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(5)
        return httpx.Response(200, content=b"too late")

    envelope, elapsed = _timed_call(benchmark, recorder, slow_headers)
    assert elapsed < BUDGET_S + TOLERANCE_S
    assert envelope.error_class == "timeout"
    assert envelope.status_code is None
    assert envelope.client_request_started is True
    assert envelope.dispatch == "no_response_headers"
    assert envelope.complete is False
    assert runner.classify_envelope(envelope)[0] == "timeout"


def test_deadline_covers_every_chunk_wait(benchmark: runner.Benchmark, recorder: Recorder) -> None:
    # Each wait (0.15 s) is shorter than the budget: only a whole-operation deadline
    # stops it, without waiting for the next chunk.
    stream = _chunks(b"first ", 0.15, b"second ", 0.15, b"third", 5.0, b"never")
    envelope, elapsed = _timed_call(
        benchmark, recorder, lambda request: httpx.Response(200, content=stream)
    )
    assert elapsed < BUDGET_S + TOLERANCE_S
    assert envelope.error_class == "timeout"
    assert envelope.status_code == 200
    assert envelope.dispatch == "response_headers_received"
    assert envelope.body == b"first second "  # what arrived before the deadline is kept
    assert envelope.complete is False


def test_deadline_covers_slow_headers_then_slow_chunks(
    benchmark: runner.Benchmark, recorder: Recorder
) -> None:
    async def slow(request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(0.12)
        return httpx.Response(200, content=_chunks(b"a", 0.12, b"b"))

    envelope, elapsed = _timed_call(benchmark, recorder, slow)
    assert elapsed < BUDGET_S + TOLERANCE_S
    assert envelope.error_class == "timeout"
    assert envelope.body == b"a"
    assert envelope.complete is False


def test_partial_body_after_transport_error_is_kept_and_incomplete(
    benchmark: runner.Benchmark,
    mapping: runner.EvidenceMapping,
    recorder: Recorder,
    tmp_path: Path,
) -> None:
    def broken(request: httpx.Request) -> httpx.Response:
        error = httpx.ReadError("synthetic connection reset", request=request)
        return httpx.Response(200, content=_chunks(b'{"partial": ', error))

    recorder.overrides = {"BM-001": broken}
    run_dir = tmp_path / "run"
    _run(benchmark, recorder, run_dir, mapping)
    record = _records(run_dir)["BM-001"]
    assert record["status"] == "execution_error"
    assert record["error"] == {"code": "transport_error"}
    assert record["http_status"] == 200
    assert record["dispatch"] == "response_headers_received"
    assert record["response_complete"] is False
    assert record["raw_response"] == '{"partial": '
    assert (run_dir / "BM-001/response-body.bin").read_bytes() == b'{"partial": '
    assert not (run_dir / "BM-001/report.json").exists()
    meta = json.loads((run_dir / "BM-001/response-meta.json").read_bytes())
    assert meta["response_complete"] is False


def test_full_read_is_complete(benchmark: runner.Benchmark, recorder: Recorder) -> None:
    envelope, _ = _timed_call(
        benchmark,
        recorder,
        lambda request: httpx.Response(200, content=_chunks(b"a", 0.01, b"b")),
    )
    assert envelope.error_class is None
    assert envelope.body == b"ab"
    assert envelope.complete is True


def test_redirect_is_refused_and_not_followed(
    benchmark: runner.Benchmark,
    mapping: runner.EvidenceMapping,
    recorder: Recorder,
    tmp_path: Path,
) -> None:
    recorder.overrides = {
        "BM-001": lambda request: httpx.Response(
            307, headers={"Location": "http://127.0.0.1:9/analyze"}, content=b"moved"
        )
    }
    run_dir = tmp_path / "run"
    _run(benchmark, recorder, run_dir, mapping)
    assert len(recorder.requests) == len(ELIGIBLE)  # the Location was never requested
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
    assert b"IntegrityLevel" not in body  # recorded as omitted by the mapping
    assert body == runner.build_analyze_request(case.events)  # deterministic bytes
    with pytest.raises(runner.RequestBuildError):
        runner.build_analyze_request([{"not": "a Sysmon event"}])
    with pytest.raises(runner.RequestBlocked):
        runner.build_analyze_request([])


def test_unbuildable_case_stops_the_run_before_anything_is_written(
    benchmark: runner.Benchmark,
    mapping: runner.EvidenceMapping,
    recorder: Recorder,
    tmp_path: Path,
) -> None:
    original = benchmark.cases[0]
    # Same identity as the pinned case, so only the conversion can fail.
    broken = runner.BenchmarkCase(
        "BM-001", [{"not": "a Sysmon event"}], {}, original.input_sha256, original.alert_file
    )
    cases = (broken, *benchmark.cases[1:])
    with pytest.raises(runner.BenchmarkError, match="BM-001: alert event cannot be converted"):
        _run(runner.Benchmark(BASELINE_SHA, "0" * 64, cases), recorder, tmp_path / "run", mapping)
    assert not (tmp_path / "run").exists()
    assert recorder.requests == []


# --- Receipt, export, fixture mode and CLI -------------------------------------------


def test_receipt_verifies_detects_changes_and_matches_the_checker(
    benchmark: runner.Benchmark,
    mapping: runner.EvidenceMapping,
    recorder: Recorder,
    tmp_path: Path,
) -> None:
    run_dir = tmp_path / "run"
    _run(benchmark, recorder, run_dir, mapping)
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
    benchmark: runner.Benchmark,
    mapping: runner.EvidenceMapping,
    recorder: Recorder,
    tmp_path: Path,
) -> None:
    run_dir = tmp_path / "artifacts/evaluation/development-run"
    _run(benchmark, recorder, run_dir, mapping)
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
    assert envelope.dispatch == "not_started"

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
    counters = summary["counters"]
    assert counters["client_request_started"] == counters["blocked_total"] == 0
    assert counters["eligible"] == counters["recorded_outcomes"] == 20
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


def test_cli_checks_the_mapping_and_needs_both_confirmations(
    checkout: Path,
    mapping: runner.EvidenceMapping,
    recorder: Recorder,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert runner.main(["--check-evidence-mapping"]) == 0
    out = capsys.readouterr().out
    total_blocked = len(MULTI_EVENT) + len(EVIDENCE_LOSS)
    assert f"20 planned, {len(ELIGIBLE)} eligible, {total_blocked} blocked" in out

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
    real_client = httpx.AsyncClient

    def transport(**options: Any) -> httpx.AsyncBaseTransport:
        transport_options.append(options)
        return recorder.transport()

    def client(**options: Any) -> httpx.AsyncClient:
        client_options.append(options)
        return real_client(**options)

    monkeypatch.setattr(runner.httpx, "AsyncHTTPTransport", transport)
    monkeypatch.setattr(runner.httpx, "AsyncClient", client)
    assert runner.main([*base, *flags, "--timeout", "7"]) == 0
    out = capsys.readouterr().out
    assert (
        f"20/20 outcomes recorded, {len(ELIGIBLE)} eligible, {total_blocked} blocked, "
        f"{len(ELIGIBLE)} client requests started (0 without response headers), "
        f"{len(ELIGIBLE)} successful"
    ) in out
    assert len(recorder.requests) == len(ELIGIBLE)
    assert transport_options == [{"retries": 0, "trust_env": False}] * len(ELIGIBLE)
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
        "whole-operation deadline",
        'reason "multi_event_unsupported_by_contract" and zero requests',
        '"essential_evidence_not_transmissible"',
        "docs/evaluation/s5-09-evidence-mapping.json",
        "Built request bytes never count as dispatch",
        "response_complete is true only after a full read",
        "waits for the S5-01 freeze (#134) and the model/settings approvals (#64)",
        "--capture-retrieval",
        "--export-run",
        "--check-evidence-mapping",
        "Whether run results are committed is a team decision",
        "analyst context, references and gold labels never are",
    ):
        assert phrase in text
