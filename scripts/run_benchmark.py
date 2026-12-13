"""Validate S5-09 benchmark inputs and record development runs.

Modes:
  --validate-only   check the 20 benchmark inputs against the pinned Git baseline.
  --fixture FILE    replay a JSON object mapping the 20 case IDs to raw report
                    strings (offline, no request).
  --endpoint URL    send each case to POST /analyze of a local API (loopback IP
                    only) with httpx: one attempt, no retry, no redirect, no proxy,
                    explicit timeout. Requires --confirm-live-endpoint.
  --export-run DIR  copy a finished run, after checking its SHA256SUMS, to
                    reports/evaluation-runs/<run_id>/ for the claim-annotation
                    checker. Nothing is staged or committed.
An ``ok`` status means the response is technically valid under the IncidentReport
schema. Semantic correctness and grounding require separate evaluation.
Run from the checkout with the project installed or with PYTHONPATH=src.

Raw-response handling:
  Benchmark inputs and fixture responses must be synthetic or sanitized: no real
  alerts, hostnames, accounts, credentials or customer data. Every raw response,
  including invalid and non-JSON ones, is kept verbatim in executions.jsonl in the
  run directory. A fixture or endpoint run is refused unless --inputs-are-synthetic
  is given. That flag records the operator's declaration in the run's manifest.json;
  the runner does not verify that the content is synthetic or sanitized.

Endpoint requests (request contract: docs/contracts/triage-api.md, section 2.3):
  One request carries one alert object. The single event of a case is converted
  by the project's Sysmon parser (ingestion.sysmon) and sent as
  {"source": "normalized", "language": "both", "alert": {...}}. Only the alert
  events are sent: analyst context, references and gold labels never are.
  Multi-event limitation: the contract has no multi-event request, so a case
  with more than one event (BM-005, BM-013 and BM-017 today) is not sent. It is
  recorded with status "blocked", reason "multi_event_unsupported_by_contract"
  and zero requests (team decision). manifest.json gives the planned sent and
  blocked counts (17/3 on the current benchmark) and metrics.json the actual
  ones, so a final report can disclose them. Every request body is built and
  checked before the run directory is created. Non-200 bodies are kept verbatim.

Evaluated runs (not yet possible):
  An endpoint run is a development run. The evaluated campaign waits for the
  S5-01 freeze (#134) and the model/settings approvals (#64). The runtime
  identity check before the first request and per-case retrieval capture are
  not implemented: both are follow-ups that depend on #143 (X-SOC-E2E-Capture
  and the fingerprint gate) being merged.

Output storage (operator responsibility):
  The runner does not guarantee where outputs go or who can read them. The
  operator is responsible for keeping run directories local, never committing or
  uploading them, and restricting access to them. Only the default
  artifacts/evaluation/ is git-ignored; a custom output destination may be
  tracked by Git or shared. The run directory is created with mode 0700 (owner
  only) on POSIX systems only; on Windows, protection depends on the directory's
  ACLs. Endpoint runs also write one directory per case (request.json,
  response-body.bin, response-meta.json, and report.json when the report is
  valid). Every run ends with SHA256SUMS (exact bytes, paths relative to the run
  directory). The annotation checker reads reports/evaluation-runs/<run_id>/,
  which Git does not ignore: --export-run only copies a run there. Whether run
  results are committed is a team decision that is still open.

Provenance:
  manifest.json records baseline_sha (the pinned benchmark-input commit) separately
  from runner_code_revision and runner_code_dirty (the code that executed the run;
  "unknown" when the runner is not in a Git checkout).
"""

from __future__ import annotations

import argparse
import base64
import csv
import hashlib
import io
import ipaddress
import json
import math
import os
import re
import shutil
import subprocess
import sys
from collections.abc import Mapping, Sequence
from copy import deepcopy
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from time import monotonic, monotonic_ns, perf_counter_ns
from typing import Any, Protocol, cast
from uuid import uuid4

import httpx

from api.errors import ERRORS
from api.pipeline import hash_alert
from api.schemas import AnalyzeRequest, IncidentReport
from ingestion.models import NormalizedAlert
from ingestion.sysmon import SysmonParseError, parse_sysmon_event
from observability.retrieval_eval import latency_summary

ROOT = Path(__file__).resolve().parents[1]
BASELINE_REF = "85f081ba8e5312ad15a48e24eded7a6c115d2ec0"
BENCHMARK_DIR = PurePosixPath("data/benchmark")
MANIFEST_PATH = BENCHMARK_DIR / "manifest.csv"
CASE_IDS = frozenset(f"BM-{number:03d}" for number in range(1, 21))
INPUT_FIELDS = ("alert_file", "context_file", "reference_file")
STATUSES = (
    "ok",
    "timeout",
    "execution_error",
    "invalid_output",
    "empty_output",
    "http_error",
    "blocked",
)
# Team decision for S5-09: the request contract has one alert object per request,
# so a case with several events is recorded as blocked and never sent.
MULTI_EVENT_REASON = "multi_event_unsupported_by_contract"
REQUEST_SOURCE = "normalized"
REQUEST_LANGUAGE = "both"
ANALYZE_PATH = "/analyze"
# Contract limit on the whole /analyze body (MAX_ALERT_BYTES default, 64 KB).
MAX_REQUEST_BYTES = 64 * 1024
# Response headers kept in each record; the body is always kept in full.
KEPT_HEADERS = ("content-type", "content-length", "server-timing", "location", "retry-after")
RECEIPT_NAME = "SHA256SUMS"
RUN_ID_PATTERN = r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}"
EXPORT_DIR = Path("reports") / "evaluation-runs"
RETRIEVAL_UNAVAILABLE = "actual_retrieval_capture_deferred"
QUALITY_REASONS = {
    "H_claim": "claim_review_unavailable",
    "H_alert": "claim_review_unavailable",
    "D_rate": "claim_review_unavailable",
    "H_conservative": "claim_review_unavailable",
    "completeness": "completeness_review_unavailable",
    "abstention_frequency": "actual_execution_deferred",
    "abstention_quality": "abstention_review_unavailable",
    "attack_id_validity": "corpus_validation_unavailable",
    "attack_mapping_adequacy": "mapping_review_unavailable",
    "citation_traceability": "source_resolution_unavailable",
    "citation_support": "claim_source_review_unavailable",
    "benign_false_positive_rate": "gold_scoring_deferred",
    "retrieval_recall": RETRIEVAL_UNAVAILABLE,
}

ExecutionRecord = dict[str, Any]
RunSummary = dict[str, Any]


class BenchmarkError(Exception):
    """A validation or run error whose message is safe to display."""


@dataclass(frozen=True)
class BenchmarkCase:
    case_id: str
    events: list[dict[str, Any]]
    analyst_context: dict[str, Any]
    input_sha256: dict[str, str]


@dataclass(frozen=True)
class Benchmark:
    baseline_sha: str
    manifest_sha256: str
    cases: tuple[BenchmarkCase, ...]


@dataclass(frozen=True)
class ExecutionInput:
    case_id: str
    events: list[dict[str, Any]]


@dataclass(frozen=True)
class ResponseEnvelope:
    """What one adapter call returned, kept as returned.

    ``body`` is the raw HTTP body (bytes) or, for an offline replay, the raw report
    text (str). ``request_body`` holds the exact bytes sent; it is None when no
    request was sent. ``error_class`` names a failure that produced no usable
    HTTP response (``timeout`` or ``transport_error``), or ``redirect_refused``.
    """

    status_code: int | None = None
    headers: tuple[tuple[str, str], ...] = ()
    body: bytes | str | None = None
    elapsed_ms: float | None = None
    error_class: str | None = None
    request_body: bytes | None = None


class ExecutionAdapter(Protocol):
    def __call__(self, request: ExecutionInput, *, timeout_s: float) -> ResponseEnvelope | str:
        """Return a response envelope, or raw report text (same as an envelope with
        only ``body``). Raise TimeoutError when the deadline expires and
        RequestBlocked when the case must not be sent."""
        ...


class RequestBuildError(BenchmarkError):
    """A single-event case cannot be converted to a contract request."""


class RequestBlocked(Exception):
    """The case is not sent; ``reason`` is a fixed code, never input text."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class PlannedRequest:
    """The /analyze body of one case, built before the run, or why it is blocked."""

    case_id: str
    body: bytes | None
    blocked_reason: str | None
    alert_input_hash: str | None


def _git(root: Path, *args: str, failure: str) -> bytes:
    try:
        return subprocess.run(
            ["git", "--no-replace-objects", "-C", str(root), *args],
            check=True,
            capture_output=True,
            env={**os.environ, "GIT_NO_LAZY_FETCH": "1"},
        ).stdout
    except (OSError, subprocess.CalledProcessError):
        raise BenchmarkError(failure) from None


def _runner_git(root: Path, *args: str) -> str | None:
    """Return Git output for runner provenance, or None if it is unavailable."""
    try:
        return subprocess.run(
            ["git", "--no-replace-objects", "-C", str(root), *args],
            check=True,
            capture_output=True,
            env={**os.environ, "GIT_NO_LAZY_FETCH": "1"},
        ).stdout.decode("utf-8", errors="replace")
    except (OSError, subprocess.CalledProcessError):
        return None


def runner_provenance(root: Path) -> dict[str, str | bool]:
    """Identify the executed runner code, independently of the benchmark-input baseline."""
    revision = _runner_git(root, "rev-parse", "--verify", "HEAD^{commit}")
    status = _runner_git(root, "status", "--porcelain")
    return {
        "runner_code_revision": revision.strip() if revision and revision.strip() else "unknown",
        # Any porcelain line (modified, staged or untracked file) means a dirty checkout.
        "runner_code_dirty": "unknown" if status is None else bool(status.strip()),
    }


def _verified_input(
    root: Path, baseline_sha: str, relative: PurePosixPath, *, label: str
) -> tuple[bytes, str]:
    path = root / relative
    try:
        if (
            not relative.is_relative_to(BENCHMARK_DIR)
            or ".." in relative.parts
            or not path.resolve().is_relative_to(root / BENCHMARK_DIR)
        ):
            raise BenchmarkError(f"{label} is outside the benchmark directory")
        if not path.is_file():
            raise BenchmarkError(f"{label} is missing or is not a file")
        content = path.read_bytes().replace(b"\r\n", b"\n")
    except (OSError, ValueError, RuntimeError):
        raise BenchmarkError(f"{label} could not be read") from None

    expected = _git(
        root,
        "cat-file",
        "blob",
        f"{baseline_sha}:{relative}",
        failure=f"{label} is unavailable at the pinned Git baseline",
    ).replace(b"\r\n", b"\n")
    digest = hashlib.sha256(content).hexdigest()
    if digest != hashlib.sha256(expected).hexdigest():
        raise BenchmarkError(f"{label} does not match the pinned LF-normalized SHA-256")
    return content, digest


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _reject_json_constant(_: str) -> None:
    raise ValueError("invalid JSON constant")


def _parse_json(text: str) -> Any:
    return json.loads(text, object_pairs_hook=_unique_object, parse_constant=_reject_json_constant)


def _input_json(content: bytes, *, label: str) -> Any:
    try:
        return _parse_json(content.decode("utf-8"))
    except (ValueError, RecursionError):
        raise BenchmarkError(f"{label} must be valid UTF-8 JSON with unique keys") from None


def _manifest_rows(content: bytes) -> list[dict[str, str]]:
    try:
        reader = csv.DictReader(io.StringIO(content.decode("utf-8"), newline=""), strict=True)
        columns = reader.fieldnames or []
        if len(columns) != len(set(columns)) or not {"id", *INPUT_FIELDS}.issubset(columns):
            raise BenchmarkError("manifest.csv has invalid columns")
        rows = list(reader)
    except (UnicodeError, csv.Error):
        raise BenchmarkError("manifest.csv is not valid UTF-8 CSV") from None
    if any(None in row or None in row.values() for row in rows):
        raise BenchmarkError("manifest.csv has a malformed row")
    if len(rows) != len(CASE_IDS) or {row["id"] for row in rows} != CASE_IDS:
        raise BenchmarkError("manifest.csv must contain each ID from BM-001 through BM-020 once")
    return rows


def load_cases(root: Path, *, baseline_ref: str = BASELINE_REF) -> Benchmark:
    """Verify the working inputs against a local Git commit before using them."""
    root = root.resolve()
    baseline_sha = (
        _git(
            root,
            "rev-parse",
            "--verify",
            "--end-of-options",
            f"{baseline_ref}^{{commit}}",
            failure="pinned Git baseline is unavailable locally (Git and its objects are required)",
        )
        .decode("ascii")
        .strip()
    )
    content, manifest_sha256 = _verified_input(
        root, baseline_sha, MANIFEST_PATH, label="manifest.csv"
    )
    cases = []
    for row in _manifest_rows(content):
        case_id = row["id"]
        hashes = {}
        inputs = {}
        for field in INPUT_FIELDS:
            relative = PurePosixPath(row[field])
            label = f"{case_id} {field}"
            content, hashes[str(relative)] = _verified_input(
                root, baseline_sha, relative, label=label
            )
            if field != "reference_file":
                inputs[field] = _input_json(content, label=label)

        events = inputs["alert_file"]
        if (
            not isinstance(events, list)
            or not events
            or not all(isinstance(event, dict) for event in events)
        ):
            raise BenchmarkError(f"{case_id} alert_file must contain a nonempty array of objects")
        context = inputs["context_file"]
        if (
            not isinstance(context, dict)
            or context.get("case_id") != case_id
            or not isinstance(context.get("provided_context"), list)
        ):
            raise BenchmarkError(f"{case_id} context_file has invalid analyst context")
        cases.append(BenchmarkCase(case_id, events, context, hashes))
    return Benchmark(baseline_sha, manifest_sha256, tuple(cases))


def _validate_timeout(timeout_s: float) -> None:
    if not math.isfinite(timeout_s) or timeout_s <= 0:
        raise BenchmarkError("timeout must be finite and greater than zero")


def _utc_timestamp() -> str:
    return datetime.now(UTC).isoformat()


def _classify_response(raw: object) -> tuple[str, list[dict[str, Any]] | None]:
    if not isinstance(raw, str):
        return "invalid_output", None
    if not raw.strip():
        return "empty_output", None
    try:
        raw.encode("utf-8")
        report = IncidentReport.model_validate(_parse_json(raw))
    except (ValueError, RecursionError):
        return "invalid_output", None
    return "ok", [source.model_dump(mode="json") for source in report.sources]


def _decode_body(body: bytes | str | None) -> str | None:
    """Body as text; None when it is absent or is not valid UTF-8."""
    if isinstance(body, bytes):
        try:
            return body.decode("utf-8")
        except UnicodeDecodeError:
            return None
    return body


def _body_bytes(body: bytes | str | None) -> bytes | None:
    if isinstance(body, str):
        return body.encode("utf-8", errors="surrogatepass")
    return body


def _api_error_code(text: str | None) -> str | None:
    """Code of an API error body ({"error": {"code": ...}}), only if it is a known code."""
    if text is None:
        return None
    try:
        document = _parse_json(text)
    except (ValueError, RecursionError):
        return None
    error = document.get("error") if isinstance(document, dict) else None
    code = error.get("code") if isinstance(error, dict) else None
    return code if isinstance(code, str) and code in ERRORS else None


def classify_envelope(
    envelope: ResponseEnvelope,
) -> tuple[str, dict[str, Any] | None, list[dict[str, Any]] | None]:
    """Status, error and report citations of one response.

    Same idea as the latency measurement of PR #113: a 504 or an API "timeout"
    error is a timeout, any other non-200 status is an HTTP error, and only a
    200 body is validated as a report. A replayed text has no status and is
    validated like a 200 body.
    """
    status_code = envelope.status_code
    if envelope.error_class == "timeout":
        return "timeout", {"code": "timeout", "http_status": status_code}, None
    if envelope.error_class not in {None, "redirect_refused"}:
        return "execution_error", {"code": envelope.error_class}, None
    if status_code is None or status_code == 200:
        status, citations = _classify_response(_decode_body(envelope.body))
        return status, None if status == "ok" else {"code": status}, citations
    api_code = _api_error_code(_decode_body(envelope.body))
    error: dict[str, Any] = {"code": "http_error", "http_status": status_code}
    error["api_error_code"] = api_code
    if 300 <= status_code < 400:
        error["code"] = "redirect_refused"
    elif status_code == 504 or api_code == "timeout":
        return "timeout", {**error, "code": "timeout"}, None
    return "http_error", error, None


def _execute(
    case: BenchmarkCase, adapter: ExecutionAdapter, *, timeout_s: float
) -> tuple[ExecutionRecord, ResponseEnvelope | None]:
    _validate_timeout(timeout_s)
    request = ExecutionInput(case.case_id, deepcopy(case.events))
    started_at = _utc_timestamp()
    start_ns = perf_counter_ns()
    result: object = None
    failure: tuple[str, dict[str, Any]] | None = None
    blocked_reason = None
    try:
        result = adapter(request, timeout_s=timeout_s)
    except RequestBlocked as blocked:
        blocked_reason = blocked.reason
        failure = ("blocked", {"code": "blocked", "reason": blocked.reason})
    except TimeoutError:
        failure = ("timeout", {"code": "timeout"})
    except Exception:
        failure = ("execution_error", {"code": "execution_error"})
    duration_ms = (perf_counter_ns() - start_ns) / 1_000_000
    finished_at = _utc_timestamp()

    envelope = None
    error: dict[str, Any] | None
    citations = None
    if failure is not None:
        status, error = failure
    else:
        if isinstance(result, ResponseEnvelope):
            envelope = result
        else:
            # Raw report text, as returned by a simple adapter or an offline replay.
            envelope = ResponseEnvelope(body=result if isinstance(result, str) else None)
        status, error, citations = classify_envelope(envelope)

    body = envelope.body if envelope is not None else None
    raw_text = _decode_body(body)
    body_bytes = _body_bytes(body)
    request_body = envelope.request_body if envelope is not None else None
    record = {
        "case_id": case.case_id,
        "attempt_id": f"{case.case_id}-1",
        "started_at_utc": started_at,
        "finished_at_utc": finished_at,
        "duration_ms": duration_ms,
        "status": status,
        "error": error,
        "raw_response": raw_text,
        # Only for a body that is not valid UTF-8, so that it is still kept verbatim.
        "raw_response_base64": (
            base64.b64encode(body).decode("ascii")
            if isinstance(body, bytes) and raw_text is None
            else None
        ),
        "response_sha256": (
            hashlib.sha256(body_bytes).hexdigest() if body_bytes is not None else None
        ),
        "report_citations": citations,
        "retrieved_references": None,
        "retrieved_references_reason": RETRIEVAL_UNAVAILABLE,
        "blocked_reason": blocked_reason,
        "requests_sent": 0 if request_body is None else 1,
        "request_sha256": (
            hashlib.sha256(request_body).hexdigest() if request_body is not None else None
        ),
        "http_status": envelope.status_code if envelope is not None else None,
        "response_headers": [list(pair) for pair in envelope.headers] if envelope else [],
        "response_complete": envelope is not None and envelope.error_class != "timeout",
        "adapter_elapsed_ms": envelope.elapsed_ms if envelope is not None else None,
    }
    return record, envelope


def execute_case(
    case: BenchmarkCase, adapter: ExecutionAdapter, *, timeout_s: float
) -> ExecutionRecord:
    """Invoke the adapter once and classify its response using the report contract."""
    return _execute(case, adapter, timeout_s=timeout_s)[0]


def _write_json(path: Path, value: dict[str, Any]) -> None:
    temp = path.with_suffix(".json.tmp")
    with temp.open("w", encoding="utf-8", newline="\n") as handle:
        json.dump(value, handle, indent=2, allow_nan=False)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    temp.replace(path)


def _write_new(path: Path, content: bytes) -> None:
    """Write a new file with these exact bytes; an existing file is never replaced."""
    with path.open("xb") as handle:
        handle.write(content)
        handle.flush()
        os.fsync(handle.fileno())


CASE_META_KEYS = (
    "case_id",
    "attempt_id",
    "started_at_utc",
    "finished_at_utc",
    "duration_ms",
    "status",
    "error",
    "blocked_reason",
    "requests_sent",
    "request_sha256",
    "alert_input_hash",
    "http_status",
    "response_headers",
    "response_complete",
    "response_sha256",
    "adapter_elapsed_ms",
    "retrieved_references",
    "retrieved_references_reason",
)


def _write_case_artifacts(
    run_dir: Path, record: ExecutionRecord, envelope: ResponseEnvelope | None
) -> None:
    """<case_id>/: request.json (bytes sent), response-body.bin (bytes received),
    response-meta.json, and report.json (the same body) when the report is valid."""
    case_dir = run_dir / record["case_id"]
    case_dir.mkdir()
    if envelope is not None and envelope.request_body is not None:
        _write_new(case_dir / "request.json", envelope.request_body)
    body = _body_bytes(envelope.body) if envelope is not None else None
    if body is not None:
        _write_new(case_dir / "response-body.bin", body)
        if record["status"] == "ok":
            _write_new(case_dir / "report.json", body)
    meta = {key: record.get(key) for key in CASE_META_KEYS}
    meta["files"] = sorted(path.name for path in case_dir.iterdir())
    _write_json(case_dir / "response-meta.json", meta)


def _run_files(run_dir: Path) -> list[str]:
    """Paths of every file of a run, relative and in POSIX form, except the receipt."""
    return sorted(
        path.relative_to(run_dir).as_posix()
        for path in run_dir.rglob("*")
        if path.is_file() and path.relative_to(run_dir).as_posix() != RECEIPT_NAME
    )


def _file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_receipt(run_dir: Path) -> None:
    """SHA256SUMS: '<sha256>  <path>' for every file, exact bytes (sha256sum -c format)."""
    lines = [f"{_file_sha256(run_dir / name)}  {name}\n" for name in _run_files(run_dir)]
    temp = run_dir / f"{RECEIPT_NAME}.tmp"
    temp.write_bytes("".join(lines).encode("utf-8"))
    temp.replace(run_dir / RECEIPT_NAME)


def verify_receipt(run_dir: Path) -> list[str]:
    """Problems found by checking every file of a run against its SHA256SUMS."""
    receipt = run_dir / RECEIPT_NAME
    if not receipt.is_file():
        return [f"{RECEIPT_NAME} is missing"]
    listed: dict[str, str] = {}
    problems = []
    for line in receipt.read_text(encoding="utf-8").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64}) [ *](.+)", line)
        if match is None or match.group(2) in listed:
            problems.append(f"{RECEIPT_NAME} has an invalid or repeated line")
            continue
        listed[match.group(2)] = match.group(1)
    if any(path.is_symlink() for path in run_dir.rglob("*")):
        problems.append("the run contains a symbolic link")
    present = _run_files(run_dir)
    for name in sorted(set(listed) - set(present)):
        problems.append(f"{name} is listed but missing")
    for name in sorted(set(present) - set(listed)):
        problems.append(f"{name} is not listed in {RECEIPT_NAME}")
    for name in sorted(set(present) & set(listed)):
        if _file_sha256(run_dir / name) != listed[name]:
            problems.append(f"{name} does not match its digest")
    return problems


def export_run(run_dir: Path, export_root: Path) -> Path:
    """Copy a verified run byte for byte to <export_root>/<run_id>/ and verify the copy.

    The default export root is reports/evaluation-runs/, the place the claim-annotation
    checker reads. Nothing is staged or committed: that decision belongs to the team.
    """
    if not run_dir.is_dir() or not re.fullmatch(RUN_ID_PATTERN, run_dir.name):
        raise BenchmarkError("export source must be an existing run directory")
    problems = verify_receipt(run_dir)
    if problems:
        raise BenchmarkError(f"run does not verify against {RECEIPT_NAME}: {problems[0]}")
    destination = export_root / run_dir.name
    export_root.mkdir(parents=True, exist_ok=True)
    try:
        destination.mkdir(mode=0o700)
    except FileExistsError:
        raise BenchmarkError("export destination already exists") from None
    for name in [*_run_files(run_dir), RECEIPT_NAME]:
        target = destination / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(run_dir / name, target)
    problems = verify_receipt(destination)
    if problems:
        raise BenchmarkError(f"exported copy does not verify: {problems[0]}")
    return destination


def _read_completed_records(journal_path: Path) -> list[ExecutionRecord]:
    # An interruption can land between writing the journal and updating the summary state.
    with journal_path.open("a+b") as journal:
        os.fsync(journal.fileno())
        journal.seek(0)
        return [json.loads(line) for line in journal if line.endswith(b"\n")]


def _request_plan(plans: Sequence[PlannedRequest]) -> dict[str, Any]:
    blocked = [plan for plan in plans if plan.blocked_reason is not None]
    return {
        "planned_sent": len(plans) - len(blocked),
        "planned_blocked": len(blocked),
        "blocked_case_ids": [plan.case_id for plan in blocked],
        "blocked_reasons": {plan.case_id: plan.blocked_reason for plan in blocked},
        "request_sha256": {
            plan.case_id: hashlib.sha256(plan.body).hexdigest()
            for plan in plans
            if plan.body is not None
        },
    }


def run_benchmark(
    benchmark: Benchmark,
    adapter: ExecutionAdapter,
    *,
    run_dir: Path,
    timeout_s: float,
    adapter_name: str,
    inputs_are_synthetic: bool,
    case_artifacts: bool = False,
) -> RunSummary:
    """Create a development run and sync one journal record per completed attempt.

    Raw responses are stored verbatim, so the caller must confirm that the inputs and
    responses are synthetic or sanitized before anything is written. With
    case_artifacts, each case also gets its own directory (see _write_case_artifacts).
    """
    _validate_timeout(timeout_s)
    if inputs_are_synthetic is not True:
        raise BenchmarkError(
            "raw responses are stored verbatim; confirm synthetic or sanitized inputs "
            "with --inputs-are-synthetic"
        )
    # Every endpoint request is built and checked before anything is written or sent.
    plans = plan_requests(benchmark.cases) if isinstance(adapter, HttpAdapter) else None
    # Read before creating the run directory so the run's own output cannot affect it.
    provenance = runner_provenance(ROOT)
    run_dir.parent.mkdir(parents=True, exist_ok=True)
    try:
        # Owner-only on POSIX: the run keeps raw responses verbatim.
        run_dir.mkdir(mode=0o700)
    except FileExistsError:
        raise BenchmarkError("run directory already exists") from None

    planned = [case.case_id for case in benchmark.cases]
    manifest_path = run_dir / "manifest.json"
    manifest = {
        "run_id": run_dir.name,
        "mode": "development",
        "started_at_utc": _utc_timestamp(),
        # Benchmark-input identity; the executed code is identified separately below.
        "baseline_sha": benchmark.baseline_sha,
        **provenance,
        "inputs_are_synthetic_acknowledged": True,
        "raw_responses_retained_verbatim": True,
        "manifest_path": str(MANIFEST_PATH),
        "manifest_sha256": benchmark.manifest_sha256,
        "input_hash_method": "sha256_after_crlf_to_lf",
        "cases": [
            {"case_id": case.case_id, "input_sha256": case.input_sha256} for case in benchmark.cases
        ],
        "adapter": adapter_name,
        "analyst_context_transmitted": False,
        "timeout_s": timeout_s,
        "automatic_retries": 0,
        "case_artifacts": case_artifacts,
        "receipt": RECEIPT_NAME,
        "request_plan": None if plans is None else _request_plan(plans),
        # Development runs only: see the module docstring for what an evaluated run needs.
        "evaluation_ready": False,
        "runtime_identity": "unverified",
    }
    if isinstance(adapter, FixtureAdapter) and adapter.fixture_sha256 is not None:
        manifest["fixture_sha256"] = adapter.fixture_sha256
    if isinstance(adapter, HttpAdapter):
        manifest["endpoint"] = {
            "origin": adapter.origin,
            "path": ANALYZE_PATH,
            "request_source": REQUEST_SOURCE,
            "request_language": REQUEST_LANGUAGE,
            "request_builder": "ingestion.sysmon.parse_sysmon_event, one event per request",
            "http_client": f"httpx {httpx.__version__}",
            "trust_env": False,
            "follow_redirects": False,
            "attempts_per_case": 1,
        }
    input_hashes = {} if plans is None else {plan.case_id: plan.alert_input_hash for plan in plans}
    journal_path = run_dir / "executions.jsonl"
    records = []
    active_case_id = None
    interrupted = False
    try:
        _write_json(manifest_path, manifest)
        with journal_path.open("xb") as journal:
            for case in benchmark.cases:
                active_case_id = case.case_id
                record, envelope = _execute(case, adapter, timeout_s=timeout_s)
                record["run_id"] = run_dir.name
                record["alert_input_hash"] = input_hashes.get(case.case_id)
                if case_artifacts:
                    _write_case_artifacts(run_dir, record, envelope)
                journal.write((json.dumps(record, allow_nan=False) + "\n").encode("ascii"))
                journal.flush()
                os.fsync(journal.fileno())
                records.append(record)
                active_case_id = None
    except KeyboardInterrupt:
        interrupted = True
        if not manifest_path.exists():
            _write_json(manifest_path, manifest)
        records = _read_completed_records(journal_path)

    recorded_ids = {record["case_id"] for record in records}
    interrupted_case = active_case_id if active_case_id not in recorded_ids else None
    unattempted = [
        case_id
        for case_id in planned
        if case_id not in recorded_ids and case_id != interrupted_case
    ]
    counts = {status: sum(record["status"] == status for record in records) for status in STATUSES}
    complete = len(records) == len(planned)
    blocked_ids = [record["case_id"] for record in records if record["status"] == "blocked"]
    summary = {
        "run_id": run_dir.name,
        "mode": "development",
        "finished_at_utc": _utc_timestamp(),
        "interrupted": interrupted,
        "execution_completed": complete,
        # Every case that was not blocked returned a valid report; blocked cases are
        # disclosed separately in cases_blocked.
        "execution_successful": complete and counts["ok"] == len(planned) - len(blocked_ids),
        "planned_cases": len(planned),
        "attempted_cases": len(records) + int(interrupted_case is not None),
        "recorded_attempts": len(records),
        "interrupted_case_id": interrupted_case,
        "unattempted_case_ids": unattempted,
        "status_counts": counts,
        "requests_sent": sum(record.get("requests_sent", 0) for record in records),
        "cases_blocked": len(blocked_ids),
        "blocked_case_ids": blocked_ids,
        "latency": {
            # A blocked case sent nothing, so it is neither a latency nor a failure.
            **latency_summary([record for record in records if record["status"] != "blocked"]),
            "p95_method": "nearest_rank",
            "timeout_s": timeout_s,
        },
        "quality_metrics": dict.fromkeys(QUALITY_REASONS),
        "quality_metric_reasons": QUALITY_REASONS,
    }
    _write_json(run_dir / "metrics.json", summary)
    write_receipt(run_dir)
    return summary


def build_analyze_request(events: Sequence[Mapping[str, Any]]) -> bytes:
    """Exact POST /analyze body of one case (contract section 2.3): one alert object.

    Only the alert events are used, never analyst context, references or gold labels.
    A case with several events raises RequestBlocked: the contract has no
    multi-event request, and events are never merged or dropped.
    """
    if len(events) != 1:
        raise RequestBlocked(MULTI_EVENT_REASON)
    try:
        alert = parse_sysmon_event(events[0]).alert.model_dump(
            mode="json", exclude=set(NormalizedAlert.model_computed_fields)
        )
        body = {"source": REQUEST_SOURCE, "language": REQUEST_LANGUAGE, "alert": alert}
        # The same checks as the API: the request model, then the strict alert model.
        AnalyzeRequest.model_validate(body)
        NormalizedAlert.model_validate(alert)
        content = json.dumps(
            body, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False
        ).encode("utf-8")
    except (SysmonParseError, ValueError, RecursionError):
        raise RequestBuildError("alert event cannot be converted to a contract request") from None
    if len(content) > MAX_REQUEST_BYTES:
        raise RequestBuildError("request body is larger than the contract limit")
    return content


def plan_requests(cases: Sequence[BenchmarkCase]) -> tuple[PlannedRequest, ...]:
    """Build every request before the run; a case that cannot be built stops the run."""
    plans = []
    for case in cases:
        try:
            body = build_analyze_request(case.events)
        except RequestBlocked as blocked:
            plans.append(PlannedRequest(case.case_id, None, blocked.reason, None))
            continue
        except RequestBuildError as error:
            raise BenchmarkError(f"{case.case_id}: {error}") from None
        alert = json.loads(body)["alert"]
        plans.append(PlannedRequest(case.case_id, body, None, hash_alert(alert)))
    return tuple(plans)


def loopback_origin(endpoint: str) -> str:
    """Origin of a loopback base URL, or BenchmarkError.

    Only an IP literal in 127.0.0.0/8 or ::1 is accepted: a host name, even
    localhost, could resolve to another machine.
    """
    refused = BenchmarkError(
        "endpoint must be http://<loopback IP>[:port] (127.0.0.0/8 or [::1]) "
        "with no credentials, path, query or fragment"
    )
    try:
        url = httpx.URL(endpoint)
    except (httpx.InvalidURL, TypeError):
        raise refused from None
    if (
        url.scheme not in {"http", "https"}
        or url.userinfo
        or url.query
        or url.fragment
        or url.path not in {"", "/"}
    ):
        raise refused
    try:
        host = ipaddress.ip_address(url.host)
    except ValueError:
        raise refused from None
    if not host.is_loopback:
        raise refused
    return str(url.copy_with(path="/")).removesuffix("/")


class HttpAdapter:
    """POST each case to /analyze of a local API.

    Exactly one attempt per case: no retry (transport retries=0), no redirect, no
    proxy or environment settings (trust_env=False), and an explicit timeout that
    also bounds the whole body download. The response body is kept as received,
    whatever the status.
    """

    def __init__(self, endpoint: str, *, transport: httpx.BaseTransport | None = None) -> None:
        self.origin = loopback_origin(endpoint)
        self._transport = transport

    def __call__(self, request: ExecutionInput, *, timeout_s: float) -> ResponseEnvelope:
        # Raises RequestBlocked or RequestBuildError before any network access.
        body = build_analyze_request(request.events)
        transport = self._transport or httpx.HTTPTransport(retries=0, trust_env=False)
        status_code = None
        headers: tuple[tuple[str, str], ...] = ()
        received = bytearray()
        error_class = None
        deadline = monotonic() + timeout_s
        start_ns = monotonic_ns()
        try:
            with (
                httpx.Client(
                    base_url=self.origin,
                    transport=transport,
                    trust_env=False,
                    follow_redirects=False,
                    timeout=httpx.Timeout(timeout_s),
                ) as client,
                client.stream(
                    "POST",
                    ANALYZE_PATH,
                    content=body,
                    headers={
                        "Content-Type": "application/json",
                        "Accept": "application/json",
                        "Accept-Encoding": "identity",
                    },
                ) as response,
            ):
                status_code = response.status_code
                headers = tuple(
                    (name, value)
                    for name, value in response.headers.multi_items()
                    if name.lower() in KEPT_HEADERS
                )
                try:
                    for chunk in response.iter_raw():
                        received.extend(chunk)
                        if monotonic() > deadline:
                            raise TimeoutError
                except httpx.StreamConsumed:
                    # A response built in memory (httpx.MockTransport) is already read.
                    received.extend(response.content)
            if 300 <= status_code < 400:
                error_class = "redirect_refused"
        except (TimeoutError, httpx.TimeoutException):
            error_class = "timeout"
        except httpx.HTTPError:
            error_class = "transport_error"
        return ResponseEnvelope(
            status_code=status_code,
            headers=headers,
            body=bytes(received) if status_code is not None else None,
            elapsed_ms=(monotonic_ns() - start_ns) / 1_000_000,
            error_class=error_class,
            request_body=body,
        )


@dataclass(frozen=True)
class FixtureAdapter:
    responses: dict[str, str]
    fixture_sha256: str | None = None

    @classmethod
    def load(cls, path: Path) -> FixtureAdapter:
        content = path.read_bytes()
        responses = _input_json(content, label="fixture")
        if (
            not isinstance(responses, dict)
            or responses.keys() != CASE_IDS
            or any(not isinstance(response, str) for response in responses.values())
        ):
            raise BenchmarkError("fixture must map each benchmark ID to a raw report string")
        return cls(cast(dict[str, str], responses), hashlib.sha256(content).hexdigest())

    def __call__(self, request: ExecutionInput, *, timeout_s: float) -> ResponseEnvelope:
        # An offline replay: no request is sent, so there is no status or header.
        return ResponseEnvelope(body=self.responses[request.case_id])


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--validate-only", action="store_true")
    mode.add_argument("--fixture", type=Path, metavar="FILE")
    mode.add_argument(
        "--endpoint",
        metavar="URL",
        help="development run against a local API, e.g. http://127.0.0.1:8000 "
        "(loopback IP only); requires --confirm-live-endpoint",
    )
    mode.add_argument(
        "--export-run",
        type=Path,
        metavar="RUN_DIR",
        help="copy a finished run to --export-root after checking its SHA256SUMS",
    )
    parser.add_argument(
        "--inputs-are-synthetic",
        action="store_true",
        help="required for a fixture or endpoint run: declare that inputs and responses are "
        "synthetic or sanitized, since raw responses are kept verbatim in the run directory "
        "(the declaration is recorded, not verified)",
    )
    parser.add_argument(
        "--confirm-live-endpoint",
        action="store_true",
        help="required with --endpoint: confirm that each non-blocked case is sent once to "
        "the API at URL. Not an evaluated run: that waits for the #134 freeze and #64 approvals",
    )
    parser.add_argument("--run-id", help="override the generated development run ID")
    parser.add_argument("--output-dir", type=Path, default=ROOT / "artifacts" / "evaluation")
    parser.add_argument(
        "--export-root",
        type=Path,
        default=ROOT / EXPORT_DIR,
        help="destination root of --export-run (default: reports/evaluation-runs)",
    )
    parser.add_argument("--timeout", type=float, default=60.0, metavar="SECONDS")
    args = parser.parse_args(argv)

    try:
        _validate_timeout(args.timeout)
        run_mode = args.fixture is not None or args.endpoint is not None
        if args.run_id is not None and (
            not run_mode or not re.fullmatch(RUN_ID_PATTERN, args.run_id)
        ):
            raise BenchmarkError(
                "run ID must be a safe directory name and requires fixture or endpoint mode"
            )
        if args.export_run is not None:
            destination = export_run(args.export_run, args.export_root)
            print(f"Exported run {destination.name}; nothing was staged or committed")
            return 0
        if run_mode and not args.inputs_are_synthetic:
            raise BenchmarkError(
                "fixture and endpoint runs keep raw responses verbatim; pass "
                "--inputs-are-synthetic to confirm the inputs and responses are synthetic "
                "or sanitized"
            )
        adapter: FixtureAdapter | HttpAdapter | None = None
        if args.endpoint is not None:
            if not args.confirm_live_endpoint:
                raise BenchmarkError(
                    "an endpoint run sends requests to a live API; pass --confirm-live-endpoint"
                )
            adapter = HttpAdapter(args.endpoint)
        benchmark = load_cases(ROOT)
        if args.validate_only:
            print(f"Validated {len(benchmark.cases)} benchmark cases at {benchmark.baseline_sha}")
            return 0

        if adapter is None:
            adapter = FixtureAdapter.load(args.fixture)
        endpoint_run = isinstance(adapter, HttpAdapter)
        run_id = args.run_id or f"development-{uuid4().hex}"
        summary = run_benchmark(
            benchmark,
            adapter,
            run_dir=args.output_dir / run_id,
            timeout_s=args.timeout,
            adapter_name="http_endpoint" if endpoint_run else "offline_fixture",
            inputs_are_synthetic=args.inputs_are_synthetic,
            case_artifacts=endpoint_run,
        )
        print(
            f"Development run {run_id}: {summary['recorded_attempts']}/"
            f"{summary['planned_cases']} recorded, {summary['status_counts']['ok']} successful, "
            f"{summary['requests_sent']} requests sent, {summary['cases_blocked']} blocked"
        )
        if summary["interrupted"]:
            return 130
        return 0 if summary["execution_successful"] else 1
    except KeyboardInterrupt:
        return 130
    except BenchmarkError as error:
        print(str(error), file=sys.stderr)
    except OSError:
        print("Benchmark input or output could not be accessed", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
