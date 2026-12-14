"""Validate S5-09 benchmark inputs and record development runs.

Modes:
  --validate-only   check the 20 benchmark inputs against the pinned Git baseline.
  --fixture FILE    replay a JSON object mapping the 20 case IDs to raw report
                    strings (offline, no request).
  --endpoint URL    send each eligible case to POST /analyze of a local API
                    (loopback IP only) with httpx: one attempt, no retry, no
                    redirect, no proxy, and a whole-operation deadline (--timeout
                    covers connecting, the headers and every body chunk). Requires
                    --confirm-live-endpoint.
  --check-evidence-mapping
                    check the reviewed evidence mapping against the pinned inputs
                    and print the planned, eligible and blocked counts (offline).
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
  events are sent: analyst context, references and gold labels never are. The
  conversion keeps only the normalized fields, so other event fields are never
  received by the endpoint.

Evidence mapping and blocked cases (decided before any request):
  docs/evaluation/s5-09-evidence-mapping.json records, for every case, each
  original event field that is submitted, the null fields whose absence stays
  visible, and every omitted field. The runner re-derives this from the inputs
  and refuses a stale mapping. Each entry is also bound to the case's reference
  file (path and SHA-256) and to its manifest.csv min_evidence value, and the
  mapping to the pinned baseline commit: if any of them changes, the mapping is
  stale and must be reviewed again. The reviewed part is "essential_omitted": the
  omitted fields that the case's reference needs. That classification was reviewed
  by people; the runner only checks that it is consistent and current, not that it
  is complete or semantically correct. A case is blocked, recorded
  with zero requests and never counted as attempted, when:
    - it has more than one event: reason "multi_event_unsupported_by_contract"
      and zero requests (team decision: the contract has no multi-event request);
    - its essential evidence is omitted: reason
      "essential_evidence_not_transmissible".
  The current split is in docs/evaluation/s5-09-evidence-inventory.md; a run
  derives its counts from the mapping. manifest.json lists every case's
  decision and dropped fields, and metrics.json the counters (planned, blocked
  by reason, eligible, client_request_started, response_headers_received,
  no_response_headers, connect_failed, recorded_outcomes, successes,
  interrupted). These are client-side signals from httpx event hooks.
  Built request bytes never count as dispatch. "client_request_started" means
  the client started sending the request; "response_headers_received" means some
  HTTP response headers arrived; "no_response_headers" means a request was
  started but no response headers arrived; "connect_failed" means no connection
  was opened. None of them shows that /analyze processed the request or that a
  model was called: a 413, 415 or 422 from the API's input checks also has
  response headers. Non-200 bodies and partial bodies are kept verbatim;
  response_complete is true only after a full read.

Evaluated runs (not yet possible):
  An endpoint run is a development run. The evaluated campaign waits for the
  S5-01 freeze (#134) and the model/settings approvals (#64). The runtime
  identity and fingerprint checks for an evaluated campaign remain deferred.
  Development endpoint runs can opt in to per-case capture with
  --capture-retrieval (Linux only; records under <run_dir>/retrieval/, covered
  by SHA256SUMS and --export-run).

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
import asyncio
import base64
import contextlib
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
from collections.abc import Callable, Mapping, Sequence
from copy import deepcopy
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from time import monotonic_ns, perf_counter_ns
from typing import Any, Protocol, cast
from uuid import uuid4

import httpx

from api.errors import ERRORS
from api.pipeline import hash_alert
from api.schemas import AnalyzeRequest, IncidentReport
from ingestion.models import NormalizedAlert
from ingestion.sysmon import SysmonParseError, parse_sysmon_event
from observability.e2e_capture import HEADER as CAPTURE_HEADER
from observability.retrieval_eval import latency_summary
from scripts.benchmark_capture import ATTRIBUTION as CAPTURE_ATTRIBUTION
from scripts.benchmark_capture import STATUSES as CAPTURE_STATUSES
from scripts.benchmark_capture import (
    ArmRefused,
    LocalCapture,
    require_supported_platform,
)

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
    # Capture could not be armed: the adapter was never entered for the case.
    "arming_failed",
)
# Per-case position in the run; only adapter_attempted counts as attempted.
CASE_STATES = ("blocked", "arming_failed", "adapter_attempted")
# What the HTTP client observed for an attempted case (never a server-side outcome).
HTTP_STATES = (
    "http_response",
    "http_timeout",
    "http_connection_error",
    "http_no_response",
    "http_not_started",
)
RETRIEVAL_DIR = "retrieval"
# Team decision for S5-09: the request contract has one alert object per request,
# so a case with several events is recorded as blocked and never sent.
MULTI_EVENT_REASON = "multi_event_unsupported_by_contract"
# Review of PR #146: a case whose essential evidence is dropped by the request
# conversion is recorded as blocked and never sent (the shared contract is unchanged).
EVIDENCE_LOSS_REASON = "essential_evidence_not_transmissible"
BLOCK_REASONS = {
    "blocked_multi_event": MULTI_EVENT_REASON,
    "blocked_evidence_loss": EVIDENCE_LOSS_REASON,
}
CASE_DECISIONS = ("eligible", *BLOCK_REASONS)
# Reviewed, checked-in mapping of every case: original event fields -> submitted fields.
EVIDENCE_MAPPING_PATH = Path("docs") / "evaluation" / "s5-09-evidence-mapping.json"
EVIDENCE_MAPPING_SCHEMA = "s5-09-evidence-mapping/1"
# Normalized request field <- original event fields, in the priority order of
# ingestion.sysmon.parse_sysmon_event (the first non-null field is submitted).
SUBMITTED_FIELDS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("host", ("System.Computer",)),
    ("time", ("System.TimeCreated",)),
    ("event_id", ("System.EventID",)),
    ("user", ("EventData.User", "EventData.SourceUser")),
    ("image", ("EventData.Image", "EventData.SourceImage")),
    ("target_image", ("EventData.TargetImage",)),
    ("parent_image", ("EventData.ParentImage",)),
    ("parent_command_line", ("EventData.ParentCommandLine",)),
    ("command_line", ("EventData.CommandLine",)),
    ("granted_access", ("EventData.GrantedAccess",)),
    ("call_trace", ("EventData.CallTrace",)),
    ("network.source_ip", ("EventData.SourceIp",)),
    ("network.source_port", ("EventData.SourcePort",)),
    ("network.destination_ip", ("EventData.DestinationIp",)),
    ("network.destination_port", ("EventData.DestinationPort",)),
    ("network.destination_hostname", ("EventData.DestinationHostname",)),
    ("network.protocol", ("EventData.Protocol",)),
    ("network.initiated", ("EventData.Initiated",)),
)
# What the HTTP client observed for one case (httpx event hooks). Request bytes
# alone never prove dispatch, and no state proves that /analyze processed the
# request or that a model was called:
#   not_started                the client never started a request;
#   connect_failed             no connection was opened, so no server received it;
#   no_response_headers        a request was started but no response headers arrived;
#   response_headers_received  an HTTP server sent response headers (any status,
#                              including a 413, 415 or 422 from the input checks).
DISPATCH_STATES = (
    "not_started",
    "connect_failed",
    "no_response_headers",
    "response_headers_received",
)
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
    alert_file: str = ""
    # Bound into the evidence mapping: the reference it was reviewed against and the
    # gold min_evidence its essential rule reads (never sent to the endpoint).
    reference_file: str = ""
    min_evidence: str = ""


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

    ``body`` is the raw HTTP body (bytes, possibly partial) or, for an offline
    replay, the raw report text (str). ``request_body`` holds the exact bytes the
    adapter built; it does not prove that they were sent: ``client_request_started``
    and ``dispatch`` (see DISPATCH_STATES) say what the client observed, never that
    /analyze processed the request. ``complete`` is True only
    after the whole body was read without error. ``error_class`` names a failure
    (``timeout`` or ``transport_error``), or ``redirect_refused``.
    """

    status_code: int | None = None
    headers: tuple[tuple[str, str], ...] = ()
    body: bytes | str | None = None
    elapsed_ms: float | None = None
    error_class: str | None = None
    request_body: bytes | None = None
    client_request_started: bool = False
    dispatch: str = "not_started"
    complete: bool = True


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
    decision: str = "eligible"
    evidence: dict[str, Any] | None = None


@dataclass(frozen=True)
class EvidenceMapping:
    """The checked-in evidence mapping and the SHA-256 of its exact bytes."""

    data: dict[str, Any]
    sha256: str
    path: str

    @classmethod
    def load(cls, path: Path, *, label: str | None = None) -> EvidenceMapping:
        try:
            content = path.read_bytes()
        except OSError:
            raise BenchmarkError("evidence mapping could not be read") from None
        data = _input_json(content, label="evidence mapping")
        if not isinstance(data, dict):
            raise BenchmarkError("evidence mapping must be a JSON object")
        return cls(data, hashlib.sha256(content).hexdigest(), label or path.as_posix())

    @classmethod
    def from_data(cls, data: dict[str, Any], *, path: str = "<in memory>") -> EvidenceMapping:
        canonical = json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
        return cls(data, hashlib.sha256(canonical).hexdigest(), path)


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
        cases.append(
            BenchmarkCase(
                case_id,
                events,
                context,
                hashes,
                row["alert_file"],
                row["reference_file"],
                # Read only to check the evidence mapping; never sent to the endpoint.
                row.get("min_evidence", ""),
            )
        )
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


def _record(
    case: BenchmarkCase,
    *,
    started_at: str,
    finished_at: str,
    duration_ms: float,
    status: str,
    error: dict[str, Any] | None,
    citations: list[dict[str, Any]] | None,
    envelope: ResponseEnvelope | None,
    blocked_reason: str | None = None,
    attempt: AttemptState | None = None,
) -> ExecutionRecord:
    body = envelope.body if envelope is not None else None
    raw_text = _decode_body(body)
    body_bytes = _body_bytes(body)
    request_body = envelope.request_body if envelope is not None else None
    if envelope is not None:
        client_request_started, dispatch = envelope.client_request_started, envelope.dispatch
    elif attempt is not None:  # the adapter raised: use what it observed
        client_request_started, dispatch = attempt.client_request_started, attempt.dispatch()
    else:
        client_request_started, dispatch = False, "not_started"
    case_state = status if status in ("blocked", "arming_failed") else "adapter_attempted"
    return {
        "case_id": case.case_id,
        "case_state": case_state,
        "http_state": (
            _http_state(envelope, dispatch, status) if case_state == "adapter_attempted" else None
        ),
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
        "retrieval_capture": "not_attempted" if blocked_reason else "not_enabled",
        "blocked_reason": blocked_reason,
        "client_request_started": client_request_started,
        "dispatch": dispatch,
        # Built bytes; they say nothing about dispatch (see "dispatch").
        "request_sha256": (
            hashlib.sha256(request_body).hexdigest() if request_body is not None else None
        ),
        "http_status": envelope.status_code if envelope is not None else None,
        "response_headers": [list(pair) for pair in envelope.headers] if envelope else [],
        "response_complete": envelope is not None and envelope.complete,
        "adapter_elapsed_ms": envelope.elapsed_ms if envelope is not None else None,
    }


def _http_state(envelope: ResponseEnvelope | None, dispatch: str, status: str) -> str:
    """Client-observed HTTP state of an attempted case (see HTTP_STATES)."""
    if envelope is not None and envelope.status_code is not None:
        return "http_response"
    if dispatch == "connect_failed":
        return "http_connection_error"
    if status == "timeout":
        return "http_timeout"
    if dispatch == "no_response_headers":
        return "http_no_response"
    return "http_not_started"


def _blocked_record(case: BenchmarkCase, reason: str) -> ExecutionRecord:
    """Outcome of a case blocked before dispatch: the adapter is never called."""
    now = _utc_timestamp()
    return _record(
        case,
        started_at=now,
        finished_at=now,
        duration_ms=0.0,
        status="blocked",
        error={"code": "blocked", "reason": reason},
        citations=None,
        envelope=None,
        blocked_reason=reason,
    )


def _execute(
    case: BenchmarkCase,
    adapter: ExecutionAdapter,
    *,
    timeout_s: float,
    on_adapter_entry: Callable[[str], None] | None = None,
    capture_key: str | None = None,
) -> tuple[ExecutionRecord, ResponseEnvelope | None]:
    """Invoke the adapter once. on_adapter_entry(case_id) runs immediately before the
    adapter is called, so the runner knows whether an interrupted case reached it."""
    _validate_timeout(timeout_s)
    request = ExecutionInput(case.case_id, deepcopy(case.events))
    started_at = _utc_timestamp()
    start_ns = perf_counter_ns()
    result: object = None
    failure: tuple[str, dict[str, Any]] | None = None
    blocked_reason = None
    if on_adapter_entry is not None:
        on_adapter_entry(case.case_id)
    try:
        if capture_key is not None and isinstance(adapter, HttpAdapter):
            result = adapter.send(request, timeout_s=timeout_s, capture_key=capture_key)
        else:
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
    record = _record(
        case,
        started_at=started_at,
        finished_at=finished_at,
        duration_ms=duration_ms,
        status=status,
        error=error,
        citations=citations,
        envelope=envelope,
        blocked_reason=blocked_reason,
        attempt=_attempt_of(adapter, case.case_id),
    )
    return record, envelope


def _attempt_of(adapter: object, case_id: str | None) -> AttemptState | None:
    """What an HTTP adapter observed for this case, if it handled it last."""
    attempt = adapter.current if isinstance(adapter, HttpAdapter) else None
    return attempt if attempt is not None and attempt.case_id == case_id else None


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
    "evidence",
    "client_request_started",
    "dispatch",
    "request_sha256",
    "alert_input_hash",
    "http_status",
    "response_headers",
    "response_complete",
    "response_sha256",
    "adapter_elapsed_ms",
    "retrieved_references",
    "retrieved_references_reason",
    "retrieval_capture",
    "case_state",
    "http_state",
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
    return problems + _capture_problems(run_dir, present)


def _capture_problems(run_dir: Path, present: Sequence[str]) -> list[str]:
    """The retrieval/ tree must match, byte for byte, the capture files in metrics.json."""
    in_tree = {name for name in present if name.startswith(f"{RETRIEVAL_DIR}/")}
    try:
        metrics = json.loads((run_dir / "metrics.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ["capture files present without a readable metrics.json"] if in_tree else []
    files = metrics.get("retrieval_capture_files") if isinstance(metrics, dict) else None
    if files is None:
        return ["capture files are not listed in metrics.json"] if in_tree else []
    if not isinstance(files, dict):
        return ["metrics.json has invalid retrieval_capture_files"]
    problems = []
    bound: set[str] = set()
    for entry in files.values():
        name = entry.get("path") if isinstance(entry, dict) else None
        if not isinstance(name, str) or not name.startswith(f"{RETRIEVAL_DIR}/"):
            problems.append("metrics.json has an invalid capture file entry")
            continue
        bound.add(name)
        if name not in in_tree:
            problems.append(f"capture file {name} is missing")
        elif _file_sha256(run_dir / name) != entry.get("sha256"):
            problems.append(f"capture file {name} does not match metrics.json")
    problems += [
        f"capture file {name} is not bound in metrics.json" for name in sorted(in_tree - bound)
    ]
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


def _blocked_by_reason(plans: Sequence[PlannedRequest]) -> dict[str, list[str]]:
    blocked: dict[str, list[str]] = {}
    for plan in plans:
        if plan.blocked_reason is not None:
            blocked.setdefault(plan.blocked_reason, []).append(plan.case_id)
    return blocked


def _request_plan(plans: Sequence[PlannedRequest], mapping: EvidenceMapping) -> dict[str, Any]:
    blocked = _blocked_by_reason(plans)
    return {
        "planned": len(plans),
        "eligible": sum(plan.blocked_reason is None for plan in plans),
        "blocked": {reason: len(ids) for reason, ids in blocked.items()},
        "blocked_case_ids": blocked,
        "evidence_mapping": {"path": mapping.path, "sha256": mapping.sha256},
        # Per case: decision, and every original field that is not submitted.
        "cases": {
            plan.case_id: {"decision": plan.decision, "blocked_reason": plan.blocked_reason}
            | (_evidence_summary(plan.evidence) if plan.evidence is not None else {})
            for plan in plans
        },
        "request_sha256": {
            plan.case_id: hashlib.sha256(plan.body).hexdigest()
            for plan in plans
            if plan.body is not None
        },
    }


def _counters(
    records: Sequence[ExecutionRecord],
    plans: Sequence[PlannedRequest] | None,
    planned: int,
    interrupted_attempt: AttemptState | None,
    interrupted: bool,
) -> dict[str, Any]:
    """Run counters. A blocked case is never attempted, and built request bytes alone
    never count as dispatched: only the HTTP client's observations do (see
    DISPATCH_STATES). They never show that /analyze processed a request."""
    blocked = (
        {reason: len(ids) for reason, ids in _blocked_by_reason(plans).items()} if plans else {}
    )
    dispatch = [record["dispatch"] for record in records]
    attempted = sum(bool(record["client_request_started"]) for record in records)
    if interrupted_attempt is not None:
        dispatch.append(interrupted_attempt.dispatch())
        attempted += int(interrupted_attempt.client_request_started)
    return {
        "planned": planned,
        "blocked": blocked,
        "blocked_total": sum(blocked.values()),
        "eligible": planned - sum(blocked.values()),
        "client_request_started": attempted,
        "response_headers_received": dispatch.count("response_headers_received"),
        "no_response_headers": dispatch.count("no_response_headers"),
        "connect_failed": dispatch.count("connect_failed"),
        "recorded_outcomes": len(records),
        "successes": sum(record["status"] == "ok" for record in records),
        "interrupted": int(interrupted),
    }


def _capture_fields(raw: str, case_id: str) -> dict[str, Any]:
    trace = _parse_json(raw)
    if not isinstance(trace, dict) or trace.get("case_id", case_id) != case_id:
        raise ValueError("wrong_case_or_invalid_trace")
    gate = trace.get("gate")
    if (
        not isinstance(gate, dict)
        or type(gate.get("sufficient")) is not bool
        or "reason" not in gate
    ):
        raise ValueError("invalid_gate")
    reason = gate["reason"]
    if reason is not None and (
        not isinstance(reason, dict)
        or not all(isinstance(reason.get(lang), str) for lang in ("fr", "en"))
    ):
        raise ValueError("invalid_gate_reason")
    retrieval = trace.get("retrieval")
    if not isinstance(retrieval, list):
        raise ValueError("invalid_retrieval")
    references = []
    for rank, item in enumerate(retrieval, start=1):
        if (
            not isinstance(item, dict)
            or type(item.get("rank")) is not int
            or item["rank"] != rank
            or not isinstance(item.get("id"), str)
            or not item["id"].strip()
            or type(item.get("score")) not in (int, float)
            or not math.isfinite(item["score"])
            or item.get("type") not in ("attack", "sigma")
        ):
            raise ValueError("invalid_reference")
        references.append({field: item[field] for field in ("rank", "id", "score", "type")})
    selected = trace.get("selected_references")
    if not isinstance(selected, list) or any(
        not isinstance(item, dict) or not isinstance(item.get("id"), str) or not item["id"].strip()
        for item in selected
    ):
        raise ValueError("invalid_selected_references")
    return {
        "gate": {"sufficient": gate["sufficient"], "reason": reason},
        "references": references,
        "selected_reference_ids": [item["id"] for item in selected],
    }


def _read_capture(capture: LocalCapture, key: str, case_id: str) -> dict[str, Any]:
    try:
        kind, raw = capture.claim(key, case_id)
    except UnicodeError:
        return {"capture_status": "invalid", "reason": "invalid_trace_encoding"}
    except (OSError, subprocess.SubprocessError):
        return {"capture_status": "error", "reason": "capture_read_failed"}
    finally:
        # A directory left behind makes the next arming refuse (stale_capture_present).
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            capture.release(key)
    if kind == "trace_missing":
        return {"capture_status": "missing", "reason": kind}
    if kind != "trace":
        return {"capture_status": "invalid", "reason": kind or "invalid_claim"}
    try:
        fields = _capture_fields(raw, case_id)
    except (ValueError, OverflowError, RecursionError):
        return {"capture_status": "invalid", "reason": "invalid_trace"}
    return {"capture_status": "captured", "reason": None, **fields}


def _persist_capture(
    run_dir: Path,
    capture: LocalCapture,
    case_id: str,
    provenance: dict[str, str | bool],
    outcome: dict[str, Any],
) -> dict[str, str]:
    """Write <run_dir>/retrieval/<case_id>/retrieval.json; return its path and digest.

    Unavailable lists are null; [] only means a captured trace with no entries.
    """
    case_dir = run_dir / RETRIEVAL_DIR / case_id
    case_dir.mkdir(mode=0o700, parents=True)
    path = case_dir / "retrieval.json"
    _write_json(
        path,
        {
            "case_id": case_id,
            "run_id": run_dir.name,
            "deployed_commit": capture.deployed_commit,
            "runner_commit": provenance["runner_code_revision"],
            "attribution": CAPTURE_ATTRIBUTION,
            "gate": None,
            "references": None,
            "selected_reference_ids": None,
            **outcome,
        },
    )
    return {"path": path.relative_to(run_dir).as_posix(), "sha256": _file_sha256(path)}


def _capture_case(
    case: BenchmarkCase,
    adapter: ExecutionAdapter,
    capture: LocalCapture,
    *,
    run_dir: Path,
    timeout_s: float,
    provenance: dict[str, str | bool],
    entered_case_ids: list[str],
    capture_outcomes: dict[str, str],
    capture_files: dict[str, dict[str, str]],
) -> tuple[ExecutionRecord, ResponseEnvelope | None]:
    """Arm, send once, then read the trace. An arming failure never enters the adapter."""
    try:
        key = capture.arm(case.case_id)
    except (ArmRefused, OSError, subprocess.SubprocessError, UnicodeError) as exc:
        reason = exc.reason if isinstance(exc, ArmRefused) else "capture_arm_failed"
        now = _utc_timestamp()
        record = _record(
            case,
            started_at=now,
            finished_at=now,
            duration_ms=0.0,
            status="arming_failed",
            error={"code": "arming_failed", "reason": reason},
            citations=None,
            envelope=None,
        )
        outcome: dict[str, Any] = {"capture_status": "arming_failed", "reason": reason}
        capture_files[case.case_id] = _persist_capture(
            run_dir, capture, case.case_id, provenance, outcome
        )
        capture_outcomes[case.case_id] = "arming_failed"
        record["retrieval_capture"] = "arming_failed"
        record["retrieved_references"] = None
        record["retrieved_references_reason"] = reason
        return record, None
    outcome = {"capture_status": "error", "reason": "capture_read_failed"}
    try:
        record, envelope = _execute(
            case,
            adapter,
            timeout_s=timeout_s,
            on_adapter_entry=entered_case_ids.append,
            capture_key=key,
        )
    finally:
        # Also after an interruption: the trace of a request already sent is kept.
        outcome = _read_capture(capture, key, case.case_id)
        capture_files[case.case_id] = _persist_capture(
            run_dir, capture, case.case_id, provenance, outcome
        )
        capture_outcomes[case.case_id] = outcome["capture_status"]
    record["retrieval_capture"] = outcome["capture_status"]
    record["retrieved_references"] = outcome.get("references")
    record["retrieved_references_reason"] = outcome["reason"]
    return record, envelope


def run_benchmark(
    benchmark: Benchmark,
    adapter: ExecutionAdapter,
    *,
    run_dir: Path,
    timeout_s: float,
    adapter_name: str,
    inputs_are_synthetic: bool,
    case_artifacts: bool = False,
    evidence_mapping: EvidenceMapping | None = None,
    capture_retrieval: bool = False,
) -> RunSummary:
    """Create a development run and sync one journal record per case outcome.

    Raw responses are stored verbatim, so the caller must confirm that the inputs and
    responses are synthetic or sanitized before anything is written. With
    case_artifacts, each case also gets its own directory (see _write_case_artifacts).
    An HTTP adapter run is planned first against the evidence mapping (default:
    EVIDENCE_MAPPING_PATH); blocked cases are recorded without calling the adapter.
    """
    _validate_timeout(timeout_s)
    if inputs_are_synthetic is not True:
        raise BenchmarkError(
            "raw responses are stored verbatim; confirm synthetic or sanitized inputs "
            "with --inputs-are-synthetic"
        )
    plans = None
    mapping = None
    if isinstance(adapter, HttpAdapter):
        # Every decision and request body is checked before anything is written or sent.
        mapping = evidence_mapping or EvidenceMapping.load(
            ROOT / EVIDENCE_MAPPING_PATH, label=EVIDENCE_MAPPING_PATH.as_posix()
        )
        plans = {
            plan.case_id: plan
            for plan in plan_requests(benchmark.cases, mapping, baseline_sha=benchmark.baseline_sha)
        }
    # Read before creating output so this run cannot affect its own provenance.
    provenance = runner_provenance(ROOT)
    capture = None
    if capture_retrieval:
        if not isinstance(adapter, HttpAdapter):
            raise BenchmarkError("--capture-retrieval requires loopback endpoint mode")
        try:
            # Refuse rather than skip a check the platform cannot perform.
            require_supported_platform()
            capture = LocalCapture(adapter.origin)
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            raise BenchmarkError(f"capture setup failed: {exc}") from None
    if run_dir.exists():
        raise BenchmarkError("run directory already exists")
    lock_owner = f"{run_dir.name} {os.getpid()}"
    if capture is not None:
        # Exclusive access: one capture run at a time against this API container.
        try:
            capture.lock(lock_owner)
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            raise BenchmarkError(f"capture setup failed: {exc}") from None
    try:
        return _run(
            benchmark,
            adapter,
            run_dir=run_dir,
            timeout_s=timeout_s,
            adapter_name=adapter_name,
            case_artifacts=case_artifacts,
            plans=plans,
            mapping=mapping,
            provenance=provenance,
            capture=capture,
        )
    finally:
        if capture is not None:
            try:
                released = capture.unlock(lock_owner)
            except (OSError, subprocess.SubprocessError):
                released = False
            if not released:
                print("warning: the capture lock was not released by this run", file=sys.stderr)


def _run(
    benchmark: Benchmark,
    adapter: ExecutionAdapter,
    *,
    run_dir: Path,
    timeout_s: float,
    adapter_name: str,
    case_artifacts: bool,
    plans: dict[str, PlannedRequest] | None,
    mapping: EvidenceMapping | None,
    provenance: dict[str, str | bool],
    capture: LocalCapture | None,
) -> RunSummary:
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
        "request_plan": (
            None
            if plans is None or mapping is None
            else _request_plan(list(plans.values()), mapping)
        ),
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
            "http_client": f"httpx {httpx.__version__} (AsyncClient)",
            "trust_env": False,
            "follow_redirects": False,
            "attempts_per_case": 1,
            "deadline": "whole operation (connect, headers and every chunk wait)",
        }
    if capture is not None:
        manifest["deployed_commit"] = capture.deployed_commit
        manifest["retrieval_capture_attribution"] = CAPTURE_ATTRIBUTION
    capture_outcomes: dict[str, str] = {}
    capture_files: dict[str, dict[str, str]] = {}
    journal_path = run_dir / "executions.jsonl"
    records = []
    active_case_id = None
    # Cases handed to the adapter, in order: only such a case can count as attempted.
    entered_case_ids: list[str] = []
    interrupted = False
    try:
        _write_json(manifest_path, manifest)
        with journal_path.open("xb") as journal:
            for case in benchmark.cases:
                active_case_id = case.case_id
                plan = plans.get(case.case_id) if plans is not None else None
                envelope = None
                if plan is not None and plan.blocked_reason is not None:
                    record = _blocked_record(case, plan.blocked_reason)
                elif capture is not None:
                    record, envelope = _capture_case(
                        case,
                        adapter,
                        capture,
                        run_dir=run_dir,
                        timeout_s=timeout_s,
                        provenance=provenance,
                        entered_case_ids=entered_case_ids,
                        capture_outcomes=capture_outcomes,
                        capture_files=capture_files,
                    )
                else:
                    record, envelope = _execute(
                        case,
                        adapter,
                        timeout_s=timeout_s,
                        on_adapter_entry=entered_case_ids.append,
                    )
                record["run_id"] = run_dir.name
                record["alert_input_hash"] = plan.alert_input_hash if plan else None
                record["evidence"] = (
                    _evidence_summary(plan.evidence) if plan and plan.evidence else None
                )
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
    # An interrupted case counts as attempted only if the adapter was entered for it.
    # Otherwise (interrupted while recording a blocked case, or before the adapter
    # call) it stays in unattempted_case_ids, and in blocked_case_ids if blocked.
    entered = entered_case_ids[-1] if entered_case_ids else None
    attempted_case = interrupted_case if interrupted_case == entered else None
    interrupted_attempt = _attempt_of(adapter, attempted_case) if attempted_case else None
    unattempted = [
        case_id for case_id in planned if case_id not in recorded_ids and case_id != attempted_case
    ]
    counts = {status: sum(record["status"] == status for record in records) for status in STATUSES}
    counters = _counters(
        records,
        None if plans is None else list(plans.values()),
        len(planned),
        interrupted_attempt,
        interrupted,
    )
    # Adapter entries only: blocked cases and arming failures never reached it.
    adapter_records = [record for record in records if record["case_state"] == "adapter_attempted"]
    not_reached = [
        case_id for case_id in unattempted if plans is None or plans[case_id].blocked_reason is None
    ]
    blocked_ids = sorted(
        plan.case_id for plan in (plans or {}).values() if plan.blocked_reason is not None
    )
    complete = len(records) == len(planned)
    summary = {
        "run_id": run_dir.name,
        "mode": "development",
        "finished_at_utc": _utc_timestamp(),
        "interrupted": interrupted,
        "execution_completed": complete,
        # Every eligible case returned a valid report; blocked cases are disclosed in
        # counters and are never counted as attempted or evaluated.
        "execution_successful": complete and counts["ok"] == counters["eligible"],
        "planned_cases": len(planned),
        # Adapter calls only: a blocked case is never attempted.
        "attempted_cases": len(adapter_records) + int(attempted_case is not None),
        "recorded_attempts": len(adapter_records),
        "interrupted_case_id": interrupted_case,
        "interrupted_dispatch": (
            interrupted_attempt.dispatch() if interrupted_attempt is not None else None
        ),
        "unattempted_case_ids": unattempted,
        "status_counts": counts,
        "counters": counters,
        "blocked_case_ids": (_blocked_by_reason(list(plans.values())) if plans is not None else {}),
        "latency": {
            # A blocked case sent nothing, so it is neither a latency nor a failure.
            **latency_summary(adapter_records),
            "p95_method": "nearest_rank",
            "timeout_s": timeout_s,
        },
        "quality_metrics": dict.fromkeys(QUALITY_REASONS),
        "quality_metric_reasons": (
            QUALITY_REASONS
            if capture is None
            else {**QUALITY_REASONS, "retrieval_recall": "retrieval_recall_scoring_deferred"}
        ),
        # Every planned case is in exactly one of these; they add up to planned_cases.
        "case_states": {
            **{state: sum(r["case_state"] == state for r in records) for state in CASE_STATES},
            # Includes blocked cases not yet recorded when a run is interrupted.
            "blocked": len(
                set(blocked_ids) | {r["case_id"] for r in records if r["case_state"] == "blocked"}
            ),
            "adapter_attempted": len(adapter_records) + int(attempted_case is not None),
            "not_reached_interrupted": len(not_reached),
        },
        # Client-observed only; the interrupted case counts once its adapter was entered.
        "http_states": {
            **{state: sum(r["http_state"] == state for r in records) for state in HTTP_STATES},
            # Interrupted while the adapter ran: no complete response was recorded.
            "http_interrupted": int(attempted_case is not None),
        },
        "not_attempted_case_ids": {
            "blocked": blocked_ids,
            "arming_failed": [r["case_id"] for r in records if r["case_state"] == "arming_failed"],
            "not_reached_interrupted": not_reached,
        },
        "retrieval_capture_counts": {
            **{
                status: list(capture_outcomes.values()).count(status) for status in CAPTURE_STATUSES
            },
            "arming_failed": list(capture_outcomes.values()).count("arming_failed"),
            "not_enabled": sum(record["retrieval_capture"] == "not_enabled" for record in records),
            "not_attempted": len(blocked_ids) + (len(not_reached) if capture is not None else 0),
        },
        "retrieval_capture_not_attempted_case_ids": {
            "blocked": blocked_ids,
            "not_reached_interrupted": not_reached if capture is not None else [],
        },
        "retrieval_capture_attribution": CAPTURE_ATTRIBUTION if capture is not None else None,
        # Path and SHA-256 of every capture record; checked by verify_receipt.
        "retrieval_capture_files": capture_files if capture is not None else None,
    }
    _write_json(run_dir / "metrics.json", summary)
    write_receipt(run_dir)
    return summary


def build_analyze_request(events: Sequence[Mapping[str, Any]]) -> bytes:
    """Exact POST /analyze body of one case (contract section 2.3): one alert object.

    Only the alert events are used, never analyst context, references or gold labels.
    A case with several events raises RequestBlocked: the contract has no
    multi-event request, and events are never merged or dropped. The conversion
    keeps only the normalized fields (see SUBMITTED_FIELDS); event_evidence says
    which original fields are dropped.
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


def _alert_value(alert: Mapping[str, Any], target: str) -> Any:
    if target.startswith("network."):
        network = alert.get("network")
        return network.get(target.removeprefix("network.")) if isinstance(network, dict) else None
    return alert.get(target)


def event_evidence(event: Mapping[str, Any]) -> dict[str, Any]:
    """How the fields of one event reach a request built from it alone.

    submitted: original field -> request field. absent_as_null: fields that are null
    in the event and null in the request (their absence is still visible). omitted:
    every other original field, which the endpoint never receives.
    """
    body = build_analyze_request([event])
    alert = json.loads(body)["alert"]
    raw_system = event["Event"]["System"]
    original: dict[str, Any] = {f"System.{name}": value for name, value in raw_system.items()}
    for name, value in parse_sysmon_event(event).source_event_data.items():
        original[f"EventData.{name}"] = value
    submitted: dict[str, str] = {}
    absent = []
    for target, names in SUBMITTED_FIELDS:
        value = _alert_value(alert, target)
        source = next((name for name in names if original.get(name) is not None), None)
        if (value is None) != (source is None):
            # Self-check: SUBMITTED_FIELDS no longer describes the request builder.
            raise BenchmarkError(f"evidence table does not match the request field {target}")
        if source is not None:
            submitted[source] = f"alert.{target}"
        else:
            absent += [name for name in names if name in original]
    omitted = sorted(set(original) - set(submitted) - set(absent))
    return {
        "event_id": alert["event_id"],
        "submitted": dict(sorted(submitted.items())),
        "absent_as_null": sorted(absent),
        "omitted": omitted,
    }


def case_evidence(case: BenchmarkCase) -> list[dict[str, Any]]:
    """event_evidence of each event; a multi-event case is described event by event."""
    try:
        return [event_evidence(event) for event in case.events]
    except RequestBuildError:
        raise BenchmarkError(
            f"{case.case_id}: alert event cannot be converted to a contract request"
        ) from None


def _evidence_summary(entry: Mapping[str, Any]) -> dict[str, Any]:
    events = entry["events"]
    return {
        "event_count": len(events),
        "submitted_fields": sorted({name for event in events for name in event["submitted"]}),
        "dropped_fields": sorted({name for event in events for name in event["omitted"]}),
        "essential_evidence_dropped": list(entry["essential_omitted"]),
    }


def check_evidence_mapping(
    mapping: EvidenceMapping, cases: Sequence[BenchmarkCase], *, baseline_sha: str
) -> dict[str, dict[str, Any]]:
    """Check the reviewed mapping against the real conversion of every case.

    The submitted and omitted fields must match what the request builder does today,
    and each entry must name the reference file, reference SHA-256 and min_evidence
    value it was reviewed against, at the same pinned baseline commit: otherwise the
    mapping is stale. The essential fields and decisions are the reviewed part; this
    check proves they are consistent and current, not complete or semantically
    correct (that is the human review). Returns the entry of each case.
    """
    data = mapping.data
    entries = data.get("cases")
    if data.get("schema") != EVIDENCE_MAPPING_SCHEMA or not isinstance(entries, dict):
        raise BenchmarkError(f"evidence mapping must use schema {EVIDENCE_MAPPING_SCHEMA}")
    if data.get("baseline_sha") != baseline_sha:
        raise BenchmarkError(
            "evidence mapping is stale: it was reviewed at another benchmark baseline"
        )
    if set(entries) != {case.case_id for case in cases}:
        raise BenchmarkError("evidence mapping must describe exactly the benchmark cases")
    checked = {}
    for case in cases:
        entry = entries[case.case_id]
        stale = f"evidence mapping of {case.case_id} is stale; review it again"
        if not isinstance(entry, dict):
            raise BenchmarkError(stale)
        expected_hash = case.input_sha256.get(case.alert_file)
        if (
            entry.get("alert_file") != case.alert_file
            or entry.get("alert_sha256") != expected_hash
            or entry.get("event_count") != len(case.events)
            or entry.get("events") != case_evidence(case)
            or entry.get("reference_file") != case.reference_file
            or entry.get("reference_sha256") != case.input_sha256.get(case.reference_file)
            or entry.get("min_evidence") != case.min_evidence
        ):
            raise BenchmarkError(stale)
        essential = entry.get("essential_omitted")
        referenced = entry.get("referenced_omitted")
        omitted = {name for event in entry["events"] for name in event["omitted"]}
        if (
            not isinstance(essential, list)
            or not isinstance(referenced, list)
            or not set(essential) <= omitted
            or not set(referenced) <= omitted - set(essential)
            or (essential and not entry.get("essential_basis"))
        ):
            raise BenchmarkError(
                f"{case.case_id}: essential_omitted and referenced_omitted must list "
                "omitted fields, with a basis for essential ones"
            )
        if len(case.events) != 1:
            decision = "blocked_multi_event"
        elif essential:
            decision = "blocked_evidence_loss"
        else:
            decision = "eligible"
        if entry.get("decision") != decision:
            raise BenchmarkError(f"{case.case_id}: evidence mapping decision must be {decision}")
        checked[case.case_id] = entry
    return checked


def plan_requests(
    cases: Sequence[BenchmarkCase], mapping: EvidenceMapping, *, baseline_sha: str
) -> tuple[PlannedRequest, ...]:
    """Decide every case and build every eligible request before the run.

    A case is blocked when it has several events or when the mapping records that
    its essential evidence is dropped by the conversion. Anything inconsistent stops
    the run before a directory is created or a request is sent.
    """
    entries = check_evidence_mapping(mapping, cases, baseline_sha=baseline_sha)
    plans = []
    for case in cases:
        entry = entries[case.case_id]
        decision = entry["decision"]
        if decision != "eligible":
            plans.append(
                PlannedRequest(case.case_id, None, BLOCK_REASONS[decision], None, decision, entry)
            )
            continue
        body = build_analyze_request(case.events)
        alert = json.loads(body)["alert"]
        plans.append(PlannedRequest(case.case_id, body, None, hash_alert(alert), decision, entry))
    return tuple(plans)


def build_evidence_mapping(
    cases: Sequence[BenchmarkCase],
    essential: Mapping[str, tuple[Sequence[str], str]],
    referenced: Mapping[str, Sequence[str]] | None = None,
    *,
    baseline_sha: str,
) -> dict[str, Any]:
    """Mapping document for these cases. essential: case ID -> (omitted fields the
    reference needs, basis); referenced: case ID -> other omitted fields the
    reference cites (information only, not used for the decision).

    Used to write the checked-in mapping for review; the runner only reads it.
    """
    entries = {}
    for case in cases:
        fields, basis = essential.get(case.case_id, ((), ""))
        if len(case.events) != 1:
            decision = "blocked_multi_event"
        else:
            decision = "blocked_evidence_loss" if fields else "eligible"
        entries[case.case_id] = {
            "alert_file": case.alert_file,
            "alert_sha256": case.input_sha256.get(case.alert_file),
            "reference_file": case.reference_file,
            "reference_sha256": case.input_sha256.get(case.reference_file),
            "min_evidence": case.min_evidence,
            "event_count": len(case.events),
            "events": case_evidence(case),
            "essential_omitted": list(fields),
            "essential_basis": basis,
            "referenced_omitted": list((referenced or {}).get(case.case_id, ())),
            "decision": decision,
        }
    return {"schema": EVIDENCE_MAPPING_SCHEMA, "baseline_sha": baseline_sha, "cases": entries}


def _short(name: str) -> str:
    return name.split(".", 1)[1]


def render_evidence_inventory(mapping: Mapping[str, Any]) -> str:
    """Markdown coverage line and inventory table of a mapping (kept in sync by a test)."""
    entries = mapping["cases"]
    decisions = [entry["decision"] for entry in entries.values()]
    blocked = {decision: decisions.count(decision) for decision in BLOCK_REASONS}
    lines = [
        f"Coverage: {len(decisions)} planned, {decisions.count('eligible')} eligible, "
        f"{sum(blocked.values())} blocked ("
        + ", ".join(f"{BLOCK_REASONS[name]}: {count}" for name, count in blocked.items())
        + ").",
        "",
        "| Case | Events | Fields sent | Fields dropped | Essential evidence lost | Decision |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for case_id, entry in sorted(entries.items()):
        events = entry["events"]

        def cell(key: str, events: list[dict[str, Any]] = events) -> str:
            parts = []
            for number, event in enumerate(events, start=1):
                names = [_short(name) for name in event[key]]
                if key == "submitted":
                    names += [f"{_short(name)} (null)" for name in event["absent_as_null"]]
                text = ", ".join(sorted(names)) or "none"
                label = f"E{number} (EID {event['event_id']}): " if len(events) > 1 else ""
                parts.append(label + text)
            return "; ".join(parts)

        lost = ", ".join(_short(name) for name in entry["essential_omitted"]) or "no"
        if entry["referenced_omitted"]:
            cited = ", ".join(_short(name) for name in entry["referenced_omitted"])
            lost += f" (cited, not required: {cited})"
        lines.append(
            f"| {case_id} | {len(events)} | {cell('submitted')} | {cell('omitted')} | {lost} | "
            f"{entry['decision']} |"
        )
    return "\n".join(lines) + "\n"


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


@dataclass
class AttemptState:
    """What the HTTP client observed for one case, updated while the request runs.

    client_request_started: the client started the request (httpx request hook, which
    runs before any byte is written; it does not prove the request was sent).
    response_headers_received: an HTTP server returned response headers (httpx
    response hook), whatever the status. Neither shows that /analyze processed the
    request or that a model was called.
    connect_failed: no connection was opened, so no server received the request.
    """

    case_id: str
    client_request_started: bool = False
    response_headers_received: bool = False
    connect_failed: bool = False

    def dispatch(self) -> str:
        if self.response_headers_received:
            return "response_headers_received"
        if self.connect_failed:
            return "connect_failed"
        return "no_response_headers" if self.client_request_started else "not_started"


# The connection was never opened, so no server can have received the request.
CONNECT_FAILED_ERRORS = (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout)


class HttpAdapter:
    """POST each case to /analyze of a local API.

    Exactly one attempt per case: no retry (transport retries=0), no redirect, no
    proxy or environment settings (trust_env=False). The timeout is a deadline on
    the whole operation: connecting, waiting for headers and waiting for every body
    chunk all share one budget, and the operation is cancelled as soon as it runs
    out (asyncio.timeout around an httpx.AsyncClient), without waiting for the
    next chunk. The response body is kept as received, whatever the status; it is
    marked complete only after a full read without error.
    """

    def __init__(self, endpoint: str, *, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self.origin = loopback_origin(endpoint)
        self._transport = transport
        # The attempt in progress or last made; read by the runner after an interrupt.
        self.current: AttemptState | None = None

    def __call__(self, request: ExecutionInput, *, timeout_s: float) -> ResponseEnvelope:
        return self.send(request, timeout_s=timeout_s)

    def send(
        self, request: ExecutionInput, *, timeout_s: float, capture_key: str | None = None
    ) -> ResponseEnvelope:
        # Raises RequestBlocked or RequestBuildError before any network access.
        body = build_analyze_request(request.events)
        attempt = AttemptState(request.case_id)
        self.current = attempt
        return asyncio.run(self._post(body, timeout_s, attempt, capture_key))

    async def _post(
        self, body: bytes, timeout_s: float, attempt: AttemptState, capture_key: str | None
    ) -> ResponseEnvelope:
        transport = self._transport or httpx.AsyncHTTPTransport(retries=0, trust_env=False)
        status_code = None
        headers: tuple[tuple[str, str], ...] = ()
        received = bytearray()
        error_class = None
        complete = False

        async def on_request(_: httpx.Request) -> None:
            attempt.client_request_started = True

        async def on_response(_: httpx.Response) -> None:
            attempt.response_headers_received = True

        start_ns = monotonic_ns()
        try:
            async with (
                asyncio.timeout(timeout_s),
                httpx.AsyncClient(
                    base_url=self.origin,
                    transport=transport,
                    trust_env=False,
                    follow_redirects=False,
                    # Per-operation limits never exceed the whole-operation budget.
                    timeout=httpx.Timeout(timeout_s),
                    event_hooks={"request": [on_request], "response": [on_response]},
                ) as client,
                client.stream(
                    "POST",
                    ANALYZE_PATH,
                    content=body,
                    headers={
                        "Content-Type": "application/json",
                        "Accept": "application/json",
                        "Accept-Encoding": "identity",
                        **({CAPTURE_HEADER: capture_key} if capture_key is not None else {}),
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
                    async for chunk in response.aiter_raw():
                        received.extend(chunk)
                except httpx.StreamConsumed:
                    # A response built in memory (httpx.MockTransport) is already read.
                    received.extend(response.content)
                complete = True
            if 300 <= status_code < 400:
                error_class = "redirect_refused"
        except CONNECT_FAILED_ERRORS as error:
            attempt.connect_failed = True
            error_class = (
                "timeout" if isinstance(error, httpx.TimeoutException) else "transport_error"
            )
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
            client_request_started=attempt.client_request_started,
            dispatch=attempt.dispatch(),
            complete=complete,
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
        "--check-evidence-mapping",
        action="store_true",
        help="check the evidence mapping against the pinned inputs and print the coverage",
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
    parser.add_argument(
        "--capture-retrieval",
        action="store_true",
        help="endpoint mode, Linux only: record each case's retrieval trace under "
        "<run_dir>/retrieval/ (needs exclusive use of the local real API)",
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
        if args.capture_retrieval and args.endpoint is None:
            raise BenchmarkError("--capture-retrieval requires loopback endpoint mode")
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
        if args.check_evidence_mapping:
            mapping = EvidenceMapping.load(
                ROOT / EVIDENCE_MAPPING_PATH, label=EVIDENCE_MAPPING_PATH.as_posix()
            )
            plan = _request_plan(
                plan_requests(benchmark.cases, mapping, baseline_sha=benchmark.baseline_sha),
                mapping,
            )
            blocked = ", ".join(f"{reason}: {count}" for reason, count in plan["blocked"].items())
            print(
                f"Evidence mapping {mapping.sha256[:12]} matches the inputs: "
                f"{plan['planned']} planned, {plan['eligible']} eligible, "
                f"{plan['planned'] - plan['eligible']} blocked ({blocked or 'none'})"
            )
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
            capture_retrieval=args.capture_retrieval,
        )
        counters = summary["counters"]
        print(
            f"Development run {run_id}: {counters['recorded_outcomes']}/{counters['planned']} "
            f"outcomes recorded, {counters['eligible']} eligible, "
            f"{counters['blocked_total']} blocked, "
            f"{counters['client_request_started']} client requests started "
            f"({counters['no_response_headers']} without response headers), "
            f"{counters['successes']} successful"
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
