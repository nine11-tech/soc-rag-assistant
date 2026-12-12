"""Validate S5-09 benchmark inputs and record offline development runs.

Fixture mode reads a JSON object mapping the 20 case IDs to raw report strings.
An ``ok`` status means the response is technically valid under the IncidentReport
schema. Semantic correctness and grounding require separate evaluation.
Run from the checkout with the project installed or with PYTHONPATH=src.

Raw-response handling:
  Benchmark inputs and fixture responses must be synthetic or sanitized: no real
  alerts, hostnames, accounts, credentials or customer data. Every raw response,
  including invalid and non-JSON ones, is kept verbatim in executions.jsonl in the
  run directory. A fixture run is refused unless --inputs-are-synthetic is given.
  That flag records the operator's declaration in the run's manifest.json; the
  runner does not verify that the content is synthetic or sanitized.

Output storage (operator responsibility):
  The runner does not guarantee where outputs go or who can read them. The
  operator is responsible for keeping run directories local, never committing or
  uploading them, and restricting access to them. Only the default
  artifacts/evaluation/ is git-ignored; a custom output destination may be
  tracked by Git or shared. The run directory is created with mode 0700 (owner
  only) on POSIX systems only; on Windows, protection depends on the directory's
  ACLs.

Provenance:
  manifest.json records baseline_sha (the pinned benchmark-input commit) separately
  from runner_code_revision and runner_code_dirty (the code that executed the run;
  "unknown" when the runner is not in a Git checkout).
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import math
import os
import re
import subprocess
import sys
from collections.abc import Sequence
from copy import deepcopy
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from time import perf_counter_ns
from typing import Any, Protocol, cast
from uuid import uuid4

from api.schemas import IncidentReport
from observability.retrieval_eval import latency_summary

ROOT = Path(__file__).resolve().parents[1]
BASELINE_REF = "85f081ba8e5312ad15a48e24eded7a6c115d2ec0"
BENCHMARK_DIR = PurePosixPath("data/benchmark")
MANIFEST_PATH = BENCHMARK_DIR / "manifest.csv"
CASE_IDS = frozenset(f"BM-{number:03d}" for number in range(1, 21))
INPUT_FIELDS = ("alert_file", "context_file", "reference_file")
STATUSES = ("ok", "timeout", "execution_error", "invalid_output", "empty_output")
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


class ExecutionAdapter(Protocol):
    def __call__(self, request: ExecutionInput, *, timeout_s: float) -> str:
        """Return raw report text or raise TimeoutError when the deadline expires."""
        ...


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


def execute_case(
    case: BenchmarkCase, adapter: ExecutionAdapter, *, timeout_s: float
) -> ExecutionRecord:
    """Invoke the adapter once and classify its response using the report contract."""
    _validate_timeout(timeout_s)
    request = ExecutionInput(case.case_id, deepcopy(case.events))
    started_at = _utc_timestamp()
    start_ns = perf_counter_ns()
    raw: object = None
    failure = None
    try:
        raw = adapter(request, timeout_s=timeout_s)
    except TimeoutError:
        failure = "timeout"
    except Exception:
        failure = "execution_error"
    duration_ms = (perf_counter_ns() - start_ns) / 1_000_000
    finished_at = _utc_timestamp()
    status, citations = (failure, None) if failure else _classify_response(raw)
    response_hash = None
    if isinstance(raw, str):
        response_hash = hashlib.sha256(raw.encode("utf-8", errors="surrogatepass")).hexdigest()
    return {
        "case_id": case.case_id,
        "attempt_id": f"{case.case_id}-1",
        "started_at_utc": started_at,
        "finished_at_utc": finished_at,
        "duration_ms": duration_ms,
        "status": status,
        "error": None if status == "ok" else {"code": status},
        "raw_response": raw if isinstance(raw, str) else None,
        "response_sha256": response_hash,
        "report_citations": citations,
        "retrieved_references": None,
        "retrieved_references_reason": RETRIEVAL_UNAVAILABLE,
    }


def _write_json(path: Path, value: dict[str, Any]) -> None:
    temp = path.with_suffix(".json.tmp")
    with temp.open("w", encoding="utf-8", newline="\n") as handle:
        json.dump(value, handle, indent=2, allow_nan=False)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    temp.replace(path)


def _read_completed_records(journal_path: Path) -> list[ExecutionRecord]:
    # An interruption can land between writing the journal and updating the summary state.
    with journal_path.open("a+b") as journal:
        os.fsync(journal.fileno())
        journal.seek(0)
        return [json.loads(line) for line in journal if line.endswith(b"\n")]


def run_benchmark(
    benchmark: Benchmark,
    adapter: ExecutionAdapter,
    *,
    run_dir: Path,
    timeout_s: float,
    adapter_name: str,
    inputs_are_synthetic: bool,
) -> RunSummary:
    """Create a development run and sync one journal record per completed attempt.

    Raw responses are stored verbatim, so the caller must confirm that the inputs and
    responses are synthetic or sanitized before anything is written.
    """
    _validate_timeout(timeout_s)
    if inputs_are_synthetic is not True:
        raise BenchmarkError(
            "raw responses are stored verbatim; confirm synthetic or sanitized inputs "
            "with --inputs-are-synthetic"
        )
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
    }
    if isinstance(adapter, FixtureAdapter) and adapter.fixture_sha256 is not None:
        manifest["fixture_sha256"] = adapter.fixture_sha256
    journal_path = run_dir / "executions.jsonl"
    records = []
    active_case_id = None
    interrupted = False
    try:
        _write_json(manifest_path, manifest)
        with journal_path.open("xb") as journal:
            for case in benchmark.cases:
                active_case_id = case.case_id
                record = execute_case(case, adapter, timeout_s=timeout_s)
                record["run_id"] = run_dir.name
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
    summary = {
        "run_id": run_dir.name,
        "mode": "development",
        "finished_at_utc": _utc_timestamp(),
        "interrupted": interrupted,
        "execution_completed": complete,
        "execution_successful": complete and counts["ok"] == len(planned),
        "planned_cases": len(planned),
        "attempted_cases": len(records) + int(interrupted_case is not None),
        "recorded_attempts": len(records),
        "interrupted_case_id": interrupted_case,
        "unattempted_case_ids": unattempted,
        "status_counts": counts,
        "latency": {
            **latency_summary(records),
            "p95_method": "nearest_rank",
            "timeout_s": timeout_s,
        },
        "quality_metrics": dict.fromkeys(QUALITY_REASONS),
        "quality_metric_reasons": QUALITY_REASONS,
    }
    _write_json(run_dir / "metrics.json", summary)
    return summary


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

    def __call__(self, request: ExecutionInput, *, timeout_s: float) -> str:
        return self.responses[request.case_id]


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--validate-only", action="store_true")
    mode.add_argument("--fixture", type=Path, metavar="FILE")
    parser.add_argument(
        "--inputs-are-synthetic",
        action="store_true",
        help="required for a fixture run: declare that inputs and responses are synthetic "
        "or sanitized, since raw responses are kept verbatim in the run directory "
        "(the declaration is recorded, not verified)",
    )
    parser.add_argument("--run-id", help="override the generated development run ID")
    parser.add_argument("--output-dir", type=Path, default=ROOT / "artifacts" / "evaluation")
    parser.add_argument("--timeout", type=float, default=60.0, metavar="SECONDS")
    args = parser.parse_args(argv)

    try:
        _validate_timeout(args.timeout)
        if args.run_id is not None and (
            args.validate_only or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}", args.run_id)
        ):
            raise BenchmarkError("run ID must be a safe directory name and requires fixture mode")
        if args.fixture is not None and not args.inputs_are_synthetic:
            raise BenchmarkError(
                "fixture runs keep raw responses verbatim; pass --inputs-are-synthetic to "
                "confirm the inputs and responses are synthetic or sanitized"
            )
        benchmark = load_cases(ROOT)
        if args.validate_only:
            print(f"Validated {len(benchmark.cases)} benchmark cases at {benchmark.baseline_sha}")
            return 0

        adapter = FixtureAdapter.load(args.fixture)
        run_id = args.run_id or f"development-{uuid4().hex}"
        summary = run_benchmark(
            benchmark,
            adapter,
            run_dir=args.output_dir / run_id,
            timeout_s=args.timeout,
            adapter_name="offline_fixture",
            inputs_are_synthetic=args.inputs_are_synthetic,
        )
        print(
            f"Development run {run_id}: {summary['recorded_attempts']}/"
            f"{summary['planned_cases']} recorded, {summary['status_counts']['ok']} successful"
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
