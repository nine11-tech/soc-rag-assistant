"""Run or render the five approved S6-10 requests. Use python -m scripts.run_e2e_verification."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import socket
import subprocess
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from time import perf_counter
from typing import Any, TextIO
from uuid import uuid4

import httpx

from api.pipeline import hash_alert
from api.schemas import AnalyzeRequest, IncidentReport, RealPipelineVersion
from generation.provider import DisabledProvider
from generation.report import DETERMINISTIC_MODEL
from knowledge_base.indexing.embeddings import MiniLmEmbedder
from observability import e2e_capture
from scripts.prepare_e2e_inputs import ABSTENTION_CONTROL, CASES, RUN8

ORIGIN = "http://127.0.0.1:8000"
EXPECTED_PROMPT = "compact-0.6.4"
ARTIFACTS = Path("reports/e2e-artifacts")
REPORT = Path("reports/e2e-check.md")
PROJECT = "soc-rag-assistant-real"
COMMIT_LABEL = "org.opencontainers.image.revision"
DOCKER = ("docker", "--host", "unix:///var/run/docker.sock")
STAGES = ("embedding", "retrieval", "generation", "validation")
START = "<!-- e2e-results:start -->"
END = "<!-- e2e-results:end -->"

# Run against the packaged code and the environment of the actual API container.
RUNTIME_PROBE = """
import hashlib
import json
import platform
from importlib.metadata import version
from pathlib import Path
from api.schemas import ALL_SOURCES, DEFAULT_TOP_K
from api.settings import get_settings
from knowledge_base import paths
from knowledge_base.sources import sha256_file
from observability.e2e_capture import HEADER, ROOT as CAPTURE_ROOT
from scripts.real_prepare import PREPARED
s = get_settings()
r = s.real_analysis
p = r.provider
active = json.loads((r.index_root / "ACTIVE.json").read_bytes())
index_name = paths.index_dir(active["index_version"]).name
manifest_bytes = (r.index_root / index_name / "manifest.json").read_bytes()
index = json.loads(manifest_bytes)
print(json.dumps({
    "capture_header": HEADER, "capture_enabled": r.e2e_capture_enabled,
    "capture_root": str(CAPTURE_ROOT),
    "n_ctx": r.context_tokens, "max_tokens": p.max_output_tokens,
    "top_k": DEFAULT_TOP_K, "sources": ALL_SOURCES, "seed": p.seed, "temperature": p.temperature,
    "provider_timeout_seconds": p.timeout_seconds, "analysis_timeout_seconds": r.timeout_seconds,
    "max_query_chars": s.max_query_chars, "max_alert_bytes": s.max_alert_bytes,
    "strategy": r.report_generation,
    "python_version": platform.python_version(),
    "embedding_onnx_sha256": sha256_file(r.embedding_cache / "onnx" / "model.onnx"),
    "index_version": index["index_version"],
    "index_manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
    "corpus_sources": index["sources"],
    "attack_bundle_sha256": sha256_file(r.corpus_manifest.with_name(paths.MITRE_SOURCE.name)),
    "embedding": index["embedding"],
    "prepared": json.loads((Path("/runtime") / PREPARED).read_text()),
    "dependencies": {
        p: version(p) for p in ("chromadb", "onnxruntime", "tokenizers", "fastapi", "httpx")
    },
}))
"""
FROZEN_ARTIFACT_KEYS = (
    "api_image_id",
    "llama_image",
    "llama_image_id",
    "embedding_onnx_sha256",
    "index_version",
    "index_manifest_sha256",
    "corpus_sources",
)
FROZEN_KEYS = (
    "n_ctx",
    "max_tokens",
    "top_k",
    "sources",
    "seed",
    "temperature",
    "provider_timeout_seconds",
    "analysis_timeout_seconds",
    "max_query_chars",
    "max_alert_bytes",
    "strategy",
)


def read_json(path: Path) -> Any:
    return json.loads(path.read_bytes())


def write_json(path: Path, data: Any) -> None:
    path.write_text(json.dumps(data, ensure_ascii=True, indent=2, allow_nan=False) + "\n", "utf-8")


def command(*args: str, timeout: int = 30) -> str:
    return subprocess.check_output(args, text=True, timeout=timeout).strip()


def load_inputs(directory: Path) -> dict[str, bytes]:
    manifest = read_json(directory / "manifest.json")
    if len(manifest) != len(CASES):
        raise ValueError("Expected exactly five manifest cases")
    bodies = {}
    for number, case in enumerate(CASES, 1):
        scenario = f"SC-{number:02}"
        entry = manifest[scenario]
        body = (directory / f"{scenario}.json").read_bytes()
        digest = hashlib.sha256(body).hexdigest()
        request = AnalyzeRequest.model_validate_json(body)
        if (
            entry["case"] != case
            or entry["requires_abstention"] is not (scenario == ABSTENTION_CONTROL)
            or entry["request_sha256"] != digest
            or entry["input_hash"] != hash_alert(request.alert)
            or request.source != "sysmon"
            or request.language != "both"
            or (case == "run8" and digest != RUN8)
        ):
            raise ValueError(f"Prepared input identity mismatch: {scenario}")
        bodies[scenario] = body
    return bodies


def offline_retrieval(inputs: Path, cache: Path, output: Path) -> None:
    from api.analysis_wiring import build_grounded_analysis

    bodies = load_inputs(inputs)
    service = build_grounded_analysis(
        provider=DisabledProvider(),
        embedder=MiniLmEmbedder(offline_cache=cache),
        timeout_seconds=330,
        report_generation="compact",
    )
    results: dict[str, dict[str, Any]] = {}
    for scenario, body in bodies.items():
        trace: dict[str, Any] = {}
        token = e2e_capture.current.set(trace)
        try:
            search = service._search(AnalyzeRequest.model_validate_json(body))
        finally:
            e2e_capture.current.reset(token)
        if not {"embedding", "retrieval"} <= trace.get("timings", {}).keys():
            raise ValueError(f"Preflight did not exercise both retrieval stages: {scenario}")
        results[scenario] = {
            "gate": search.decision.as_json() if search.decision is not None else None,
            "selected": [item.model_dump(mode="json") for item in search.references],
            "omitted_fields": search.omitted,
            "retrieved": trace["retrieval"],
            "query": trace["query"],
            "timings": trace["timings"],
        }
    with output.open("x", encoding="utf-8") as stream:
        json.dump(
            {"index_version": service.retriever.corpus_version, "cases": results}, stream, indent=2
        )
    gate = results[ABSTENTION_CONTROL]["gate"]
    if gate is None or gate["sufficient"] is not False:
        raise ValueError("The designated control was not blocked by the offline evidence gate")


def role_container(role: str) -> str:
    ids = command(
        *DOCKER,
        "ps",
        "-q",
        "--filter",
        f"label=com.docker.compose.project={PROJECT}",
        "--filter",
        f"label=com.docker.compose.service={role}",
    ).splitlines()
    if len(ids) != 1:
        raise ValueError(f"Expected one running real {role} container")
    return ids[0]


def hardware() -> dict[str, Any]:
    host: dict[str, Any] = {
        "platform": platform.platform(),
        "node": socket.gethostname(),
        "logical_cpus": os.cpu_count(),
        "cpu": next(
            (
                line.split(":", 1)[1].strip()
                for line in Path("/proc/cpuinfo").read_text().splitlines()
                if line.startswith("model name")
            ),
            platform.processor(),
        ),
        "memory": Path("/proc/meminfo").read_text().splitlines()[0],
    }
    if "microsoft" in platform.release().lower():
        query = (
            "$ErrorActionPreference='Stop'; "
            "$s=Get-CimInstance Win32_ComputerSystem; $o=Get-CimInstance Win32_OperatingSystem; "
            "@{windows=$o.Caption; build=$o.BuildNumber; ram_bytes=$s.TotalPhysicalMemory;"
            " cpu=@(Get-CimInstance Win32_Processor |"
            " Select-Object Name,NumberOfCores,NumberOfLogicalProcessors);"
            " gpu=@(Get-CimInstance Win32_VideoController | Select-Object Name,DriverVersion)}"
            " | ConvertTo-Json -Depth 4 -Compress"
        )
        host["windows"] = json.loads(command("powershell.exe", "-NoProfile", "-Command", query))
    else:
        host["gpu"] = [p.name for p in Path("/sys/class/drm").glob("card[0-9]")]
    return host


def live_run(
    inputs: Path,
    approval_file: Path,
    output: Path,
    *,
    before_dispatch: Callable[[], None] | None = None,
    start_lifecycle: Callable[[TextIO], None] | None = None,
) -> int:
    if platform.system() != "Linux":
        raise ValueError("Run the real deployment from the approved Linux or WSL host")
    bodies = load_inputs(inputs)
    approval = read_json(approval_file)
    revision = command("git", "rev-parse", "HEAD")
    if (
        approval["git_commit"] != revision
        or approval["host"] != socket.gethostname()
        or approval["operator"] != command("id", "-un")
        or sorted(approval["approved_by"]) != ["Abdelhak", "Khalid"]
        or type(approval["attempt_budget"]) is not int
        or approval["attempt_budget"] != len(bodies)
        or approval["inputs_manifest_sha256"]
        != hashlib.sha256((inputs / "manifest.json").read_bytes()).hexdigest()
        or command("git", "status", "--porcelain")
    ):
        raise ValueError("Approval, host, input set, or clean candidate revision mismatch")
    if any(key not in approval for key in FROZEN_ARTIFACT_KEYS):
        raise ValueError("Approval must include all frozen runtime fingerprints")

    label = '{{index .Config.Labels "org.opencontainers.image.revision"}}'
    image = command(*DOCKER, "image", "inspect", "-f", label, "soc-rag-assistant-real:local")
    if image != revision:
        raise ValueError(f"Build the real image with {COMMIT_LABEL}={revision} first")
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    write_json(output / "approval.json", approval)
    for scenario, body in bodies.items():
        directory = output / scenario
        directory.mkdir()
        (directory / "input.json").write_bytes(body)

    with (output / "startup.log").open("w", encoding="utf-8") as log:
        if start_lifecycle is not None:
            start_lifecycle(log)
        else:
            subprocess.run(
                ["bash", "scripts/real_runtime.sh", "start"],
                env={
                    **os.environ,
                    "SOC_REAL_REPORT_GENERATION": "compact",
                    "SOC_REAL_E2E_CAPTURE": "1",
                },
                stdout=log,
                stderr=subprocess.STDOUT,
                check=True,
                timeout=340,
            )
    api, llm = role_container("api"), role_container("llm")
    if command(*DOCKER, "inspect", "-f", label, api) != revision:
        raise ValueError("Running API image revision mismatch")
    runtime = json.loads(command(*DOCKER, "exec", api, "python", "-c", RUNTIME_PROBE))
    if before_dispatch is not None and runtime.get("capture_root") != "/runtime/e2e":
        raise ValueError("Bounded run requires durable capture")
    fingerprints = {
        "api_image_id": command(*DOCKER, "inspect", "-f", "{{.Image}}", api),
        "llama_image": command(*DOCKER, "inspect", "-f", "{{.Config.Image}}", llm),
        "llama_image_id": command(*DOCKER, "inspect", "-f", "{{.Image}}", llm),
        "embedding_onnx_sha256": runtime["embedding_onnx_sha256"],
        "index_version": runtime["index_version"],
        "index_manifest_sha256": runtime["index_manifest_sha256"],
        "corpus_sources": runtime["corpus_sources"],
    }
    write_json(output / "runtime_fingerprints.json", fingerprints)
    for key, observed in fingerprints.items():
        if observed != approval[key]:
            raise ValueError(f"Frozen runtime fingerprint mismatch: {key}")
    if (
        runtime["attack_bundle_sha256"]
        != (fingerprints["corpus_sources"]["mitre_attack_enterprise"]["source_sha256"])
    ):
        raise ValueError("Mounted ATT&CK bundle does not match the approved corpus")
    with httpx.Client(base_url=ORIGIN, trust_env=False, follow_redirects=False) as client:
        health = client.get("/health").raise_for_status().json()
        version_response = client.get("/version").raise_for_status()
        version = RealPipelineVersion.model_validate(version_response.json())
        if (
            health != {"status": "ok"}
            or version.prompt_version != EXPECTED_PROMPT
            or version.retrieval_backend != "dense"
            or version.index_status != "active_full"
            or version.index_version != fingerprints["index_version"]
            or version.index_version != runtime["prepared"]["index_version"]
            or runtime["prepared"]["model_sha256"] != approval["model_sha256"]
            or runtime["capture_enabled"] is not True
            or runtime["capture_header"] != e2e_capture.HEADER
            or {key: runtime[key] for key in FROZEN_KEYS} != approval["settings"]
        ):
            raise ValueError("Real endpoint or prepared assets do not match the frozen approval")
        identity = {
            "git_commit": revision,
            "operator": approval["operator"],
            "started_at_utc": datetime.now(UTC).isoformat(),
            "host": hardware(),
            "docker": json.loads(
                command(
                    *DOCKER,
                    "info",
                    "--format",
                    '{"version":{{json .ServerVersion}},"os":{{json .OperatingSystem}},'
                    '"cpus":{{.NCPU}},"ram_bytes":{{.MemTotal}}}',
                )
            ),
            "compose_version": command(*DOCKER, "compose", "version", "--short"),
            "endpoint": version.model_dump(mode="json"),
            "health": health,
            **fingerprints,
            "llama_command": json.loads(
                command(*DOCKER, "inspect", "-f", "{{json .Config.Cmd}}", llm)
            ),
            "llm_model": "Qwen3-4B-Instruct-2507",
            "quantization": "Q4_K_M",
            "embedding": runtime["embedding"],
            "runtime": runtime,
        }
        write_json(output / "runtime_identity.json", identity)
        good = True
        try:
            for scenario, body in bodies.items():
                if before_dispatch is not None:
                    before_dispatch()
                scenario_args = (
                    client,
                    api,
                    output / scenario,
                    body,
                    runtime["analysis_timeout_seconds"] + 10,
                    version,
                )
                if before_dispatch is None:
                    outcome = run_scenario(*scenario_args)
                else:
                    outcome = run_scenario(
                        *scenario_args,
                        before_dispatch=before_dispatch,
                        capture_root=runtime.get("capture_root", "/tmp"),
                    )
                    before_dispatch()
                if outcome == "rejected":
                    good = False
                    break
        finally:
            with (output / "api.log").open("w", encoding="utf-8") as log:
                subprocess.run(
                    [*DOCKER, "logs", "--timestamps", api],
                    stdout=log,
                    stderr=subprocess.STDOUT,
                    timeout=30,
                    check=False,
                )
            files = sorted(path for path in output.rglob("*") if path.is_file())
            (output / "SHA256SUMS").write_text(
                "".join(
                    f"{hashlib.sha256(p.read_bytes()).hexdigest()}  "
                    f"{p.relative_to(output).as_posix()}\n"
                    for p in files
                ),
                encoding="utf-8",
            )
    generated = any(
        read_json(path)["model_response_complete"] for path in output.glob("SC-*/raw_response.json")
    )
    return 0 if good and generated else 2


def run_scenario(
    client: httpx.Client,
    api: str,
    directory: Path,
    body: bytes,
    timeout: float,
    version: RealPipelineVersion,
    *,
    before_dispatch: Callable[[], None] | None = None,
    capture_root: str = "/tmp",
) -> str:
    key = uuid4().hex
    if capture_root not in {"/tmp", "/runtime/e2e"}:
        raise ValueError("Unexpected capture root")
    remote = f"{capture_root}/soc-e2e-{key}"
    command(
        *DOCKER, "exec", api, "sh", "-c", 'umask 077; mkdir "$1" && touch "$1/armed"', "sh", remote
    )
    if directory.name == ABSTENTION_CONTROL and capture_root == "/runtime/e2e":
        control = json.dumps(
            {"input_hash": hash_alert(AnalyzeRequest.model_validate_json(body).alert)}
        )
        command(
            *DOCKER,
            "exec",
            api,
            "python",
            "-c",
            "import sys; from pathlib import Path; Path(sys.argv[1]).write_text(sys.argv[2])",
            f"{remote}/provider-forbidden.json",
            control,
        )
    write_json(
        directory / "dispatch.json",
        {
            "capture_id": key,
            "started_at_utc": datetime.now(UTC).isoformat(),
            "request_sha256": hashlib.sha256(body).hexdigest(),
        },
    )
    response = None
    response_body = bytearray()
    error = None
    if before_dispatch is not None:
        before_dispatch()
    started = perf_counter()
    try:
        with client.stream(
            "POST",
            "/analyze",
            content=body,
            headers={
                "Content-Type": "application/json",
                "Accept-Encoding": "identity",
                e2e_capture.HEADER: key,
            },
            timeout=timeout,
        ) as response:
            for chunk in response.iter_raw():
                response_body.extend(chunk)
    except httpx.RequestError as exc:
        error = {"type": type(exc).__name__, "timeout": isinstance(exc, httpx.TimeoutException)}
    elapsed = perf_counter() - started
    ended_at = datetime.now(UTC).isoformat()
    body_complete = response is not None and error is None
    if response is not None:
        (directory / "http-body.bin").write_bytes(response_body)
    trace = {}
    try:
        trace = json.loads(command(*DOCKER, "exec", api, "cat", f"{remote}/trace.json"))
    except (subprocess.SubprocessError, ValueError) as exc:
        error = {**(error or {}), "capture_error": type(exc).__name__}

    report = None
    if response is not None and response.status_code == 200 and error is None:
        try:
            report = IncidentReport.model_validate_json(response_body)
            if (
                report.input_hash != hash_alert(AnalyzeRequest.model_validate_json(body).alert)
                or report.pipeline_version.prompt_version != version.prompt_version
                or report.pipeline_version.corpus_version != version.corpus_version
                or report.pipeline_version.model not in {version.model_alias, DETERMINISTIC_MODEL}
            ):
                raise ValueError("Response identity mismatch")
        except ValueError as exc:
            report = None
            error = {**(error or {}), "validation_error": type(exc).__name__}

    deterministic = report is not None and report.pipeline_version.model == DETERMINISTIC_MODEL
    invalid_abstention = (
        report is not None
        and report.abstained
        and (report.hypotheses or report.sources or report.abstention_reason is None)
    )
    missing_control_evidence = directory.name == ABSTENTION_CONTROL and (
        not deterministic
        or (trace.get("gate") or {}).get("sufficient") is not False
        or (capture_root == "/runtime/e2e" and trace.get("forbid_provider") is not True)
    )
    if (
        report is None
        or invalid_abstention
        or missing_control_evidence
        or (capture_root == "/runtime/e2e" and trace.get("capture_complete") is not True)
        or "retrieval" not in trace
        or "gate" not in trace
        or not {"embedding", "retrieval", "validation"} <= trace.get("timings", {}).keys()
        or (not deterministic and not trace.get("model_response_complete"))
        or (
            deterministic
            and (
                not report.abstained
                or trace.get("generation_attempted") is not False
                or trace.get("token_count_attempted") is not False
            )
        )
    ):
        outcome = "rejected"
        error = {
            **(error or {}),
            "reason": (
                "endpoint_response_rejected"
                if report is None
                else "abstention_or_required_evidence_check_failed"
            ),
        }
    else:
        outcome = "abstained" if report.abstained else "accepted"
    write_json(
        directory / "retrieval.json",
        {
            "chunks": trace.get("retrieval"),
            "query": trace.get("query"),
            "gate": trace.get("gate"),
            "selected_references": trace.get("selected_references"),
            "omitted_fields": trace.get("omitted_fields"),
            "score_scale": "cosine_similarity",
        },
    )
    write_json(
        directory / "raw_response.json",
        {
            "http_ended_at_utc": ended_at,
            "http_status": response.status_code if response is not None else None,
            "http_headers": list(response.headers.multi_items()) if response is not None else None,
            "http_body_sha256": (
                hashlib.sha256(response_body).hexdigest() if response is not None else None
            ),
            "http_body_complete": body_complete,
            "model_http_status": trace.get("model_http_status"),
            "model_response_complete": trace.get("model_response_complete"),
            "raw_model_response_base64": trace.get("raw_model_response_base64"),
            "generation_attempted": trace.get("generation_attempted"),
            "token_count_attempted": trace.get("token_count_attempted"),
            "input_tokens": trace.get("input_tokens"),
            "server_rejection": trace.get("server_rejection"),
            "report_id": str(report.report_id) if report is not None else None,
            "abstained": report.abstained if report is not None else None,
            "deterministic": deterministic if report is not None else None,
            "validation_outcome": outcome,
            "error": error,
        },
    )
    write_json(
        directory / "timings.json",
        {
            **{stage: trace.get("timings", {}).get(stage) for stage in STAGES},
            "total_wall_seconds": elapsed,
        },
    )
    return outcome


def render_report(output: Path, report: Path) -> None:
    identity_path = output / "runtime_identity.json"
    identity = read_json(identity_path) if identity_path.exists() else {}
    lines = [
        "## Final campaign evidence",
        "",
        f"Candidate revision: `{identity.get('git_commit', 'unavailable')}`.",
        "The table records mechanical validation. SecOps FR/EN review and #65 remain pending.",
        "",
        "| Scenario | HTTP | Validation | Gate | Embed s | Retrieve s | Generate s |"
        " Validate s | Wall s |",
        "|---|---|---|---|---:|---:|---:|---:|---:|",
    ]
    captured_completions = 0
    control = "Not attempted"
    for number in range(1, len(CASES) + 1):
        scenario = f"SC-{number:02}"
        directory = output / scenario
        response_file = directory / "raw_response.json"
        if not response_file.exists():
            dispatched = (directory / "dispatch.json").exists()
            status = "Incomplete attempt" if dispatched else "Not attempted"
            lines.append(f"| {scenario} | — | {status} | — | — | — | — | — | — |")
            if scenario == ABSTENTION_CONTROL:
                control = status
            continue
        response = read_json(response_file)
        captured_completions += bool(response["model_response_complete"])
        timings = read_json(directory / "timings.json")
        gate = read_json(directory / "retrieval.json")["gate"] or {}
        if scenario == ABSTENTION_CONTROL:
            control = str(response["validation_outcome"])
        timing_cells = [
            "—" if timings.get(stage) is None else f"{timings[stage]:.6f}"
            for stage in (*STAGES, "total_wall_seconds")
        ]
        lines.append(
            f"| {scenario} | {response['http_status'] or '—'} | {response['validation_outcome']} "
            f"| {gate.get('status', '—')} | {' | '.join(timing_cells)} |"
        )
    lines.extend(
        (
            "",
            f"Captured llama.cpp completion envelopes: {captured_completions}.",
            f"Insufficient-evidence control ({ABSTENTION_CONTROL}): **{control}**.",
            "A dash means no measurement was captured. Evidence files are private.",
        )
    )
    old = report.read_text(encoding="utf-8")
    before, marker, remainder = old.partition(START)
    _, end, after = remainder.partition(END)
    if not marker or not end:
        raise ValueError("Missing report rendering markers")
    temporary = report.with_suffix(".tmp")
    temporary.write_text(before + START + "\n" + "\n".join(lines) + "\n" + END + after, "utf-8")
    temporary.replace(report)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--run", type=Path, metavar="APPROVAL_JSON")
    mode.add_argument("--render-report", action="store_true")
    mode.add_argument("--offline-retrieval", type=Path, metavar="MINILM_CACHE")
    parser.add_argument("--inputs", type=Path, default=Path("artifacts/s6-10/prepared"))
    parser.add_argument("--artifacts", type=Path, default=ARTIFACTS)
    parser.add_argument(
        "--offline-output", type=Path, default=Path("artifacts/s6-10/retrieval.json")
    )
    args = parser.parse_args()
    if args.offline_retrieval:
        offline_retrieval(args.inputs, args.offline_retrieval, args.offline_output)
    elif args.run:
        existed = args.artifacts.exists()
        try:
            return live_run(args.inputs, args.run, args.artifacts)
        finally:
            if not existed and args.artifacts.is_dir():
                render_report(args.artifacts, REPORT)
    else:
        render_report(args.artifacts, REPORT)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
