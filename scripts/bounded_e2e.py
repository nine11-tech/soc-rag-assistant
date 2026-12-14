"""Opt-in controlled-run supervisor. Requires a newly approved receipt; no retries."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import signal
import subprocess
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from time import monotonic
from typing import Any, TextIO
from uuid import uuid4

from scripts import run_e2e_verification as runner
from scripts.run_ownership import RunLease

GIB = 1024**3
RESOURCE_POLICY = {
    "minimum_available_bytes": GIB,
    "maximum_swap_growth_bytes": GIB // 4,
    "maximum_llm_bytes": 19 * GIB // 4,
    "sample_interval_seconds": 1,
    "wall_seconds": 2100,
}
INITIALIZATION_POLICY: dict[str, Any] = {
    "readiness_attempts": 120,
    "readiness_retries": 119,
    "readiness_seconds": 120,
    "readiness_token_count_posts_max": 1,
    "healthcheck_attempts_full_run": {"api": 480, "ui": 480, "ingress": 240},
    "runner_preflight_gets": 2,
    "warmup": 0,
    "minilm_startup_forwards": 2,
    "minilm_scenario_forwards_max": 5,
    "query_fit_tokenizer_calls_max": 55,
}


@contextmanager
def cancellation_signals() -> Iterator[threading.Event]:
    """Turn host termination into an exception so ownership cleanup still runs."""
    if threading.current_thread() is not threading.main_thread():
        raise RuntimeError("Controlled runner requires the main thread")

    requested = threading.Event()

    def cancel(signum: int, frame: Any) -> None:
        if requested.is_set():
            return
        requested.set()
        raise KeyboardInterrupt(f"Controlled run cancelled by signal {signum}")

    previous = {
        value: signal.getsignal(value) for value in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT)
    }
    try:
        for value in previous:
            signal.signal(value, cancel)
        yield requested
    finally:
        for value, handler in previous.items():
            signal.signal(value, handler)


def docker(*args: str) -> str:
    return subprocess.check_output(
        [*runner.DOCKER, *args], text=True, stderr=subprocess.STDOUT, timeout=10
    )


def containers(*, all_states: bool = False) -> list[dict[str, Any]]:
    ids = docker(
        "ps",
        "-aq" if all_states else "-q",
        "--filter",
        f"label=com.docker.compose.project={runner.PROJECT}",
    ).split()
    return json.loads(docker("inspect", *ids)) if ids else []


def sample() -> dict[str, Any]:
    mem = {
        key: int(value.split()[0]) * 1024
        for key, value in (
            line.split(":", 1) for line in Path("/proc/meminfo").read_text().splitlines()
        )
    }
    groups = {}
    for item in containers():
        role = item["Config"]["Labels"]["com.docker.compose.service"]
        if role not in {"api", "llm", "ui", "ingress"}:
            continue
        pid = item["State"]["Pid"]
        relative = Path(f"/proc/{pid}/cgroup").read_text().strip().split("::", 1)[1]
        group = Path("/sys/fs/cgroup") / relative.lstrip("/")
        groups[role] = {
            "memory_current": int((group / "memory.current").read_text()),
            "memory_peak": int((group / "memory.peak").read_text()),
            "events": dict(
                line.split() for line in (group / "memory.events").read_text().splitlines()
            ),
        }
    return {
        "available": mem["MemAvailable"],
        "swap_used": mem["SwapTotal"] - mem["SwapFree"],
        "groups": groups,
    }


def stop_reason(row: dict[str, Any], baseline: dict[str, Any]) -> str | None:
    if row["available"] < RESOURCE_POLICY["minimum_available_bytes"]:
        return "low_host_memory"
    if row["swap_used"] - baseline["swap_used"] > RESOURCE_POLICY["maximum_swap_growth_bytes"]:
        return "swap_growth"
    for role, values in row["groups"].items():
        if any(int(values["events"].get(key, 0)) > 0 for key in ("oom", "oom_kill")):
            return "oom"
        if role == "llm" and values["memory_current"] >= RESOURCE_POLICY["maximum_llm_bytes"]:
            return "llm_memory"
    return None


class Supervisor:
    def __init__(
        self, output: Path, run_id: str | None = None, lease_fd: int | None = None
    ) -> None:
        self.output = output
        self.run_id = run_id
        self.lease_fd = lease_fd
        self.startup: subprocess.Popen[str] | None = None
        self.failure_lock = threading.Lock()
        self.finished = threading.Event()
        self.failed = threading.Event()
        self.reason: str | None = None
        self.initialized = False
        self.observer_ready = threading.Event()
        self.baseline = sample()
        self.started = monotonic()
        self.thread = threading.Thread(target=self.watch, daemon=True)

    def owned(self, *, all_states: bool = False) -> list[dict[str, Any]]:
        items = containers(all_states=all_states)
        if self.run_id is None:
            return items
        return [
            item
            for item in items
            if item["Config"]["Labels"].get("soc.assistant.run") == self.run_id
        ]

    def cancel_startup(self) -> None:
        process = self.startup
        if process is not None and process.poll() is None:
            try:
                os.killpg(process.pid, signal.SIGTERM)
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=5)
            except ProcessLookupError:
                pass

    def start(self, log: TextIO) -> None:
        if (
            not self.observer_ready.wait(timeout=15)
            or not self.thread.is_alive()
            or self.failed.is_set()
            or self.lease_fd is None
        ):
            raise RuntimeError("Startup refused without active lease/observer")
        self.startup = subprocess.Popen(
            ["bash", "scripts/real_runtime.sh", "start"],
            env={
                **os.environ,
                "SOC_REAL_REPORT_GENERATION": "compact",
                "SOC_REAL_E2E_CAPTURE": "1",
            },
            stdout=log,
            stderr=subprocess.STDOUT,
            text=True,
            start_new_session=True,
            pass_fds=(self.lease_fd,),
        )
        try:
            if self.failed.is_set():
                raise RuntimeError("Startup cancelled")
            if self.startup.wait(timeout=340):
                raise RuntimeError("Startup failed")
        finally:
            self.cancel_startup()

    def fail(self, reason: str) -> None:
        with self.failure_lock:
            if self.failed.is_set():
                return
            self.reason = reason
            self.failed.set()
            try:
                with (self.output / "stop.json").open("x") as stream:
                    json.dump(
                        {"reason": reason, "elapsed_seconds": monotonic() - self.started}, stream
                    )
                    stream.flush()
                    os.fsync(stream.fileno())
            finally:
                try:
                    self.cancel_startup()
                finally:
                    ids = [item["Id"] for item in self.owned()]
                    if ids:
                        docker("stop", "--time", "1", *ids)

    def watch(self) -> None:
        try:
            self._watch()
        except Exception:
            self.fail("resource_observer_unavailable")

    def _watch(self) -> None:
        with (self.output / "resource-samples.jsonl").open("x") as log:
            while not self.finished.is_set():
                try:
                    row = sample()
                    row["elapsed_seconds"] = monotonic() - self.started
                    log.write(json.dumps(row) + "\n")
                    log.flush()
                    reason = stop_reason(row, self.baseline)
                    if self.initialized and set(row["groups"]) != {"api", "llm", "ui", "ingress"}:
                        reason = "running_container_missing"
                    if row["elapsed_seconds"] >= RESOURCE_POLICY["wall_seconds"]:
                        reason = "wall_deadline"
                except Exception:
                    reason = "resource_observer_unavailable"
                if reason:
                    try:
                        self.fail(reason)
                    except Exception:
                        self.reason = f"{reason}:stop_failed"
                    return
                self.observer_ready.set()
                self.finished.wait(RESOURCE_POLICY["sample_interval_seconds"])

    def guard(self) -> None:
        if not self.thread.is_alive():
            raise RuntimeError("Resource observer stopped; no further dispatch")
        if self.failed.is_set():
            raise RuntimeError(f"Resource stop: {self.reason}")
        records = {}
        for item in self.owned():
            role = item["Config"]["Labels"]["com.docker.compose.service"]
            if role not in {"api", "ui", "ingress"}:
                continue
            if "SOC_INITIALIZATION_BOUNDED=1" not in item["Config"].get("Env", []):
                raise RuntimeError("Bounded health accounting is not active")
            code = (
                "import json,sys; from observability.initialization import budget_status; "
                "print(json.dumps(budget_status(sys.argv[1])))"
            )
            records[role] = json.loads(docker("exec", item["Id"], "python", "-c", code, role))
            if (
                records[role]["limit"]
                != INITIALIZATION_POLICY["healthcheck_attempts_full_run"][role]
            ):
                raise RuntimeError("Unexpected health quota in running image")
        if set(records) != {"api", "ui", "ingress"}:
            raise RuntimeError("Initialization roles missing")
        with (self.output / "health-budget-snapshots.jsonl").open("a") as log:
            log.write(json.dumps(records) + "\n")
            log.flush()
            os.fsync(log.fileno())
        if any(row["reserved_checks"] >= row["limit"] for row in records.values()):
            raise RuntimeError("Health quota exhausted; no dispatch")
        self.initialized = True
        if self.failed.is_set():
            raise RuntimeError(f"Resource stop: {self.reason}")


def controlled_run(inputs: Path, approval: Path, output: Path) -> int:
    # Refuse unsigned policies before taking a system-wide lifecycle lease.
    receipt = runner.read_json(approval)
    if (
        receipt.get("resource_policy") != RESOURCE_POLICY
        or receipt.get("initialization_policy") != INITIALIZATION_POLICY
    ):
        raise ValueError("Explicit approved resource/initialization policies required")
    if sorted(receipt.get("approved_by", [])) != ["Abdelhak", "Khalid"]:
        raise ValueError("Named approvals required")
    with RunLease() as lease, cancellation_signals() as cancellation:
        return owned_run(inputs, approval, output, lease.fd, cancellation)


def owned_run(
    inputs: Path, approval: Path, output: Path, lease_fd: int, cancellation: threading.Event
) -> int:
    receipt = runner.read_json(approval)
    if (
        receipt.get("resource_policy") != RESOURCE_POLICY
        or receipt.get("initialization_policy") != INITIALIZATION_POLICY
    ):
        raise ValueError("Explicit approved resource/initialization policies required")
    if sorted(receipt.get("approved_by", [])) != ["Abdelhak", "Khalid"]:
        raise ValueError("Named approvals required")
    if containers(all_states=True):
        raise ValueError("Canonical project already exists; refusing ownership")
    retained = docker("volume", "ls", "--format", "{{.Name}}").split()
    if any(f"{runner.PROJECT}_{name}" in retained for name in ("reference", "runtime")):
        raise ValueError("Retained canonical volumes; coordinated recovery required")
    if docker(
        "network", "ls", "-q", "--filter", f"label=com.docker.compose.project={runner.PROJECT}"
    ).strip():
        raise ValueError("Retained canonical network; coordinated recovery required")
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    run_id = uuid4().hex
    supervisor = Supervisor(output, run_id, lease_fd)
    reason = stop_reason(supervisor.baseline, supervisor.baseline)
    if reason:
        raise RuntimeError(f"Resource preflight: {reason}")
    (output / "baseline.json").write_text(json.dumps(supervisor.baseline, indent=2))
    keys = ("SOC_INITIALIZATION_BOUNDED", "SOC_REAL_RUN_ID", "SOC_REAL_LOCK_FD")
    previous = {key: os.environ.get(key) for key in keys}
    os.environ["SOC_INITIALIZATION_BOUNDED"] = "1"
    os.environ["SOC_REAL_RUN_ID"] = run_id
    os.environ["SOC_REAL_LOCK_FD"] = str(lease_fd)
    supervisor.thread.start()
    result = 2
    try:
        result = runner.live_run(
            inputs,
            approval,
            output / "campaign",
            before_dispatch=supervisor.guard,
            start_lifecycle=supervisor.start,
        )
        if supervisor.failed.is_set():
            result = 2
    except BaseException:
        supervisor.fail("host_runner_cancelled_or_failed")
        raise
    finally:
        cancellation.set()
        preservation_errors = []
        try:
            supervisor.cancel_startup()
        except Exception:
            preservation_errors.append("startup_cancellation")
        # Keep observing during evidence collection; captures also survive API stop.
        try:
            for item in supervisor.owned(all_states=True):
                role = item["Config"]["Labels"]["com.docker.compose.service"]
                try:
                    (output / f"{role}.log").write_text(docker("logs", "--timestamps", item["Id"]))
                except Exception:
                    preservation_errors.append(role)
        finally:
            supervisor.finished.set()
            supervisor.thread.join(timeout=45)
            try:
                if len(supervisor.owned(all_states=True)) != len(containers(all_states=True)):
                    raise RuntimeError("Foreign project state; refusing project-wide shutdown")
                # Named-volume capture survives even if the observer has stopped API.
                if (
                    f"{runner.PROJECT}_runtime"
                    in docker("volume", "ls", "--format", "{{.Name}}").split()
                ):
                    image = receipt["api_image_id"]
                    export = (
                        "import zipfile; from pathlib import Path; root=Path('/runtime/e2e'); "
                        "z=zipfile.ZipFile('/evidence/runtime-capture.zip','x'); "
                        "[(z.write(p,str(p.relative_to(root)))) for p in root.rglob('*') "
                        "if p.is_file() and not p.is_symlink()]; z.close()"
                    )
                    try:
                        subprocess.run(
                            [
                                *runner.DOCKER,
                                "run",
                                "--rm",
                                "--pull",
                                "never",
                                "--network",
                                "none",
                                "--read-only",
                                "--user",
                                "0:0",
                                "--cap-drop",
                                "ALL",
                                "--cap-add",
                                "DAC_OVERRIDE",
                                "-v",
                                f"{runner.PROJECT}_runtime:/runtime:ro",
                                "-v",
                                f"{output.resolve()}:/evidence",
                                image,
                                "python",
                                "-c",
                                export,
                            ],
                            check=True,
                            timeout=30,
                        )
                    except Exception:
                        preservation_errors.append("runtime_capture")
                cleanup = subprocess.run(
                    ["bash", "scripts/real_runtime.sh", "shutdown"],
                    text=True,
                    capture_output=True,
                    timeout=60,
                    pass_fds=(lease_fd,),
                )
                record = {
                    "returncode": cleanup.returncode,
                    "stdout": cleanup.stdout,
                    "stderr": cleanup.stderr,
                }
            except Exception as exc:
                record = {"returncode": -1, "error": type(exc).__name__}
            for key, value in previous.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value
            if (output / "campaign").is_dir():
                try:
                    summary = output / "e2e-check.md"
                    summary.write_text(
                        "# Limited runtime/integration check\n"
                        "Generation quality and benchmark acceptance remain pending. "
                        "Dispatch-time prompt/schema identities were not captured.\n"
                        f"{runner.START}\n{runner.END}\n"
                    )
                    runner.render_report(output / "campaign", summary)
                except Exception:
                    preservation_errors.append("summary")
            record.update(resource_stop=supervisor.reason, preservation_errors=preservation_errors)
            (output / "cleanup.json").write_text(json.dumps(record, indent=2))
            with (output / "SHA256SUMS").open("x") as sums:
                for path in sorted(output.rglob("*")):
                    if path.is_file() and path != output / "SHA256SUMS":
                        digest = hashlib.sha256(path.read_bytes()).hexdigest()
                        sums.write(f"{digest}  {path.relative_to(output)}\n")
            if (
                record["returncode"]
                or containers(all_states=True)
                or supervisor.thread.is_alive()
                or preservation_errors
            ):
                raise RuntimeError("Cleanup/evidence incomplete; do not retry")
    return 2 if supervisor.failed.is_set() else result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--approval", type=Path, required=True)
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    return controlled_run(args.inputs, args.approval, args.output)


if __name__ == "__main__":
    raise SystemExit(main())
