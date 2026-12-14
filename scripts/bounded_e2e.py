"""Opt-in controlled-run supervisor. Requires a newly approved receipt; no retries."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import threading
from pathlib import Path
from time import monotonic
from typing import Any

from scripts import run_e2e_verification as runner

GIB = 1024**3
RESOURCE_POLICY = {
    "minimum_available_bytes": GIB,
    "maximum_swap_growth_bytes": GIB // 4,
    "maximum_llm_bytes": 19 * GIB // 4,
    "sample_interval_seconds": 1,
    "wall_seconds": 2100,
}
INITIALIZATION_POLICY = {
    "readiness_attempts": 120,
    "readiness_retries": 119,
    "readiness_seconds": 120,
    "healthcheck_attempts": {"api": 60, "ui": 60, "ingress": 30},
    "runner_preflight_gets": 2,
    "warmup": 0,
}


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
    def __init__(self, output: Path) -> None:
        self.output = output
        self.finished = threading.Event()
        self.failed = threading.Event()
        self.reason: str | None = None
        self.initialized = False
        self.baseline = sample()
        self.started = monotonic()
        self.thread = threading.Thread(target=self.watch, daemon=True)

    def watch(self) -> None:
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
                    self.reason = reason
                    self.failed.set()
                    # Interrupt the current request; the runner rejects and stops.
                    try:
                        ids = [item["Id"] for item in containers()]
                        if ids:
                            docker("stop", "--time", "1", *ids)
                    except Exception:
                        self.reason += ":stop_failed"
                    return
                self.finished.wait(RESOURCE_POLICY["sample_interval_seconds"])

    def guard(self) -> None:
        if not self.thread.is_alive():
            raise RuntimeError("Resource observer stopped; no further dispatch")
        if self.failed.is_set():
            raise RuntimeError(f"Resource stop: {self.reason}")
        if not self.initialized:
            records = {}
            for item in containers():
                role = item["Config"]["Labels"]["com.docker.compose.service"]
                if role not in {"api", "ui", "ingress"}:
                    continue
                if "SOC_INITIALIZATION_BOUNDED=1" not in item["Config"].get("Env", []):
                    raise RuntimeError("Bounded health accounting is not active")
                code = (
                    "import json; from pathlib import Path; p=Path('/tmp/soc-initialization'); "
                    "n=sum(x.name.isdigit() for x in p.iterdir()); "
                    "print(json.dumps({'reserved_checks':n})); "
                    "(p/'complete').touch(exist_ok=False)"
                )
                records[role] = json.loads(docker("exec", item["Id"], "python", "-c", code))
            if set(records) != {"api", "ui", "ingress"}:
                raise RuntimeError("Initialization roles missing")
            (self.output / "initialization-counts.json").write_text(json.dumps(records, indent=2))
            self.initialized = True
        if self.failed.is_set():
            raise RuntimeError(f"Resource stop: {self.reason}")


def controlled_run(inputs: Path, approval: Path, output: Path) -> int:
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
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    supervisor = Supervisor(output)
    reason = stop_reason(supervisor.baseline, supervisor.baseline)
    if reason:
        raise RuntimeError(f"Resource preflight: {reason}")
    (output / "baseline.json").write_text(json.dumps(supervisor.baseline, indent=2))
    old = os.environ.get("SOC_INITIALIZATION_BOUNDED")
    os.environ["SOC_INITIALIZATION_BOUNDED"] = "1"
    supervisor.thread.start()
    result = 2
    try:
        result = runner.live_run(
            inputs, approval, output / "campaign", before_dispatch=supervisor.guard
        )
        if supervisor.failed.is_set():
            result = 2
    finally:
        # Keep observing during cleanup; preserve private logs/traces before removal.
        preservation_errors = []
        try:
            for item in containers(all_states=True):
                role = item["Config"]["Labels"]["com.docker.compose.service"]
                try:
                    (output / f"{role}.log").write_text(docker("logs", "--timestamps", item["Id"]))
                    if role == "api":
                        traces = output / "api-tmp"
                        subprocess.run(
                            [*runner.DOCKER, "cp", item["Id"] + ":/tmp", str(traces)],
                            check=True,
                            timeout=30,
                        )
                except Exception:
                    preservation_errors.append(role)
        finally:
            supervisor.finished.set()
            supervisor.thread.join(timeout=15)
            try:
                cleanup = subprocess.run(
                    ["bash", "scripts/real_runtime.sh", "shutdown"],
                    text=True,
                    capture_output=True,
                    timeout=60,
                )
                record = {
                    "returncode": cleanup.returncode,
                    "stdout": cleanup.stdout,
                    "stderr": cleanup.stderr,
                }
            except Exception as exc:
                record = {"returncode": -1, "error": type(exc).__name__}
            if old is None:
                os.environ.pop("SOC_INITIALIZATION_BOUNDED", None)
            else:
                os.environ["SOC_INITIALIZATION_BOUNDED"] = old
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
