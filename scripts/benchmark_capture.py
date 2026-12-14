"""Runner-side access to the local real API's one-shot capture directories.

Attribution is by exclusive access, not by a cryptographic request binding: the
server trace carries no request identity. The runner therefore holds a lock in
the API container for the whole run, sends one request at a time, refuses to arm
while any other capture directory exists, and accepts a trace only when its own
directory is the only one present after the request.
"""

from __future__ import annotations

import re
import subprocess
import sys
from uuid import uuid4

DOCKER = ("docker", "--host", "unix:///var/run/docker.sock")
PROJECT = "soc-rag-assistant-real"
REVISION_LABEL = "org.opencontainers.image.revision"
STATUSES = ("captured", "missing", "invalid", "error")
# Outside the soc-e2e-* namespace, so it never counts as a capture directory.
LOCK_PATH = "/tmp/soc-benchmark-capture.lock"
ATTRIBUTION = "exclusive_access"


class ArmRefused(Exception):
    """The capture could not be armed; no request may be sent for the case."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def require_supported_platform(platform: str | None = None) -> None:
    """Capture mode relies on owner-only run directories and the Docker unix socket."""
    if not (platform or sys.platform).startswith("linux"):
        raise ValueError("capture mode is supported on Linux only")


def docker(*args: str) -> str:
    return subprocess.run(
        (*DOCKER, *args), check=True, capture_output=True, encoding="utf-8", timeout=30
    ).stdout


class LocalCapture:
    def __init__(self, origin: str) -> None:
        self.api = self._container("api")
        ingress = self._container("ingress")
        ports = docker("port", ingress, "8000/tcp").splitlines()
        if origin.removeprefix("http://") not in ports or not origin.startswith("http://"):
            raise ValueError("capture endpoint must match the local real ingress publication")
        label = '{{index .Config.Labels "' + REVISION_LABEL + '"}}'
        revision = docker("inspect", "--format", label, self.api).strip()
        if not re.fullmatch(r"[0-9a-f]{40}", revision):
            raise ValueError("real API container lacks a valid deployed commit label")
        self.deployed_commit = revision

    @staticmethod
    def _container(service: str) -> str:
        ids = docker(
            "ps",
            "-q",
            "--no-trunc",
            "--filter",
            f"label=com.docker.compose.project={PROJECT}",
            "--filter",
            f"label=com.docker.compose.service={service}",
        ).splitlines()
        if len(ids) != 1 or not re.fullmatch(r"[0-9a-f]{64}", ids[0]):
            raise ValueError(f"expected one running real {service} container")
        return ids[0]

    def lock(self, owner: str) -> None:
        """Take the run-wide lock atomically (noclobber is O_CREAT|O_EXCL); fail if held."""
        script = 'set -C; umask 077; printf "%s" "$2" > "$1"'
        try:
            docker("exec", self.api, "sh", "-c", script, "sh", LOCK_PATH, owner)
        except subprocess.CalledProcessError:
            raise ValueError("another capture run holds the lock in the API container") from None

    def unlock(self, owner: str) -> bool:
        """Remove the lock only if it is still ours; False if it was not."""
        script = 'if [ "$(cat "$1" 2>/dev/null)" = "$2" ]; then rm -f "$1"; echo released; fi'
        return docker("exec", self.api, "sh", "-c", script, "sh", LOCK_PATH, owner).strip() == (
            "released"
        )

    def arm(self, case_id: str) -> str:
        key = uuid4().hex
        result = docker(
            "exec",
            self.api,
            "sh",
            "-c",
            """
            for other in /tmp/soc-e2e-*; do
                [ -e "$other" ] && { echo stale_capture_present; exit 0; }
            done
            umask 077; mkdir "$1" && printf "%s" "$2" > "$1/armed" && echo armed
            """,
            "sh",
            f"/tmp/soc-e2e-{key}",
            case_id,
        )
        if result.strip() != "armed":
            raise ArmRefused(result.strip() or "capture_arm_failed")
        return key

    def claim(self, key: str, case_id: str) -> tuple[str, str]:
        # The API claims by renaming armed to claimed and publishes trace.json atomically.
        # Our directory must be the only capture directory present.
        result = docker(
            "exec",
            self.api,
            "sh",
            "-ec",
            """
            count=0
            for other in /tmp/soc-e2e-*; do [ -e "$other" ] && count=$((count + 1)); done
            cd "$1"
            if [ "$count" -ne 1 ]; then echo unexpected_trace_count
            elif [ -e consumed ]; then echo duplicate_claim
            elif { [ -e trace.json ] && [ ! -f claimed ]; } ||
                 { [ -e claimed ] && [ -e armed ]; }; then
                echo inconsistent_claim
            elif [ ! -f trace.json ]; then echo trace_missing
            elif [ "$(cat claimed)" != "$2" ]; then echo wrong_case
            elif mkdir consumed 2>/dev/null; then
                echo trace
                cat trace.json
            else echo duplicate_claim
            fi
            """,
            "sh",
            f"/tmp/soc-e2e-{key}",
            case_id,
        )
        kind, _, raw = result.partition("\n")
        return kind, raw

    def release(self, key: str) -> None:
        """Remove the case directory so the next case starts with none present."""
        docker("exec", self.api, "rm", "-rf", "--", f"/tmp/soc-e2e-{key}")
