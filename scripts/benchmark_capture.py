"""Runner-side access to the local real API's one-shot capture directories."""

from __future__ import annotations

import os
import re
import stat
import subprocess
from pathlib import Path
from uuid import uuid4

DOCKER = ("docker", "--host", "unix:///var/run/docker.sock")
PROJECT = "soc-rag-assistant-real"
REVISION_LABEL = "org.opencontainers.image.revision"
STATUSES = ("captured", "missing", "invalid", "error")


def prepare_directory(path: Path) -> None:
    """Reserve an empty owner-only output directory for a single run."""
    if any(parent.is_symlink() for parent in path.parents):
        raise ValueError("capture directory must not traverse symlinks")
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.lstat()
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.geteuid()
        or info.st_mode & 0o077
        or any(path.iterdir())
    ):
        raise ValueError("capture directory must be empty, owner-only and free of symlinks")
    # Atomic reservation even if two runners checked the same empty directory.
    (path / ".benchmark-capture").touch(mode=0o600, exist_ok=False)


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

    def arm(self, case_id: str) -> str:
        key = uuid4().hex
        docker(
            "exec",
            self.api,
            "sh",
            "-c",
            'umask 077; mkdir "$1" && printf "%s" "$2" > "$1/armed"',
            "sh",
            f"/tmp/soc-e2e-{key}",
            case_id,
        )
        return key

    def claim(self, key: str, case_id: str) -> tuple[str, str]:
        # The API claims by renaming armed to claimed and publishes trace.json atomically.
        # Consume the marker when reading so a second read is detectable.
        result = docker(
            "exec",
            self.api,
            "sh",
            "-ec",
            """
            cd "$1"
            if [ -e consumed ]; then echo duplicate_claim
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
