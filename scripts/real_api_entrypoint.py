"""Consume the deployment's persistent startup guard before running the API."""

import os
from pathlib import Path

from generation.provider import read_strict_json
from knowledge_base import paths
from scripts.real_prepare import (
    GUARD_DIR,
    INITIALIZING,
    MODEL_SHA256,
    PREPARED,
    RUNTIME,
    STARTED,
    checked_path,
    fsync_directory,
)


def consume_guard(runtime: Path) -> None:
    guard_dir = runtime / GUARD_DIR
    try:
        checked_path(guard_dir, directory=True)
        checked_path(runtime / INITIALIZING)
        checked_path(runtime / PREPARED)
        receipt = read_strict_json((runtime / PREPARED).read_bytes())
        if (
            not isinstance(receipt, dict)
            or set(receipt) != {"version", "model_sha256", "index_version"}
            or type(receipt["version"]) is not int
            or receipt["version"] != 1
            or receipt["model_sha256"] != MODEL_SHA256
            or not isinstance(receipt["index_version"], str)
        ):
            raise ValueError("Invalid preparation receipt")

        index_name = paths.index_dir(receipt["index_version"]).name
        index = runtime / "index"
        checked_path(index / "ACTIVE.json")
        pointer = read_strict_json((index / "ACTIVE.json").read_bytes())
        if not isinstance(pointer, dict) or pointer.get("index_version") != index_name:
            raise ValueError("Incomplete prepared index")
        checked_path(index / index_name / "manifest.json")
        checked_path(index / index_name / "chroma" / "chroma.sqlite3")
    except (OSError, ValueError, RuntimeError) as exc:
        raise RuntimeError("Missing or invalid real deployment preparation") from exc

    try:
        fd = os.open(
            guard_dir / STARTED, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600
        )
    except FileExistsError:
        raise RuntimeError("Real API startup already consumed; use coordinated recovery") from None
    with os.fdopen(fd, "wb") as marker:
        marker.write(b"started\n")
        marker.flush()
        os.fsync(marker.fileno())
    fsync_directory(guard_dir)


if __name__ == "__main__":
    try:
        consume_guard(RUNTIME)
    except (OSError, RuntimeError) as exc:
        raise SystemExit(f"Real API startup refused: {exc}") from None
    os.execvp(
        "uvicorn",
        [
            "uvicorn",
            "api.main:app",
            "--host",
            "0.0.0.0",
            "--port",
            "8000",
            "--workers",
            "1",
            "--lifespan",
            "on",
            "--no-access-log",
            "--no-proxy-headers",
        ],
    )
