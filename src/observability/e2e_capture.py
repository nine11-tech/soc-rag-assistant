"""One-shot private evidence, armed locally by the Docker operator for #65."""

import json
import os
import re
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path
from time import perf_counter
from typing import Any

HEADER = "X-SOC-E2E-Capture"
ROOT = Path("/tmp")
if os.getenv("SOC_INITIALIZATION_BOUNDED") == "1":
    ROOT = Path("/runtime/e2e")
current: ContextVar[dict[str, Any] | None] = ContextVar("e2e_capture", default=None)
_directory: ContextVar[Path | None] = ContextVar("e2e_directory", default=None)


def checkpoint() -> None:
    """Persist partial evidence before work that can be interrupted by a stop."""
    evidence, directory = current.get(), _directory.get()
    if evidence is None or directory is None:
        return
    temporary = directory / "trace.tmp"
    with temporary.open("w", encoding="utf-8") as stream:
        json.dump(evidence, stream, allow_nan=False)
        stream.flush()
        os.fsync(stream.fileno())
    temporary.replace(directory / "trace.json")


@contextmanager
def capture(key: str) -> Iterator[None]:
    # A request header cannot create or arm a capture directory.
    if not re.fullmatch(r"[0-9a-f]{32}", key):
        yield
        return
    directory = ROOT / f"soc-e2e-{key}"
    try:
        info = directory.lstat()
    except OSError:
        yield
        return
    if not stat.S_ISDIR(info.st_mode) or (
        os.name != "nt" and (info.st_uid != os.geteuid() or info.st_mode & 0o077)
    ):
        yield
        return
    try:
        (directory / "armed").rename(directory / "claimed")
    except OSError:
        yield
        return
    evidence: dict[str, Any] = {
        "generation_attempted": False,
        "token_count_attempted": False,
        "provider_entered": False,
        "capture_complete": False,
    }
    control = directory / "provider-forbidden.json"
    if control.exists():
        evidence["forbid_provider"] = True
        try:
            value = json.loads(control.read_bytes()[:512])
            if set(value) != {"input_hash"} or not re.fullmatch(
                r"[0-9a-f]{64}", value["input_hash"]
            ):
                raise ValueError("Invalid control")
            evidence["control_input_hash"] = value["input_hash"]
        except (OSError, ValueError, TypeError, KeyError):
            evidence["control_invalid"] = True
    token = current.set(evidence)
    directory_token = _directory.set(directory)
    try:
        checkpoint()
        yield
    finally:
        try:
            evidence["capture_complete"] = True
            checkpoint()
        finally:
            _directory.reset(directory_token)
            current.reset(token)


@contextmanager
def measure(stage: str) -> Iterator[None]:
    evidence = current.get()
    if evidence is None:
        yield
        return
    started = perf_counter()
    try:
        yield
    finally:
        timings = evidence.setdefault("timings", {})
        timings[stage] = timings.get(stage, 0.0) + perf_counter() - started
