"""One-shot private evidence, armed locally by the Docker operator for #65."""

import json
import logging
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
current: ContextVar[dict[str, Any] | None] = ContextVar("e2e_capture", default=None)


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
    evidence: dict[str, Any] = {"generation_attempted": False, "token_count_attempted": False}
    token = current.set(evidence)
    try:
        yield
    finally:
        current.reset(token)
        temporary = directory / "trace.tmp"
        snapshot = evidence.copy()
        snapshot["timings"] = snapshot.get("timings", {}).copy()
        try:
            temporary.write_text(json.dumps(snapshot, allow_nan=False), encoding="utf-8")
            temporary.rename(directory / "trace.json")
        except OSError:
            logging.getLogger("uvicorn.error").error("E2E capture could not be persisted")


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
