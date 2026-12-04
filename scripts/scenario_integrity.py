"""Read-only source verification and single-read JSON input snapshots."""

from __future__ import annotations

import hashlib
import importlib.metadata
import platform
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from generation.provider import read_strict_json


def json_snapshot(path: Path) -> tuple[Any, str]:
    raw = path.read_bytes()
    return read_strict_json(raw), hashlib.sha256(raw).hexdigest()


def git_blob(root: Path, commit: str, name: str) -> bytes:
    try:
        return subprocess.run(
            ["git", "-C", str(root), "show", f"{commit}:{name}"],
            check=True,
            capture_output=True,
            timeout=10,
        ).stdout
    except (subprocess.SubprocessError, OSError):
        raise ValueError("Source revision could not be verified") from None


def source_fingerprints(
    root: Path, commit: str, reader: Callable[[Path, str, str], bytes] | None = None
) -> dict[str, str]:
    read = reader or git_blob
    files = [
        p
        for directory in ("src", "scripts")
        for p in (root / directory).rglob("*")
        if p.suffix in {".py", ".json"} and "__pycache__" not in p.parts
    ]
    files.extend((root / "data/benchmark/alerts").glob("*.json"))
    files.extend(
        root / name
        for name in (
            "pyproject.toml",
            "requirements.txt",
            "requirements-dev.txt",
            "constraints.txt",
            "docs/evaluation/scenario-report-coverage/contexts.json",
            "tests/generation/evaluation_cases.json",
            "data/sources/mitre_attack/v20.0/manifest.yml",
        )
    )
    result = {}
    for path in sorted(files):
        name = path.relative_to(root).as_posix()
        raw = path.read_bytes()
        if raw != read(root, commit, name):
            raise ValueError("Executing source or configuration differs from --source-commit")
        result[name] = hashlib.sha256(raw).hexdigest()
    return result


def execution_environment(root: Path) -> dict[str, Any]:
    prefixes = {
        "api",
        "generation",
        "ingestion",
        "knowledge_base",
        "retrieval",
        "guardrails",
        "scripts",
    }
    for name, module in tuple(sys.modules.items()):
        file = getattr(module, "__file__", None)
        if (
            name.split(".")[0] in prefixes
            and file
            and not Path(file).resolve().is_relative_to(root.resolve())
        ):
            raise ValueError("Imported project code is outside the executing checkout")
    return {
        "python": sys.version,
        "platform": platform.platform(),
        "dependencies": dict(
            sorted(
                (d.metadata["Name"], d.version)
                for d in importlib.metadata.distributions()
                if d.metadata["Name"]
            )
        ),
    }
