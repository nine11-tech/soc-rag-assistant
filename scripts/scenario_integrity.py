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


def git_object_type(root: Path, revision: str) -> bytes:
    try:
        return subprocess.run(
            ["git", "-C", str(root), "cat-file", "-t", revision],
            check=True,
            capture_output=True,
            timeout=10,
        ).stdout.strip()
    except (subprocess.SubprocessError, OSError):
        raise ValueError("Source revision could not be verified") from None


def source_fingerprints(
    root: Path,
    commit: str,
    reader: Callable[[Path, str, str], bytes] | None = None,
    *,
    revision_reader: Callable[[Path, str], bytes] | None = None,
    snapshots: dict[str, bytes] | None = None,
) -> dict[str, str]:
    if (revision_reader or git_object_type)(root, commit) != b"commit":
        raise ValueError("--source-commit must identify a Git commit object")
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
        if snapshots is not None:
            snapshots[name] = raw
    return result


def execution_environment(root: Path, fingerprints: dict[str, str]) -> dict[str, Any]:
    root = root.resolve()
    sources: dict[str, set[Path]] = {}
    for filename in fingerprints:
        path = Path(filename)
        if path.suffix != ".py" or path.parts[0] not in {"src", "scripts"}:
            continue
        parts = list(path.with_suffix("").parts)
        if parts[0] == "src":
            parts.pop(0)
        if parts[-1] == "__init__":
            parts.pop()
        if parts:
            sources.setdefault(".".join(parts), set()).add(root / path)
    prefixes = {name.split(".")[0] for name in sources}
    for name, module in tuple(sys.modules.items()):
        if name == "__main__":
            name = getattr(getattr(module, "__spec__", None), "name", name)
        file = getattr(module, "__file__", None)
        if not file:
            if name in sources:
                raise ValueError("Imported project module has no verified source file")
            # Namespace containers have no executable source file to hash.
            continue
        resolved = Path(file).resolve()
        local_source = any(resolved.is_relative_to(root / folder) for folder in ("src", "scripts"))
        if name.split(".")[0] not in prefixes and not local_source:
            continue
        if (
            resolved not in sources.get(name, set())
            or hashlib.sha256(resolved.read_bytes()).hexdigest()
            != fingerprints[resolved.relative_to(root).as_posix()]
        ):
            raise ValueError("Imported project module does not match its verified source file")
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
