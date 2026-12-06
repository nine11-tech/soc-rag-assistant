"""Fetch and verify pinned source artifacts without executing their content.

The version manifests are the source of truth: they list every artifact path,
pinned URL and expected SHA-256. ``--check`` verifies existing files offline;
the default mode downloads only missing files. Writes are atomic and a checksum
mismatch never leaves a partial artifact behind.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import sys
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

import yaml

from . import paths

ALLOWED_HOSTS = frozenset({"raw.githubusercontent.com", "github.com"})
MAX_ARTIFACT_BYTES = 200 * 1024 * 1024
READ_SIZE = 1024 * 1024
SHA256_RE = re.compile(r"^[a-f0-9]{64}$")

Downloader = Callable[[str, Path, float], Path]


class SourceError(RuntimeError):
    """Raised when a source manifest or artifact cannot be verified."""


@dataclass(frozen=True)
class Artifact:
    """One pinned file listed by a source version manifest."""

    path: str
    url: str
    sha256: str
    size_bytes: int | None = None


@dataclass(frozen=True)
class SourceVersion:
    """Validated content of one ``data/sources/<source>/<version>/manifest.yml``."""

    manifest_path: Path
    source_id: str
    source_name: str
    version: str
    source_revision: str
    retrieval_date: str
    license: dict[str, Any]
    artifacts: tuple[Artifact, ...]
    verification_status: str
    notes: str | None = None
    selection_scope: str | None = None

    @property
    def destination_root(self) -> Path:
        """Artifacts live next to the version manifest."""
        return self.manifest_path.parent


def _require_str(mapping: dict[str, Any], key: str, context: str) -> str:
    value = mapping.get(key)
    if not isinstance(value, str) or not value.strip():
        raise SourceError(f"{context}.{key} must be a non-empty string")
    return value


def _validate_sha256(value: object, context: str) -> str:
    if not isinstance(value, str) or not SHA256_RE.fullmatch(value):
        raise SourceError(f"{context}.sha256 must be a lowercase SHA-256 digest")
    return value


def _validate_artifact_path(value: str, context: str) -> str:
    path = PurePosixPath(value)
    if not value or "\\" in value or path.is_absolute():
        raise SourceError(f"{context}.path must be a relative POSIX path")
    if any(part in {"", ".", ".."} for part in path.parts):
        raise SourceError(f"{context}.path must not contain '.', '..' or empty segments")
    return value


def _validate_url(value: str, context: str) -> str:
    parsed = urlparse(value)
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_HOSTS:
        raise SourceError(f"{context}.url must use https and one of {sorted(ALLOWED_HOSTS)}")
    return value


def load_source_manifest(path: Path) -> SourceVersion:
    """Load and validate one source version manifest."""
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise SourceError(f"Cannot read source manifest {path}: {exc}") from exc
    return parse_source_manifest(raw, path)


def parse_source_manifest(manifest_bytes: bytes, path: Path) -> SourceVersion:
    """Validate a previously captured manifest without reopening its path."""
    try:
        payload = yaml.safe_load(manifest_bytes.decode("utf-8"))
    except UnicodeDecodeError as exc:
        raise SourceError(f"Invalid UTF-8 in source manifest {path}") from exc
    except yaml.YAMLError as exc:
        raise SourceError(f"Invalid YAML in source manifest {path}: {exc}") from exc
    if not isinstance(payload, dict):
        raise SourceError(f"Source manifest {path} must be a mapping")
    if payload.get("manifest_schema_version") != 1:
        raise SourceError(f"{path}: manifest_schema_version must be 1")

    source_id = _require_str(payload, "source_id", str(path))
    source_name = _require_str(payload, "source_name", str(path))
    version = _require_str(payload, "version", str(path))
    source_revision = _require_str(payload, "source_revision", str(path))
    retrieval_date = _require_str(payload, "retrieval_date", str(path))

    license_block = payload.get("license")
    if not isinstance(license_block, dict):
        raise SourceError(f"{path}: license must be an object")
    _require_str(license_block, "identifier", f"{path}: license")
    _validate_url(_require_str(license_block, "url", f"{path}: license"), f"{path}: license")
    if license_block.get("sha256") is not None:
        _validate_sha256(license_block["sha256"], f"{path}: license")

    raw_artifacts = payload.get("artifacts")
    if not isinstance(raw_artifacts, list) or not raw_artifacts:
        raise SourceError(f"{path}: artifacts must be a non-empty array")
    artifacts: list[Artifact] = []
    seen_paths: set[str] = set()
    for index, raw in enumerate(raw_artifacts):
        context = f"{path}: artifacts[{index}]"
        if not isinstance(raw, dict):
            raise SourceError(f"{context} must be an object")
        artifact_path = _validate_artifact_path(_require_str(raw, "path", context), context)
        if artifact_path in seen_paths:
            raise SourceError(f"{context}.path is duplicated: {artifact_path}")
        seen_paths.add(artifact_path)
        url = _validate_url(_require_str(raw, "url", context), context)
        sha256 = _validate_sha256(raw.get("sha256"), context)
        size_bytes = raw.get("size_bytes")
        if size_bytes is not None and (
            not isinstance(size_bytes, int) or isinstance(size_bytes, bool) or size_bytes < 1
        ):
            raise SourceError(f"{context}.size_bytes must be a positive integer")
        artifacts.append(
            Artifact(path=artifact_path, url=url, sha256=sha256, size_bytes=size_bytes)
        )

    notes = payload.get("notes")
    selection_scope = payload.get("selection_scope")
    return SourceVersion(
        manifest_path=path,
        source_id=source_id,
        source_name=source_name,
        version=version,
        source_revision=source_revision,
        retrieval_date=retrieval_date,
        license=dict(license_block),
        artifacts=tuple(artifacts),
        verification_status=_require_str(payload, "verification_status", str(path)),
        notes=notes if isinstance(notes, str) else None,
        selection_scope=selection_scope if isinstance(selection_scope, str) else None,
    )


def sha256_file(path: Path) -> str:
    """Return the SHA-256 of a file without loading it entirely into memory."""
    digest = hashlib.sha256()
    try:
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(READ_SIZE), b""):
                digest.update(chunk)
    except OSError as exc:
        raise SourceError(f"Cannot read {path}: {exc}") from exc
    return digest.hexdigest()


def verify_artifact(artifact: Artifact, path: Path) -> None:
    """Check existence, optional size and SHA-256 of one artifact."""
    if not path.is_file():
        raise SourceError(f"Missing artifact {path}; run scripts/fetch_sources.py")
    if artifact.size_bytes is not None and path.stat().st_size != artifact.size_bytes:
        raise SourceError(
            f"Size mismatch for {path}: expected {artifact.size_bytes}, got {path.stat().st_size}"
        )
    actual = sha256_file(path)
    if actual != artifact.sha256:
        raise SourceError(f"SHA-256 mismatch for {path}: expected {artifact.sha256}, got {actual}")


def download_to_temp(url: str, destination_dir: Path, timeout: float = 60.0) -> Path:
    """Download one URL into a temporary file next to its destination."""
    destination_dir.mkdir(parents=True, exist_ok=True)
    request = Request(url, headers={"User-Agent": "soc-rag-assistant-fetch-sources/1"})
    temp_path: Path | None = None
    try:
        with urlopen(request, timeout=timeout) as response:
            status = getattr(response, "status", 200)
            if status != 200:
                raise SourceError(f"Unexpected HTTP status {status} for {url}")
            with tempfile.NamedTemporaryFile(
                "wb",
                dir=destination_dir,
                prefix=".fetch-",
                delete=False,
            ) as temporary:
                temp_path = Path(temporary.name)
                total = 0
                while True:
                    chunk = response.read(READ_SIZE)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > MAX_ARTIFACT_BYTES:
                        raise SourceError(f"Artifact exceeds {MAX_ARTIFACT_BYTES} bytes: {url}")
                    temporary.write(chunk)
                temporary.flush()
                os.fsync(temporary.fileno())
    except (HTTPError, URLError, TimeoutError) as exc:
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)
        raise SourceError(f"Cannot download {url}: {exc}") from exc
    except Exception:
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)
        raise
    if temp_path is None:
        raise SourceError(f"Download produced no file: {url}")
    return temp_path


def fetch_artifact(
    artifact: Artifact,
    destination_root: Path,
    *,
    force: bool = False,
    timeout: float = 60.0,
    downloader: Downloader = download_to_temp,
) -> str:
    """Fetch one artifact, verify it, then publish it atomically."""
    destination = destination_root / artifact.path
    if destination.exists() and not force:
        verify_artifact(artifact, destination)
        return f"verified  {artifact.path}"
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = downloader(artifact.url, destination.parent, timeout)
    try:
        verify_artifact(artifact, temporary)
        os.replace(temporary, destination)
    except Exception:
        temporary.unlink(missing_ok=True)
        raise
    return f"fetched   {artifact.path}"


def check_source(source: SourceVersion, destination_root: Path | None = None) -> list[str]:
    """Verify every artifact offline; return one status line per file."""
    root = destination_root or source.destination_root
    results: list[str] = []
    for artifact in source.artifacts:
        verify_artifact(artifact, root / artifact.path)
        results.append(f"ok        {artifact.path}")
    return results


def fetch_source(
    source: SourceVersion,
    destination_root: Path | None = None,
    *,
    force: bool = False,
    timeout: float = 60.0,
    downloader: Downloader = download_to_temp,
) -> list[str]:
    """Fetch or verify every artifact listed by one source version."""
    root = destination_root or source.destination_root
    return [
        fetch_artifact(
            artifact,
            root,
            force=force,
            timeout=timeout,
            downloader=downloader,
        )
        for artifact in source.artifacts
    ]


def default_manifest_paths() -> list[Path]:
    """Return the MITRE version manifest plus every Sigma version manifest."""
    manifests = [paths.MITRE_SOURCE_MANIFEST]
    sigma_manifests = sorted(paths.SIGMA_SOURCE_ROOT.glob(f"*/{paths.SIGMA_SOURCE_MANIFEST_NAME}"))
    if not sigma_manifests:
        raise SourceError("No Sigma source manifest found under data/sources/sigma/")
    manifests.extend(sigma_manifests)
    return manifests


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Fetch or verify pinned source artifacts without executing them."
    )
    parser.add_argument(
        "--manifest",
        action="append",
        type=Path,
        help="source version manifest (repeatable; defaults to all version manifests)",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="verify existing files offline; never downloads",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="download again even when the destination already exists",
    )
    parser.add_argument(
        "--dest-root",
        type=Path,
        help="override the destination root (all artifacts use this directory)",
    )
    parser.add_argument("--timeout", type=float, default=60.0)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        manifest_paths = args.manifest or default_manifest_paths()
        for manifest_path in manifest_paths:
            source = load_source_manifest(manifest_path)
            root = args.dest_root or source.destination_root
            results = (
                check_source(source, root)
                if args.check
                else fetch_source(
                    source,
                    root,
                    force=args.force,
                    timeout=args.timeout,
                )
            )
            print(f"{source.source_id} {source.version} -> {root}")
            for line in results:
                print(f"  {line}")
        return 0
    except SourceError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover - exercised as module/CLI
    raise SystemExit(main())
