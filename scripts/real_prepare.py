"""Verify local deployment assets and prepare fresh volumes without network access."""

import json
import os
import shutil
import stat
from itertools import chain, combinations
from pathlib import Path

from api.analysis_wiring import _index_limitations
from guardrails.mitre_ids import TechniqueValidator
from knowledge_base import paths
from knowledge_base.indexing.chunks import load_attack_records, load_sigma_records
from knowledge_base.indexing.embeddings import MiniLmEmbedder
from knowledge_base.sources import check_source, load_source_manifest, sha256_file
from retrieval.dense import ActiveIndex, load_active_index

MODEL_NAME = "Qwen3-4B-Instruct-2507-Q4_K_M.gguf"
MODEL_SHA256 = "3605803b982cb64aead44f6c1b2ae36e3acdb41d8e46c8a94c6533bc4c67e597"
APP_OWNER = (10001, 10001)
RUNTIME = Path("/runtime")
REFERENCE = Path("/reference")
EMBEDDING = Path("/assets/minilm")
PREPARED = "prepared.json"
INITIALIZING = "initializing"
GUARD_DIR = "startup"
STARTED = "started"


class PreparationError(RuntimeError):
    """Invalid assets or deployment state."""


def checked_path(path: Path, *, directory: bool = False) -> os.stat_result:
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise PreparationError(f"Unsafe path: {path}")
    info = path.lstat()
    if directory and stat.S_ISDIR(info.st_mode):
        return info
    if not directory and stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size > 0:
        return info
    raise PreparationError(
        f"Expected a safe {'directory' if directory else 'nonempty file'}: {path}"
    )


def check_tree(root: Path) -> None:
    checked_path(root, directory=True)
    # Check entries without following symlinks. Canonical trees must be quiescent.
    for path in root.rglob("*"):
        info = path.lstat()
        if not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
            raise PreparationError(f"Unsafe entry in canonical assets: {path}")


def verify_model(model: Path, expected_sha256: str = MODEL_SHA256) -> None:
    checked_path(model)
    if sha256_file(model) != expected_sha256:
        raise PreparationError("Model SHA-256 mismatch")


def fsync_directory(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def copy_file(source: Path, target: Path, mode: int) -> None:
    with source.open("rb") as original, target.open("xb") as copied:
        shutil.copyfileobj(original, copied)
        copied.flush()
        os.fchmod(copied.fileno(), mode)
        os.fsync(copied.fileno())


def copy_tree(source: Path, target: Path, *, writable: bool) -> None:
    directory_mode = 0o700 if writable else 0o755
    file_mode = 0o600 if writable else 0o444
    target.mkdir(mode=directory_mode)
    for entry in source.iterdir():
        dest = target / entry.name
        if entry.is_dir():
            copy_tree(entry, dest, writable=writable)
        else:
            copy_file(entry, dest, file_mode)


def finish_tree(root: Path, *, writable: bool, owner: tuple[int, int]) -> None:
    # Include directories created by mkdir(parents=True) and persist all metadata.
    for path in chain(root.rglob("*"), (root,)):
        if path.is_dir():
            path.chmod(0o700 if writable else 0o555)
        if writable:
            os.chown(path, *owner)
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def check_index_assets(active: ActiveIndex) -> None:
    corpus = TechniqueValidator.from_pinned_corpus(paths.MITRE_SOURCE_MANIFEST)
    _index_limitations(active, corpus)
    if (active.embedding_model, active.embedding_dimension) != (
        MiniLmEmbedder.model_id,
        MiniLmEmbedder.dimension,
    ):
        raise PreparationError("Active index is incompatible with the local embedding model")

    if active.sigma_source is None or not isinstance(
        revision := active.sigma_source.get("source_revision"), str
    ):
        raise PreparationError("Active index lacks a pinned Sigma revision")
    sigma = load_source_manifest(
        paths.sigma_source_dir(revision) / paths.SIGMA_SOURCE_MANIFEST_NAME
    )
    if sigma.source_id != "sigmahq_sigma" or sigma.source_revision != revision:
        raise PreparationError("Sigma source manifest disagrees with the active index")
    check_source(sigma)

    load_attack_records(paths.NORMALIZED_MITRE)
    load_sigma_records(paths.NORMALIZED_SIGMA)
    manifest = json.loads((active.index_dir / "manifest.json").read_text(encoding="utf-8"))
    files = manifest["chunks"]["files"]
    total = 0
    for key, path in (("attack", paths.ATTACK_CHUNKS), ("sigma", paths.SIGMA_CHUNKS)):
        checked_path(path)
        if sha256_file(path) != files[key]["sha256"]:
            raise PreparationError(f"Chunk SHA-256 mismatch: {key}")
        with path.open("rb") as source:
            count = sum(1 for _ in source)
        if count != files[key]["count"]:
            raise PreparationError(f"Chunk count mismatch: {key}")
        total += count
    if total != active.vector_count:
        raise PreparationError("Chunk count disagrees with the active index")


def prepare(
    runtime: Path,
    reference: Path,
    model: Path,
    embedding: Path,
    *,
    owner: tuple[int, int] = APP_OWNER,
) -> None:
    for root in (runtime, reference):
        checked_path(root, directory=True)
        if any(root.iterdir()):
            raise PreparationError(
                "Deployment storage is already initialized; use coordinated recovery"
            )
    inputs = (paths.SOURCES, paths.NORMALIZED, paths.CHUNKS, paths.INDEX, embedding, model)
    for left, right in combinations((runtime, reference, *inputs), 2):
        if left.is_relative_to(right) or right.is_relative_to(left) or left.samefile(right):
            raise PreparationError("Deployment storage and asset paths must be distinct")
    # Reserve the new state before verifying or copying assets. A failed run
    # leaves the reservation in place and requires coordinated recovery.
    with (runtime / INITIALIZING).open("xb") as file:
        file.write(b"preparation reserved\n")
        file.flush()
        os.fsync(file.fileno())
    fsync_directory(runtime)
    for root in inputs[:-1]:
        check_tree(root)
    verify_model(model)

    active = load_active_index()
    check_index_assets(active)
    for destination, writable in ((runtime / "index", True), (reference / "index", False)):
        destination.mkdir()
        copy_file(paths.ACTIVE_INDEX, destination / "ACTIVE.json", 0o600 if writable else 0o444)
        copy_tree(active.index_dir, destination / active.index_version, writable=writable)

    corpus_dir = reference / paths.MITRE_SOURCE_DIR.relative_to(paths.DATA)
    corpus_dir.mkdir(parents=True)
    for source in (paths.MITRE_SOURCE, paths.MITRE_SOURCE_MANIFEST):
        copy_file(source, corpus_dir / source.name, 0o444)

    # Only the extracted assets are needed. Offline MiniLM bypasses the archive downloader.
    from chromadb.utils.embedding_functions import ONNXMiniLM_L6_V2

    extracted = ONNXMiniLM_L6_V2.EXTRACTED_FOLDER_NAME
    prepared_embedding = reference / "embedding"
    prepared_embedding.mkdir()
    copy_tree(embedding / extracted, prepared_embedding / extracted, writable=False)
    MiniLmEmbedder(offline_cache=prepared_embedding)

    (runtime / GUARD_DIR).mkdir(mode=0o700)
    (runtime / "e2e").mkdir(mode=0o700)
    finish_tree(reference, writable=False, owner=owner)
    finish_tree(runtime / "index", writable=True, owner=owner)
    finish_tree(runtime / GUARD_DIR, writable=True, owner=owner)
    finish_tree(runtime / "e2e", writable=True, owner=owner)
    # This verifies manifest provenance and storage bytes without opening Chroma.
    load_active_index(index_root=runtime / "index")
    runtime.chmod(0o755)
    fsync_directory(runtime)

    receipt = {"version": 1, "model_sha256": MODEL_SHA256, "index_version": active.index_version}
    with (runtime / PREPARED).open("x", encoding="utf-8") as file:
        json.dump(receipt, file)
        file.flush()
        os.fchmod(file.fileno(), 0o444)
        os.fsync(file.fileno())
    fsync_directory(runtime)


if __name__ == "__main__":
    try:
        prepare(RUNTIME, REFERENCE, Path("/models") / MODEL_NAME, EMBEDDING)
    except (OSError, ValueError, RuntimeError, KeyError, TypeError) as exc:
        raise SystemExit(f"Real preparation failed: {exc}") from None
    print("Real deployment volumes prepared")
