"""Offline tests for scripts/copy_minilm_cache.sh and its && chain (PR #147).

Like the lifecycle tests in test_real_deployment.py, these run the production
shell script with bash on synthetic files under tmp_path. Nothing touches the
real home directory, Docker or the network.
"""

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "copy_minilm_cache.sh"
RUNBOOK = ROOT / "docs" / "runbooks" / "real-deployment.md"
FILES = (
    "config.json",
    "model.onnx",
    "special_tokens_map.json",
    "tokenizer_config.json",
    "tokenizer.json",
    "vocab.txt",
)
SUCCESS = "MiniLM cache copied and verified"
STOP = "Stop: MiniLM cache not verified; do not run later steps"

pytestmark = pytest.mark.skipif(
    not all(shutil.which(tool) for tool in ("bash", "sha256sum", "diff", "cp")),
    reason="needs bash, sha256sum, diff and cp",
)


def source_dir(home: Path) -> Path:
    # Default source under a fake HOME: ChromaDB's cache left by the index build.
    return home / ".cache/chroma/onnx_models/all-MiniLM-L6-v2/onnx"


def dest_dir(home: Path) -> Path:
    return home / ".cache/soc-rag-assistant/chroma/onnx_models/all-MiniLM-L6-v2/onnx"


def make_source(home: Path, skip: str | None = None) -> None:
    # Six synthetic files; `skip` leaves one required file out.
    onnx = source_dir(home)
    onnx.mkdir(parents=True)
    for name in FILES:
        if name != skip:
            (onnx / name).write_text(f"synthetic {name}\n", encoding="utf-8")


def snapshot(folder: Path) -> dict[str, bytes]:
    return {
        str(path.relative_to(folder)): path.read_bytes()
        for path in sorted(folder.rglob("*"))
        if path.is_file()
    }


def run_chain(
    tmp_path: Path, home: Path, extra_env: dict[str, str] | None = None
) -> tuple[subprocess.CompletedProcess[str], Path]:
    # Run the script exactly as the runbook chain starts: script && next step.
    sentinel = tmp_path / "next-step-ran"
    # Drop any override from the caller's shell; the test sets its own.
    env = {key: value for key, value in os.environ.items() if not key.startswith("MINILM_")}
    env.update({"HOME": str(home), **(extra_env or {})})
    result = subprocess.run(
        ["bash", "-c", '"$1" && touch "$2"', "chain", str(SCRIPT), str(sentinel)],
        env=env,
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )
    return result, sentinel


def assert_stopped(result: subprocess.CompletedProcess[str], sentinel: Path) -> None:
    assert result.returncode != 0
    assert STOP in result.stderr
    assert SUCCESS not in result.stdout
    assert not sentinel.exists()


def test_script_is_executable_and_strict() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    assert text.startswith("#!/usr/bin/env bash\n")
    assert "set -euo pipefail" in text
    assert os.access(SCRIPT, os.X_OK)
    help_run = subprocess.run(
        ["bash", str(SCRIPT), "--help"], check=False, capture_output=True, text=True, timeout=30
    )
    assert help_run.returncode == 0
    assert "MINILM_SOURCE_DIR" in help_run.stdout
    assert "MINILM_DEST_DIR" in help_run.stdout


def test_fresh_copy_succeeds_and_chained_step_runs(tmp_path: Path) -> None:
    home = tmp_path / "home"
    make_source(home)
    result, sentinel = run_chain(tmp_path, home)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip().endswith(SUCCESS)
    assert snapshot(dest_dir(home)) == snapshot(source_dir(home))
    assert sentinel.exists()


def test_env_overrides_choose_source_and_destination(tmp_path: Path) -> None:
    home = tmp_path / "home"
    make_source(home)
    custom = tmp_path / "custom-dest"
    result, sentinel = run_chain(
        tmp_path,
        tmp_path / "other-home",
        {"MINILM_SOURCE_DIR": str(source_dir(home).parent), "MINILM_DEST_DIR": str(custom)},
    )
    assert result.returncode == 0, result.stderr
    assert snapshot(custom / "onnx") == snapshot(source_dir(home))
    assert sentinel.exists()


def test_existing_destination_is_refused_and_left_unchanged(tmp_path: Path) -> None:
    home = tmp_path / "home"
    make_source(home)
    dest = dest_dir(home)
    dest.mkdir(parents=True)
    (dest / "vocab.txt").write_text("stale\n", encoding="utf-8")
    (dest / "extra.bin").write_text("old extra\n", encoding="utf-8")
    before = snapshot(dest)
    result, sentinel = run_chain(tmp_path, home)
    assert_stopped(result, sentinel)
    assert "Refusing:" in result.stderr
    assert snapshot(dest) == before


@pytest.mark.parametrize("missing", FILES)
def test_source_missing_required_file_fails_without_copy(tmp_path: Path, missing: str) -> None:
    home = tmp_path / "home"
    make_source(home, skip=missing)
    result, sentinel = run_chain(tmp_path, home)
    assert_stopped(result, sentinel)
    assert f"Missing source file: {source_dir(home) / missing}" in result.stderr
    assert not dest_dir(home).exists()


@pytest.mark.parametrize(
    "tamper",
    [
        'printf "x" >> "$target/onnx/vocab.txt"',  # changed content
        'rm "$target/onnx/model.onnx"',  # missing file
        'printf "x" > "$target/onnx/extra.bin"',  # extra file
    ],
)
def test_tampered_destination_fails(tmp_path: Path, tamper: str) -> None:
    home = tmp_path / "home"
    make_source(home)
    # A fake cp earlier on PATH copies with the real cp, then alters the result.
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    real_cp = shutil.which("cp")
    fake_cp = fake_bin / "cp"
    fake_cp.write_text(
        f'#!/usr/bin/env bash\nset -eu\n"{real_cp}" "$@"\ntarget="${{@: -1}}"\n{tamper}\n',
        encoding="utf-8",
    )
    fake_cp.chmod(0o700)
    result, sentinel = run_chain(
        tmp_path, home, {"PATH": f"{fake_bin}{os.pathsep}{os.environ['PATH']}"}
    )
    assert_stopped(result, sentinel)
    # Nothing is deleted automatically: the failed copy stays for inspection.
    assert dest_dir(home).is_dir()


def test_runbook_has_one_chain_from_checked_copy_to_start() -> None:
    text = RUNBOOK.read_text(encoding="utf-8")
    blocks = re.findall(r"```bash\n(.*?)```", text, flags=re.DOTALL)
    chains = [block for block in blocks if "copy_minilm_cache.sh" in block]
    assert len(chains) == 1
    chain = chains[0]
    # Every line but the last ends with "&& \" or is a plain continuation.
    lines = chain.rstrip("\n").split("\n")
    assert lines[0] == "./scripts/copy_minilm_cache.sh && \\"
    assert all(line.endswith("\\") for line in lines[:-1])
    steps = [
        "hf download",
        "chmod 600",
        "hashlib.file_digest",
        "build --tag soc-rag-assistant-real:local",
        "pull \\",
        "./scripts/real_runtime.sh start",
    ]
    positions = [chain.index(step) for step in steps]
    assert positions == sorted(positions)
    # No other bash block provisions, builds, pulls or first starts the stack.
    others = "\n".join(block for block in blocks if block is not chain)
    for command in ("hf download", "docker --host unix:///var/run/docker.sock build", " pull"):
        assert command not in others
    # The only other start is coordinated recovery, right after recover.
    assert others.count("real_runtime.sh start") == 1
    assert "real_runtime.sh recover\n./scripts/real_runtime.sh start" in others
