"""S5-13 (#54): scripts/retest.sh refuses any tree that is not pristine.

The CI and project images have no git, so each case puts two stubs first on
PATH: a `git` stub that prints one canned `git status --porcelain` line (what
real git prints for that kind of change), and a `docker` stub that records any
call. The runner must stop with exit code 2 before Docker is ever called.
Static checks pin the real status command (ignored files included) and the
read-only mount. No network, no server, no real git or Docker.
"""

import os
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "retest.sh"

# `git rev-parse --show-toplevel` prints the current directory; `git status`
# prints $STUB_STATUS. Any other git command fails.
GIT_STUB = """#!/usr/bin/env bash
case "$1" in
    rev-parse) pwd ;;
    status) printf '%s\\n' "$STUB_STATUS" ;;
    *) exit 97 ;;
esac
"""

# Any docker call leaves a marker file and fails.
DOCKER_STUB = """#!/usr/bin/env bash
touch "$DOCKER_CALLED"
exit 99
"""


def _stub_bin(tmp_path: Path) -> Path:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name, text in (("git", GIT_STUB), ("docker", DOCKER_STUB)):
        stub = bin_dir / name
        stub.write_text(text, encoding="utf-8")
        stub.chmod(0o755)
    return bin_dir


def _run(tmp_path: Path, status: str, *extra: str) -> subprocess.CompletedProcess[str]:
    work = tmp_path / "work"
    work.mkdir()
    env = dict(os.environ)
    env.update(
        {
            "PATH": f"{_stub_bin(tmp_path)}{os.pathsep}{env.get('PATH', '')}",
            "STUB_STATUS": status,
            "DOCKER_CALLED": str(tmp_path / "docker-called"),
        }
    )
    args = ["--image", "x", "--tools-image", "y", "--out", str(tmp_path / "out"), *extra]
    return subprocess.run(
        ["bash", str(SCRIPT), *args],
        cwd=work,
        env=env,
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )


@pytest.mark.parametrize(
    "status",
    ["?? new.txt", " M tracked.txt", "M  tracked.txt", "!! a.pyc"],
    ids=["untracked", "unstaged", "staged", "ignored"],
)
def test_dirty_tree_is_refused_before_docker(tmp_path: Path, status: str) -> None:
    result = _run(tmp_path, status)

    assert result.returncode == 2
    assert "not pristine" in result.stderr
    assert status in result.stderr
    # Refused before any image is looked up or any output is written.
    assert not (tmp_path / "docker-called").exists()
    assert not (tmp_path / "out").exists()


def test_allow_dirty_option_no_longer_exists(tmp_path: Path) -> None:
    result = _run(tmp_path, "", "--allow-" + "dirty")

    assert result.returncode != 0
    assert "Usage:" in result.stderr
    assert not (tmp_path / "docker-called").exists()


def test_runner_checks_ignored_files_and_mounts_read_only() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    status_cmd = "git status --porcelain=v1 --untracked-files=all --ignored"
    # Same command before and after the run.
    assert text.count(status_cmd) == 2
    assert '-v "$PWD":/app:ro' in text
    assert "allow-" + "dirty" not in text
