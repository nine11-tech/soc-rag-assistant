"""CI workflows and PR process (S2-13, issue #13), checked without GitHub.

These tests only read files: they never start a container, a subprocess or a
network call. They keep CI equal to the local Docker command:
- the "quality" job runs in the exact image of the Dockerfile (same digest);
- it runs exactly the commands of the local command in infra/README.md;
- every action is pinned by a full commit SHA with its version in a comment;
- every workflow has a read-only token and a timeout;
- documented commands use the full image digests, never only a tag.
"""

import re
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"
CHECKS = WORKFLOWS / "checks.yml"
COMPOSE_WORKFLOW = WORKFLOWS / "docker-compose.yml"
PR_TEMPLATE = ROOT / ".github" / "pull_request_template.md"
DOCKERFILE = ROOT / "Dockerfile"
INFRA_README = ROOT / "infra" / "README.md"
# Files where a developer copies a "docker run" command from.
DOCS_WITH_COMMANDS = [
    INFRA_README,
    ROOT / "README.md",
    ROOT / "CONTRIBUTING.md",
    ROOT / "tests" / "README.md",
]

# The local check sequence (infra/README.md) and the CI "quality" job: same order.
CHECK_COMMANDS = [
    "pip install -r requirements.txt -r requirements-dev.txt",
    "pip install --no-deps -e .",
    "pip check",
    "pytest -q",
    "ruff check src tests scripts",
    "ruff format --check",
    "mypy src tests",
]
# Job ids used as required status checks in the branch protection of dev:
# renaming one silently breaks the protection.
REQUIRED_CHECKS = {
    "checks.yml": {"quality", "secret-scan"},
    "docker-compose.yml": {"compose-health"},
}

PYTHON_IMAGE = "python:3.12.16-slim-trixie"
GITLEAKS_IMAGE = "ghcr.io/gitleaks/gitleaks"
DIGEST = r"@sha256:[0-9a-f]{64}"
# "uses: owner/repo@<40 hex> # v1.2.3"
USES_LINE = re.compile(r"^\s*-?\s*uses:\s*(?P<ref>\S+)(?:\s+#\s*(?P<version>\S+))?\s*$")
PINNED_ACTION = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}$")
VERSION_COMMENT = re.compile(r"^v\d+\.\d+\.\d+$")


def workflow_files() -> list[Path]:
    return sorted(WORKFLOWS.glob("*.yml")) + sorted(WORKFLOWS.glob("*.yaml"))


def load(path: Path) -> dict[str, Any]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def triggers(workflow: dict[Any, Any]) -> dict[str, Any]:
    # PyYAML reads the key "on" as the boolean True (YAML 1.1).
    value = workflow.get("on", workflow.get(True))
    assert isinstance(value, dict)
    return value


def dockerfile_image() -> str:
    match = re.search(rf"^FROM\s+(\S+{DIGEST})\s*$", DOCKERFILE.read_text("utf-8"), re.M)
    assert match, "the Dockerfile FROM line must be pinned by digest"
    return match.group(1)


def job(path: Path, name: str) -> dict[str, Any]:
    result = load(path)["jobs"][name]
    assert isinstance(result, dict)
    return result


def run_steps(job_data: dict[str, Any]) -> list[str]:
    return [str(step["run"]).strip() for step in job_data["steps"] if "run" in step]


def gitleaks_ref() -> str:
    """The pinned gitleaks image used by the secret-scan job (the single source)."""
    for command in run_steps(job(CHECKS, "secret-scan")):
        match = re.search(rf"{re.escape(GITLEAKS_IMAGE)}:v[\d.]+{DIGEST}", command)
        if match:
            return match.group(0)
    raise AssertionError("secret-scan must run the gitleaks image pinned by tag + digest")


def joined_lines(path: Path) -> list[str]:
    """Lines of a doc, with shell continuations ("\\" at the end) joined."""
    return path.read_text(encoding="utf-8").replace("\\\n", " ").splitlines()


@pytest.mark.parametrize("path", workflow_files(), ids=lambda p: p.name)
def test_every_action_is_pinned_by_commit_sha_with_version_comment(path: Path) -> None:
    lines = [line for line in path.read_text(encoding="utf-8").splitlines() if "uses:" in line]
    assert lines, f"{path.name} has no step that uses an action"
    for line in lines:
        match = USES_LINE.match(line)
        assert match, f"unexpected uses line: {line!r}"
        assert PINNED_ACTION.match(match["ref"]), f"not pinned by a full commit SHA: {line!r}"
        assert match["version"] and VERSION_COMMENT.match(match["version"]), (
            f"add the exact version as a comment (# v1.2.3): {line!r}"
        )


def test_same_action_sha_has_the_same_version_everywhere() -> None:
    versions: dict[str, set[str]] = {}
    for path in workflow_files():
        for line in path.read_text(encoding="utf-8").splitlines():
            match = USES_LINE.match(line)
            if match and match["version"]:
                versions.setdefault(match["ref"], set()).add(match["version"])
    assert versions
    assert all(len(found) == 1 for found in versions.values()), versions


@pytest.mark.parametrize("path", workflow_files(), ids=lambda p: p.name)
def test_workflow_token_is_read_only_and_jobs_have_a_timeout(path: Path) -> None:
    workflow = load(path)
    assert workflow["permissions"] == {"contents": "read"}
    for name, job_data in workflow["jobs"].items():
        assert "permissions" not in job_data, f"job {name} must not widen the token"
        assert 0 < int(job_data["timeout-minutes"]) <= 30, f"job {name} needs a timeout"


@pytest.mark.parametrize("path", workflow_files(), ids=lambda p: p.name)
def test_checkout_never_keeps_the_token(path: Path) -> None:
    for job_data in load(path)["jobs"].values():
        for step in job_data["steps"]:
            if str(step.get("uses", "")).startswith("actions/checkout@"):
                assert step["with"]["persist-credentials"] is False


def test_required_check_names_exist() -> None:
    for file_name, names in REQUIRED_CHECKS.items():
        assert names <= set(load(WORKFLOWS / file_name)["jobs"])


def test_checks_run_on_prs_to_dev_and_main_and_on_pushes_to_dev() -> None:
    on = triggers(load(CHECKS))
    assert set(on["pull_request"]["branches"]) == {"dev", "main"}
    assert on["push"]["branches"] == ["dev"]
    # No path filter: a skipped workflow would leave a required check pending forever.
    assert "paths" not in on["pull_request"] and "paths-ignore" not in on["pull_request"]


def test_quality_job_uses_the_dockerfile_image() -> None:
    assert job(CHECKS, "quality")["container"]["image"] == dockerfile_image()


def test_quality_job_runs_exactly_the_local_check_commands() -> None:
    assert run_steps(job(CHECKS, "quality")) == CHECK_COMMANDS


def test_pip_cache_key_follows_the_pins_and_the_base_image() -> None:
    cache = next(
        step
        for step in job(CHECKS, "quality")["steps"]
        if str(step.get("uses", "")).startswith("actions/cache@")
    )
    key = cache["with"]["key"]
    digest = dockerfile_image().split("@sha256:")[1]
    assert digest[:8] in key, "bump the cache key with the base image digest"
    for name in ("requirements.txt", "requirements-dev.txt", "constraints.txt", "pyproject.toml"):
        assert f"'{name}'" in key


def test_secret_scan_reads_the_full_history_and_redacts() -> None:
    secret_scan = job(CHECKS, "secret-scan")
    checkout = secret_scan["steps"][0]
    assert checkout["with"]["fetch-depth"] == 0
    command = " ".join(run_steps(secret_scan))
    assert gitleaks_ref() in command
    for option in ("--network none", ":/repo:ro", "--all", "--redact"):
        assert option in command


def test_local_check_command_matches_ci() -> None:
    expected = " && ".join(CHECK_COMMANDS)
    commands = [line for line in joined_lines(INFRA_README) if f"{PYTHON_IMAGE}@" in line]
    assert any(expected in line and dockerfile_image() in line for line in commands)


@pytest.mark.parametrize("path", DOCS_WITH_COMMANDS, ids=lambda p: p.name)
def test_documented_docker_commands_use_full_digests(path: Path) -> None:
    for line in joined_lines(path):
        if "docker run" not in line:
            continue
        if PYTHON_IMAGE in line:
            assert dockerfile_image() in line, f"use the full digest: {line.strip()[:80]}"
        if GITLEAKS_IMAGE in line:
            assert gitleaks_ref() in line, f"use the full digest: {line.strip()[:80]}"


def test_compose_workflow_has_an_analyze_smoke_step() -> None:
    commands = " ".join(run_steps(job(COMPOSE_WORKFLOW, "compose-health")))
    assert "http://127.0.0.1:8000/analyze" in commands
    assert "requires_analyst_approval == true" in commands
    sample = re.search(r"@(data/samples/\S+\.json)", commands)
    assert sample and (ROOT / sample.group(1)).is_file()


def test_compose_health_runs_on_prs_to_dev_and_main() -> None:
    on = triggers(load(COMPOSE_WORKFLOW))
    assert set(on["pull_request"]["branches"]) == {"dev", "main"}
    assert on["push"]["branches"] == ["dev"]


def test_pr_template_lists_the_process() -> None:
    text = PR_TEMPLATE.read_text(encoding="utf-8")
    for expected in (
        "`dev`",
        "`main`",
        "CONTRIBUTING.md",
        "quality",
        "secret-scan",
        "compose-health",
    ):
        assert expected in text
