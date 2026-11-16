"""Docker files (S6-01 #56, S6-02 #57), checked without Docker.

These tests only read files: they never build an image, start a container,
a subprocess or a network call. The real start-up is proven by the
GitHub Actions workflow .github/workflows/docker-compose.yml.
"""

import re
from pathlib import Path
from typing import Any

import pytest
import yaml
from starlette.routing import Route

from api.main import app
from api.settings import Settings

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ROOT / "compose.yaml"
DOCKERFILE = ROOT / "Dockerfile"
DOCKERIGNORE = ROOT / ".dockerignore"
ENV_EXAMPLE = ROOT / ".env.example"
REQUIREMENTS = ROOT / "requirements.txt"
CONSTRAINTS = ROOT / "constraints.txt"

# ${NAME} or ${NAME:-default} in compose.yaml
COMPOSE_VARIABLE = re.compile(r"\$\{([A-Z_][A-Z0-9_]*)(?::?-[^}]*)?\}")
# Same, but captures the fallback default: ${NAME:-default}
COMPOSE_VARIABLE_DEFAULT = re.compile(r"\$\{([A-Z_][A-Z0-9_]*):-([^}]*)\}")
# The URL inside a "python -c urllib.request.urlopen('...')" health check
HEALTH_URL = re.compile(r"urlopen\('(http://[^']+)'")
# A line pinned with ==, as in requirements.txt or constraints.txt
PINNED_PACKAGE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([^\s;#]+)")
SECRET_WORDS = ("KEY", "TOKEN", "SECRET", "PASSWORD")
# The only variables ui is allowed to receive (src/ui/helpers.py): no env_file,
# so a future LLM_API_KEY (or any other backend secret) never reaches it.
UI_ENVIRONMENT_VARIABLES = {
    "API_URL",
    "MAX_ALERT_BYTES",
    "MAX_CHAT_BYTES",
    "ANALYZE_TIMEOUT_SECONDS",
}


def load_compose() -> dict[str, Any]:
    """Parse compose.yaml with the safe YAML loader."""
    data = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def env_example_values() -> dict[str, str]:
    """Return the active (not commented) NAME=value lines of .env.example."""
    values = {}
    for line in ENV_EXAMPLE.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            name, _, value = line.partition("=")
            values[name.strip()] = value.strip()
    return values


def compose_variable_defaults() -> dict[str, str]:
    """Return the ${NAME:-default} fallback values used in compose.yaml."""
    return dict(COMPOSE_VARIABLE_DEFAULT.findall(COMPOSE.read_text(encoding="utf-8")))


def normalize_package_name(name: str) -> str:
    """pip treats "-" and "_" as the same separator, case-insensitively."""
    return name.lower().replace("_", "-")


def pinned_packages(path: Path) -> dict[str, str]:
    """Return the {name: version} pins (==) of a requirements/constraints file."""
    pins: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        match = PINNED_PACKAGE.match(line.strip())
        if match:
            pins[normalize_package_name(match.group(1))] = match.group(2)
    return pins


def health_url(service: str) -> str:
    """Return the URL called by the health check of one compose service."""
    test = load_compose()["services"][service]["healthcheck"]["test"]
    assert test[0] == "CMD"
    match = HEALTH_URL.search(" ".join(test))
    assert match is not None
    return match.group(1)


def test_compose_has_the_api_and_ui_services() -> None:
    services = load_compose()["services"]
    assert set(services) == {"api", "ui"}


def test_every_compose_variable_exists_in_env_example() -> None:
    used = set(COMPOSE_VARIABLE.findall(COMPOSE.read_text(encoding="utf-8")))
    assert used, "compose.yaml should use at least one variable"
    assert used <= set(env_example_values())


def test_env_example_uses_the_fake_engines_and_no_secret() -> None:
    values = env_example_values()
    assert values["PIPELINE"] == "fake"
    assert values["RETRIEVER"] == "fake"
    for name, value in values.items():
        if any(word in name for word in SECRET_WORDS):
            assert value == "", f"{name} must stay empty in .env.example"


def test_api_health_check_calls_a_real_api_route() -> None:
    url = health_url("api")
    assert url.startswith("http://127.0.0.1:8000/")
    path = url.removeprefix("http://127.0.0.1:8000")
    get_routes = {r.path for r in app.routes if isinstance(r, Route) and "GET" in (r.methods or ())}
    assert path in get_routes


def test_ui_health_check_calls_the_streamlit_health_route() -> None:
    assert health_url("ui") == "http://127.0.0.1:8501/_stcore/health"


@pytest.mark.parametrize("service", ["api", "ui"])
def test_health_check_timings(service: str) -> None:
    check = load_compose()["services"][service]["healthcheck"]
    for key in ("interval", "timeout", "retries", "start_period"):
        assert key in check


def test_ui_waits_for_a_healthy_api_and_calls_it_by_service_name() -> None:
    ui = load_compose()["services"]["ui"]
    assert ui["depends_on"]["api"]["condition"] == "service_healthy"
    assert ui["environment"]["API_URL"] == "http://api:8000"


@pytest.mark.parametrize("service", ["api", "ui"])
def test_ports_are_published_on_localhost_only(service: str) -> None:
    ports = load_compose()["services"][service]["ports"]
    assert ports
    for port in ports:
        assert str(port).startswith("127.0.0.1:")


def test_api_env_file_is_optional() -> None:
    # A fresh clone must start even before .env is created (Compose 2.24+).
    assert load_compose()["services"]["api"]["env_file"] == [{"path": ".env", "required": False}]


def test_ui_has_no_env_file_and_only_its_own_variables() -> None:
    # ui must never load the whole .env (a future LLM_API_KEY must stay on api only).
    ui = load_compose()["services"]["ui"]
    assert "env_file" not in ui
    names = set(ui["environment"])
    assert names == UI_ENVIRONMENT_VARIABLES
    for name in names:
        assert not any(word in name.upper() for word in SECRET_WORDS), name


def test_ui_environment_defaults_match_the_api_settings_defaults() -> None:
    # ui's own pre-check (src/ui/helpers.py) must use the same limits as the API.
    defaults = compose_variable_defaults()
    settings = Settings()
    assert int(defaults["MAX_ALERT_BYTES"]) == settings.max_alert_bytes
    assert int(defaults["MAX_CHAT_BYTES"]) == settings.max_chat_bytes
    assert float(defaults["ANALYZE_TIMEOUT_SECONDS"]) == settings.analyze_timeout_seconds


def test_only_api_builds_the_shared_image() -> None:
    services = load_compose()["services"]
    assert services["api"]["build"] == "."
    assert "build" not in services["ui"]
    assert services["api"]["image"] == services["ui"]["image"] == "soc-rag-assistant:local"
    assert services["ui"]["pull_policy"] == "never"


def test_dockerfile_base_image_is_pinned_to_a_patch_version() -> None:
    lines = DOCKERFILE.read_text(encoding="utf-8").splitlines()
    froms = [line.split()[1] for line in lines if line.startswith("FROM ")]
    assert len(froms) == 1
    # Example: python:3.12.16-slim-trixie (not "latest", not "3.12-slim").
    assert re.fullmatch(r"python:3\.\d+\.\d+-slim-[a-z]+(@sha256:[0-9a-f]{64})?", froms[0])


def test_dockerfile_runs_as_a_non_root_user() -> None:
    lines = DOCKERFILE.read_text(encoding="utf-8").splitlines()
    users = [line.split()[1] for line in lines if line.startswith("USER ")]
    assert users, "the Dockerfile must switch to a normal user"
    assert users[-1] not in {"root", "0"}


def test_dockerfile_bakes_no_secret() -> None:
    for line in DOCKERFILE.read_text(encoding="utf-8").splitlines():
        if line.startswith(("ENV ", "ARG ")):
            assert not any(word in line.upper() for word in SECRET_WORDS), line


def test_dockerignore_keeps_venv_git_and_env_out() -> None:
    entries = set(DOCKERIGNORE.read_text(encoding="utf-8").splitlines())
    assert {".venv", ".git", ".env", ".env.*"} <= entries


def test_dockerignore_excludes_secrets_in_every_folder() -> None:
    # Without "**/" a .dockerignore pattern only matches at the repo root.
    entries = set(DOCKERIGNORE.read_text(encoding="utf-8").splitlines())
    assert {"**/.env", "**/*.pem"} <= entries


def test_dockerignore_excludes_generated_data() -> None:
    # Downloaded sources and the built ChromaDB index stay out of the build (ADR-002).
    entries = set(DOCKERIGNORE.read_text(encoding="utf-8").splitlines())
    assert {"data/sources", "data/normalized", "data/chunks", "data/index"} <= entries


def test_env_example_has_no_vector_store_server() -> None:
    # ChromaDB is embedded in the Python process (ADR-002): there is no server to point to.
    assert "VECTOR_STORE_" not in ENV_EXAMPLE.read_text(encoding="utf-8")


def test_constraints_cover_every_pinned_requirement() -> None:
    # constraints.txt must stay in sync with requirements.txt (see infra/README.md).
    required = pinned_packages(REQUIREMENTS)
    locked = pinned_packages(CONSTRAINTS)
    assert required, "requirements.txt should pin at least one package with =="
    for name, version in required.items():
        assert name in locked, (
            f"{name} missing from constraints.txt: regenerate constraints.txt (see infra/README)"
        )
        assert locked[name] == version, (
            f"{name}=={version} in requirements.txt but {name}=={locked[name]} in constraints.txt: "
            "regenerate constraints.txt (see infra/README)"
        )
