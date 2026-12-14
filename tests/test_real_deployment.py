"""Offline deployment tests. Docker lifecycle calls and inference assets are synthetic."""

import asyncio
import hashlib
import json
import os
import shlex
import stat
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest
import yaml

from api.settings import load_settings
from knowledge_base import paths
from retrieval.dense import load_active_index
from scripts import real_ingress, real_prepare
from scripts.real_api_entrypoint import consume_guard

ROOT = Path(__file__).resolve().parents[1]
FILE = ROOT / "compose.real.yaml"
PROJECT = "soc-rag-assistant-real"
LLM = (
    "ghcr.io/ggml-org/llama.cpp@"
    "sha256:7751a6c0dc3d019c231d42678abbb0fac1a13a24c17c956109ed27533139f280"
)


def load_yaml(path: Path) -> dict[str, Any]:
    result = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(result, dict)
    return result


def test_compose_topology_and_hardening() -> None:
    compose = load_yaml(FILE)
    services = compose["services"]
    assert compose["name"] == PROJECT
    assert set(services) == {"prepare", "api", "llm", "ui", "ingress"}
    assert compose["networks"]["backend"] == {
        "driver": "bridge",
        "internal": True,
        "enable_ipv6": False,
        "driver_opts": {"com.docker.network.bridge.gateway_mode_ipv4": "isolated"},
    }
    api, ui, llm, ingress, prepare = (
        services[k] for k in ("api", "ui", "llm", "ingress", "prepare")
    )
    assert api["networks"] == ui["networks"] == ["backend"]
    assert ingress["networks"] == ["backend", "ingress"]
    assert ingress["sysctls"] == {"net.ipv4.ip_forward": "0"}
    assert ingress["ports"] == ["127.0.0.1:8000:8000", "127.0.0.1:8501:8501"]
    assert "volumes" not in ingress and "volumes" not in ui
    assert set(ingress["depends_on"]) == {"api", "ui"}
    assert all(d["condition"] == "service_healthy" for d in ingress["depends_on"].values())
    assert api["depends_on"] == {"prepare": {"condition": "service_completed_successfully"}}
    assert llm["depends_on"] == {"api": {"condition": "service_started"}}
    assert llm["network_mode"] == "service:api"
    assert prepare["network_mode"] == "none"
    assert prepare["cap_add"] == ["DAC_OVERRIDE", "CHOWN"]
    assert llm["image"] == LLM
    assert llm["user"].startswith("${SOC_REAL_UID:")
    assert llm["volumes"] == [prepare["volumes"][0]]
    for mount in prepare["volumes"]:
        if mount["type"] == "bind":
            assert mount["read_only"] and not mount["bind"]["create_host_path"]
    assert set(compose["volumes"]) == {"reference", "runtime"}
    assert api["volumes"][1]["read_only"]
    assert api["volumes"][1]["target"] == "/app/data"
    assert llm["cpus"] == 6 and llm["mem_limit"] == llm["memswap_limit"] == "5g"
    assert llm["command"] == [
        "-m",
        f"/models/{real_prepare.MODEL_NAME}",
        "--alias",
        "qwen3-4b-instruct-2507-q4-k-m",
        "--host",
        "127.0.0.1",
        "--port",
        "8080",
        "--ctx-size",
        "8192",
        "--parallel",
        "1",
        "--threads",
        "6",
        "--cache-ram",
        "0",
        "--no-context-shift",
        "--offline",
        "--no-webui",
        "--log-disable",
        "--no-warmup",
    ]
    for service in (api, ui, ingress):
        assert service["dns"] == ["127.0.0.1"]
        assert service["dns_opt"] == ["timeout:1", "attempts:1"]
        assert service["user"] == "10001:10001"
    for name, service in services.items():
        assert service["restart"] == "no" and service["pull_policy"] == "never"
        assert service["read_only"] and service["cap_drop"] == ["ALL"]
        assert service["security_opt"] == ["no-new-privileges:true"]
        assert not {"env_file", "privileged", "build", "devices"} & set(service)
        if name != "ingress":
            assert "ports" not in service


def test_settings_work_with_the_real_application_and_ui() -> None:
    services = load_yaml(FILE)["services"]
    api_environment = services["api"]["environment"]
    assert api_environment["REAL_REPORT_GENERATION"] == "${SOC_REAL_REPORT_GENERATION:-full}"
    assert api_environment["REAL_E2E_CAPTURE"] == "${SOC_REAL_E2E_CAPTURE:-0}"
    settings = load_settings(
        {**api_environment, "REAL_REPORT_GENERATION": "full", "REAL_E2E_CAPTURE": "0"}
    )
    real = settings.real_analysis
    assert settings.analysis_mode == "real" and real is not None
    assert api_environment["RETRIEVER"] == "dense"
    assert real.report_generation == "full"
    assert real.e2e_capture_enabled is False
    assert (real.provider.provider, real.provider.base_url) == (
        "llama_cpp",
        "http://127.0.0.1:8080/v1",
    )
    assert real.provider.model == "qwen3-4b-instruct-2507-q4-k-m"
    assert (real.context_tokens, real.provider.max_output_tokens) == (8192, 2048)
    assert (
        real.provider.timeout_seconds,
        real.timeout_seconds,
        real.readiness_timeout_seconds,
    ) == (
        300,
        330,
        120,
    )
    assert real.index_root == Path("/runtime/index")
    assert real.embedding_cache == Path("/app/data/embedding")
    env = services["ui"]["environment"]
    assert env["API_URL"] == "http://api:8000"
    assert env["STREAMLIT_BROWSER_GATHER_USAGE_STATS"] == "false"
    output = subprocess.check_output(
        [sys.executable, "-c", "from ui.helpers import TIMEOUT_SECONDS; print(TIMEOUT_SECONDS)"],
        env={**os.environ, **env, "PYTHONPATH": str(ROOT / "src")},
        text=True,
    )
    assert float(output.strip()) == 335


def test_default_compose_keeps_the_fake_entrypoints() -> None:
    fake = load_yaml(ROOT / "compose.yaml")["services"]
    assert set(fake) == {"api", "ui"}
    assert fake["api"]["environment"] == {
        "PIPELINE": "${PIPELINE:-fake}",
        "RETRIEVER": "${RETRIEVER:-fake}",
    }
    assert fake["api"]["command"][0] == "uvicorn"
    assert fake["ui"]["command"][0] == "streamlit"
    assert {fake["api"]["image"], fake["ui"]["image"]} == {"soc-rag-assistant:local"}


@pytest.fixture
def assets(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Path]:
    data = tmp_path / "data"
    canonical = paths.DATA
    attack_manifest = load_yaml(paths.MITRE_SOURCE_MANIFEST)
    sigma_manifest = load_yaml(next(paths.SIGMA_SOURCE_ROOT.glob("*/manifest.yml")))
    for key in (
        "DATA",
        "SOURCES",
        "NORMALIZED",
        "CHUNKS",
        "INDEX",
        "ACTIVE_INDEX",
        "MITRE_SOURCE_DIR",
        "MITRE_SOURCE",
        "MITRE_SOURCE_MANIFEST",
        "SIGMA_SOURCE_ROOT",
        "NORMALIZED_MITRE",
        "NORMALIZED_SIGMA",
        "ATTACK_CHUNKS",
        "SIGMA_CHUNKS",
    ):
        monkeypatch.setattr(paths, key, data / getattr(paths, key).relative_to(canonical))

    paths.MITRE_SOURCE_DIR.mkdir(parents=True)
    corpus = (ROOT / "tests/fixtures/synthetic_attack_stix.json").read_bytes()
    paths.MITRE_SOURCE.write_bytes(corpus)
    digest = hashlib.sha256(corpus).hexdigest()
    attack_manifest["artifacts"][0].update(sha256=digest, size_bytes=len(corpus))
    paths.MITRE_SOURCE_MANIFEST.write_text(yaml.safe_dump(attack_manifest), encoding="utf-8")

    revision = sigma_manifest["source_revision"]
    sigma = paths.sigma_source_dir(revision)
    sigma.mkdir(parents=True)
    rule = b"synthetic rule"
    (sigma / "synthetic.yml").write_bytes(rule)
    sigma_manifest["artifacts"] = [
        {
            "path": "synthetic.yml",
            "url": "https://raw.githubusercontent.com/SigmaHQ/sigma/synthetic.yml",
            "sha256": hashlib.sha256(rule).hexdigest(),
        }
    ]
    (sigma / "manifest.yml").write_text(yaml.safe_dump(sigma_manifest), encoding="utf-8")

    row = b'{"test":true}\n'
    for file in (
        paths.NORMALIZED_MITRE,
        paths.NORMALIZED_SIGMA,
        paths.ATTACK_CHUNKS,
        paths.SIGMA_CHUNKS,
    ):
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(row)
    version = "idx-synthetic"
    index = paths.index_dir(version)
    (index / "chroma").mkdir(parents=True)
    (index / "chroma/chroma.sqlite3").write_bytes(b"test storage")
    pointer = {
        "index_version": version,
        "collection": "test",
        "status": "active_full",
        "built_at_utc": "2026-12-04T12:00:00+00:00",
        "index_dir": str(index),
    }
    paths.ACTIVE_INDEX.write_text(json.dumps(pointer), encoding="utf-8")
    vector_store = {
        "collection": "test",
        "distance": "cosine",
        "count": 2,
        "backend": "chromadb",
        "persistence_path": str(index / "chroma"),
    }
    chunks = {
        "files": {
            key: {"count": 1, "sha256": hashlib.sha256(row).hexdigest()}
            for key in ("attack", "sigma")
        },
        "sha256": hashlib.sha256(row * 2).hexdigest(),
    }
    manifest = {
        **pointer,
        "chunk_schema_version": "2",
        "embedding": {"model_id": "all-MiniLM-L6-v2", "dimension": 384},
        "vector_store": vector_store,
        "smoke_tests": {"passed": True},
        "chunks": chunks,
        "sources": {
            "mitre_attack_enterprise": {"source_version": "20.0", "source_sha256": digest},
            "sigmahq_sigma": {"source_revision": revision, "rule_count": 1},
        },
        "sigma_content": {"status": "full", "full_count": 1, "rule_count": 1},
    }
    (index / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

    model, embedding, runtime, reference = (
        tmp_path / path for path in (real_prepare.MODEL_NAME, "embedding", "runtime", "reference")
    )
    model.write_bytes(b"synthetic model")
    for directory in (embedding / "onnx", runtime, reference):
        directory.mkdir(parents=True)
    (embedding / "onnx/model.onnx").write_bytes(b"synthetic encoder")
    verify_model = real_prepare.verify_model
    model_digest = hashlib.sha256(model.read_bytes()).hexdigest()
    monkeypatch.setattr(real_prepare, "verify_model", lambda path: verify_model(path, model_digest))
    monkeypatch.setattr(real_prepare, "MiniLmEmbedder", FakeMiniLm)
    return {"runtime": runtime, "reference": reference, "model": model, "embedding": embedding}


class FakeMiniLm:
    model_id = "all-MiniLM-L6-v2"
    dimension = 384

    def __init__(self, *, offline_cache: Path) -> None:
        assert (offline_cache / "onnx/model.onnx").read_bytes() == b"synthetic encoder"


def test_verify_pinned_model_checksum(tmp_path: Path) -> None:
    assert (
        real_prepare.MODEL_SHA256
        == "3605803b982cb64aead44f6c1b2ae36e3acdb41d8e46c8a94c6533bc4c67e597"
    )
    model = tmp_path / "model.gguf"
    with pytest.raises(FileNotFoundError):
        real_prepare.verify_model(model)
    model.write_bytes(b"synthetic weights")
    digest = hashlib.sha256(model.read_bytes()).hexdigest()
    real_prepare.verify_model(model, digest)
    with pytest.raises(real_prepare.PreparationError, match="SHA-256 mismatch"):
        real_prepare.verify_model(model)
    alias = tmp_path / "symlink.gguf"
    alias.symlink_to(model)
    with pytest.raises(real_prepare.PreparationError, match="Unsafe path"):
        real_prepare.verify_model(alias, digest)
    model.write_bytes(b"")
    with pytest.raises(real_prepare.PreparationError, match="nonempty file"):
        real_prepare.verify_model(model, digest)


def snapshot(root: Path) -> dict[Path, tuple[bytes, int, int]]:
    return {
        file.relative_to(root): (
            file.read_bytes(),
            stat.S_IMODE(file.stat().st_mode),
            file.stat().st_ino,
        )
        for file in root.rglob("*")
        if file.is_file()
    }


def run_prepare(assets: dict[str, Path]) -> None:
    real_prepare.prepare(**assets, owner=(os.getuid(), os.getgid()))


def test_preparation_preserves_inputs_and_creates_independent_writable_state(
    assets: dict[str, Path],
) -> None:
    originals = snapshot(paths.DATA)
    model_mode = assets["model"].stat().st_mode
    run_prepare(assets)
    assert snapshot(paths.DATA) == originals
    assert assets["model"].stat().st_mode == model_mode
    runtime_index = assets["runtime"] / "index"
    reference_index = assets["reference"] / "index"
    selection = load_active_index(index_root=runtime_index)
    for index_root, dir_mode, file_mode in (
        (runtime_index, 0o700, 0o600),
        (reference_index, 0o555, 0o444),
    ):
        index_dir = index_root / selection.index_version
        database = index_dir / "chroma/chroma.sqlite3"
        assert stat.S_IMODE(index_dir.stat().st_mode) == dir_mode
        assert stat.S_IMODE(database.stat().st_mode) == file_mode
        assert not database.samefile(
            paths.INDEX / selection.index_version / "chroma/chroma.sqlite3"
        )
        assert database.read_bytes() == b"test storage"
    assert (runtime_index / "ACTIVE.json").stat().st_uid == os.getuid()
    (selection.chroma_dir / "chroma.sqlite3").write_bytes(b"runtime only")
    assert snapshot(paths.DATA) == originals


@pytest.mark.parametrize("damage", ["model", "corpus", "chunks", "symlink", "copy"])
def test_preparation_fails_closed(
    assets: dict[str, Path],
    monkeypatch: pytest.MonkeyPatch,
    damage: str,
) -> None:
    if damage == "model":
        assets["model"].write_bytes(b"corrupted model")
    elif damage == "corpus":
        paths.MITRE_SOURCE.write_bytes(b"corrupted corpus")
    elif damage == "chunks":
        paths.ATTACK_CHUNKS.write_bytes(b"corrupted chunks")
    elif damage == "symlink":
        (paths.CHUNKS / "unsafe").symlink_to(assets["model"])
    else:

        def copy_failure(source: Path, target: Path, mode: int) -> None:
            raise OSError("interrupted copy")

        monkeypatch.setattr(real_prepare, "copy_file", copy_failure)
    with pytest.raises((RuntimeError, OSError)):
        run_prepare(assets)
    assert not (assets["runtime"] / real_prepare.PREPARED).exists()
    with pytest.raises(RuntimeError, match="Missing or invalid"):
        consume_guard(assets["runtime"])
    with pytest.raises(real_prepare.PreparationError, match="already initialized"):
        run_prepare(assets)


def test_preparation_rejects_reused_aliased_or_nonempty_volumes(assets: dict[str, Path]) -> None:
    with pytest.raises(real_prepare.PreparationError, match="distinct"):
        run_prepare({**assets, "reference": assets["runtime"]})
    (assets["runtime"] / "unrelated").write_text("preserve", encoding="utf-8")
    with pytest.raises(real_prepare.PreparationError, match="already initialized"):
        run_prepare(assets)
    assert (assets["runtime"] / "unrelated").read_text(encoding="utf-8") == "preserve"


def test_guard_is_single_use_even_with_concurrent_starts(assets: dict[str, Path]) -> None:
    run_prepare(assets)
    runtime = assets["runtime"]

    def start() -> str:
        try:
            consume_guard(runtime)
        except RuntimeError as exc:
            return str(exc)
        return "allowed"

    with ThreadPoolExecutor(max_workers=2) as workers:
        results = list(workers.map(lambda _: start(), range(2)))
    assert results.count("allowed") == 1
    assert any("already consumed" in result for result in results)
    marker = runtime / real_prepare.GUARD_DIR / real_prepare.STARTED
    assert marker.read_bytes() == b"started\n"
    with pytest.raises(real_prepare.PreparationError, match="already initialized"):
        run_prepare(assets)
    with pytest.raises(RuntimeError, match="already consumed"):
        consume_guard(runtime)
    assert marker.read_bytes() == b"started\n"


@pytest.mark.parametrize("damage", ["missing", "duplicate", "wrong model", "incomplete index"])
def test_guard_rejects_bad_preparation(assets: dict[str, Path], damage: str) -> None:
    run_prepare(assets)
    runtime = assets["runtime"]
    receipt = runtime / real_prepare.PREPARED
    if damage == "missing":
        receipt.unlink()
    elif damage == "incomplete index":
        (runtime / "index/idx-synthetic/chroma/chroma.sqlite3").unlink()
    else:
        receipt.chmod(0o600)
        receipt.write_text(
            '{"version":1,"version":1}'
            if damage == "duplicate"
            else json.dumps(
                {"version": 1, "model_sha256": "wrong", "index_version": "idx-synthetic"}
            ),
            encoding="utf-8",
        )
    with pytest.raises(RuntimeError, match="Missing or invalid"):
        consume_guard(runtime)
    assert not (runtime / real_prepare.GUARD_DIR / real_prepare.STARTED).exists()


def test_ingress_forwards_bytes_and_half_closes_in_both_directions() -> None:
    assert real_ingress.DESTINATIONS == {8000: ("api", 8000), 8501: ("ui", 8501)}

    async def exercise() -> None:
        finished = asyncio.Event()
        relay_finished = asyncio.Event()

        async def upstream(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                writer.write(b"upgrade")
                await writer.drain()
                assert await reader.read() == b"client frames"
                writer.write(b"server frames")
                await writer.drain()
                writer.write_eof()
                finished.set()
            finally:
                await real_ingress.close_writer(writer)

        async def proxy(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            await real_ingress.relay(reader, writer, ("127.0.0.1", backend_port))
            relay_finished.set()

        async with await asyncio.start_server(upstream, "127.0.0.1", 0) as backend:
            backend_port = int(backend.sockets[0].getsockname()[1])
            async with await asyncio.start_server(proxy, "127.0.0.1", 0) as ingress:
                reader, writer = await asyncio.open_connection(
                    "127.0.0.1", int(ingress.sockets[0].getsockname()[1])
                )
                try:
                    assert await reader.readexactly(7) == b"upgrade"
                    writer.write(b"client frames")
                    await writer.drain()
                    writer.write_eof()
                    assert await reader.read() == b"server frames"
                    await finished.wait()
                    await relay_finished.wait()
                finally:
                    await real_ingress.close_writer(writer)

    asyncio.run(asyncio.wait_for(exercise(), timeout=5))


def test_ingress_bounds_connect_and_releases_connection(monkeypatch: pytest.MonkeyPatch) -> None:
    async def slow_connect(*args: object, **kwargs: object) -> Any:
        await asyncio.Event().wait()

    async def exercise() -> None:
        connect = asyncio.open_connection
        monkeypatch.setattr(asyncio, "open_connection", slow_connect)
        monkeypatch.setattr(real_ingress, "CONNECT_TIMEOUT", 0.1)

        async def handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            await real_ingress.relay(reader, writer, ("api", 8000))

        async with await asyncio.start_server(handler, "127.0.0.1", 0) as server:
            reader, writer = await connect("127.0.0.1", int(server.sockets[0].getsockname()[1]))
            try:
                assert await asyncio.wait_for(reader.read(), timeout=2) == b""
            finally:
                await real_ingress.close_writer(writer)

    asyncio.run(exercise())


def test_ingress_bounds_admission_and_shuts_down_with_open_connections(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def exercise() -> None:
        start_server = asyncio.start_server
        ingress_listener: asyncio.Future[asyncio.Server] = asyncio.Future()
        upstream_disconnected = asyncio.Event()

        async def upstream(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                writer.write(b"admitted")
                await writer.drain()
                assert await reader.read() == b""
                upstream_disconnected.set()
            finally:
                await real_ingress.close_writer(writer)

        async def capture_listener(
            callback: Any, host: str, port: int, **kwargs: Any
        ) -> asyncio.Server:
            listener = await start_server(callback, "127.0.0.1", port, **kwargs)
            ingress_listener.set_result(listener)
            return listener

        async with await start_server(upstream, "127.0.0.1", 0) as backend:
            backend_port = int(backend.sockets[0].getsockname()[1])
            monkeypatch.setattr(real_ingress, "DESTINATIONS", {0: ("127.0.0.1", backend_port)})
            monkeypatch.setattr(real_ingress, "MAX_CONNECTIONS", 1)
            monkeypatch.setattr(asyncio, "start_server", capture_listener)
            stop = asyncio.Event()
            task = asyncio.create_task(real_ingress.serve(stop))
            listener = await ingress_listener
            ingress_port = int(listener.sockets[0].getsockname()[1])
            reader, writer = await asyncio.open_connection("127.0.0.1", ingress_port)
            try:
                assert await reader.readexactly(8) == b"admitted"
                rejected_reader, rejected_writer = await asyncio.open_connection(
                    "127.0.0.1", ingress_port
                )
                try:
                    assert await rejected_reader.read() == b""
                finally:
                    await real_ingress.close_writer(rejected_writer)
                stop.set()
                await task
                assert await reader.read() == b""
                await upstream_disconnected.wait()
            finally:
                stop.set()
                await real_ingress.close_writer(writer)

    asyncio.run(asyncio.wait_for(exercise(), timeout=5))


@pytest.fixture
def docker_stub(tmp_path: Path) -> tuple[Path, Path, Path]:
    # Execute the production shell with a fake Docker CLI and an isolated lock inode.
    shell = (ROOT / "scripts/real_runtime.sh").read_text(encoding="utf-8")
    runtime = tmp_path / "real_runtime.sh"
    runtime.write_text(
        shell.replace("/run/lock/soc-rag-assistant-real", str(tmp_path / "lock")), encoding="utf-8"
    )
    log = tmp_path / "docker.log"
    scenario = tmp_path / "condition"
    docker = tmp_path / "docker"
    docker.write_text(
        f"""#!/usr/bin/env bash
set -eu
[[ -z "${{COMPOSE_PROJECT_NAME:-}}${{DOCKER_HOST:-}}${{HOST_SECRET:-}}" ]]
printf '%s\\n' "$*" >> '{log}'
shift 4
scenario=$(cat '{scenario}')
case "$*" in
    'volume ls '*) printf '%s\\n' {PROJECT}_reference {PROJECT}_runtime unrelated_runtime ;;
    'volume inspect '*) key=${{@: -1}}; printf '%s/%s\\n' "{PROJECT}" "${{key##*_}}"
        [[ $scenario != inspect-error ]]
        ;;
    'compose '*' down --timeout 20') [[ $scenario != down-error ]] ;;
    'ps --all '*) if [[ $scenario == leftover ]]; then printf 'container-id\\n'; fi
        [[ $scenario != ps-error ]]
        ;;
    'volume rm '*) [[ $scenario != rm-error ]] ;;
    *) exit 90 ;;
esac
""",
        encoding="utf-8",
    )
    docker.chmod(0o700)
    return runtime, log, scenario


def lifecycle(
    docker_stub: tuple[Path, Path, Path], command: str, condition: str
) -> subprocess.CompletedProcess[str]:
    runtime, _, scenario = docker_stub
    scenario.write_text(condition, encoding="utf-8")
    return subprocess.run(
        ["bash", str(runtime), command],
        env={
            **os.environ,
            "PATH": f"{runtime.parent}:{os.environ['PATH']}",
            "COMPOSE_PROJECT_NAME": "fake-project",
            "DOCKER_HOST": "tcp://elsewhere:2375",
            "HOST_SECRET": "secret",
        },
        check=False,
        capture_output=True,
        text=True,
    )


@pytest.mark.parametrize("condition", ["inspect-error", "down-error", "ps-error", "leftover"])
def test_recovery_keeps_state_when_shutdown_or_verification_fails(
    docker_stub: tuple[Path, Path, Path],
    condition: str,
) -> None:
    assert lifecycle(docker_stub, "recover", condition).returncode != 0
    assert "volume rm" not in docker_stub[1].read_text(encoding="utf-8")


def test_lifecycle_rejects_invalid_strategy_before_docker(
    docker_stub: tuple[Path, Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SOC_REAL_REPORT_GENERATION", "unknown")
    result = lifecycle(docker_stub, "start", "retained")
    assert result.returncode != 0
    assert result.stderr == "Report generation must be full or compact.\n"
    assert not docker_stub[1].exists()


def test_lifecycle_refuses_api_only_recovery_and_scopes_successful_cleanup(
    docker_stub: tuple[Path, Path, Path],
) -> None:
    assert lifecycle(docker_stub, "start", "retained").returncode != 0
    assert lifecycle(docker_stub, "restart-api", "retained").returncode != 0
    assert lifecycle(docker_stub, "shutdown", "retained").returncode == 0
    assert "volume rm" not in docker_stub[1].read_text(encoding="utf-8")
    assert lifecycle(docker_stub, "recover", "retained").returncode == 0
    commands = docker_stub[1].read_text(encoding="utf-8")
    down = f"--project-name {PROJECT}"
    assert down in commands and "--env-file /dev/null" in commands
    assert (
        commands.rindex("down --timeout 20")
        < commands.rindex("ps --all")
        < commands.index("volume rm")
    )
    deleted = [line.rsplit(" ", 1)[-1] for line in commands.splitlines() if "volume rm" in line]
    assert deleted == [f"{PROJECT}_reference", f"{PROJECT}_runtime"]
    # A random --config path can end in "up"; inspect arguments, not substrings.
    tokens = [shlex.split(line) for line in commands.splitlines()]
    assert all("prune" not in args and "up" not in args for args in tokens)
    assert "fake-project" not in commands
