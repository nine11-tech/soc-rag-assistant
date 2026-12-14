"""Offline regressions for the private capture and report renderer."""

import hashlib
import json
import os
import subprocess
from copy import deepcopy
from pathlib import Path
from typing import Any

import httpx
import pytest

from api.analyze import _RealProvider
from api.pipeline import FakePipeline
from api.schemas import RealPipelineVersion
from generation.provider import LlamaCppProvider, ProviderError, ProviderSettings
from generation.report import DETERMINISTIC_MODEL
from observability import e2e_capture
from scripts import run_e2e_verification as runner


def test_final_send_guard_blocks_request_after_capture_is_armed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(runner, "command", lambda *args: "")
    body = json.dumps({"source": "sysmon", "language": "both", "alert": {"EventID": 1}}).encode()
    with (
        httpx.Client(
            base_url=runner.ORIGIN,
            transport=httpx.MockTransport(
                lambda _: pytest.fail("Stopped run dispatched a request")
            ),
        ) as client,
        pytest.raises(RuntimeError, match="stop observed"),
    ):
        runner.run_scenario(
            client,
            "api",
            tmp_path,
            body,
            1,
            VERSION,
            before_dispatch=lambda: (_ for _ in ()).throw(RuntimeError("stop observed")),
        )
    assert (tmp_path / "dispatch.json").is_file()


def test_control_also_blocks_native_provider_entry_and_preserves_partial_capture(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import asyncio

    from api.schemas import IncidentReport

    monkeypatch.setattr(e2e_capture, "ROOT", tmp_path)
    key = "c" * 32
    directory = tmp_path / f"soc-e2e-{key}"
    directory.mkdir(mode=0o700)
    (directory / "armed").touch()
    (directory / "provider-forbidden.json").write_text(json.dumps({"input_hash": "a" * 64}))
    provider = LlamaCppProvider(
        ProviderSettings(provider="llama_cpp"),
        context_tokens=8192,
        transport=httpx.MockTransport(lambda _: pytest.fail("Native provider was called")),
    )
    with e2e_capture.capture(key):
        partial = json.loads((directory / "trace.json").read_text())
        assert partial["capture_complete"] is False
        with pytest.raises(ProviderError, match="disabled"):
            asyncio.run(
                _RealProvider(provider).generate(
                    system_prompt="trusted", data={}, output_model=IncidentReport
                )
            )
        assert (directory / "trace.json").is_file()
    trace = json.loads((directory / "trace.json").read_text())
    assert trace["forbid_provider"] is True
    assert trace["token_count_attempted"] is False


def test_resource_stop_can_read_checkpoint_from_durable_capture_after_api_stops(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from scripts import bounded_e2e as bounded

    volume = tmp_path / "runtime-volume"
    volume.mkdir()
    monkeypatch.setattr(e2e_capture, "ROOT", volume)
    key = "a" * 32
    directory = volume / f"soc-e2e-{key}"
    directory.mkdir(mode=0o700)
    (directory / "armed").touch()
    monkeypatch.setattr(
        bounded, "sample", lambda: {"available": 2 * bounded.GIB, "swap_used": 0, "groups": {}}
    )
    supervisor = bounded.Supervisor(tmp_path, "owned")
    monkeypatch.setattr(
        bounded,
        "containers",
        lambda **_: [{"Id": "api", "Config": {"Labels": {"soc.assistant.run": "owned"}}}],
    )
    stopped = []

    def stop(*args: str) -> str:
        assert (tmp_path / "stop.json").is_file()
        stopped.append(args)
        return ""

    monkeypatch.setattr(bounded, "docker", stop)
    with e2e_capture.capture(key):
        evidence = e2e_capture.current.get()
        assert evidence is not None
        evidence["provider_entered"] = True
        e2e_capture.checkpoint()
        supervisor.fail("oom")
        partial = json.loads((directory / "trace.json").read_text())
        assert partial["provider_entered"] is True and partial["capture_complete"] is False
        assert stopped == [("stop", "--time", "1", "api")]


def test_capture_requires_local_arm_and_can_only_be_claimed_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(e2e_capture, "ROOT", tmp_path)
    key = "a" * 32
    with e2e_capture.capture(key):
        assert e2e_capture.current.get() is None
    directory = tmp_path / f"soc-e2e-{key}"
    directory.mkdir(mode=0o700)
    (directory / "armed").touch()
    with e2e_capture.capture(key), e2e_capture.measure("embedding"):
        assert e2e_capture.current.get() is not None
    assert e2e_capture.current.get() is None
    evidence = json.loads((directory / "trace.json").read_bytes())
    assert evidence["timings"]["embedding"] >= 0
    assert "generation" not in evidence["timings"]
    with e2e_capture.capture(key):
        assert e2e_capture.current.get() is None


@pytest.mark.skipif(os.name == "nt", reason="Capture directories are guarded by POSIX permissions")
def test_capture_rejects_symlinked_or_shared_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(e2e_capture, "ROOT", tmp_path)
    key = "b" * 32
    target = tmp_path / "target"
    target.mkdir(mode=0o700)
    (target / "armed").touch()
    directory = tmp_path / f"soc-e2e-{key}"
    directory.symlink_to(target, target_is_directory=True)
    with e2e_capture.capture(key):
        assert e2e_capture.current.get() is None
    assert (target / "armed").exists()

    target.chmod(0o755)
    directory.unlink()
    target.rename(directory)
    with e2e_capture.capture(key):
        assert e2e_capture.current.get() is None
    assert (directory / "armed").exists()


def test_render_partial_evidence_preserves_review_notes(tmp_path: Path) -> None:
    report = tmp_path / "report.md"
    report.write_text(f"# Title\n{runner.START}\n{runner.END}\nKeep these notes\n", "utf-8")
    (tmp_path / "SC-02").mkdir()
    (tmp_path / "SC-02" / "dispatch.json").touch()
    runner.render_report(tmp_path, report)
    rendered = report.read_text("utf-8")
    assert "Keep these notes" in rendered
    assert "| SC-01 | — | Not attempted |" in rendered
    assert "| SC-02 | — | Incomplete attempt |" in rendered
    assert "SecOps FR/EN review and #65 remain pending" in rendered


VERSION = RealPipelineVersion(
    model_alias="test-model",
    prompt_version=runner.EXPECTED_PROMPT,
    corpus_version="20.0",
    index_version="idx-approved",
    index_status="active_full",
    retrieval_backend="dense",
)


@pytest.mark.parametrize(
    ("case", "outcome"),
    [
        ("deterministic", "abstained"),
        ("model-generated", "rejected"),
        ("generation-attempted", "rejected"),
        ("token-count-attempted", "rejected"),
        ("missing-generation-flag", "rejected"),
        ("non-200", "rejected"),
        ("timeout", "rejected"),
        ("missing-trace", "rejected"),
    ],
)
def test_control_response_acceptance(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str, outcome: str
) -> None:
    alert = {"Image": "schtasks.exe"}
    body = json.dumps({"source": "sysmon", "language": "both", "alert": alert}).encode()
    report = FakePipeline().analyze(alert, "both")
    model = VERSION.model_alias if case == "model-generated" else DETERMINISTIC_MODEL
    report.pipeline_version = report.pipeline_version.model_copy(
        update={
            "model": model,
            "prompt_version": VERSION.prompt_version,
            "corpus_version": VERSION.corpus_version,
        }
    )
    trace: dict[str, Any] = {
        "gate": {"sufficient": False},
        "retrieval": [],
        "timings": {"embedding": 0.1, "retrieval": 0.1, "validation": 0.1},
        "generation_attempted": case == "generation-attempted",
        "token_count_attempted": case == "token-count-attempted",
        "model_response_complete": case == "model-generated",
    }
    if case == "missing-generation-flag":
        trace.pop("generation_attempted")

    def command(*args: str) -> str:
        if "cat" not in args:
            return ""
        if case == "missing-trace":
            raise subprocess.CalledProcessError(1, args)
        return json.dumps(trace)

    def respond(request: httpx.Request) -> httpx.Response:
        assert request.method == "POST" and request.url.path == "/analyze"
        assert request.content == body and e2e_capture.HEADER in request.headers
        if case == "timeout":
            raise httpx.ReadTimeout("synthetic timeout", request=request)
        if case == "non-200":
            return httpx.Response(503, stream=httpx.ByteStream(b"unavailable"))
        return httpx.Response(200, stream=httpx.ByteStream(report.model_dump_json().encode()))

    monkeypatch.setattr(runner, "command", command)
    directory = tmp_path / runner.ABSTENTION_CONTROL
    directory.mkdir()
    with httpx.Client(base_url=runner.ORIGIN, transport=httpx.MockTransport(respond)) as client:
        assert runner.run_scenario(client, "api", directory, body, 1, VERSION) == outcome
    evidence = runner.read_json(directory / "raw_response.json")
    assert evidence["validation_outcome"] == outcome
    assert bool(evidence["error"]) is (outcome == "rejected")
    if case == "timeout":
        assert evidence["error"]["timeout"] is True
    if case == "missing-trace":
        assert evidence["error"]["capture_error"] == "CalledProcessError"


@pytest.mark.parametrize(
    ("field", "source", "error"),
    [
        ("api_image_id", None, "api_image_id"),
        ("llama_image", None, "llama_image"),
        ("llama_image_id", None, "llama_image_id"),
        ("embedding_onnx_sha256", None, "embedding_onnx_sha256"),
        ("index_version", None, "index_version"),
        ("index_manifest_sha256", None, "index_manifest_sha256"),
        ("corpus_sources", "mitre_attack_enterprise", "corpus_sources"),
        ("corpus_sources", "sigmahq_sigma", "corpus_sources"),
        ("attack_bundle_sha256", None, "Mounted ATT&CK bundle"),
        ("model_sha256", None, "prepared assets"),
        ("settings", None, "prepared assets"),
        ("none", None, ""),
    ],
)
def test_live_dispatch_gates_and_first_rejection(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    field: str,
    source: str | None,
    error: str,
) -> None:
    manifest = b"test input manifest"
    (tmp_path / "manifest.json").write_bytes(manifest)
    revision = "a" * 40
    expected: dict[str, Any] = {
        "api_image_id": "sha256:" + "a" * 64,
        "llama_image": "example@sha256:" + "b" * 64,
        "llama_image_id": "sha256:" + "c" * 64,
        "embedding_onnx_sha256": "d" * 64,
        "index_version": "idx-approved",
        "index_manifest_sha256": "e" * 64,
        "corpus_sources": {
            "mitre_attack_enterprise": {"source_sha256": "f" * 64},
            "sigmahq_sigma": {"source_revision": "approved-sigma"},
        },
    }
    approval = tmp_path / "approved.json"
    settings = dict.fromkeys(runner.FROZEN_KEYS, 1)
    runner.write_json(
        approval,
        {
            **expected,
            "git_commit": revision,
            "host": "approved-host",
            "operator": "kadir",
            "approved_by": ["Abdelhak", "Khalid"],
            "attempt_budget": 5,
            "inputs_manifest_sha256": hashlib.sha256(manifest).hexdigest(),
            "model_sha256": "a" * 64,
            "settings": settings,
        },
    )
    observed = {
        **deepcopy(expected),
        **settings,
        "attack_bundle_sha256": "f" * 64,
        "prepared": {"index_version": VERSION.index_version, "model_sha256": "a" * 64},
        "capture_enabled": True,
        "capture_header": e2e_capture.HEADER,
        "embedding": {},
    }
    if field == "model_sha256":
        observed["prepared"]["model_sha256"] = "different"
    elif field == "settings":
        observed["max_tokens"] = 2
    elif source is None:
        observed[field] = "different"
    else:
        observed[field][source] = {"source_revision": "different"}

    def command(*args: str) -> str:
        if args == ("id", "-un"):
            return "kadir"
        if args[0] == "git":
            return revision if args[1] == "rev-parse" else ""
        action = args[len(runner.DOCKER)]
        template, target = args[-2:]
        if action == "exec":
            return json.dumps(observed)
        if action == "info":
            return "{}"
        if action == "compose":
            return "test"
        if "org.opencontainers.image.revision" in template:
            return revision
        if template == "{{json .Config.Cmd}}":
            return "[]"
        if target == "api":
            return str(observed["api_image_id"])
        return str(observed["llama_image" if template == "{{.Config.Image}}" else "llama_image_id"])

    requests = []
    attempts = []
    client_class = httpx.Client

    def respond(request: httpx.Request) -> httpx.Response:
        requests.append((request.method, request.url.path))
        assert request.method == "GET"
        if request.url.path == "/health":
            return httpx.Response(200, json={"status": "ok"})
        assert request.url.path == "/version"
        return httpx.Response(200, json=VERSION.model_dump(mode="json"))

    def client(**options: Any) -> httpx.Client:
        assert field in {"model_sha256", "settings", "none"}
        return client_class(**options, transport=httpx.MockTransport(respond))

    def reject(*args: Any) -> str:
        attempts.append(args[2].name)
        return "rejected"

    monkeypatch.setattr(runner.platform, "system", lambda: "Linux")
    monkeypatch.setattr(runner.socket, "gethostname", lambda: "approved-host")
    monkeypatch.setattr(
        runner, "load_inputs", lambda _: {f"SC-{n:02}": b"synthetic" for n in range(1, 6)}
    )
    monkeypatch.setattr(runner, "command", command)
    monkeypatch.setattr(runner, "role_container", lambda role: role)
    monkeypatch.setattr(runner.subprocess, "run", lambda *args, **kwargs: None)
    monkeypatch.setattr(runner, "hardware", dict)
    monkeypatch.setattr(runner.httpx, "Client", client)
    monkeypatch.setattr(runner, "run_scenario", reject)

    output = tmp_path / "evidence"
    if field == "none":
        assert runner.live_run(tmp_path, approval, output) == 2
        assert attempts == ["SC-01"]
    else:
        with pytest.raises(ValueError, match=error):
            runner.live_run(tmp_path, approval, output)
        assert not attempts
    if field in {"model_sha256", "settings", "none"}:
        assert requests == [("GET", "/health"), ("GET", "/version")]
    else:
        assert not requests
    assert (output / "runtime_fingerprints.json").is_file()
    assert not list(output.glob("*/dispatch.json"))


def test_wrong_operator_stops_before_runtime_or_http(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(runner.platform, "system", lambda: "Linux")
    monkeypatch.setattr(runner.socket, "gethostname", lambda: "host")
    monkeypatch.setattr(runner, "load_inputs", lambda _: {})
    approval = tmp_path / "approval.json"
    runner.write_json(
        approval, {"git_commit": "revision", "host": "host", "operator": "other-user"}
    )
    calls = []

    def command(*args: str) -> str:
        calls.append(args)
        assert args in {("git", "rev-parse", "HEAD"), ("id", "-un")}
        return "revision" if args[0] == "git" else "kadir"

    monkeypatch.setattr(runner, "command", command)
    monkeypatch.setattr(runner.httpx, "Client", lambda **_: pytest.fail("HTTP must not open"))
    with pytest.raises(ValueError, match="Approval, host"):
        runner.live_run(tmp_path, approval, tmp_path / "evidence")
    assert calls == [("git", "rev-parse", "HEAD"), ("id", "-un")]
    assert not (tmp_path / "evidence").exists()
