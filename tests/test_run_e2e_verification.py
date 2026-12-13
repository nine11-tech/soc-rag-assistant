"""Offline regressions for the private capture and report renderer."""

import hashlib
import json
from copy import deepcopy
from pathlib import Path
from typing import Any

import pytest

from observability import e2e_capture
from scripts import run_e2e_verification as runner


def test_capture_requires_local_arm_and_can_only_be_claimed_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(e2e_capture, "ROOT", tmp_path)
    key = "a" * 32
    with e2e_capture.capture(key):
        assert e2e_capture.current.get() is None
    directory = tmp_path / f"soc-e2e-{key}"
    directory.mkdir()
    (directory / "armed").touch()
    with e2e_capture.capture(key), e2e_capture.measure("embedding"):
        assert e2e_capture.current.get() is not None
    assert e2e_capture.current.get() is None
    evidence = json.loads((directory / "trace.json").read_bytes())
    assert evidence["timings"]["embedding"] >= 0
    assert "generation" not in evidence["timings"]
    with e2e_capture.capture(key):
        assert e2e_capture.current.get() is None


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
    ],
)
def test_fingerprint_mismatch_aborts_before_any_http_request(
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
    runner.write_json(
        approval,
        {
            **expected,
            "git_commit": revision,
            "host": "approved-host",
            "operator": "m7d",
            "approved_by": ["Abdelhak", "Khalid"],
            "attempt_budget": 5,
            "inputs_manifest_sha256": hashlib.sha256(manifest).hexdigest(),
        },
    )
    observed = {**deepcopy(expected), "attack_bundle_sha256": "f" * 64}
    if source is None:
        observed[field] = "different"
    else:
        observed[field][source] = {"source_revision": "different"}

    def command(*args: str) -> str:
        if args[0] == "git":
            return revision if args[1] == "rev-parse" else ""
        action = args[len(runner.DOCKER)]
        template, target = args[-2:]
        if action == "exec":
            return json.dumps(observed)
        if "org.opencontainers.image.revision" in template:
            return revision
        if target == "api":
            return str(observed["api_image_id"])
        return str(observed["llama_image" if template == "{{.Config.Image}}" else "llama_image_id"])

    def unexpected_http(*args: object, **kwargs: object) -> None:
        pytest.fail("Fingerprint mismatch must stop before opening the HTTP client")

    monkeypatch.setattr(runner.platform, "system", lambda: "Linux")
    monkeypatch.setattr(runner.socket, "gethostname", lambda: "approved-host")
    monkeypatch.setattr(runner, "load_inputs", lambda _: dict.fromkeys(runner.CASES, b"synthetic"))
    monkeypatch.setattr(runner, "command", command)
    monkeypatch.setattr(runner, "role_container", lambda role: role)
    monkeypatch.setattr(runner.subprocess, "run", lambda *args, **kwargs: None)
    monkeypatch.setattr(runner.httpx, "Client", unexpected_http)

    output = tmp_path / "evidence"
    with pytest.raises(ValueError, match=error):
        runner.live_run(tmp_path, approval, output)
    assert (output / "runtime_fingerprints.json").is_file()
    assert not list(output.glob("*/dispatch.json"))
