"""Offline regressions for the private capture and report renderer."""

import json
from pathlib import Path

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
