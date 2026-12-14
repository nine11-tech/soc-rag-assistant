"""Offline checks for the S6-10 handoff."""

import hashlib
import json
from pathlib import Path

import pytest

from scripts import prepare_e2e_inputs as inputs


def test_prepare_preserves_bytes_and_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    archive = tmp_path / "request.json"
    raw = b'{"source":"sysmon", "language":"both","alert":{"Image":"test"}}\r\n'
    archive.write_bytes(raw)
    out = tmp_path / "inputs"
    with pytest.raises(ValueError, match="Run 8"):
        inputs.prepare(archive, out)
    assert not out.exists()
    monkeypatch.setattr(inputs, "RUN8", hashlib.sha256(raw).hexdigest())
    inputs.prepare(archive, out)
    manifest = json.loads((out / "manifest.json").read_bytes())
    assert len(manifest) == 5
    assert [name for name, row in manifest.items() if row["requires_abstention"]] == ["SC-03"]
    control = json.loads((out / "SC-03.json").read_bytes())["alert"]
    assert control["CommandLine"].endswith("/tr")
    assert control["User"] is None
    assert (out / "SC-02.json").read_bytes() == raw
    for scenario, entry in manifest.items():
        body = (out / f"{scenario}.json").read_bytes()
        assert hashlib.sha256(body).hexdigest() == entry["request_sha256"]
        assert entry["query_fields"]
        if entry["case"] != "run8":
            source = Path("data/benchmark/alerts") / (entry["case"] + ".json")
            (event,) = json.loads(source.read_bytes())
            alert = json.loads(body)["alert"]
            assert event["Event"]["EventData"].items() <= alert.items()
    with pytest.raises(FileExistsError):
        inputs.prepare(archive, out)


def test_reject_extra_events_or_colliding_fields() -> None:
    with pytest.raises(ValueError):
        inputs.benchmark_request(b"[{},{}]")
    record = json.loads(Path("data/benchmark/alerts/BM-001.json").read_bytes())
    record[0]["Event"]["EventData"]["Computer"] = "other"
    with pytest.raises(ValueError, match="Ambiguous"):
        inputs.benchmark_request(json.dumps(record).encode())
