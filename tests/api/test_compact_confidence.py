"""Compact confidence regressions through the real analysis route with mocked I/O."""

import json
from pathlib import Path
from typing import Any, Literal

import httpx
import pytest
import yaml
from fastapi.testclient import TestClient
from httpx2 import Response

from api import main, real_runtime
from api.errors import error_body
from api.schemas import AnalyzeRequest
from api.settings import Settings, load_settings
from generation.compact import COMPACT_VERSION
from knowledge_base.indexing.store import SearchHit
from knowledge_base.sources import sha256_file
from tests.api.test_real_runtime import (
    CHAT_PATH,
    TOKEN_PATH,
    RuntimeFixture,
    readiness_response,
    real_env,
)
from tests.retrieval.test_dense import attack_metadata

TECHNIQUE = "T1003.001"
TITLE = "OS Credential Dumping: LSASS Memory"
PRIVATE = "synthetic-confidence-private-marker"


def access_alert(source: str, event: int | float | str | None) -> dict[str, Any]:
    if source == "normalized":
        alert = {
            "time": "2026-12-05T16:00:00+00:00",
            "target_image": "lsass.exe",
            "granted_access": "0x1010",
            "user": PRIVATE,
        }
        field = "event_id"
    else:
        alert = {"TARGETIMAGE": "lsass.exe", "GrantedAccess": "0x1010", "User": PRIVATE}
        field = "EventID"
    return alert if event is None else {**alert, field: event}


class AccessRuntime:
    def __init__(self, root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        prepared = RuntimeFixture(root, monkeypatch)
        self.prepared = prepared
        corpus = prepared.wiring.corpus
        corpus.write_bytes(
            corpus.read_bytes()
            .replace(b"T1059.001", TECHNIQUE.encode())
            .replace(b"Synthetic Child Technique", TITLE.encode())
        )
        checksum = sha256_file(corpus)
        source_manifest = yaml.safe_load(prepared.wiring.corpus_manifest.read_text())
        source_manifest["artifacts"][0].update(sha256=checksum, size_bytes=corpus.stat().st_size)
        prepared.wiring.corpus_manifest.write_text(yaml.safe_dump(source_manifest))
        prepared.change_manifest(
            lambda m: m["sources"]["mitre_attack_enterprise"].update(source_sha256=checksum)
        )
        prepared.wiring.manifest_path.write_bytes(prepared.manifest_path.read_bytes())
        prepared.wiring.index.hits[:] = [
            SearchHit(
                "attack",
                TECHNIQUE,
                0.05,
                attack_metadata(TECHNIQUE, title=TITLE),
                "An LSASS process access mask 0x1010 does not confirm a memory read or dump.",
            ),
        ]
        self.settings = load_settings(
            {
                **real_env(root),
                "REAL_CORPUS_MANIFEST": str(prepared.wiring.corpus_manifest),
                "REAL_REPORT_GENERATION": "compact",
            }
        )
        self.runtime: real_runtime.RealRuntime | None = None
        self.confidence: Literal["low", "medium", "high"] = "low"
        self.excluded_field: str | None = None
        self.extra_evidence: list[str] = []
        self.preflights: list[bytes] = []
        self.completions: list[bytes] = []
        monkeypatch.setenv("RETRIEVER", "dense")
        monkeypatch.setattr(main, "get_settings", lambda: self.settings)
        monkeypatch.setattr(real_runtime, "MiniLmEmbedder", lambda **_: prepared.wiring.embedder)
        monkeypatch.setattr(main, "initialize_real_runtime", self.start)

    async def start(self, settings: Settings) -> real_runtime.RealRuntime:
        runtime = await real_runtime.initialize_real_runtime(
            settings, transport=httpx.MockTransport(self.respond)
        )
        if self.excluded_field:
            fits_embedding = runtime.analysis.fits_embedding
            excluded = self.excluded_field
            runtime.analysis.fits_embedding = lambda text: (
                excluded not in text and fits_embedding(text)
            )
        self.runtime = runtime
        return runtime

    def respond(self, request: httpx.Request) -> httpx.Response:
        if request.url.path not in {TOKEN_PATH, CHAT_PATH}:
            return readiness_response(request)
        data = json.loads(json.loads(request.content)["messages"][1]["content"])
        if request.url.path == TOKEN_PATH:
            if data == {"synthetic": True}:
                return readiness_response(request)
            self.preflights.append(request.content)
            return httpx.Response(200, json={"input_tokens": 100})
        self.completions.append(request.content)
        assert [reference["id"] for reference in data["references"]] == [TECHNIQUE]
        summary = {
            "fr": "Accès au processus LSASS observé.",
            "en": "LSASS process access observed.",
        }
        output = {
            "summary": summary,
            "hypotheses": [
                {
                    "mitre_id": TECHNIQUE,
                    "confidence": self.confidence,
                    "justification": summary,
                    "evidence": [*list(data["facts"])[:4], *self.extra_evidence],
                }
            ],
            "potential_impact": {"fr": "Impact inconnu.", "en": "Unknown impact."},
            "recommendations": [
                {
                    "priority": "low",
                    "action": {
                        "fr": "Examiner la télémétrie.",
                        "en": "Review the telemetry.",
                    },
                }
            ],
            "missing_evidence": [{"fr": "Lecture non confirmée.", "en": "Unconfirmed read."}],
            "benign_alternatives": [],
            "abstention_reason": None,
        }
        return httpx.Response(
            200,
            json={
                "model": "test-model",
                "usage": {"prompt_tokens": 100, "completion_tokens": 85},
                "choices": [
                    {
                        "finish_reason": "stop",
                        "message": {
                            "role": "assistant",
                            "content": json.dumps(output),
                        },
                    }
                ],
            },
        )

    def post(self, source: str, alert: dict[str, Any]) -> Response:
        with TestClient(main.app) as client:
            assert client.get("/version").json()["prompt_version"] == COMPACT_VERSION
            return client.post("/analyze", json={"source": source, "alert": alert})

    def assert_dispatches(self, count: int) -> None:
        assert len(self.preflights) == len(self.completions) == count
        assert self.preflights == self.completions
        assert self.runtime is not None
        assert not self.runtime.analysis.slots.locked()
        assert not self.runtime.analysis._real_provider.unresolved

    def assert_wire(self, fields: list[str]) -> None:
        body = json.loads(self.preflights[0])
        data = json.loads(body["messages"][1]["content"])
        assert body["max_tokens"] == 1200
        assert [fact["field"] for fact in data["facts"].values()] == fields
        assert data["references"][0]["supporting_facts"]
        schema = body["response_format"]["json_schema"]["schema"]
        [variant] = schema["$defs"]["_Hypothesis"]["oneOf"]
        properties = variant["properties"]
        assert properties["mitre_id"] == {"type": "string", "const": TECHNIQUE}
        assert properties["confidence"] == {"type": "string", "const": "low"}
        assert properties["evidence"]["items"]["enum"] == list(data["facts"])


@pytest.fixture
def access_runtime(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> AccessRuntime:
    return AccessRuntime(tmp_path, monkeypatch)


def assert_rejected(
    response: Response,
    caplog: pytest.LogCaptureFixture,
    status: int,
    code: str,
    diagnostic: str = "",
) -> None:
    assert (response.status_code, response.json()) == (status, error_body(code))
    assert PRIVATE not in response.text + caplog.text
    assert "lsass.exe" not in response.text + caplog.text
    messages = [entry.getMessage() for entry in caplog.records if entry.name == "uvicorn.error"]
    assert messages == ([f"Real analysis rejected: {diagnostic}"] if diagnostic else [])
    assert all(entry.exc_info is None and entry.stack_info is None for entry in caplog.records)


def assert_low_report(
    response: Response, alert: dict[str, Any], evidence: list[str]
) -> dict[str, Any]:
    assert response.status_code == 200
    report: dict[str, Any] = response.json()
    assert report["abstained"] is False
    assert report["pipeline_version"]["prompt_version"] == COMPACT_VERSION
    assert report["sources"] == [{"id": TECHNIQUE, "type": "attack", "version": "20.0"}]
    assert [(h["mitre_id"], h["confidence"], h["evidence"]) for h in report["hypotheses"]] == [
        (TECHNIQUE, "low", evidence),
    ]
    assert {f["field"]: f["value"] for f in report["observed_facts"]} == {
        key: str(value) for key, value in alert.items()
    }
    return report


@pytest.mark.parametrize("source", ["json", "sysmon", "normalized"])
@pytest.mark.parametrize(
    "event",
    [10, "10", 10.0, "010", None, 1],
    ids=[
        "integer-10",
        "string-10",
        "float-10",
        "padded-010",
        "missing",
        "integer-1",
    ],
)
@pytest.mark.parametrize("confidence", ["low", "medium", "high"])
def test_access_confidence_by_representation(
    access_runtime: AccessRuntime,
    caplog: pytest.LogCaptureFixture,
    source: str,
    event: int | float | str | None,
    confidence: Literal["low", "medium", "high"],
) -> None:
    access_runtime.confidence = confidence
    alert = access_alert(source, event)
    response = access_runtime.post(source, alert)
    if source == "normalized" and type(event) is not int:
        access_runtime.assert_dispatches(0)
        assert not access_runtime.prepared.wiring.embedder.texts
        assert_rejected(response, caplog, 422, "invalid_alert")
        return
    access_runtime.assert_dispatches(1)
    paths = (
        ["target_image", "granted_access"]
        if source == "normalized"
        else ["TARGETIMAGE", "GrantedAccess"]
    )
    access_runtime.assert_wire(paths)
    if confidence == "low":
        assert_low_report(response, alert, paths)
    else:
        assert_rejected(
            response, caplog, 500, "internal_error", "stage=provider code=invalid_output"
        )


@pytest.mark.parametrize("source", ["json", "sysmon", "normalized"])
def test_duplicate_access_aliases_are_rejected(
    access_runtime: AccessRuntime,
    caplog: pytest.LogCaptureFixture,
    source: str,
) -> None:
    alert = {**access_alert(source, 10), "TargetImage": "lsass.exe"}
    response = access_runtime.post(source, alert)
    access_runtime.assert_dispatches(0)
    assert_rejected(
        response,
        caplog,
        422,
        "invalid_alert",
        "" if source == "normalized" else "stage=report_validation code=invalid_input",
    )


@pytest.mark.parametrize("confidence", ["low", "medium", "high"])
def test_additional_access_fields_and_parent_context_do_not_raise_confidence(
    access_runtime: AccessRuntime,
    caplog: pytest.LogCaptureFixture,
    confidence: Literal["low", "medium", "high"],
) -> None:
    alert = {
        **access_alert("json", None),
        "SourceImage": "synthetic.exe",
        "ParentImage": "lsass.exe",
        "CallTrace": "synthetic access stack",
    }
    access_runtime.confidence = confidence
    response = access_runtime.post("json", alert)
    access_runtime.assert_dispatches(1)
    evidence = ["TARGETIMAGE", "GrantedAccess", "SourceImage", "ParentImage"]
    access_runtime.assert_wire([*evidence, "CallTrace"])
    if confidence == "low":
        assert_low_report(response, alert, evidence)
    else:
        assert_rejected(
            response, caplog, 500, "internal_error", "stage=provider code=invalid_output"
        )


@pytest.mark.parametrize("unauthorized_selection", [False, True])
def test_normalized_omitted_grant_remains_only_an_observation(
    access_runtime: AccessRuntime,
    caplog: pytest.LogCaptureFixture,
    unauthorized_selection: bool,
) -> None:
    access_runtime.excluded_field = "granted_access="
    alert = access_alert("normalized", 1)
    if unauthorized_selection:
        access_runtime.extra_evidence = [f"f{list(alert).index('granted_access')}"]
    response = access_runtime.post("normalized", alert)
    access_runtime.assert_dispatches(1)
    access_runtime.assert_wire(["target_image"])
    if unauthorized_selection:
        assert_rejected(
            response, caplog, 500, "internal_error", "stage=provider code=invalid_output"
        )
    else:
        report = assert_low_report(response, alert, ["target_image"])
        assert any(
            "granted_access" in gap["en"] and "omitted" in gap["en"]
            for gap in report["missing_evidence"]
        )


def test_normalized_omitted_anchor_abstains_without_dispatch(access_runtime: AccessRuntime) -> None:
    access_runtime.excluded_field = "target_image="
    alert = access_alert("normalized", 10)
    response = access_runtime.post("normalized", alert)
    access_runtime.assert_dispatches(0)
    assert access_runtime.runtime is not None
    context = access_runtime.runtime.analysis._search(
        AnalyzeRequest(source="normalized", alert=alert)
    )
    assert context.decision is not None and context.decision.sufficient
    assert context.fitted_evidence_fields == ("granted_access",)
    assert response.status_code == 200
    report = response.json()
    assert report["abstained"] and report["sources"] == report["hypotheses"] == []
    assert report["pipeline_version"]["model"] == "none-deterministic"
    assert {"field": "target_image", "value": "lsass.exe"} in report["observed_facts"]
