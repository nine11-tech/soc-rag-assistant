"""Input-size and error controls (backlog S4-10).

Acceptance: invalid or oversized JSON is rejected cleanly (one error format,
no echo of the input, no traceback) and there is no automatic remediation.
"""

import asyncio
import json
import re
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any, Never

import httpx2
import pytest
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from starlette.types import Message, Receive, Scope, Send

from api import main
from api.limits import RequestLimitsMiddleware, is_json_content_type, json_depth
from api.settings import Settings, get_settings, load_settings, reload_settings

ROOT = Path(__file__).resolve().parents[2]
SAMPLES_DIR = ROOT / "data" / "samples"
SAMPLES = sorted(SAMPLES_DIR.glob("*.json"))

client = TestClient(main.app)

# Put inside bad requests: it must never come back in an error response.
MARKER = "SECRET-INPUT-MARKER-7f3a"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def load_sample(name: str = "sysmon_suspicious_powershell.json") -> dict[str, Any]:
    result: dict[str, Any] = json.loads((SAMPLES_DIR / name).read_text(encoding="utf-8"))
    return result


def nested(levels: int) -> dict[str, Any]:
    """A dict nested `levels` deep: nested(1) == {}, nested(2) == {"child": {}}."""
    value: dict[str, Any] = {}
    for _ in range(levels - 1):
        value = {"child": value}
    return value


def post_raw(
    path: str,
    content: bytes,
    content_type: str | None = "application/json",
    test_client: TestClient = client,
) -> httpx2.Response:
    headers = {"Content-Type": content_type} if content_type else {}
    result: httpx2.Response = test_client.post(path, content=content, headers=headers)
    return result


def assert_error(response: httpx2.Response, status: int, code: str) -> dict[str, Any]:
    """Check the one error format: {"error": {"code", "message": {"fr", "en"}}}."""
    assert response.status_code == status, response.text
    body = response.json()
    assert set(body) == {"error"}
    assert set(body["error"]) == {"code", "message"}
    assert body["error"]["code"] == code
    message = body["error"]["message"]
    assert set(message) == {"fr", "en"} and message["fr"].strip() and message["en"].strip()
    assert "Traceback" not in response.text
    result: dict[str, Any] = body
    return result


@pytest.fixture(scope="module")
def report() -> dict[str, Any]:
    response = client.post("/analyze", json=load_sample())
    assert response.status_code == 200
    result: dict[str, Any] = response.json()
    return result


def chat_body(report: dict[str, Any], question: str = "What is missing?") -> dict[str, Any]:
    return {
        "conversation_id": "s4-10-test",
        "report": report,
        "question": question,
        "language": "en",
        "history": [],
    }


@pytest.fixture
def env_settings(monkeypatch: pytest.MonkeyPatch) -> Iterator[Callable[..., Settings]]:
    """Set environment variables and reload the settings; restore both afterwards."""

    def apply(**values: Any) -> Settings:
        for name, value in values.items():
            monkeypatch.setenv(name, str(value))
        return reload_settings()

    yield apply
    monkeypatch.undo()  # remove the variables first...
    reload_settings()  # ...then go back to the normal limits


# ---------------------------------------------------------------------------
# 400 invalid_json
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("path", ["/analyze", "/chat"])
@pytest.mark.parametrize(
    "content",
    [
        b'{"source": "json", "alert": {',  # cut in the middle
        b"{'source': 'json'}",  # single quotes are not JSON
        b'{"source": "json",}',  # trailing comma
        b"not json at all",
        b"",  # empty body
        b"   ",
        b'{"alert": "\xff\xfe"}',  # not valid UTF-8
    ],
)
def test_broken_json_gives_400(path: str, content: bytes) -> None:
    assert_error(post_raw(path, content), 400, "invalid_json")


# ---------------------------------------------------------------------------
# 422 invalid_alert
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "body",
    [
        {"source": "json", "language": "en"},  # no alert
        {"source": "csv", "language": "en", "alert": {}},  # unknown source
        {"source": "json", "language": "de", "alert": {}},  # bad language
        {"source": "json", "language": "en", "alert": "EventID=1"},  # alert is not an object
        {"source": "json", "language": "en", "alert": [1, 2]},
        [1, 2, 3],  # body is not an object
        "just a string",
    ],
)
def test_wrong_structure_gives_422(body: Any) -> None:
    assert_error(client.post("/analyze", json=body), 422, "invalid_alert")


@pytest.mark.parametrize("language", ["fr", "en", "both"])
def test_the_three_languages_are_accepted(language: str) -> None:
    body = load_sample()
    body["language"] = language
    assert client.post("/analyze", json=body).status_code == 200


def test_question_longer_than_1000_chars_gives_422(report: dict[str, Any]) -> None:
    limit = get_settings().max_question_chars
    assert client.post("/chat", json=chat_body(report, "a" * limit)).status_code == 200
    assert_error(
        client.post("/chat", json=chat_body(report, "a" * (limit + 1))), 422, "invalid_alert"
    )


def test_chat_with_broken_report_gives_422(report: dict[str, Any]) -> None:
    broken = {**report, "hypotheses": "none"}
    assert_error(client.post("/chat", json=chat_body(broken)), 422, "invalid_alert")


def test_nesting_deeper_than_20_levels_gives_422() -> None:
    # The body object is level 1, so an alert of 19 levels makes 20 in total.
    ok = {"source": "json", "language": "en", "alert": nested(19)}
    too_deep = {"source": "json", "language": "en", "alert": nested(20)}
    assert json_depth(json.dumps(ok).encode()) == 20
    assert client.post("/analyze", json=ok).status_code == 200
    assert_error(client.post("/analyze", json=too_deep), 422, "invalid_alert")


def test_thousands_of_brackets_are_rejected_without_crashing() -> None:
    # Without the byte counter, Python's JSON parser would hit its recursion limit.
    body = b"[" * 30_000 + b"]" * 30_000  # 60 KB: under the size limit, so the depth check answers
    for path in ("/analyze", "/chat"):
        assert_error(post_raw(path, body), 422, "invalid_alert")


def test_depth_counter_ignores_brackets_inside_strings() -> None:
    assert json_depth(b"{}") == 1
    assert json_depth(b'{"a": [1, {"b": []}]}') == 4
    assert json_depth(b'"[[[["') == 0  # brackets in a string
    assert json_depth(rb'{"a": "x \" [[[[ y"}') == 1  # \" does not end the string
    assert json_depth(rb'{"a": "x \\", "b": [[1]]}') == 3  # \\ then " does end it
    assert json_depth('{"é": "[[ ü ]]"}'.encode()) == 1


def test_escaped_quote_in_alert_does_not_fool_the_depth_counter() -> None:
    """A command line with \\" followed by many brackets is still ONE string."""
    command = 'powershell -c "echo \\"' + "[" * 40 + '\\" done"'
    body = {"source": "json", "language": "en", "alert": {"CommandLine": command}}
    raw = json.dumps(body).encode()
    assert b'\\"' in raw  # the body really contains escaped quotes
    assert json_depth(raw) == 2
    assert client.post("/analyze", json=body).status_code == 200


# ---------------------------------------------------------------------------
# 413 payload_too_large
# ---------------------------------------------------------------------------


def test_analyze_body_over_64_kb_gives_413() -> None:
    limit = get_settings().max_alert_bytes
    big = {"source": "json", "language": "en", "alert": {"data": "A" * limit}}
    assert_error(client.post("/analyze", json=big), 413, "payload_too_large")


def test_chat_limit_is_256_kb_not_64_kb(report: dict[str, Any]) -> None:
    # About 100 KB: too big for /analyze but fine for /chat.
    medium = {**report, "summary": {"fr": "a" * 50_000, "en": "b" * 50_000}}
    assert client.post("/chat", json=chat_body(medium)).status_code == 200

    huge = {**report, "summary": {"fr": "a" * 140_000, "en": "b" * 140_000}}
    assert_error(client.post("/chat", json=chat_body(huge)), 413, "payload_too_large")


# --- The middleware called directly, with a fake receive() -----------------
# The test client always writes a correct Content-Length, so to test a wrong
# or missing header we talk to the ASGI middleware ourselves.


def run_middleware(
    headers: dict[str, str], chunks: list[bytes], path: str = "/analyze"
) -> tuple[int, dict[str, Any], bytes | None]:
    """Send `chunks` through the middleware. Returns (status, json body, body seen by the app)."""
    seen = {}

    async def app(
        scope: Scope, receive: Receive, send: Send
    ) -> None:  # stands for FastAPI behind the middleware
        message = await receive()
        seen["body"] = message["body"]
        await JSONResponse({"ok": True})(scope, receive, send)

    messages = [
        {"type": "http.request", "body": chunk, "more_body": i < len(chunks) - 1}
        for i, chunk in enumerate(chunks)
    ]

    async def receive() -> Message:
        return messages.pop(0) if messages else {"type": "http.disconnect"}

    sent = []

    async def send(message: Message) -> None:
        sent.append(message)

    scope = {
        "type": "http",
        "method": "POST",
        "path": path,
        "query_string": b"",
        "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()],
    }
    asyncio.run(RequestLimitsMiddleware(app)(scope, receive, send))
    status = sent[0]["status"]
    body = json.loads(b"".join(m.get("body", b"") for m in sent[1:]))
    return status, body, seen.get("body")


JSON = {"content-type": "application/json"}


def test_lying_content_length_is_caught_by_counting_bytes() -> None:
    chunks = [b'{"alert": {"data": "' + b"A" * 40_000, b"A" * 40_000 + b'"}}']  # ~80 KB
    status, body, seen = run_middleware({**JSON, "content-length": "100"}, chunks)
    assert status == 413 and body["error"]["code"] == "payload_too_large"
    assert seen is None  # FastAPI never received the body


def test_missing_content_length_is_caught_by_counting_bytes() -> None:
    chunks = [b"A" * 10_000] * 7  # 70 KB in 7 chunks, no header
    status, body, seen = run_middleware(JSON, chunks)
    assert status == 413 and body["error"]["code"] == "payload_too_large"
    assert seen is None


def test_too_big_content_length_is_refused_before_reading() -> None:
    status, _body, seen = run_middleware({**JSON, "content-length": str(10**9)}, [b"{}"])
    assert status == 413 and seen is None


def test_small_chunked_body_is_passed_on_unchanged() -> None:
    chunks = [b'{"a": ', b'"b"', b"}"]
    status, body, seen = run_middleware({**JSON, "content-length": "not-a-number"}, chunks)
    assert status == 200 and body == {"ok": True}
    assert seen == b'{"a": "b"}'


# ---------------------------------------------------------------------------
# 415 unsupported_media_type
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "content_type", ["text/plain", "application/x-www-form-urlencoded", "application/jsonx", None]
)
def test_body_that_is_not_json_gives_415(content_type: str | None) -> None:
    body = json.dumps(load_sample()).encode()
    assert_error(post_raw("/analyze", body, content_type), 415, "unsupported_media_type")


@pytest.mark.parametrize(
    "content_type",
    ["application/json", "application/json; charset=utf-8", "Application/JSON;charset=UTF-8"],
)
def test_json_content_types_are_accepted(content_type: str) -> None:
    assert is_json_content_type(content_type.encode())
    body = json.dumps(load_sample()).encode()
    assert post_raw("/analyze", body, content_type).status_code == 200


# ---------------------------------------------------------------------------
# 504 timeout and 500 internal_error
# ---------------------------------------------------------------------------


class SlowPipeline:
    """Takes 0.5 s; the test sets a 0.05 s timeout so it stays fast."""

    version = main.pipeline.version

    def analyze(self, alert: dict[str, Any], language: str, source: str = "sysmon") -> Never:
        time.sleep(0.5)
        raise AssertionError("the timeout should have answered first")


class SlowChat:
    def answer(
        self, report: dict[str, Any], question: str, history: list[Any], language: str
    ) -> Never:
        time.sleep(0.5)
        raise AssertionError("the timeout should have answered first")


def test_slow_pipeline_gives_504(
    monkeypatch: pytest.MonkeyPatch, env_settings: Callable[..., Settings]
) -> None:
    env_settings(ANALYZE_TIMEOUT_SECONDS="0.05")
    monkeypatch.setattr(main, "pipeline", SlowPipeline())
    # "with" keeps one event loop open, like uvicorn does. (Without it, the test
    # client closes its loop after each request and waits for the slow thread.)
    with TestClient(main.app) as live_client:
        start = time.perf_counter()
        response = live_client.post("/analyze", json=load_sample())
        elapsed = time.perf_counter() - start
    assert_error(response, 504, "timeout")
    assert elapsed < 0.4  # answered at the timeout, not after the 0.5 s


def test_slow_chat_gives_504(
    monkeypatch: pytest.MonkeyPatch, env_settings: Callable[..., Settings], report: dict[str, Any]
) -> None:
    env_settings(ANALYZE_TIMEOUT_SECONDS="0.05")
    monkeypatch.setattr(main, "chat_engine", SlowChat())
    assert_error(client.post("/chat", json=chat_body(report)), 504, "timeout")


class BrokenPipeline:
    version = main.pipeline.version

    def analyze(self, alert: dict[str, Any], language: str, source: str = "sysmon") -> Never:
        raise RuntimeError(f"database password is hunter2 ({MARKER})")


def test_unexpected_error_gives_500_without_details(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level("INFO", logger="soc_assistant.trace")
    monkeypatch.setattr(main, "pipeline", BrokenPipeline())
    safe_client = TestClient(main.app, raise_server_exceptions=False)
    response = safe_client.post("/analyze", json=load_sample())
    assert_error(response, 500, "internal_error")
    assert MARKER not in response.text and "hunter2" not in response.text
    assert "RuntimeError" not in response.text
    # S3-12: error category remains visible, sensitive backend details do not.
    assert MARKER not in caplog.text and "hunter2" not in caplog.text
    assert '"error_code": "execution_error"' in caplog.text


# ---------------------------------------------------------------------------
# Same format for every error, and the input is never echoed back
# ---------------------------------------------------------------------------


def test_unknown_route_and_wrong_method_use_the_same_format() -> None:
    assert_error(client.get("/does-not-exist"), 404, "not_found")
    assert_error(client.get("/analyze"), 405, "method_not_allowed")


def test_error_responses_never_echo_the_input(report: dict[str, Any]) -> None:
    bad_requests = [
        ("/analyze", f'{{"alert": "{MARKER}'.encode(), "application/json"),
        (
            "/analyze",
            json.dumps({"source": MARKER, "language": "en", "alert": {}}).encode(),
            "application/json",
        ),
        (
            "/analyze",
            json.dumps({"source": "json", "language": MARKER, "alert": {}}).encode(),
            "application/json",
        ),
        (
            "/analyze",
            json.dumps({"source": "json", "language": "en", "alert": MARKER}).encode(),
            "application/json",
        ),
        ("/analyze", json.dumps({"alert": {"x": MARKER * 5000}}).encode(), "application/json"),
        ("/analyze", json.dumps({"alert": {MARKER: nested(25)}}).encode(), "application/json"),
        ("/analyze", MARKER.encode(), "text/plain"),
        ("/chat", json.dumps(chat_body(report, MARKER * 100)).encode(), "application/json"),
        (
            "/chat",
            json.dumps({**chat_body(report), "conversation_id": MARKER + "/.."}).encode(),
            "application/json",
        ),
    ]
    for path, content, content_type in bad_requests:
        response = post_raw(path, content, content_type)
        assert response.status_code >= 400
        assert set(response.json()) == {"error"}
        assert MARKER not in response.text, f"{path} echoed the input: {response.text[:200]}"
        assert "detail" not in response.text and "input" not in response.json()["error"]


# ---------------------------------------------------------------------------
# Settings: the environment variables really change the limits
# ---------------------------------------------------------------------------


def test_default_limits() -> None:
    assert load_settings({}) == Settings(
        max_alert_bytes=65536,
        max_chat_bytes=262144,
        max_question_chars=1000,
        max_query_chars=1000,
        max_json_depth=20,
        analyze_timeout_seconds=30.0,
    )


@pytest.mark.parametrize("value", ["abc", "0", "-5", "1.5"])
def test_bad_setting_value_is_refused(value: str) -> None:
    with pytest.raises(ValueError):
        load_settings({"MAX_ALERT_BYTES": value})


def test_env_variables_change_the_limits(
    env_settings: Callable[..., Settings], report: dict[str, Any]
) -> None:
    alert_3kb = {"source": "json", "language": "en", "alert": {"data": "A" * 3000}}
    assert client.post("/analyze", json=alert_3kb).status_code == 200

    env_settings(MAX_ALERT_BYTES=2000, MAX_JSON_DEPTH=3, MAX_QUESTION_CHARS=10, MAX_CHAT_BYTES=500)
    assert_error(client.post("/analyze", json=alert_3kb), 413, "payload_too_large")
    deep = {"source": "json", "language": "en", "alert": nested(3)}  # 4 levels in total
    assert_error(client.post("/analyze", json=deep), 422, "invalid_alert")
    assert_error(client.post("/chat", json=chat_body(report)), 413, "payload_too_large")

    env_settings(MAX_CHAT_BYTES=262144, MAX_JSON_DEPTH=20)
    assert client.post("/chat", json=chat_body(report, "a" * 10)).status_code == 200
    assert_error(client.post("/chat", json=chat_body(report, "a" * 11)), 422, "invalid_alert")


def test_limits_are_back_to_normal_after_the_env_test() -> None:
    assert get_settings() == load_settings({})


# ---------------------------------------------------------------------------
# No automatic remediation: no SOC action tools anywhere
# ---------------------------------------------------------------------------

API_ROUTES = {
    ("/health", "GET"),
    ("/version", "GET"),
    ("/analyze", "POST"),
    ("/chat", "POST"),
    ("/retrieve", "POST"),
}  # search only: returns documents, never acts
DOCS_PATHS = {"/openapi.json", "/docs", "/docs/oauth2-redirect", "/redoc"}


def test_the_api_exposes_only_the_five_routes_and_the_docs() -> None:
    api_routes, other_paths = set(), set()
    for route in main.app.routes:
        if isinstance(route, APIRoute):
            api_routes |= {(route.path, method) for method in route.methods or set()}
        else:
            other_paths.add(getattr(route, "path", ""))
    assert api_routes == API_ROUTES
    assert other_paths <= DOCS_PATHS


@pytest.mark.parametrize("sample", SAMPLES, ids=lambda p: p.name)
@pytest.mark.parametrize("language", ["fr", "en", "both"])
def test_every_recommendation_requires_analyst_approval(sample: Path, language: str) -> None:
    body = json.loads(sample.read_text(encoding="utf-8"))
    body["language"] = language
    report = client.post("/analyze", json=body).json()
    assert all(r["requires_analyst_approval"] is True for r in report["recommendations"])


# Ways Python code could run a command on the machine.
FORBIDDEN = re.compile(
    r"^\s*(import|from)\s+(subprocess|pty)\b"
    r"|\bos\.(system|popen|exec\w*|spawn\w*|startfile)\s*\("
    r"|\bsubprocess\.",
    re.MULTILINE,
)


def test_no_code_under_src_can_run_commands() -> None:
    files = sorted((ROOT / "src").rglob("*.py"))
    assert files
    for path in files:
        found = FORBIDDEN.findall(path.read_text(encoding="utf-8"))
        assert not found, f"{path.relative_to(ROOT)} can run commands: {found}"
