"""The limits middleware replays the body without ever blocking the app (review #76).

The middleware reads the whole body itself, then hands it to FastAPI through
a "replay" receive(). If the app calls receive() again before answering (for
example a new Request that reads the body again), the replay must not wait
on the real server channel: that channel only answers after the response is
sent, so the app and the server would wait for each other forever.

No server, no thread, no network: plain asyncio with fake receive/send.
Every await is wrapped in asyncio.wait_for, so a regression fails after 1 s
instead of hanging the run.
"""

import asyncio
from typing import Any

from api.limits import RequestLimitsMiddleware, replay_body

TIMEOUT_SECONDS = 1.0
BODY = b'{"source": "json", "language": "fr", "alert": {"EventID": 1}}'
SCOPE = {
    "type": "http",
    "method": "POST",
    "path": "/analyze",
    "headers": [(b"content-type", b"application/json")],
}


def client_receive(body: bytes = BODY) -> Any:
    """Like TestClient or uvicorn: the body once, then wait (here: forever)."""
    sent = False

    async def receive() -> dict[str, Any]:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        await asyncio.Event().wait()  # never set: the response is not finished
        raise AssertionError("unreachable")

    return receive


async def ignore_send(message: Any) -> None:
    pass


def run_middleware(app: Any) -> None:
    async def main() -> None:
        middleware = RequestLimitsMiddleware(app)
        await asyncio.wait_for(middleware(SCOPE, client_receive(), ignore_send), TIMEOUT_SECONDS)

    asyncio.run(main())


def test_app_reading_receive_twice_does_not_block() -> None:
    """The bug seen on Linux: a second receive() before the response hung forever."""
    messages: list[Any] = []

    async def app(scope: Any, receive: Any, send: Any) -> None:
        messages.append(await receive())
        messages.append(await receive())

    run_middleware(app)  # before the fix: TimeoutError after 1 s
    assert messages[0] == {"type": "http.request", "body": BODY, "more_body": False}
    assert messages[1] == {"type": "http.request", "body": b"", "more_body": False}


def test_replay_body_gives_body_then_empty_end_without_waiting() -> None:
    async def main() -> list[Any]:
        replay = replay_body(BODY, client_receive())  # its later calls never return
        return [await asyncio.wait_for(replay(), TIMEOUT_SECONDS) for _ in range(2)]

    first, second = asyncio.run(main())
    assert first == {"type": "http.request", "body": BODY, "more_body": False}
    assert second == {"type": "http.request", "body": b"", "more_body": False}


def test_replay_body_then_passes_the_real_disconnect() -> None:
    """3rd call and later: the real receive(), so the app still sees the client leave."""

    async def server_receive() -> dict[str, Any]:
        return {"type": "http.disconnect"}

    async def main() -> list[Any]:
        replay = replay_body(BODY, server_receive)
        return [await asyncio.wait_for(replay(), TIMEOUT_SECONDS) for _ in range(4)]

    messages = asyncio.run(main())
    assert messages[2:] == [{"type": "http.disconnect"}] * 2


def test_app_still_gets_the_exact_body() -> None:
    """Reading until more_body is False gives back the bytes the client sent."""
    received: list[bytes] = []

    async def app(scope: Any, receive: Any, send: Any) -> None:
        while True:
            message = await receive()
            received.append(message["body"])
            if not message.get("more_body", False):
                break

    run_middleware(app)
    assert b"".join(received) == BODY
