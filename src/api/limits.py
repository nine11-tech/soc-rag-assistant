"""Request limits, checked BEFORE FastAPI parses the JSON body.

This is a "pure ASGI" middleware: a small class that sits in front of the
app and sees the request as raw messages (headers first, then the body in
one or more chunks). For POST /analyze, /chat and /retrieve it checks, in order:

1. Content-Type is application/json (a "; charset=..." part is allowed) -> else 415
2. Content-Length header is not above the route limit                   -> else 413
3. The bytes really received are not above the limit (the header can be
   missing or wrong, so we count them ourselves)                       -> else 413
4. The body is not empty                                                -> else 400
5. The JSON nesting depth is not above MAX_JSON_DEPTH                   -> else 422
6. No JSON string holds an unpaired UTF-16 surrogate escape         -> else 400

Then the body is handed to FastAPI unchanged. Checking the depth on the raw
bytes protects the JSON parser: a body like "[[[[...]]]]" with thousands of
levels would otherwise crash it (RecursionError).
"""

from starlette.types import ASGIApp, Message, Receive, Scope, Send

from .errors import error_response
from .settings import get_settings

# Route -> name of the Settings field holding its body limit.
# /retrieve may carry an alert, so it has the same limit as /analyze.
BODY_LIMITS = {
    "/analyze": "max_alert_bytes",
    "/chat": "max_chat_bytes",
    "/retrieve": "max_alert_bytes",
}

QUOTE, BACKSLASH = ord('"'), ord("\\")
OPENERS, CLOSERS = {ord("{"), ord("[")}, {ord("}"), ord("]")}


def json_depth(body: bytes) -> int:
    """Deepest nesting level of a JSON text, counted on the raw bytes.

    Brackets inside strings do not count. Inside a string, a backslash
    escapes the next character, so \\" does not end the string. Multi-byte
    UTF-8 characters never contain these ASCII bytes, so counting bytes is safe.
    Broken JSON is not detected here; FastAPI's parser does that next.
    """
    depth = deepest = 0
    in_string = escaped = False
    for byte in body:
        if in_string:
            if escaped:
                escaped = False
            elif byte == BACKSLASH:
                escaped = True
            elif byte == QUOTE:
                in_string = False
        elif byte == QUOTE:
            in_string = True
        elif byte in OPENERS:
            depth += 1
            deepest = max(deepest, depth)
        elif byte in CLOSERS:
            depth -= 1
    return deepest


HEX_DIGITS = frozenset(b"0123456789abcdefABCDEF")
U = ord("u")


def has_lone_surrogate(body: bytes) -> bool:
    """True if a JSON string holds a \\uD800-\\uDFFF escape that is not a valid pair.

    Python's JSON parser accepts such an escape ("\\ud800" alone) and makes a
    str that cannot be encoded to UTF-8, so the request failed later with a
    500 (#123). A valid pair is a high surrogate (D800-DBFF) immediately
    followed by a low one (DC00-DFFF), like "\\ud83d\\ude00" (an emoji).
    Counted on the raw bytes, like json_depth(). Raw surrogate bytes are not
    valid UTF-8, so the parser already rejects those.
    """
    i, size = 0, len(body)
    in_string = high_pending = False
    while i < size:
        byte = body[i]
        if not in_string:
            in_string = byte == QUOTE
            i += 1
            continue
        if byte == BACKSLASH and i + 1 < size:
            hex_part = body[i + 2 : i + 6]
            if body[i + 1] == U and len(hex_part) == 4 and HEX_DIGITS.issuperset(hex_part):
                code = int(hex_part, 16)
                is_low = 0xDC00 <= code <= 0xDFFF
                if is_low != high_pending:
                    return True  # low without a high before it, or high without a low after it
                high_pending = 0xD800 <= code <= 0xDBFF
                i += 6
                continue
            if high_pending:
                return True
            i += 2
            continue
        if high_pending:
            return True
        if byte == QUOTE:
            in_string = False
        i += 1
    return high_pending


def is_json_content_type(value: bytes | None) -> bool:
    """True for 'application/json', with or without '; charset=utf-8'."""
    if value is None:
        return False
    return value.split(b";")[0].strip().lower() == b"application/json"


class RequestLimitsMiddleware:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        limit_field = BODY_LIMITS.get(scope.get("path", ""))
        if scope["type"] != "http" or scope["method"] != "POST" or limit_field is None:
            await self.app(scope, receive, send)  # GET /health, docs, ...: nothing to check
            return

        settings = get_settings()
        max_bytes = getattr(settings, limit_field)
        headers = dict(scope["headers"])  # names are lowercase bytes in ASGI

        async def reject(code: str) -> None:
            await error_response(code)(scope, receive, send)

        # 1. Content type
        if not is_json_content_type(headers.get(b"content-type")):
            return await reject("unsupported_media_type")

        # 2. Announced size (a value that is not a number is ignored: step 3 still counts)
        announced = headers.get(b"content-length", b"")
        if announced.isdigit() and int(announced) > max_bytes:
            return await reject("payload_too_large")

        # 3. Real size: read the body chunk by chunk and stop as soon as it is too big.
        chunks, received = [], 0
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return  # the client left: nobody to answer
            chunk = message.get("body", b"")
            received += len(chunk)
            if received > max_bytes:
                return await reject("payload_too_large")
            chunks.append(chunk)
            if not message.get("more_body", False):
                break
        body = b"".join(chunks)

        # 4. Empty body
        if not body.strip():
            return await reject("invalid_json")

        # 5. Nesting depth
        if json_depth(body) > settings.max_json_depth:
            return await reject("invalid_alert")

        # 6. Unpaired UTF-16 surrogate escape (#123): accepted by the JSON parser,
        # but the string cannot be encoded to UTF-8 later on (was a 500).
        if has_lone_surrogate(body):
            return await reject("invalid_json")

        # Give the body we already read to FastAPI, as if it came from the client.
        await self.app(scope, replay_body(body, receive), send)


def replay_body(body: bytes, receive: Receive) -> Receive:
    """A receive() that gives `body` again, then hands over to the real one.

    1st call: the whole body. 2nd call: an empty last chunk, at once, so code
    that reads the body a second time (a new Request, for example) ends
    instead of waiting. Later calls: the real receive(), which waits for the
    client to disconnect, so a disconnect still reaches the app.

    Calling the real receive() on the 2nd call caused review #76's deadlock:
    after the body, the server only answers once the response is sent, and
    the app cannot send it while it waits.
    Same pattern as Starlette's own BaseHTTPMiddleware ("return an empty body
    so that downstream apps don't hang waiting for a disconnect").
    """
    calls = 0

    async def replay() -> Message:
        nonlocal calls
        calls += 1
        if calls == 1:
            return {"type": "http.request", "body": body, "more_body": False}
        if calls == 2:
            return {"type": "http.request", "body": b"", "more_body": False}
        return await receive()

    return replay
