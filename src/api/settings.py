"""All API limits in one place, read from environment variables.

Every value has a safe default, so the API works without any variable set.
Example (PowerShell):  $env:MAX_ALERT_BYTES = "32768"

The rest of the API always calls get_settings() when it needs a limit
(never copies the value at import time), so reload_settings() really
changes the limits, for example in tests.
"""

import os
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class Settings:
    max_alert_bytes: int = 64 * 1024  # body size of POST /analyze (64 KB)
    max_chat_bytes: int = 256 * 1024  # body size of POST /chat (256 KB)
    max_question_chars: int = 1000  # length of a chat question
    max_query_chars: int = 1000  # length of a /retrieve query (and of a query built from an alert)
    max_json_depth: int = 20  # nesting levels of a request body
    analyze_timeout_seconds: float = 30.0  # time allowed for the pipeline / chat engine / retriever


# Environment variable -> Settings field, and the type of its value.
ENV_VARIABLES = {
    "MAX_ALERT_BYTES": ("max_alert_bytes", int),
    "MAX_CHAT_BYTES": ("max_chat_bytes", int),
    "MAX_QUESTION_CHARS": ("max_question_chars", int),
    "MAX_QUERY_CHARS": ("max_query_chars", int),
    "MAX_JSON_DEPTH": ("max_json_depth", int),
    "ANALYZE_TIMEOUT_SECONDS": ("analyze_timeout_seconds", float),
}


def load_settings(environ: Mapping[str, str] | None = None) -> Settings:
    """Build the settings from the environment (or from a given dict).

    A value that is not a positive number stops the API with a clear message,
    instead of silently using a wrong limit.
    """
    env: Mapping[str, str] = os.environ if environ is None else environ
    values: dict[str, Any] = {}
    for name, (field, cast) in ENV_VARIABLES.items():
        raw = env.get(name)
        if raw is None or not raw.strip():
            continue  # keep the default
        try:
            value = cast(raw.strip())
        except ValueError:
            raise ValueError(f"{name} must be a number, got {raw!r}") from None
        if value <= 0:
            raise ValueError(f"{name} must be greater than 0, got {raw!r}")
        values[field] = value
    return Settings(**values)


_current = load_settings()


def get_settings() -> Settings:
    """The limits in use right now."""
    return _current


def reload_settings() -> Settings:
    """Read the environment variables again (used by tests)."""
    global _current
    _current = load_settings()
    return _current
