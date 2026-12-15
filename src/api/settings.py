"""All API limits in one place, read from environment variables.

Every value has a safe default, so the API works without any variable set.
Example (PowerShell):  $env:MAX_ALERT_BYTES = "32768"

The rest of the API always calls get_settings() when it needs a limit
(never copies the value at import time), so reload_settings() really
changes the limits, for example in tests.
"""

import math
import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, cast

from generation.provider import ProviderError, ProviderSettings
from generation.provider import load_settings as load_provider_settings
from knowledge_base.paths import MITRE_SOURCE_MANIFEST

ReportGeneration = Literal["full", "compact"]


@dataclass(frozen=True)
class RealAnalysisSettings:
    index_root: Path
    corpus_manifest: Path
    embedding_cache: Path
    provider: ProviderSettings
    timeout_seconds: float = 330.0
    readiness_timeout_seconds: float = 5.0
    context_tokens: int = 8192
    report_generation: ReportGeneration = "full"
    e2e_capture_enabled: bool = False

    def __post_init__(self) -> None:
        if any(
            not isinstance(path, Path) or "\0" in str(path)
            for path in (self.index_root, self.corpus_manifest, self.embedding_cache)
        ):
            raise ValueError("Invalid real analysis asset paths")
        if self.provider.provider != "llama_cpp":
            raise ValueError("Real analysis requires the llama_cpp provider")
        if (
            isinstance(self.timeout_seconds, bool)
            or not math.isfinite(self.timeout_seconds)
            or self.timeout_seconds <= self.provider.timeout_seconds
            or isinstance(self.readiness_timeout_seconds, bool)
            or not math.isfinite(self.readiness_timeout_seconds)
            or not 0 < self.readiness_timeout_seconds <= self.timeout_seconds
        ):
            raise ValueError("Invalid real analysis deadlines")
        if type(self.context_tokens) is not int or (
            self.context_tokens <= self.provider.max_output_tokens
        ):
            raise ValueError("Real analysis context must exceed the provider output limit")


@dataclass(frozen=True)
class Settings:
    max_alert_bytes: int = 64 * 1024  # body size of POST /analyze (64 KB)
    max_chat_bytes: int = 256 * 1024  # body size of POST /chat (256 KB)
    max_question_chars: int = 1000  # length of a chat question
    max_query_chars: int = 1000  # length of a /retrieve query (and of a query built from an alert)
    max_json_depth: int = 20  # nesting levels of a request body
    analyze_timeout_seconds: float = 30.0  # time allowed for the pipeline / chat engine / retriever
    analysis_mode: Literal["fake", "real"] = "fake"
    real_analysis: RealAnalysisSettings | None = None


# Environment variable -> Settings field, and the type of its value.
ENV_VARIABLES = {
    "MAX_ALERT_BYTES": ("max_alert_bytes", int),
    "MAX_CHAT_BYTES": ("max_chat_bytes", int),
    "MAX_QUESTION_CHARS": ("max_question_chars", int),
    "MAX_QUERY_CHARS": ("max_query_chars", int),
    "MAX_JSON_DEPTH": ("max_json_depth", int),
    "ANALYZE_TIMEOUT_SECONDS": ("analyze_timeout_seconds", float),
}


def _load_real_analysis(env: Mapping[str, str]) -> RealAnalysisSettings:
    def required_path(name: str) -> Path:
        value = env.get(name, "")
        if not value.strip() or "\0" in value:
            raise ValueError(f"{name} must specify a path")
        return Path(value)

    report_generation = env.get("REAL_REPORT_GENERATION", "full")
    if report_generation != "full" and report_generation != "compact":
        raise ValueError("REAL_REPORT_GENERATION must be full or compact")
    e2e_capture = env.get("REAL_E2E_CAPTURE", "0")
    if e2e_capture not in {"0", "1"}:
        raise ValueError("REAL_E2E_CAPTURE must be 0 or 1")

    provider_defaults = {"LLM_PROVIDER": "llama_cpp", "LLM_TIMEOUT_SECONDS": "300"}
    if report_generation == "compact":
        provider_defaults["LLM_MAX_OUTPUT_TOKENS"] = "1200"
    try:
        provider = load_provider_settings({**provider_defaults, **env})
    except ProviderError:
        raise ValueError("Invalid local LLM configuration for real analysis") from None

    try:
        timeout = float(env.get("REAL_ANALYZE_TIMEOUT_SECONDS", "330"))
        readiness_timeout = float(env.get("REAL_READINESS_TIMEOUT_SECONDS", "5"))
        context_tokens = int(env.get("REAL_CONTEXT_TOKENS", "8192"))
    except ValueError:
        raise ValueError("Invalid real analysis numeric settings") from None

    return RealAnalysisSettings(
        index_root=required_path("REAL_INDEX_ROOT"),
        corpus_manifest=(
            required_path("REAL_CORPUS_MANIFEST")
            if "REAL_CORPUS_MANIFEST" in env
            else MITRE_SOURCE_MANIFEST
        ),
        embedding_cache=required_path("REAL_EMBEDDING_CACHE"),
        provider=provider,
        timeout_seconds=timeout,
        readiness_timeout_seconds=readiness_timeout,
        context_tokens=context_tokens,
        report_generation=cast(ReportGeneration, report_generation),
        e2e_capture_enabled=e2e_capture == "1",
    )


def load_settings(environ: Mapping[str, str] | None = None) -> Settings:
    """Build the settings from the environment (or from a given dict).

    A value that is not a positive number stops the API with a clear message,
    instead of silently using a wrong limit.
    """
    env: Mapping[str, str] = os.environ if environ is None else environ
    mode = env.get("ANALYSIS_MODE", "fake")
    if mode != "fake" and mode != "real":
        raise ValueError("ANALYSIS_MODE must be fake or real")
    values: dict[str, Any] = {}
    for name, (field, convert) in ENV_VARIABLES.items():
        raw = env.get(name)
        if raw is None or not raw.strip():
            continue  # keep the default
        try:
            value = convert(raw.strip())
        except ValueError:
            raise ValueError(f"{name} must be a number") from None
        if value <= 0 or (isinstance(value, float) and not math.isfinite(value)):
            raise ValueError(f"{name} must be finite and greater than 0")
        values[field] = value
    if mode == "real":
        return Settings(analysis_mode="real", real_analysis=_load_real_analysis(env), **values)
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
