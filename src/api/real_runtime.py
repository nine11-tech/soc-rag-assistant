"""Prepare verified grounded analysis for application startup."""

import asyncio
from dataclasses import dataclass
from typing import Literal

import httpx

from generation.compact import COMPACT_VERSION
from generation.prompts import PROMPT_VERSION
from generation.provider import (
    LlamaCppProvider,
    ProviderError,
    probe_input_tokens,
    read_strict_json,
)
from knowledge_base.indexing.embeddings import MiniLmEmbedder

from .analysis_wiring import build_grounded_analysis
from .analyze import GroundedAnalysis
from .schemas import BilingualText
from .settings import RealAnalysisSettings, Settings

RuntimeErrorCode = Literal[
    "invalid_configuration",
    "provider_unavailable",
    "provider_timeout",
    "provider_incompatible",
    "embedding_unavailable",
    "grounded_analysis_unavailable",
]
_READINESS_RETRY_SECONDS = 0.5
MAX_READINESS_ATTEMPTS = 120
_READINESS_RETRY_STATUSES = frozenset({429, 502, 503, 504})


class RealRuntimeError(RuntimeError):
    """A startup failure whose diagnostics are safe to expose to the caller."""

    def __init__(self, code: RuntimeErrorCode) -> None:
        self.code = code
        super().__init__(code)


class _ProviderStarting(Exception):
    """A transient probe result eligible for retry during startup."""


@dataclass(frozen=True)
class RealRuntime:
    analysis: GroundedAnalysis
    # /models advertises an alias and provides no proof of the serving weights.
    model_alias: str
    sigma_coverage: BilingualText | None = None
    prompt_version: str = PROMPT_VERSION

    @property
    def index_status(self) -> Literal["active_full", "active_partial"]:
        return "active_full" if self.sigma_coverage is None else "active_partial"


async def check_provider_readiness(
    settings: RealAnalysisSettings, *, transport: httpx.AsyncBaseTransport | None = None
) -> None:
    """Check health, alias, context, slot count and native counting within one deadline."""
    provider = settings.provider
    origin = provider.base_url.removesuffix("/v1")
    loop = asyncio.get_running_loop()
    deadline = loop.time() + settings.readiness_timeout_seconds

    async def read_probe(client: httpx.AsyncClient, url: str) -> object:
        async with client.stream("GET", url, headers={"Accept-Encoding": "identity"}) as response:
            encoding = response.headers.get("Content-Encoding", "identity").strip().lower()
            if encoding != "identity":
                raise RealRuntimeError("provider_incompatible")
            if response.status_code in _READINESS_RETRY_STATUSES:
                raise _ProviderStarting
            if response.status_code >= 500:
                raise RealRuntimeError("provider_unavailable")
            if response.status_code != 200:
                raise RealRuntimeError("provider_incompatible")
            raw = bytearray()
            async for chunk in response.aiter_bytes():
                if len(raw) + len(chunk) > provider.max_response_bytes:
                    raise RealRuntimeError("provider_incompatible")
                raw.extend(chunk)
        try:
            return read_strict_json(bytes(raw))
        except (ValueError, RecursionError):
            raise RealRuntimeError("provider_incompatible") from None

    try:
        async with (
            asyncio.timeout_at(deadline),
            httpx.AsyncClient(
                transport=transport,
                trust_env=False,
                follow_redirects=False,
                timeout=settings.readiness_timeout_seconds,
            ) as client,
        ):
            for attempt in range(MAX_READINESS_ATTEMPTS):
                try:
                    health = await read_probe(client, f"{origin}/health")
                    if not isinstance(health, dict) or not isinstance(health.get("status"), str):
                        raise RealRuntimeError("provider_incompatible")
                    if health["status"] != "ok":
                        raise RealRuntimeError("provider_unavailable")
                    payload = await read_probe(client, f"{provider.base_url}/models")
                    models = payload.get("data") if isinstance(payload, dict) else None
                    if not isinstance(models, list) or any(
                        not isinstance(model, dict) or not isinstance(model.get("id"), str)
                        for model in models
                    ):
                        raise RealRuntimeError("provider_incompatible")
                    if sum(model["id"] == provider.model for model in models) != 1:
                        raise RealRuntimeError("provider_incompatible")
                    props = await read_probe(client, f"{origin}/props")
                    if not isinstance(props, dict):
                        raise RealRuntimeError("provider_incompatible")
                    config = props.get("default_generation_settings")
                    context = config.get("n_ctx") if isinstance(config, dict) else None
                    slots = props.get("total_slots")
                    if (
                        type(context) is not int
                        or context != settings.context_tokens
                        or type(slots) is not int
                        or slots != 1
                    ):
                        raise RealRuntimeError("provider_incompatible")
                    await probe_input_tokens(client, provider)
                    if loop.time() >= deadline:
                        raise TimeoutError
                    return
                except (_ProviderStarting, httpx.ConnectError):
                    if attempt + 1 == MAX_READINESS_ATTEMPTS:
                        raise RealRuntimeError("provider_timeout") from None
                    await asyncio.sleep(_READINESS_RETRY_SECONDS)
    except (TimeoutError, httpx.TimeoutException):
        raise RealRuntimeError("provider_timeout") from None
    except RealRuntimeError:
        raise
    except ProviderError:
        raise RealRuntimeError("provider_incompatible") from None
    except Exception:
        raise RealRuntimeError("provider_unavailable") from None


def _build_runtime(settings: RealAnalysisSettings, provider: LlamaCppProvider) -> RealRuntime:
    try:
        embedder = MiniLmEmbedder(offline_cache=settings.embedding_cache)
    except Exception:
        raise RealRuntimeError("embedding_unavailable") from None
    try:
        service = build_grounded_analysis(
            provider=provider,
            embedder=embedder,
            timeout_seconds=settings.timeout_seconds,
            corpus_manifest_path=settings.corpus_manifest,
            index_root=settings.index_root,
            report_generation=settings.report_generation,
        )
    except Exception:
        raise RealRuntimeError("grounded_analysis_unavailable") from None
    # The grounded factory adds the provenance notice first and adds a second
    # notice only when its validated index is partial.
    _, *coverage = service.evidence_limitations
    return RealRuntime(
        service,
        settings.provider.model,
        next(iter(coverage), None),
        prompt_version=COMPACT_VERSION
        if settings.report_generation == "compact"
        else PROMPT_VERSION,
    )


async def initialize_real_runtime(
    settings: Settings, *, transport: httpx.AsyncBaseTransport | None = None
) -> RealRuntime:
    """Initialize a reusable runtime for an explicitly enabled real configuration."""
    if settings.analysis_mode != "real" or settings.real_analysis is None:
        raise RealRuntimeError("invalid_configuration")
    real = settings.real_analysis
    await check_provider_readiness(real, transport=transport)
    try:
        provider = LlamaCppProvider(
            real.provider, transport=transport, context_tokens=real.context_tokens
        )
    except Exception:
        raise RealRuntimeError("invalid_configuration") from None
    return await asyncio.to_thread(_build_runtime, real, provider)
