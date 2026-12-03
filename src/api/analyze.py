"""Async analysis orchestration. Only the synchronous pipeline adapter is selected by the API."""

import asyncio
import math
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Protocol

from starlette.requests import Request

from generation.provider import LLMProvider, ProviderError
from generation.report import CorpusRegistry, ReportGenerationError, generate_report
from retrieval.no_evidence import EvidenceDecision, apply_evidence_gate

from .errors import ApiError, ApiTimeoutError
from .pipeline import Pipeline
from .retriever import Retriever, flat_query_fields
from .schemas import (
    ALL_SOURCES,
    DEFAULT_TOP_K,
    AnalyzeRequest,
    BilingualText,
    IncidentReport,
    RetrieveResult,
)
from .settings import get_settings
from .triage_orchestrator import QUERY_SEPARATOR, fit_search_fields, triage


class AnalysisService(Protocol):
    async def analyze(self, request: AnalyzeRequest) -> IncidentReport: ...


class FakeAnalysisAdapter:
    def __init__(self, pipeline: Pipeline) -> None:
        self.pipeline = pipeline

    async def analyze(self, request: AnalyzeRequest) -> IncidentReport:
        async with asyncio.timeout(get_settings().analyze_timeout_seconds):
            return await asyncio.to_thread(
                self.pipeline.analyze, request.alert, request.language, request.source
            )


class ProvenanceChecker(Protocol):
    def __call__(
        self,
        report: IncidentReport,
        *,
        alert: Mapping[str, Any],
        references: Sequence[RetrieveResult],
    ) -> Sequence[object]: ...


@dataclass(frozen=True)
class SearchContext:
    references: Sequence[RetrieveResult]
    decision: EvidenceDecision | None
    missing: tuple[str, ...]
    omitted: tuple[str, ...]


class GroundedAnalysis:
    """Grounded analysis over explicitly supplied dependencies."""

    def __init__(
        self,
        *,
        retriever: Retriever,
        provider: LLMProvider,
        corpus: CorpusRegistry,
        check_provenance: ProvenanceChecker,
        fits_embedding: Callable[[str], bool],
        timeout_seconds: float,
        concurrency: int = 1,
        evidence_limitations: Sequence[BilingualText] = (),
    ) -> None:
        if not math.isfinite(timeout_seconds) or timeout_seconds <= 0 or concurrency < 1:
            raise ValueError("Invalid analysis limits")
        self.retriever = retriever
        self.provider = provider
        self.corpus = corpus
        self.check_provenance = check_provenance
        # Must use the actual encoder/tokenizer limit (including special tokens).
        self.fits_embedding = fits_embedding
        self.evidence_limitations = tuple(evidence_limitations)
        self.timeout_seconds = timeout_seconds
        self.slots = asyncio.BoundedSemaphore(concurrency)

    def _search(self, request: AnalyzeRequest) -> SearchContext:
        if request.source == "normalized":
            result = triage(
                request.alert,
                "normalized",
                self.retriever,
                analysis_embedding_fit=self.fits_embedding,
            )
            return SearchContext(
                result.results, result.evidence, result.missing_evidence, result.omitted_artifacts
            )

        fields = [(name, f"{name}: {value}") for name, value in flat_query_fields(request.alert)]
        included, omitted = fit_search_fields(
            fields, get_settings().max_query_chars, self.fits_embedding
        )
        query = QUERY_SEPARATOR.join(text for _, text in included)
        hits = self.retriever.retrieve(query, DEFAULT_TOP_K, list(ALL_SOURCES)) if query else []
        behavior = QUERY_SEPARATOR.join(
            text for name, text in included if name != "DestinationHostname"
        )
        selected, decision = apply_evidence_gate(
            hits, self.retriever.score_semantics, evidence_text=behavior
        )
        return SearchContext(selected, decision, (), omitted)

    async def analyze(self, request: AnalyzeRequest) -> IncidentReport:
        # Immediate admission bounds both running and queued work. One instance per event loop.
        if self.slots.locked():
            raise ApiTimeoutError()
        await self.slots.acquire()
        loop = asyncio.get_running_loop()
        worker: asyncio.Future[SearchContext] | None = None
        deadline = loop.time() + self.timeout_seconds
        try:
            async with asyncio.timeout_at(deadline):
                worker = loop.run_in_executor(None, self._search, request)
                context = await asyncio.shield(worker)
                if loop.time() >= deadline:
                    raise ApiTimeoutError()
                if context.decision is None:
                    raise ApiError("internal_error")
                report = await generate_report(
                    request.alert,
                    provider=self.provider,
                    corpus=self.corpus,
                    references=context.references,
                    known_gaps=context.missing,
                    evidence=context.decision,
                )
                for field in context.missing:
                    bare_gap = BilingualText(fr=field, en=field)
                    if bare_gap in report.missing_evidence:
                        report.missing_evidence.remove(bare_gap)
                    report.missing_evidence.append(
                        BilingualText(
                            fr=f"Champ indisponible : {field}.", en=f"Unavailable field: {field}."
                        )
                    )
                if context.omitted:
                    fields = ", ".join(context.omitted)
                    report.missing_evidence.append(
                        BilingualText(
                            fr=f"Champs présents exclus de la recherche : {fields}.",
                            en=f"Present fields omitted from the search query: {fields}.",
                        )
                    )
                report.missing_evidence.extend(
                    limitation.model_copy() for limitation in self.evidence_limitations
                )
                if self.check_provenance(
                    report, alert=request.alert, references=context.references
                ):
                    raise ApiError("internal_error")
                if loop.time() >= deadline:
                    raise ApiTimeoutError()
                return report
        finally:
            if worker is not None and not worker.done():
                worker.add_done_callback(self._release_worker)
            else:
                if worker is not None and not worker.cancelled():
                    worker.exception()
                self.slots.release()

    def _release_worker(self, worker: asyncio.Future[SearchContext]) -> None:
        if not worker.cancelled():
            worker.exception()  # Consume a late backend failure without logging its contents.
        self.slots.release()


async def analyze_connected(work: Awaitable[IncidentReport], connection: Request) -> IncidentReport:
    """The body is consumed. Actively watch the remaining ASGI stream for disconnect."""

    async def disconnected() -> None:
        while (await connection.receive())["type"] != "http.disconnect":
            pass

    analysis = asyncio.ensure_future(work)
    watcher = asyncio.create_task(disconnected())
    try:
        done, _ = await asyncio.wait((analysis, watcher), return_when=asyncio.FIRST_COMPLETED)
        if watcher in done:
            watcher.result()
            raise asyncio.CancelledError
        return analysis.result()
    except TimeoutError:
        raise ApiTimeoutError() from None
    except ProviderError as exc:
        if exc.code == "timeout":
            raise ApiTimeoutError() from None
        raise ApiError("internal_error") from None
    except ReportGenerationError as exc:
        if exc.code == "invalid_input":
            raise ApiError("invalid_alert") from None
        raise ApiError("internal_error") from None
    except ApiError:
        raise
    except Exception:
        raise ApiError("internal_error") from None
    finally:
        watcher.cancel()
        analysis.cancel()
        await asyncio.gather(watcher, analysis, return_exceptions=True)
