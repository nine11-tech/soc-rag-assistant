"""Async analysis orchestration and admission for the shared real backend."""

import asyncio
import logging
import math
from collections.abc import Awaitable, Callable, Mapping, Sequence
from contextvars import copy_context
from dataclasses import dataclass
from typing import Any, Protocol, TypeVar, get_args

from starlette.requests import Request

from generation.compact import generate_compact_report
from generation.provider import (
    ErrorCode,
    GenerationExecution,
    GenerationResult,
    LlamaCppProvider,
    LLMProvider,
    OutputT,
    ProviderError,
)
from generation.report import (
    CorpusRegistry,
    HypothesisRejectionReason,
    ReportErrorCode,
    ReportGenerationError,
    generate_report,
)
from observability import e2e_capture
from retrieval.no_evidence import EvidenceDecision, apply_evidence_gate, observes_schtasks_create

from .errors import ApiError, ApiTimeoutError
from .pipeline import Pipeline, hash_alert
from .retriever import Retriever, flat_query_fields_with_paths
from .schemas import (
    ALL_SOURCES,
    DEFAULT_TOP_K,
    AnalyzeRequest,
    BilingualText,
    IncidentReport,
    RetrieveResult,
)
from .settings import ReportGeneration, get_settings
from .triage_orchestrator import QUERY_SEPARATOR, fit_search_fields, is_behavior_artifact, triage

# Uvicorn's default error handler remains active with --no-access-log.
_logger = logging.getLogger("uvicorn.error")
_provider_codes: frozenset[str] = frozenset(get_args(ErrorCode))
_report_codes: frozenset[str] = frozenset(get_args(ReportErrorCode))
_hypothesis_reasons: frozenset[str] = frozenset(get_args(HypothesisRejectionReason))


def _safe_code(value: object, allowed: frozenset[str]) -> str:
    if type(value) is str and value in allowed:
        return value
    return "unknown_error_code"


def _log_rejection(stage: str, code: str) -> None:
    evidence = e2e_capture.current.get()
    if evidence is not None:
        evidence["server_rejection"] = {"stage": stage, "code": code}
    _logger.error("Real analysis rejected: stage=%s code=%s", stage, code)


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


class _RealProvider:
    """Latch unresolved inference for the lifetime of this analysis service."""

    def __init__(self, provider: LLMProvider) -> None:
        self.provider = provider
        self.unresolved = False

    async def generate(
        self, *, system_prompt: str, data: Mapping[str, Any], output_model: type[OutputT]
    ) -> GenerationResult[OutputT]:
        capture = e2e_capture.current.get()
        if capture is not None and capture.get("forbid_provider"):
            raise ProviderError("provider_disabled")
        if capture is not None:
            capture["provider_entered"] = True
            e2e_capture.checkpoint()
        execution = None
        try:
            if isinstance(self.provider, LlamaCppProvider):
                execution = GenerationExecution()
                return await self.provider.generate(
                    system_prompt=system_prompt,
                    data=data,
                    output_model=output_model,
                    execution=execution,
                )
            return await self.provider.generate(
                system_prompt=system_prompt, data=data, output_model=output_model
            )
        except ProviderError as exc:
            code = _safe_code(exc.code, _provider_codes)
            # These outcomes do not establish that the backend has finished the request.
            if (execution is None or execution.generation_may_have_been_sent) and code in {
                "timeout",
                "unavailable",
                "request_rejected",
                "invalid_response",
                "response_too_large",
                "unknown_error_code",
            }:
                self.unresolved = True
            if code in {"unavailable", "preflight_unavailable"}:
                _log_rejection("provider", code)
                raise ApiError("analysis_unavailable") from None
            if code == "context_budget_exceeded":
                _log_rejection("provider", code)
                raise ApiError("context_budget_exceeded") from None
            raise
        except (asyncio.CancelledError, Exception):
            if execution is None or execution.generation_may_have_been_sent:
                self.unresolved = True
            raise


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
    fitted_evidence_fields: tuple[str, ...] = ()


def _unavailable_field(field: str) -> BilingualText:
    return BilingualText(fr=f"Champ indisponible : {field}.", en=f"Unavailable field: {field}.")


def _flat_observes_schtasks_create(alert: Mapping[str, Any], fitted: set[str]) -> bool:
    if not {"Image", "CommandLine"} <= fitted:
        return False
    fields: dict[str, object] = {}
    for key, value in alert.items():
        name = key.lower()
        if name in {"eventid", "image", "commandline"}:
            if name in fields:
                return False
            fields[name] = value
    return observes_schtasks_create(
        fields.get("eventid"), fields.get("image"), fields.get("commandline")
    )


T = TypeVar("T")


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
        report_generation: ReportGeneration = "full",
    ) -> None:
        if not math.isfinite(timeout_seconds) or timeout_seconds <= 0 or concurrency < 1:
            raise ValueError("Invalid analysis limits")
        self.retriever = retriever
        self.provider = provider
        self._real_provider = _RealProvider(provider)
        self.corpus = corpus
        self.check_provenance = check_provenance
        # Must use the actual encoder/tokenizer limit (including special tokens).
        self.fits_embedding = fits_embedding
        self.evidence_limitations = tuple(evidence_limitations)
        self.report_generation = report_generation
        self.timeout_seconds = timeout_seconds
        self.slots = asyncio.BoundedSemaphore(concurrency)

    def _search(self, request: AnalyzeRequest) -> SearchContext:
        evidence = e2e_capture.current.get()
        if request.source == "normalized":
            result = triage(
                request.alert,
                "normalized",
                self.retriever,
                analysis_embedding_fit=self.fits_embedding,
            )
            if evidence is not None:
                evidence["query"] = result.query_text
            return SearchContext(
                result.results,
                result.evidence,
                result.missing_evidence,
                result.omitted_artifacts,
                fitted_evidence_fields=tuple(
                    artifact.field
                    for artifact in result.observed_artifacts
                    if is_behavior_artifact(artifact)
                    and artifact.field not in result.omitted_artifacts
                ),
            )

        flat_fields = flat_query_fields_with_paths(request.alert)
        paths = {name: path for name, path, _ in flat_fields}
        fields = [(name, f"{name}: {value}") for name, _, value in flat_fields]
        included, omitted = fit_search_fields(
            fields, get_settings().max_query_chars, self.fits_embedding
        )
        query = QUERY_SEPARATOR.join(text for _, text in included)
        if evidence is not None:
            evidence["query"] = query
        hits = self.retriever.retrieve(query, DEFAULT_TOP_K, list(ALL_SOURCES)) if query else []
        behavior = [(name, text) for name, text in included if name != "DestinationHostname"]
        selected, decision = apply_evidence_gate(
            hits,
            self.retriever.score_semantics,
            evidence_text=QUERY_SEPARATOR.join(text for _, text in behavior),
            schtasks_create_observed=_flat_observes_schtasks_create(
                request.alert, {name for name, _ in behavior}
            ),
        )
        return SearchContext(
            selected,
            decision,
            (),
            omitted,
            fitted_evidence_fields=tuple(paths[name] for name, _ in behavior),
        )

    async def _admit(self, *, real: bool) -> None:
        # Immediate admission bounds both running and queued work. One instance per event loop.
        if self.slots.locked():
            if real:
                raise ApiError("analysis_busy")
            raise ApiTimeoutError()
        await self.slots.acquire()

    async def analyze(self, request: AnalyzeRequest, *, real: bool = False) -> IncidentReport:
        if real and self._real_provider.unresolved:
            raise ApiError("analysis_unavailable")
        await self._admit(real=real)
        loop = asyncio.get_running_loop()
        worker: asyncio.Future[SearchContext] | None = None
        deadline = loop.time() + self.timeout_seconds
        try:
            async with asyncio.timeout_at(deadline):
                worker = loop.run_in_executor(None, copy_context().run, self._search, request)
                try:
                    context = await self._await_search(worker, real=real)
                except ApiError as exc:
                    if real and exc.code == "analysis_unavailable":
                        _log_rejection("analysis", "unexpected_error")
                    raise
                if loop.time() >= deadline:
                    raise ApiTimeoutError()
                if context.decision is None:
                    if real:
                        _log_rejection("analysis", "missing_evidence_decision")
                    raise ApiError("internal_error")
                evidence = e2e_capture.current.get()
                if evidence is not None:
                    if evidence.get("forbid_provider") and (
                        evidence.get("control_invalid")
                        or evidence.get("control_input_hash") != hash_alert(request.alert)
                        or context.decision.sufficient
                    ):
                        evidence["control_rejected"] = True
                        e2e_capture.checkpoint()
                        raise ApiError("analysis_unavailable")
                    evidence["gate"] = context.decision.as_json()
                    evidence["selected_references"] = [
                        reference.model_dump(mode="json") for reference in context.references
                    ]
                    evidence["omitted_fields"] = context.omitted
                    e2e_capture.checkpoint()
                if real and self.report_generation == "compact":
                    known_gaps = tuple(_unavailable_field(field) for field in context.missing)
                    report = await generate_compact_report(
                        request.alert,
                        provider=self._real_provider,
                        corpus=self.corpus,
                        references=context.references,
                        known_gaps=known_gaps,
                        evidence=context.decision,
                        authorized_evidence_fields=context.fitted_evidence_fields,
                    )
                    known_english = {gap.en for gap in known_gaps}
                    report.missing_evidence[:] = [
                        gap for gap in report.missing_evidence if gap.en not in known_english
                    ]
                    report.missing_evidence.extend(known_gaps)
                else:
                    report = await generate_report(
                        request.alert,
                        provider=self._real_provider if real else self.provider,
                        corpus=self.corpus,
                        references=context.references,
                        known_gaps=context.missing,
                        evidence=context.decision,
                        authorized_evidence_fields=(
                            context.fitted_evidence_fields if real else None
                        ),
                    )
                    for field in context.missing:
                        bare_gap = BilingualText(fr=field, en=field)
                        if bare_gap in report.missing_evidence:
                            report.missing_evidence.remove(bare_gap)
                        report.missing_evidence.append(_unavailable_field(field))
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
                with e2e_capture.measure("validation"):
                    findings = self.check_provenance(
                        report, alert=request.alert, references=context.references
                    )
                if findings:
                    if real:
                        _log_rejection("provenance", "provenance_rejected")
                    raise ApiError("internal_error")
                if loop.time() >= deadline:
                    raise ApiTimeoutError()
                return report
        except ProviderError as exc:
            if real:
                _log_rejection("provider", _safe_code(exc.code, _provider_codes))
            raise
        except ReportGenerationError as exc:
            if real:
                code = _safe_code(exc.code, _report_codes)
                reason = _safe_code(exc.hypothesis_reason, _hypothesis_reasons)
                if code == "unsupported_hypothesis" and reason != "unknown_error_code":
                    _logger.error(
                        "Real analysis rejected: stage=report_validation code=%s reason=%s",
                        code,
                        reason,
                    )
                else:
                    _log_rejection("report_validation", code)
            raise
        except TimeoutError:
            if real:
                _log_rejection("analysis", "timeout")
            raise
        except ApiError:
            raise
        except Exception:
            if real:
                _log_rejection("analysis", "unexpected_error")
            raise
        finally:
            self._finish_search(worker)

    async def retrieve_shared(self, work: Callable[[], T], *, timeout_seconds: float) -> T:
        """Use the analysis capacity for the same dense backend on /retrieve."""
        await self._admit(real=True)
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout_seconds
        worker: asyncio.Future[T] | None = None
        try:
            async with asyncio.timeout_at(deadline):
                worker = loop.run_in_executor(None, work)
                result = await self._await_search(worker, real=True)
                if loop.time() >= deadline:
                    raise ApiTimeoutError()
                return result
        finally:
            self._finish_search(worker)

    async def _await_search(self, worker: asyncio.Future[T], *, real: bool) -> T:
        try:
            return await asyncio.shield(worker)
        except TimeoutError:
            raise
        except Exception:
            if real:
                raise ApiError("analysis_unavailable") from None
            raise

    def _finish_search(self, worker: asyncio.Future[Any] | None) -> None:
        if worker is not None and not worker.done():
            worker.add_done_callback(self._release_worker)
        elif worker is not None:
            self._release_worker(worker)
        else:
            self.slots.release()

    def _release_worker(self, worker: asyncio.Future[Any]) -> None:
        if not worker.cancelled():
            worker.exception()  # Consume a late backend failure without logging its contents.
        self.slots.release()


async def analyze_connected(work: Awaitable[T], connection: Request) -> T:
    """The body is consumed. Actively watch the remaining ASGI stream for disconnect."""

    analysis = asyncio.ensure_future(work)

    async def disconnected() -> None:
        while (await connection.receive())["type"] != "http.disconnect":
            pass
        analysis.cancel()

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
        if _safe_code(exc.code, _provider_codes) == "timeout":
            raise ApiTimeoutError() from None
        raise ApiError("internal_error") from None
    except ReportGenerationError as exc:
        if _safe_code(exc.code, _report_codes) == "invalid_input":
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
