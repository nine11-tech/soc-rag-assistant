"""FastAPI application: the HTTP entry point of the SOC assistant.

Run it with:  uvicorn api.main:app --reload   (after `pip install -e .`)
Interactive docs are then available at http://127.0.0.1:8000/docs

The API only analyzes and explains. It has no SOC action tools: no route
isolates a host, kills a process or runs a command, and every recommendation
waits for an analyst (requires_analyst_approval is always True).
"""

import asyncio
import functools
import os
import re
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from typing import Any, TypeVar

from fastapi import FastAPI, Request, Response

from observability import Trace, e2e_capture
from retrieval.no_evidence import EvidenceDecision, apply_evidence_gate

from .analyze import AnalysisService, FakeAnalysisAdapter, analyze_connected
from .chat import get_chat_engine
from .errors import ApiError, ApiTimeoutError, register_error_handlers
from .limits import RequestLimitsMiddleware
from .pipeline import get_pipeline
from .real_runtime import RealRuntime, RealRuntimeError, initialize_real_runtime
from .retriever import FakeRetriever, Retriever, build_query_from_alert, get_retriever
from .schemas import (
    AnalyzeRequest,
    ChatRequest,
    ChatResponse,
    IncidentReport,
    PipelineVersion,
    RealPipelineVersion,
    RetrieveRequest,
    RetrieveResponse,
    RetrieveResult,
)
from .settings import get_settings
from .triage_orchestrator import triage

# The deterministic engines are also used by clients that call the ASGI app
# without a lifespan. Dense retrieval is selected only after the mode is known.
pipeline = get_pipeline()
chat_engine = get_chat_engine()
retriever = FakeRetriever()


@asynccontextmanager
async def lifespan(application: FastAPI) -> AsyncIterator[None]:
    settings = get_settings()
    runtime = None
    name = os.getenv("RETRIEVER", "fake").strip().lower()
    if name not in ("fake", "dense"):
        raise RuntimeError("Invalid RETRIEVER configuration")
    try:
        if settings.analysis_mode == "real":
            runtime = await initialize_real_runtime(settings)
        selected: Retriever = retriever
        if name == "dense":
            selected = get_retriever() if runtime is None else runtime.analysis.retriever
    except RealRuntimeError:
        raise
    except Exception:
        raise RuntimeError("Cannot initialize the API runtime") from None
    application.state.real_runtime = runtime
    application.state.retriever = selected
    try:
        yield
    finally:
        del application.state.real_runtime
        del application.state.retriever


app = FastAPI(
    title="SOC Assistant API",
    version="0.1.0",
    description="SOC triage API with deterministic fake mode and opt-in grounded analysis.",
    lifespan=lifespan,
)

# Size / content type / depth checks before parsing (limits.py), and one
# error format for every error (errors.py).
app.add_middleware(RequestLimitsMiddleware)
register_error_handlers(app)


def get_real_runtime(request: Request) -> RealRuntime | None:
    if hasattr(request.app.state, "real_runtime"):
        runtime: RealRuntime | None = request.app.state.real_runtime
        return runtime
    if get_settings().analysis_mode == "real":
        raise ApiError("analysis_unavailable")
    return None


def flat_evidence_text(alert: dict[str, Any]) -> str:
    """Flat alert query without hostname fields, for the S3-06 relevance check."""
    return " | ".join(
        part
        for part in build_query_from_alert(alert).split(" | ")
        if not part.lower().startswith("destinationhostname:")
    )


T = TypeVar("T")


async def run_with_timeout(function: Callable[..., T], *args: Any) -> T:
    """Run a slow, normal (not async) function in a worker thread, with a time limit.

    After ANALYZE_TIMEOUT_SECONDS the client gets a 504 "timeout" error at once.
    Note: Python cannot stop a running thread, so the work itself finishes in
    the background and its result is thrown away. A real pipeline should also
    set its own timeouts (LLM call, vector search).
    """
    loop = asyncio.get_running_loop()
    work = loop.run_in_executor(None, functools.partial(function, *args))
    try:
        return await asyncio.wait_for(work, timeout=get_settings().analyze_timeout_seconds)
    except TimeoutError:
        raise ApiTimeoutError() from None
    except ApiError:
        raise
    except Exception:
        # Handled API errors prevent ASGI servers from re-logging a backend
        # exception traceback (which may embed the query or alert contents).
        raise ApiError("internal_error") from None


@app.get("/health")
def health() -> dict[str, str]:
    """Simple check that the API is running."""
    return {"status": "ok"}


@app.get(
    "/version",
    response_model=RealPipelineVersion | PipelineVersion,
    response_model_exclude_none=True,
)
def version(connection: Request) -> RealPipelineVersion | PipelineVersion:
    runtime = get_real_runtime(connection)
    if runtime is None:
        return pipeline.version
    return RealPipelineVersion(
        model_alias=runtime.model_alias,
        prompt_version=runtime.prompt_version,
        corpus_version=runtime.analysis.corpus.version,
        index_version=runtime.analysis.retriever.corpus_version,
        index_status=runtime.index_status,
        retrieval_backend=(
            "dense" if connection.app.state.retriever is runtime.analysis.retriever else "fake"
        ),
        sigma_coverage=runtime.sigma_coverage,
    )


def get_analysis_service() -> AnalysisService:
    return FakeAnalysisAdapter(pipeline)


@app.post("/analyze", response_model=IncidentReport)
async def analyze(
    request: AnalyzeRequest, connection: Request, response: Response
) -> IncidentReport:
    """Analyze one alert and return a structured incident report.

    The body was already checked by the middleware (size, depth, content
    type), then FastAPI validates it with AnalyzeRequest: an invalid request
    gets an error and never reaches the pipeline. The alert is only data.
    """
    revision = os.getenv("SOC_CODE_REVISION", "")
    code_version = revision if re.fullmatch(r"[0-9a-f]{40}", revision) else None
    trace = Trace({"code_revision": code_version})
    with trace.stage("analyze"):
        runtime = get_real_runtime(connection)
        capture_key = ""
        if runtime is None:
            work = get_analysis_service().analyze(request)
        else:
            trace.set_versions(
                {
                    "analysis_mode": "real",
                    "index_version": runtime.analysis.retriever.corpus_version,
                }
            )
            work = runtime.analysis.analyze(request, real=True)
            real_settings = get_settings().real_analysis
            if real_settings is not None and real_settings.e2e_capture_enabled:
                capture_key = connection.headers.get(e2e_capture.HEADER, "")
        with e2e_capture.capture(capture_key), trace.interval("pipeline"):
            report = await analyze_connected(work, connection)
        _, pipeline_start, pipeline_end = trace.intervals[-1]
        response.headers["Server-Timing"] = (
            f"soc_pipeline;dur={(pipeline_end - pipeline_start) / 1_000_000:.3f}"
        )
        trace.set_abstained(report.abstained)
        trace.set_versions(report.pipeline_version.model_dump())
        trace.set_references([(item.type, item.id, item.version) for item in report.sources])
        return report


@app.post("/chat", response_model=ChatResponse)
async def chat(request: ChatRequest) -> ChatResponse:
    """Answer a follow-up question about a report.

    The question and history are validated (length limits) and treated as
    data only: nothing in them is ever executed.
    """
    return await run_with_timeout(
        chat_engine.answer, request.report, request.question, request.history, request.language
    )


@app.post(
    "/retrieve",
    response_model=RetrieveResponse,
    response_model_exclude_unset=True,
)
async def retrieve(request: RetrieveRequest, connection: Request) -> RetrieveResponse:
    """Search the knowledge base (ATT&CK + Sigma) for a text or an alert.

    Same checks as /analyze (size, depth, content type, timeout, one error
    format). With an alert, the search text is built from its fields and
    returned as query_used: a normalized alert goes through the triage
    orchestrator (S3-04 query, whole artifacts only), a sysmon/json alert
    through the flat query builder. Results are related documents, not proof:
    a Sigma rule found here is never a detection.
    """
    runtime = get_real_runtime(connection)
    selected: Retriever | None = getattr(connection.app.state, "retriever", None)
    if selected is None:
        if os.getenv("RETRIEVER", "fake").strip().lower() == "dense":
            raise ApiError("analysis_unavailable")
        selected = retriever

    async def search(function: Callable[[], T]) -> T:
        if runtime is None or selected is not runtime.analysis.retriever:
            return await run_with_timeout(function)
        return await analyze_connected(
            runtime.analysis.retrieve_shared(
                function, timeout_seconds=get_settings().analyze_timeout_seconds
            ),
            connection,
        )

    trace = Trace(
        {"corpus_version": selected.corpus_version, "attack_version": selected.attack_version}
    )
    results: list[RetrieveResult]
    omitted_artifacts: list[str] = []
    evidence: EvidenceDecision | None = None
    evidence_text = ""
    with trace.stage("query_build"):
        use_triage = request.query is None and request.source == "normalized"
        if request.query is not None:
            query_text = request.query
            evidence_text = request.query
        elif use_triage:
            # triage owns normalized query construction and retrieval together.
            query_text = ""
        else:
            assert request.alert is not None  # validated by RetrieveRequest
            query_text = build_query_from_alert(request.alert)
            # Hostnames must not authorize a citation (S3-06), for flat too.
            evidence_text = flat_evidence_text(request.alert)
    with trace.stage("retrieval"):
        if use_triage:
            assert request.alert is not None
            triaged = await search(
                functools.partial(
                    triage,
                    request.alert,
                    "normalized",
                    selected,
                    top_k=request.top_k,
                    sources=request.sources,
                )
            )
            query_text, results = triaged.query_text, list(triaged.results)
            omitted_artifacts = list(triaged.omitted_artifacts)
            evidence = triaged.evidence
        elif not query_text.strip():
            results, evidence = apply_evidence_gate(
                [],
                selected.score_semantics,
                evidence_text=evidence_text,
                allow_attack_identifiers=request.query is not None,
            )
        else:
            retrieved = await search(
                functools.partial(
                    selected.retrieve, query_text, request.top_k, list(request.sources)
                )
            )
            results, evidence = apply_evidence_gate(
                retrieved,
                selected.score_semantics,
                evidence_text=evidence_text,
                # Only an explicit analyst text query may use an ATT&CK id as
                # a lookup; ids inside alert telemetry are untrusted data.
                allow_attack_identifiers=request.query is not None,
            )
        trace.set_references([(item.type, item.id, item.version) for item in results])
    response: dict[str, Any] = {
        "query_used": query_text,
        "corpus_version": selected.corpus_version,
        "attack_version": selected.attack_version,
        "results": results,
        "omitted_artifacts": omitted_artifacts,
    }
    if evidence is not None:
        response["evidence_status"] = evidence.status.value
        if evidence.reason is not None:
            response["abstention_reason"] = evidence.reason
    return RetrieveResponse(**response)
