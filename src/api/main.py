"""FastAPI application: the HTTP entry point of the SOC assistant.

Run it with:  uvicorn api.main:app --reload   (after `pip install -e .`)
Interactive docs are then available at http://127.0.0.1:8000/docs

The API only analyzes and explains. It has no SOC action tools: no route
isolates a host, kills a process or runs a command, and every recommendation
waits for an analyst (requires_analyst_approval is always True).
"""

import asyncio
import functools
from collections.abc import Callable
from typing import Any, TypeVar

from fastapi import FastAPI, Request

from observability import Trace
from retrieval.no_evidence import EvidenceDecision, apply_evidence_gate

from .analyze import AnalysisService, FakeAnalysisAdapter, analyze_connected
from .chat import get_chat_engine
from .errors import ApiError, ApiTimeoutError, register_error_handlers
from .limits import RequestLimitsMiddleware
from .pipeline import get_pipeline
from .retriever import build_query_from_alert, get_retriever
from .schemas import (
    AnalyzeRequest,
    ChatRequest,
    ChatResponse,
    IncidentReport,
    PipelineVersion,
    RetrieveRequest,
    RetrieveResponse,
    RetrieveResult,
)
from .settings import get_settings
from .triage_orchestrator import triage

app = FastAPI(
    title="SOC Assistant API",
    version="0.1.0",
    description="Mock-first API skeleton. Reports are fake examples, not real analysis.",
)

# Size / content type / depth checks before parsing (limits.py), and one
# error format for every error (errors.py).
app.add_middleware(RequestLimitsMiddleware)
register_error_handlers(app)

# The engines are chosen once, when the app starts
# (PIPELINE=fake and RETRIEVER=fake by default).
pipeline = get_pipeline()
chat_engine = get_chat_engine()
retriever = get_retriever()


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


@app.get("/version", response_model=PipelineVersion)
def version() -> PipelineVersion:
    """Which model / prompt / corpus versions the current pipeline uses."""
    return pipeline.version


def get_analysis_service() -> AnalysisService:
    return FakeAnalysisAdapter(pipeline)


@app.post("/analyze", response_model=IncidentReport)
async def analyze(request: AnalyzeRequest, connection: Request) -> IncidentReport:
    """Analyze one alert and return a structured incident report.

    The body was already checked by the middleware (size, depth, content
    type), then FastAPI validates it with AnalyzeRequest: an invalid request
    gets an error and never reaches the pipeline. The alert is only data.
    """
    trace = Trace(pipeline.version.model_dump())
    with trace.stage("analyze"):
        report = await analyze_connected(get_analysis_service().analyze(request), connection)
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
async def retrieve(request: RetrieveRequest) -> RetrieveResponse:
    """Search the knowledge base (ATT&CK + Sigma) for a text or an alert.

    Same checks as /analyze (size, depth, content type, timeout, one error
    format). With an alert, the search text is built from its fields and
    returned as query_used: a normalized alert goes through the triage
    orchestrator (S3-04 query, whole artifacts only), a sysmon/json alert
    through the flat query builder. Results are related documents, not proof:
    a Sigma rule found here is never a detection.
    """
    trace = Trace(
        {"corpus_version": retriever.corpus_version, "attack_version": retriever.attack_version}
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
            triaged = await run_with_timeout(
                functools.partial(
                    triage,
                    request.alert,
                    "normalized",
                    retriever,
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
                retriever.score_semantics,
                evidence_text=evidence_text,
                allow_attack_identifiers=request.query is not None,
            )
        else:
            retrieved = await run_with_timeout(
                retriever.retrieve, query_text, request.top_k, request.sources
            )
            results, evidence = apply_evidence_gate(
                retrieved,
                retriever.score_semantics,
                evidence_text=evidence_text,
                # Only an explicit analyst text query may use an ATT&CK id as
                # a lookup; ids inside alert telemetry are untrusted data.
                allow_attack_identifiers=request.query is not None,
            )
        trace.set_references([(item.type, item.id, item.version) for item in results])
    response: dict[str, Any] = {
        "query_used": query_text,
        "corpus_version": retriever.corpus_version,
        "attack_version": retriever.attack_version,
        "results": results,
        "omitted_artifacts": omitted_artifacts,
    }
    if evidence is not None:
        response["evidence_status"] = evidence.status.value
        if evidence.reason is not None:
            response["abstention_reason"] = evidence.reason
    return RetrieveResponse(**response)
