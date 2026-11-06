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

from fastapi import FastAPI

from .chat import get_chat_engine
from .errors import ApiError, register_error_handlers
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
        raise ApiError("timeout") from None


@app.get("/health")
def health() -> dict[str, str]:
    """Simple check that the API is running."""
    return {"status": "ok"}


@app.get("/version", response_model=PipelineVersion)
def version() -> PipelineVersion:
    """Which model / prompt / corpus versions the current pipeline uses."""
    return pipeline.version


@app.post("/analyze", response_model=IncidentReport)
async def analyze(request: AnalyzeRequest) -> IncidentReport:
    """Analyze one alert and return a structured incident report.

    The body was already checked by the middleware (size, depth, content
    type), then FastAPI validates it with AnalyzeRequest: an invalid request
    gets an error and never reaches the pipeline. The alert is only data.
    """
    return await run_with_timeout(pipeline.analyze, request.alert, request.language, request.source)


@app.post("/chat", response_model=ChatResponse)
async def chat(request: ChatRequest) -> ChatResponse:
    """Answer a follow-up question about a report.

    The question and history are validated (length limits) and treated as
    data only: nothing in them is ever executed.
    """
    return await run_with_timeout(
        chat_engine.answer, request.report, request.question, request.history, request.language
    )


@app.post("/retrieve", response_model=RetrieveResponse)
async def retrieve(request: RetrieveRequest) -> RetrieveResponse:
    """Search the knowledge base (ATT&CK + Sigma) for a text or an alert.

    Same checks as /analyze (size, depth, content type, timeout, one error
    format). With an alert, the search text is built from its fields and
    returned as query_used: a normalized alert goes through the triage
    orchestrator (S3-04 query, whole artifacts only), a sysmon/json alert
    through the flat query builder. Results are related documents, not proof:
    a Sigma rule found here is never a detection.
    """
    results: list[RetrieveResult]
    omitted_artifacts: list[str] = []
    if request.query is None and request.source == "normalized":
        assert request.alert is not None  # RetrieveRequest guarantees exactly one of the two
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
    else:
        if request.query is not None:
            query_text = request.query
        else:
            assert request.alert is not None
            query_text = build_query_from_alert(request.alert)
        if not query_text.strip():  # an alert with nothing to search: honest "nothing found"
            results = []
        else:
            results = await run_with_timeout(
                retriever.retrieve, query_text, request.top_k, request.sources
            )
    return RetrieveResponse(
        query_used=query_text,
        corpus_version=retriever.corpus_version,
        attack_version=retriever.attack_version,
        results=results,
        omitted_artifacts=omitted_artifacts,
    )
