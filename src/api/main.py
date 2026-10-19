"""FastAPI application: the HTTP entry point of the SOC assistant.

Run it with:  uvicorn src.api.main:app --reload
Interactive docs are then available at http://127.0.0.1:8000/docs
"""

from fastapi import FastAPI

from .chat import get_chat_engine
from .pipeline import get_pipeline
from .schemas import AnalyzeRequest, ChatRequest, ChatResponse, IncidentReport, PipelineVersion

app = FastAPI(
    title="SOC Assistant API",
    version="0.1.0",
    description="Mock-first API skeleton. Reports are fake examples, not real analysis.",
)

# The pipeline and chat engine are chosen once, when the app starts
# (PIPELINE=fake by default).
pipeline = get_pipeline()
chat_engine = get_chat_engine()


@app.get("/health")
def health() -> dict[str, str]:
    """Simple check that the API is running."""
    return {"status": "ok"}


@app.get("/version", response_model=PipelineVersion)
def version() -> PipelineVersion:
    """Which model / prompt / corpus versions the current pipeline uses."""
    return pipeline.version


@app.post("/analyze", response_model=IncidentReport)
def analyze(request: AnalyzeRequest) -> IncidentReport:
    """Analyze one alert and return a structured incident report.

    FastAPI validates the body with AnalyzeRequest first: an invalid request
    (wrong source, alert too large or too deep...) gets a 422 error and never
    reaches the pipeline. The alert is only treated as data.
    """
    return pipeline.analyze(request.alert, request.language)


@app.post("/chat", response_model=ChatResponse)
def chat(request: ChatRequest) -> ChatResponse:
    """Answer a follow-up question about a report.

    The question and history are validated (length limits) and treated as
    data only: nothing in them is ever executed.
    """
    return chat_engine.answer(request.report, request.question, request.history, request.language)
