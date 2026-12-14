"""One error format for every error returned by the API:

    {"error": {"code": "...", "message": {"fr": "...", "en": "..."}}}

The messages are fixed texts. They never contain anything from the request
(no echo of the input) and never a Python traceback. Unexpected errors use
a fixed server-log message without exception contents.
"""

import logging
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from observability.errors import TraceableError

logger = logging.getLogger("soc_assistant.api")

# code -> (HTTP status, French message, English message)
ERRORS = {
    "invalid_json": (
        400,
        "Le corps de la requête n'est pas un JSON valide.",
        "The request body is not valid JSON.",
    ),
    "invalid_alert": (
        422,
        "La requête ne respecte pas le format attendu (structure, langue, longueur ou profondeur).",
        "The request does not match the expected format (structure, language, length or depth).",
    ),
    "payload_too_large": (413, "La requête est trop volumineuse.", "The request is too large."),
    "context_budget_exceeded": (
        413,
        "Le contexte de l'analyse dépasse la capacité du modèle.",
        "The analysis context exceeds the model's capacity.",
    ),
    "unsupported_media_type": (
        415,
        "Le type de contenu doit être application/json.",
        "The content type must be application/json.",
    ),
    "analysis_busy": (
        503,
        "Une autre requête utilise la capacité d'analyse.",
        "Another request is using the analysis capacity.",
    ),
    "analysis_unavailable": (
        503,
        "Le service d'analyse est temporairement indisponible.",
        "The analysis service is temporarily unavailable.",
    ),
    "timeout": (
        504,
        "L'analyse a pris trop de temps et a été interrompue.",
        "The analysis took too long and was stopped.",
    ),
    "internal_error": (
        500,
        "Erreur interne. Les détails sont dans le journal du serveur.",
        "Internal error. Details are in the server log.",
    ),
    "not_found": (404, "Cette route n'existe pas.", "This route does not exist."),
    "method_not_allowed": (
        405,
        "Méthode HTTP non autorisée sur cette route.",
        "HTTP method not allowed on this route.",
    ),
}

# Errors raised by FastAPI/Starlette themselves, by HTTP status.
CODE_FOR_STATUS = {
    400: "invalid_json",
    404: "not_found",
    405: "method_not_allowed",
    413: "payload_too_large",
    415: "unsupported_media_type",
}


class ApiError(TraceableError):
    """Raise this inside the API to answer with one of the ERRORS codes."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class ApiTimeoutError(ApiError, TimeoutError):
    """Recognizable timeout for traces, with the unchanged public API error."""

    def __init__(self) -> None:
        super().__init__("timeout")


def error_body(code: str) -> dict[str, Any]:
    _, fr, en = ERRORS[code]
    return {"error": {"code": code, "message": {"fr": fr, "en": en}}}


def error_response(code: str) -> JSONResponse:
    return JSONResponse(status_code=ERRORS[code][0], content=error_body(code))


# ---------------------------------------------------------------------------
# Handlers: every error path of FastAPI ends in error_response()
# ---------------------------------------------------------------------------


async def _on_api_error(request: Request, exc: Exception) -> JSONResponse:
    assert isinstance(exc, ApiError)  # registered for ApiError only
    return error_response(exc.code)


async def _on_validation_error(request: Request, exc: Exception) -> JSONResponse:
    assert isinstance(exc, RequestValidationError)  # registered for RequestValidationError only
    # FastAPI reports broken JSON as a validation error of type "json_invalid".
    if any(error.get("type") == "json_invalid" for error in exc.errors()):
        return error_response("invalid_json")
    return error_response("invalid_alert")


async def _on_http_error(request: Request, exc: Exception) -> JSONResponse:
    assert isinstance(exc, StarletteHTTPException)  # registered for HTTPException only
    return error_response(CODE_FOR_STATUS.get(exc.status_code, "internal_error"))


async def _on_unexpected_error(request: Request, exc: Exception) -> JSONResponse:
    # Exception messages, tracebacks and paths can contain untrusted sensitive data.
    logger.error("Unexpected API error (internal_error)")
    return error_response("internal_error")


def register_error_handlers(app: FastAPI) -> None:
    app.add_exception_handler(ApiError, _on_api_error)
    app.add_exception_handler(RequestValidationError, _on_validation_error)
    app.add_exception_handler(StarletteHTTPException, _on_http_error)
    app.add_exception_handler(Exception, _on_unexpected_error)
