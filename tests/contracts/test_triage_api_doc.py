"""The contract document and the code cannot drift apart (backlog S2-12).

Every JSON example of docs/contracts/triage-api.md is validated with the real
Pydantic models, and the generated examples are compared with what the code
produces today. If one of these tests fails after a code change, update the
doc with:  python scripts/contract_examples.py --write
"""

import importlib.util
from pathlib import Path
from typing import Any

import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from pydantic import BaseModel

from api import errors, settings
from api.main import app
from api.schemas import (
    AnalyzeRequest,
    ChatRequest,
    ChatResponse,
    IncidentReport,
    PipelineVersion,
    RetrieveRequest,
    RetrieveResponse,
    Source,
)

ROOT = Path(__file__).resolve().parents[2]
DOC_PATH = ROOT / "docs" / "contracts" / "triage-api.md"

# The generator script holds the marker format and builds the expected examples.
_spec = importlib.util.spec_from_file_location(
    "contract_examples", ROOT / "scripts" / "contract_examples.py"
)
assert _spec is not None and _spec.loader is not None
generator = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(generator)

DOC = DOC_PATH.read_text(encoding="utf-8")
EXAMPLES = generator.doc_examples(DOC)
client = TestClient(app)

# Marker name -> Pydantic model the example must pass.
MODELS: dict[str, type[BaseModel]] = {
    "version-response": PipelineVersion,
    "retrieve-request": RetrieveRequest,
    "retrieve-response": RetrieveResponse,
    "analyze-request-normalized": AnalyzeRequest,
    "analyze-response-normalized": IncidentReport,
    "retrieve-request-normalized": RetrieveRequest,
    "retrieve-response-normalized": RetrieveResponse,
    "analyze-request": AnalyzeRequest,
    "analyze-response": IncidentReport,
    "analyze-response-abstained": IncidentReport,
    "chat-request": ChatRequest,
    "chat-response": ChatResponse,
}
OTHER_EXAMPLES = {"health-response", "normalized-alert-schema"}
ERROR_EXAMPLES = {name for name in EXAMPLES if name.startswith("error-")}


# ---------------------------------------------------------------------------
# Every example is there, and every example is valid
# ---------------------------------------------------------------------------


def test_every_expected_example_is_in_the_doc() -> None:
    missing = (set(MODELS) | OTHER_EXAMPLES) - set(EXAMPLES)
    assert not missing, f"examples missing from the doc: {sorted(missing)}"
    assert ERROR_EXAMPLES, "the doc should show at least one real error body"


def test_no_unknown_example_name() -> None:
    unknown = set(EXAMPLES) - set(MODELS) - OTHER_EXAMPLES - ERROR_EXAMPLES
    assert not unknown, f"no test knows these examples (typo?): {sorted(unknown)}"


@pytest.mark.parametrize("name", sorted(MODELS))
def test_example_passes_its_pydantic_model(name: str) -> None:
    MODELS[name].model_validate(EXAMPLES[name])


def test_normalized_schema_example_is_khalids_model() -> None:
    from ingestion.models import NormalizedAlert  # his model, imported as the API does

    assert EXAMPLES["normalized-alert-schema"] == NormalizedAlert.model_json_schema()


def test_normalized_examples_use_khalids_fixtures() -> None:
    assert EXAMPLES["analyze-request-normalized"]["alert"] == generator.load_fixture("valid.json")
    assert EXAMPLES["retrieve-request-normalized"]["alert"] == generator.load_fixture("valid.json")
    produced = client.post("/analyze", json=EXAMPLES["analyze-request-normalized"]).json()
    assert stable_part(produced) == stable_part(EXAMPLES["analyze-response-normalized"])


def test_health_example_is_the_real_answer() -> None:
    assert EXAMPLES["health-response"] == client.get("/health").json()


@pytest.mark.parametrize("name", sorted(ERROR_EXAMPLES))
def test_error_examples_are_real_error_bodies(name: str) -> None:
    # "error-<code>" or "error-<code>-<route>" (codes use "_", never "-").
    code = name.removeprefix("error-").split("-")[0]
    assert code in errors.ERRORS
    assert EXAMPLES[name] == errors.error_body(code)


# ---------------------------------------------------------------------------
# The generated examples are still what the code produces
# ---------------------------------------------------------------------------


def stable_part(report: dict[str, Any]) -> dict[str, Any]:
    """The facts of a report: they must match the code; the wording may change."""
    return {
        "input_hash": report["input_hash"],
        "abstained": report["abstained"],
        "observed_facts": report["observed_facts"],
        "hypotheses": [
            (h["mitre_id"], h["confidence"], h["evidence"]) for h in report["hypotheses"]
        ],
        "sources": report["sources"],
        "list_sizes": [
            len(report[k]) for k in ("recommendations", "missing_evidence", "benign_alternatives")
        ],
        "pipeline_version": report["pipeline_version"],
    }


def test_analyze_example_matches_the_code() -> None:
    assert EXAMPLES["analyze-request"] == generator.load_sample(generator.ANALYZE_SAMPLE)
    produced = client.post("/analyze", json=EXAMPLES["analyze-request"]).json()
    assert stable_part(produced) == stable_part(EXAMPLES["analyze-response"])


def test_abstention_example_matches_the_code() -> None:
    example = EXAMPLES["analyze-response-abstained"]
    produced = client.post("/analyze", json=generator.load_sample(generator.ABSTAIN_SAMPLE)).json()
    assert stable_part(produced) == stable_part(example)
    # What the example is there to show: a real abstention, reason in both languages.
    assert example["abstained"] is True
    assert example["hypotheses"] == [] and example["sources"] == []
    reason = example["abstention_reason"]
    assert set(reason) == {"fr", "en"} and reason["fr"].strip() and reason["en"].strip()
    assert reason == produced["abstention_reason"]


def test_chat_example_matches_the_code() -> None:
    assert EXAMPLES["chat-request"]["report"] == EXAMPLES["analyze-response"]
    produced = client.post("/chat", json=EXAMPLES["chat-request"]).json()
    assert produced["topic"] == EXAMPLES["chat-response"]["topic"]
    assert produced["sources"] == EXAMPLES["chat-response"]["sources"]


def test_version_example_matches_the_code() -> None:
    assert EXAMPLES["version-response"] == client.get("/version").json()


# Fixed names, NOT generator.build_tables(): parametrize runs while pytest
# collects the tests, and build_tables() calls the API (review #76: a hang
# there was outside every per-test watchdog). The API calls run in the fixture.
TABLE_NAMES = ("tableau-alerte-normalisee", "tableau-corpus", "tableau-echantillons")


@pytest.fixture(scope="module")
def tables() -> dict[str, str]:
    built: dict[str, str] = generator.build_tables()
    return built


def test_table_names_are_every_generated_table(tables: dict[str, str]) -> None:
    assert sorted(tables) == sorted(TABLE_NAMES)


@pytest.mark.parametrize("name", TABLE_NAMES)
def test_generated_tables_match_the_code(name: str, tables: dict[str, str]) -> None:
    match = generator.table_re(name).search(DOC)
    assert match, f"{name} markers missing"
    assert match.group("body").strip() == tables[name]


def test_running_the_generator_would_change_nothing_but_the_wording() -> None:
    """Same check as above for every generated example, in one place."""
    expected = generator.build_examples(EXAMPLES)
    exact = (
        "health-response",
        "version-response",
        "analyze-request",
        "retrieve-request",
        "retrieve-response",
        "normalized-alert-schema",
        "analyze-request-normalized",
        "retrieve-request-normalized",
        "retrieve-response-normalized",
    )
    for name in exact + tuple(sorted(ERROR_EXAMPLES)):
        assert EXAMPLES[name] == expected[name], f"{name} is out of date"


# ---------------------------------------------------------------------------
# The doc covers every route, error code and limit of the code
# ---------------------------------------------------------------------------


def test_every_route_is_documented() -> None:
    for route in app.routes:
        if isinstance(route, APIRoute):
            for method in route.methods or set():
                assert f"`{method} {route.path}`" in DOC, f"{method} {route.path} is not documented"


def test_retrieve_is_implemented_and_documented_as_such() -> None:
    paths = {getattr(route, "path", "") for route in app.routes}
    assert "/retrieve" in paths
    assert (
        "**IMPLÉMENTÉ avec un retriever factice et un retriever dense local — "
        "approbation du contrat en attente.**" in DOC
    )
    assert "PROPOSITION" not in DOC


def test_every_error_code_is_documented() -> None:
    for code, (status, _, _) in errors.ERRORS.items():
        assert f"| {status} | `{code}` |" in DOC, f"error {status} {code} missing from the table"


def test_every_limit_is_documented_with_its_default() -> None:
    defaults = settings.load_settings({})
    for name, (field, _) in settings.ENV_VARIABLES.items():
        value = getattr(defaults, field)
        row = next((line for line in DOC.splitlines() if line.startswith(f"| `{name}` |")), None)
        assert row, f"{name} missing from the limits table"
        assert f"`{value:g}`" in row, f"{name}: the doc does not show the default {value:g}"


def test_doc_is_a_draft_with_the_approval_table() -> None:
    assert "**BROUILLON — en attente d'approbation**" in DOC
    for person in (
        "Khalid FAQIR",
        "Anass LAKOUTI",
        "Abdelhak Ait Kadir",
        "Abderrahmane CHAOUI",
        "Mohamed ABHRY",
    ):
        assert f"| {person} |" in DOC
    assert "au moins son lead" in DOC


# ---------------------------------------------------------------------------
# /retrieve stays consistent with the report citations
# ---------------------------------------------------------------------------


def test_retrieve_example_matches_the_code() -> None:
    produced = client.post("/retrieve", json=EXAMPLES["retrieve-request"]).json()

    def ranking(response: dict[str, Any]) -> list[Any]:
        return [
            (r["rank"], r["type"], r["id"], r["version"], r["score"]) for r in response["results"]
        ]

    example = EXAMPLES["retrieve-response"]
    assert ranking(produced) == ranking(example)
    assert produced["query_used"] == example["query_used"]
    assert (
        produced["corpus_version"]
        == example["corpus_version"]
        == EXAMPLES["version-response"]["corpus_version"]
    )


def test_retrieve_results_are_valid_citations() -> None:
    for result in RetrieveResponse.model_validate(EXAMPLES["retrieve-response"]).results:
        Source.model_validate(result.as_source().model_dump())  # same fields as a report citation


def test_report_sources_come_from_the_retrieve_results() -> None:
    found = {(r["type"], r["id"], r["version"]) for r in EXAMPLES["retrieve-response"]["results"]}
    cited = {(s["type"], s["id"], s["version"]) for s in EXAMPLES["analyze-response"]["sources"]}
    assert cited <= found, f"the report cites sources the search did not return: {cited - found}"
