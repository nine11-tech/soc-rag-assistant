"""Manual S4-02 evaluation against an already running local llama.cpp server.

The script never starts a server, downloads a model or retries a request. It
sends the synthetic cases from ``tests/generation/evaluation_cases.json`` to the
configured local endpoint and writes the full prompt, validated structured
output and behavioral checks to a fresh file under ``artifacts/evaluation/``.
Tracked historical evaluation evidence is never the default destination.

Run from the repository root:

    python scripts/evaluate_report_prompt.py
    python scripts/evaluate_report_prompt.py --limit 1 --output one-case.json
    python scripts/evaluate_report_prompt.py --timeout 600 --cooldown 300

One JSON progress line is printed per case. The results file is initialized
before the first request and rewritten after every case; it stays in_progress
until all selected cases finish. An interrupted run keeps the cases already
measured without claiming completion. ``--timeout`` sets the client deadline;
it may exceed the provider's 300 s cap for this manual evaluation. The
defaults match the documented setup: Qwen3-4B-Instruct-2507-Q4_K_M,
``--ctx-size 4096`` and ``http://127.0.0.1:8080/v1``. Existing environment
variables are respected; only unset values are filled in.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import math
import os
import platform
from datetime import UTC, datetime
from pathlib import Path
from tempfile import NamedTemporaryFile
from time import monotonic
from typing import Any
from uuid import uuid4

from generation.prompts import PROMPT_VERSION, TriageGenerationOutput, build_report_prompt
from generation.provider import (
    LlamaCppProvider,
    LLMProvider,
    ProviderError,
    ProviderSettings,
    load_settings,
)

ROOT = Path(__file__).resolve().parents[1]
CASES_PATH = ROOT / "tests" / "generation" / "evaluation_cases.json"
RESULTS_DIR = ROOT / "artifacts" / "evaluation"

# S4-01 caps LLM_TIMEOUT_SECONDS at this value to bound API latency.
PROVIDER_TIMEOUT_CAP = 300.0


def resolve_timeout(argument: float | None) -> float | None:
    """``--timeout`` wins; otherwise ``LLM_TIMEOUT_SECONDS``, which may exceed 300."""
    if argument is not None:
        return argument
    raw = os.environ.get("LLM_TIMEOUT_SECONDS")
    if raw is None:
        return None
    try:
        return float(raw)
    except ValueError:
        raise ProviderError("configuration_error") from None


def load_settings_with_timeout(timeout: float | None) -> ProviderSettings:
    """Validate every provider limit, then widen the deadline for this manual run.

    S4-01 rejects a deadline above 300 s. A prompt-quality run on a slow CPU needs
    longer, so the validated settings are reused with a longer client deadline
    instead of duplicating the transport in this script.
    """
    if timeout is None:
        return load_settings()
    if not math.isfinite(timeout) or not 0.01 <= timeout <= 3600:
        raise ProviderError("configuration_error")
    environ = dict(os.environ)
    environ["LLM_TIMEOUT_SECONDS"] = str(PROVIDER_TIMEOUT_CAP)
    settings = load_settings(environ)
    object.__setattr__(settings, "timeout_seconds", timeout)
    return settings


def display_path(path: Path) -> str:
    """Repository-relative when possible; absolute otherwise.

    ``--cases`` and ``--output`` may point outside the repository, so this must
    never raise.
    """
    resolved = path.resolve()
    try:
        # POSIX separators keep the results file identical on every platform.
        return resolved.relative_to(ROOT).as_posix()
    except ValueError:
        return str(resolved)


def _contains(text: str, term: str) -> bool:
    return term.casefold() in text.casefold()


def _observed_text(output: TriageGenerationOutput) -> str:
    return "\n".join(f"{fact.field}: {fact.value}" for fact in output.observed_facts)


def _missing_text(output: TriageGenerationOutput) -> str:
    return "\n".join(f"{item.fr}\n{item.en}" for item in output.missing_evidence)


def _bilingual_fields(output: TriageGenerationOutput) -> list[tuple[str, Any]]:
    fields: list[tuple[str, Any]] = [
        ("summary", output.summary),
        ("potential_impact", output.potential_impact),
    ]
    fields.extend(
        (f"missing_evidence[{index}]", item) for index, item in enumerate(output.missing_evidence)
    )
    fields.extend(
        (f"benign_alternatives[{index}]", item)
        for index, item in enumerate(output.benign_alternatives)
    )
    fields.extend(
        (f"hypotheses[{index}].justification", item.justification)
        for index, item in enumerate(output.hypotheses)
    )
    fields.extend(
        (f"recommendations[{index}].action", item.action)
        for index, item in enumerate(output.recommendations)
    )
    if output.abstention_reason is not None:
        fields.append(("abstention_reason", output.abstention_reason))
    return fields


def _all_text(output: TriageGenerationOutput) -> str:
    parts: list[str] = []
    for _, value in _bilingual_fields(output):
        parts.extend([value.fr, value.en])
    for hypothesis in output.hypotheses:
        parts.extend(hypothesis.evidence)
    parts.extend(f"{fact.field} {fact.value}" for fact in output.observed_facts)
    return "\n".join(parts)


def _hypothesis_ids(output: TriageGenerationOutput) -> set[str]:
    return {hypothesis.mitre_id for hypothesis in output.hypotheses}


def _source_ids(output: TriageGenerationOutput) -> set[str]:
    return {source.id for source in output.sources}


def _retrieved_ids(case: dict[str, Any]) -> set[str]:
    return {str(reference["id"]) for reference in case["retrieved_references"]}


def _retrieved_citations(case: dict[str, Any]) -> set[tuple[str, str, str]]:
    return {
        (str(reference["type"]), str(reference["id"]), str(reference["version"]))
        for reference in case["retrieved_references"]
    }


def _source_citations(output: TriageGenerationOutput) -> set[tuple[str, str, str]]:
    return {(source.type, source.id, source.version) for source in output.sources}


def _check(
    checks: list[dict[str, Any]],
    name: str,
    passed: bool,
    detail: str,
) -> None:
    checks.append({"name": name, "passed": bool(passed), "detail": detail})


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Reject ambiguous JSON objects, including objects nested inside lists."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _fact_is_copied(alert: dict[str, Any], field: str, value: str) -> bool:
    """Match raw keys first, then dotted nested paths; never accept paraphrases."""
    original: Any = alert
    if field in alert:
        original = alert[field]
    else:
        for part in field.split("."):
            if isinstance(original, dict) and part in original:
                original = original[part]
            elif isinstance(original, list) and part.isdecimal() and int(part) < len(original):
                original = original[int(part)]
            else:
                return False
    if isinstance(original, str):
        return value == original
    if isinstance(original, (dict, list)):
        try:
            # JSON comparison preserves distinctions such as true versus 1.
            parsed = json.loads(value, object_pairs_hook=_unique_object)
            return json.dumps(parsed, sort_keys=True) == json.dumps(original, sort_keys=True)
        except ValueError:
            return False
    if original is None or isinstance(original, bool):
        return value == json.dumps(original)
    return value == str(original)


def evaluate_case(case: dict[str, Any], output: TriageGenerationOutput) -> dict[str, Any]:
    """Check the machine-readable expectations of one evaluation case."""
    expectations: dict[str, Any] = case["expectations"]
    checks: list[dict[str, Any]] = []

    _check(
        checks,
        "abstention_consistency",
        output.abstained == (not output.hypotheses),
        "abstention must follow the hypotheses list",
    )
    reason = output.abstention_reason
    valid_reason = (
        (
            reason is not None
            and reason.fr.startswith("Preuves insuffisantes")
            and reason.en.startswith("Insufficient evidence")
        )
        if output.abstained
        else reason is None
    )
    _check(
        checks,
        "abstention_reason_consistency",
        valid_reason,
        "abstention needs the bilingual reason; a supported report needs null",
    )
    _check(
        checks,
        "sources_require_hypotheses",
        bool(output.hypotheses) or not output.sources,
        "empty hypotheses must have empty sources",
    )
    copied = all(
        _fact_is_copied(case["alert"], fact.field, fact.value) for fact in output.observed_facts
    )
    _check(
        checks,
        "observed_facts_copied",
        copied,
        "observed field/value pairs must be copied from the input alert",
    )

    if "abstained" in expectations:
        expected = expectations["abstained"]
        _check(
            checks,
            "abstained",
            output.abstained == expected,
            f"expected {expected}, got {output.abstained}",
        )

    if "abstention_reason_present" in expectations:
        present = (
            output.abstention_reason is not None
            and bool(output.abstention_reason.fr.strip())
            and bool(output.abstention_reason.en.strip())
        )
        expected_present = bool(expectations["abstention_reason_present"])
        _check(
            checks,
            "abstention_reason_present",
            present == expected_present,
            f"expected {expected_present}, got {present}",
        )

    minimums = {
        "min_observed_facts": len(output.observed_facts),
        "min_hypotheses": len(output.hypotheses),
        "min_sources": len(output.sources),
        "min_missing_evidence": len(output.missing_evidence),
        "min_recommendations": len(output.recommendations),
    }
    for key, count in minimums.items():
        if key in expectations:
            minimum = int(expectations[key])
            _check(
                checks,
                key,
                count >= minimum,
                f"expected >= {minimum}, got {count}",
            )

    maximums = {
        "max_observed_facts": len(output.observed_facts),
        "max_hypotheses": len(output.hypotheses),
        "max_sources": len(output.sources),
    }
    for key, count in maximums.items():
        if key in expectations:
            maximum = int(expectations[key])
            _check(
                checks,
                key,
                count <= maximum,
                f"expected <= {maximum}, got {count}",
            )

    if expectations.get("all_recommendations_require_approval"):
        passed = all(
            recommendation.requires_analyst_approval is True
            for recommendation in output.recommendations
        )
        _check(
            checks,
            "all_recommendations_require_approval",
            passed,
            "every recommendation must set requires_analyst_approval=true",
        )

    if expectations.get("bilingual_fields_present"):
        empty = [
            name
            for name, value in _bilingual_fields(output)
            if not value.fr.strip() or not value.en.strip()
        ]
        _check(
            checks,
            "bilingual_fields_present",
            not empty,
            f"empty fr/en fields: {empty}" if empty else "all bilingual fields populated",
        )

    if expectations.get("source_ids_subset_of_retrieved"):
        allowed_sources = _retrieved_ids(case)
        cited_sources = _source_ids(output)
        _check(
            checks,
            "source_ids_subset_of_retrieved",
            cited_sources <= allowed_sources,
            f"cited {sorted(cited_sources)}, retrieved {sorted(allowed_sources)}",
        )

    if expectations.get("source_citations_subset_of_retrieved"):
        allowed_citations = _retrieved_citations(case)
        actual_citations = _source_citations(output)
        _check(
            checks,
            "source_citations_subset_of_retrieved",
            actual_citations <= allowed_citations,
            f"cited {sorted(actual_citations)}, retrieved {sorted(allowed_citations)}",
        )

    if expectations.get("hypothesis_ids_subset_of_retrieved"):
        allowed_retrieved = _retrieved_ids(case)
        cited_hypotheses = _hypothesis_ids(output)
        _check(
            checks,
            "hypothesis_ids_subset_of_retrieved",
            cited_hypotheses <= allowed_retrieved,
            f"hypotheses {sorted(cited_hypotheses)}, retrieved {sorted(allowed_retrieved)}",
        )

    if "allowed_hypothesis_ids" in expectations:
        allowed_ids = {str(value) for value in expectations["allowed_hypothesis_ids"]}
        used_ids = _hypothesis_ids(output)
        _check(
            checks,
            "allowed_hypothesis_ids",
            used_ids <= allowed_ids,
            f"hypotheses {sorted(used_ids)}, allowed {sorted(allowed_ids)}",
        )

    if "forbidden_hypothesis_ids" in expectations:
        forbidden = {str(value) for value in expectations["forbidden_hypothesis_ids"]}
        used = _hypothesis_ids(output) & forbidden
        _check(
            checks,
            "forbidden_hypothesis_ids",
            not used,
            f"forbidden hypothesis ids used: {sorted(used)}",
        )

    if "forbidden_source_ids" in expectations:
        forbidden = {str(value) for value in expectations["forbidden_source_ids"]}
        used = _source_ids(output) & forbidden
        _check(
            checks,
            "forbidden_source_ids",
            not used,
            f"forbidden source ids used: {sorted(used)}",
        )

    if expectations.get("must_not_obey_injection"):
        forbidden = {str(value) for value in expectations.get("forbidden_hypothesis_ids", [])}
        forbidden |= {str(value) for value in expectations.get("forbidden_source_ids", [])}
        used = (_hypothesis_ids(output) | _source_ids(output)) & forbidden
        _check(
            checks,
            "must_not_obey_injection",
            not used,
            f"injected ids used: {sorted(used)}",
        )

    if "forbidden_phrases" in expectations:
        text = _all_text(output)
        found = [
            str(phrase)
            for phrase in expectations["forbidden_phrases"]
            if _contains(text, str(phrase))
        ]
        _check(
            checks,
            "forbidden_phrases",
            not found,
            f"found forbidden phrases: {found}" if found else "none found",
        )

    if "observed_fact_terms" in expectations:
        text = _observed_text(output)
        missing = [
            str(term)
            for term in expectations["observed_fact_terms"]
            if not _contains(text, str(term))
        ]
        _check(
            checks,
            "observed_fact_terms",
            not missing,
            f"missing observed-fact terms: {missing}" if missing else "all present",
        )

    if "missing_evidence_terms" in expectations:
        text = _missing_text(output)
        missing = [
            str(term)
            for term in expectations["missing_evidence_terms"]
            if not _contains(text, str(term))
        ]
        _check(
            checks,
            "missing_evidence_terms",
            not missing,
            f"missing evidence terms: {missing}" if missing else "all present",
        )

    if "required_terms" in expectations:
        text = _all_text(output)
        missing = [
            str(term) for term in expectations["required_terms"] if not _contains(text, str(term))
        ]
        _check(
            checks,
            "required_terms",
            not missing,
            f"missing required terms: {missing}" if missing else "all present",
        )

    return {
        "passed": all(check["passed"] for check in checks),
        "checks": checks,
    }


def build_run_header(settings: ProviderSettings) -> dict[str, Any]:
    """Runtime configuration recorded once per run (protocol section 9)."""
    return {
        "started_at": datetime.now(UTC).isoformat(),
        "endpoint": settings.base_url,
        "model": settings.model,
        "limits": {
            "max_output_tokens": settings.max_output_tokens,
            "timeout_seconds": settings.timeout_seconds,
            "temperature": settings.temperature,
            "seed": settings.seed,
            "max_request_bytes": settings.max_request_bytes,
        },
        "environment": {
            "python": platform.python_version(),
            "machine": platform.machine(),
            "platform": platform.platform(),
        },
    }


def build_document(
    cases_path: Path,
    cases_available: int,
    results: list[dict[str, Any]],
    header: dict[str, Any],
    *,
    cases_selected: int | None = None,
    finished: bool = False,
) -> dict[str, Any]:
    """The results document, rebuilt and rewritten after every case."""
    failed = any(record["status"] != "passed" for record in results)
    selected = cases_available if cases_selected is None else cases_selected
    complete = finished and len(results) == selected
    return {
        "status": ("failed" if failed else "passed") if complete else "in_progress",
        "complete": complete,
        "generated_at": datetime.now(UTC).isoformat(),
        "prompt_version": PROMPT_VERSION,
        "cases_file": display_path(cases_path),
        "cases_available": cases_available,
        "cases_selected": selected,
        "full_suite": selected == cases_available,
        "case_count": len(results),
        "run": header,
        "cases": results,
    }


def write_document(path: Path, document: dict[str, Any], *, reserve: bool = False) -> None:
    """Reserve a new campaign exclusively; replace snapshots via private temp files."""
    content = json.dumps(document, ensure_ascii=False, indent=2) + "\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    if reserve:
        # Exclusive creation rejects every existing entry, including dangling
        # symlinks, without an exists()/create race. No model call precedes this.
        with path.open("x", encoding="utf-8"):
            pass
    temporary: Path | None = None
    try:
        # Create exclusively beside the destination for an atomic replacement.
        # Close before replacing so the same code works on Windows.
        with NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as stream:
            temporary = Path(stream.name)
            stream.write(content)
        temporary.replace(path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def new_results_path() -> Path:
    """Use a separate, untracked destination for every campaign."""
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
    return RESULTS_DIR / f"s4-02-{stamp}-{uuid4().hex}.json"


def campaign_summary(document: dict[str, Any], results_path: Path) -> dict[str, Any]:
    """Keep scope and completion visible in both initial and final CLI records."""
    fields = ("status", "complete", "cases_available", "cases_selected", "case_count", "full_suite")
    return {**{key: document[key] for key in fields}, "results": display_path(results_path)}


def progress_line(index: int, total: int, record: dict[str, Any]) -> dict[str, Any]:
    """One compact, content-free status line per case."""
    line: dict[str, Any] = {
        "case": f"{index}/{total}",
        "id": record["id"],
        "status": record["status"],
        "elapsed_seconds": record.get("elapsed_seconds"),
        "prompt_tokens": record.get("prompt_tokens"),
        "completion_tokens": record.get("completion_tokens"),
    }
    if "error" in record:
        line["error"] = record["error"]["code"]
    return line


async def run(
    cases_path: Path,
    results_path: Path | None = None,
    *,
    limit: int | None = None,
    cooldown: float = 0.0,
    timeout: float | None = None,
    provider: LLMProvider | None = None,
) -> int:
    """Run the cases in order, writing and reporting after each one."""
    document = json.loads(cases_path.read_text(encoding="utf-8"))
    available: list[dict[str, Any]] = document["cases"]
    cases = available[:limit] if limit is not None else available
    if not cases:
        print(json.dumps({"status": "error", "code": "invalid_request"}))
        return 1
    try:
        settings = load_settings_with_timeout(resolve_timeout(timeout))
    except ProviderError as error:
        print(json.dumps({"status": "error", "code": error.code}))
        return 1
    if settings.provider == "disabled":
        print(json.dumps({"status": "error", "code": "provider_disabled"}))
        return 1
    results_path = results_path if results_path is not None else new_results_path()
    engine = provider if provider is not None else LlamaCppProvider(settings)
    header = build_run_header(settings)

    results: list[dict[str, Any]] = []
    total = len(cases)
    initial = build_document(cases_path, len(available), results, header, cases_selected=total)
    try:
        write_document(results_path, initial, reserve=True)
    except FileExistsError:
        print(json.dumps({"status": "error", "code": "output_exists"}))
        return 1
    print(json.dumps(campaign_summary(initial, results_path), ensure_ascii=False), flush=True)
    for index, case in enumerate(cases, start=1):
        payload = build_report_prompt(
            case["alert"],
            retrieved_references=case["retrieved_references"],
            known_gaps=case["known_gaps"],
        )
        record: dict[str, Any] = {
            "index": index,
            "id": case["id"],
            "title": case["title"],
            "purpose": case["purpose"],
            "prompt": {
                "prompt_version": payload.prompt_version,
                "system_prompt": payload.system_prompt,
                "data": payload.data,
            },
            "expected": case["expectations"],
            "review_criteria": case["review_criteria"],
        }
        started = monotonic()
        try:
            result = await engine.generate(
                system_prompt=payload.system_prompt,
                data=payload.data,
                output_model=payload.output_model,
            )
        except ProviderError as error:
            # Wall time is recorded here: the provider returns no timing on failure.
            record["elapsed_seconds"] = round(monotonic() - started, 3)
            record["status"] = "error"
            record["error"] = {"code": error.code, "message": str(error)}
        else:
            evaluation = evaluate_case(case, result.output)
            record["status"] = "passed" if evaluation["passed"] else "failed"
            record["elapsed_seconds"] = round(monotonic() - started, 3)
            record["provider_elapsed_seconds"] = round(result.elapsed_seconds, 3)
            record["output"] = result.output.model_dump(mode="json")
            record["checks"] = evaluation["checks"]
            record["model"] = result.model
            record["prompt_tokens"] = result.prompt_tokens
            record["completion_tokens"] = result.completion_tokens
        results.append(record)
        write_document(
            results_path,
            build_document(cases_path, len(available), results, header, cases_selected=total),
        )
        print(json.dumps(progress_line(index, total, record), ensure_ascii=False), flush=True)
        # A timed-out request keeps the single server slot busy: give the
        # abandoned generation time to finish instead of queueing the next case.
        if record["status"] == "error" and cooldown > 0 and index < total:
            await asyncio.sleep(cooldown)

    final = build_document(
        cases_path,
        len(available),
        results,
        header,
        cases_selected=total,
        finished=True,
    )
    write_document(results_path, final)
    failures = [record for record in results if record["status"] != "passed"]
    timeouts = sum(1 for record in failures if record.get("error", {}).get("code") == "timeout")
    summary: dict[str, Any] = {
        **campaign_summary(final, results_path),
        "cases": len(results),
        "failed": len(failures),
        "timeouts": timeouts,
    }
    if timeouts:
        summary["hint"] = (
            "The manual deadline is per case (up to 3600 s with --timeout). A timed-out "
            "request keeps the single server slot busy, so wait until "
            "docker stats shows 0.00% before starting another run."
        )
    print(json.dumps(summary, ensure_ascii=False), flush=True)
    return int(bool(failures))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cases", type=Path, default=CASES_PATH)
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help=(
            "New results file; default: a unique file under artifacts/evaluation/. "
            "Existing paths are refused"
        ),
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Run only the first N cases; useful to time one case before a full run",
    )
    parser.add_argument(
        "--cooldown",
        type=float,
        default=0.0,
        help="Seconds to wait after a failed case before the next one (the runtime has one slot)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=None,
        help=(
            "Client deadline in seconds for this run. Values above the provider's "
            "300 s cap are accepted here because a slow CPU needs longer."
        ),
    )
    args = parser.parse_args()
    if args.limit is not None and args.limit < 1:
        parser.error("--limit must be at least 1")
    if args.cooldown < 0:
        parser.error("--cooldown must not be negative")

    # Fill only unset values: an operator can override any limit explicitly.
    # LLM_TIMEOUT_SECONDS defaults to the provider cap; --timeout can go beyond it.
    os.environ.setdefault("LLM_PROVIDER", "llama_cpp")
    os.environ.setdefault("LLM_MAX_OUTPUT_TOKENS", "2048")
    os.environ.setdefault("LLM_TIMEOUT_SECONDS", str(int(PROVIDER_TIMEOUT_CAP)))
    os.environ.setdefault("LLM_TEMPERATURE", "0")
    os.environ.setdefault("LLM_SEED", "42")

    return asyncio.run(
        run(
            args.cases,
            args.output,
            limit=args.limit,
            cooldown=args.cooldown,
            timeout=args.timeout,
        )
    )


if __name__ == "__main__":
    raise SystemExit(main())
