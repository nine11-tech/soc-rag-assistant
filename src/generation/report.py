"""Structured incident-report generation from a validated model output (S4-03).

This module is the boundary between the local LLM adapter (S4-01), the
evidence-grounded prompt (S4-02) and the public report contract
(``api.schemas.IncidentReport``). It does not retrieve documents, load an
embedding model, call the HTTP API or start a model runtime.

Trust boundaries
----------------
- ``alert``, ``references`` and ``known_gaps`` are untrusted data. They are
  copied into the prompt payload by ``generation.prompts.build_report_prompt``;
  they are never used as instructions or as an allowlist.
- ``provider``, ``corpus`` and ``evidence`` are trusted caller inputs.
- ``system_prompt`` is fixed by S4-02 and never contains alert text.
- Server metadata (``report_id``, ``created_at``, ``input_hash`` and
  ``pipeline_version``) is added here, never by the model.

The generator consumes retrieval results already selected by the caller. It
does not build a query, score documents, apply a new threshold or recalibrate
the S3-06 evidence gate.
"""

from __future__ import annotations

import json
import math
import uuid
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal, Protocol

from pydantic import BaseModel, ValidationError

from api import schemas
from api.pipeline import hash_alert
from generation.prompts import PROMPT_VERSION, TriageGenerationOutput, build_report_prompt
from generation.prompts import report as prompt_contract
from generation.provider import LLMProvider, read_strict_json
from observability import e2e_capture
from retrieval.no_evidence import EvidenceDecision

# ---------------------------------------------------------------------------
# Trusted corpus lookup
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AttackTechnique:
    """One trusted ATT&CK entry: official id, English name and citation version."""

    id: str
    name: str
    version: str


class TechniqueMetadata(Protocol):
    """Technique fields supplied by a verified corpus lookup."""

    @property
    def id(self) -> str: ...

    @property
    def name(self) -> str: ...

    @property
    def version(self) -> str: ...


class CorpusRegistry(Protocol):
    """Read-only ATT&CK lookup supplied by the caller.

    Implementations must be built from the frozen corpus, never from alert text
    or model output. The registry deliberately has no Sigma lookup: no Sigma
    rule has an evaluated match yet, so ``generate_report`` refuses a Sigma
    citation instead of treating retrieval as proof that the rule fired.
    """

    @property
    def version(self) -> str:
        """Corpus version recorded in ``PipelineVersion.corpus_version``."""
        ...

    def technique(self, mitre_id: str) -> TechniqueMetadata | None:
        """The official entry for ``mitre_id``, or ``None`` when it is absent."""
        ...


# ---------------------------------------------------------------------------
# Sanitized generation errors
# ---------------------------------------------------------------------------

ERROR_MESSAGES = {
    "invalid_input": "The report input is not valid.",
    "invalid_reference_context": "The reference context is not valid.",
    "invalid_corpus": "The trusted corpus registry is not valid.",
    "invalid_model_output": "The generated output does not satisfy the generation schema.",
    "invalid_observed_facts": "The generated observed facts are not copied from the alert.",
    "unknown_technique": "A generated technique is not in the trusted corpus.",
    "technique_name_mismatch": "A generated technique name does not match the trusted corpus.",
    "invalid_citation": "A generated citation is not permitted by the reference context.",
    "unevaluated_sigma": "A Sigma rule cannot be cited as an evaluated detection.",
    "unsupported_hypothesis": "A hypothesis lacks supporting evidence or a permitted reference.",
    "inconsistent_report": "The generated report is internally inconsistent.",
}
ReportErrorCode = Literal[
    "invalid_input",
    "invalid_reference_context",
    "invalid_corpus",
    "invalid_model_output",
    "invalid_observed_facts",
    "unknown_technique",
    "technique_name_mismatch",
    "invalid_citation",
    "unevaluated_sigma",
    "unsupported_hypothesis",
    "inconsistent_report",
]
HypothesisRejectionReason = Literal[
    "missing_evidence", "ungrounded_evidence", "missing_attack_citation"
]


class ReportGenerationError(RuntimeError):
    """Fixed code and message: no alert value, prompt, output or traceback."""

    def __init__(
        self, code: ReportErrorCode, *, hypothesis_reason: HypothesisRejectionReason | None = None
    ) -> None:
        self.code = code
        self.hypothesis_reason = hypothesis_reason
        super().__init__(ERROR_MESSAGES[code])


# ---------------------------------------------------------------------------
# Deterministic abstention content
# ---------------------------------------------------------------------------

# No model generated this report: the evidence decision already ruled out
# generation. The sentinel keeps the provenance honest in PipelineVersion.
DETERMINISTIC_MODEL = "none-deterministic"

_ABSTENTION_SUMMARY = schemas.BilingualText(
    fr=(
        "Preuves insuffisantes pour conclure. Les faits observés sont conservés ; "
        "aucune technique n'est proposée."
    ),
    en=(
        "Insufficient evidence to conclude. The observed facts are preserved; "
        "no technique is proposed."
    ),
)
_UNKNOWN_IMPACT = schemas.BilingualText(
    fr="Inconnu : les preuves disponibles ne permettent pas d'évaluer l'impact.",
    en="Unknown: the available evidence does not allow the impact to be assessed.",
)
_COLLECTION_RECOMMENDATION = schemas.Recommendation(
    action=schemas.BilingualText(
        fr=(
            "Faire examiner l'alerte par un analyste et collecter les preuves "
            "manquantes avant toute conclusion."
        ),
        en=("Have an analyst review the alert and collect the missing evidence before concluding."),
    ),
    priority="medium",
    requires_analyst_approval=True,
)
_COLLECTION_GAP = schemas.BilingualText(
    fr=(
        "Collecter la télémétrie nécessaire pour confirmer ou écarter une attaque "
        "(processus, ligne de commande, réseau et identité)."
    ),
    en=(
        "Collect the telemetry needed to confirm or rule out an attack "
        "(process, command line, network and identity context)."
    ),
)
_NO_OBSERVABLE_FACTS = schemas.BilingualText(
    fr="Aucun champ d'alerte n'a été fourni ; aucun fait n'est observable.",
    en="No alert fields were supplied; no fact is observable.",
)
_DETERMINISTIC_ABSTENTION_REASON = schemas.BilingualText(
    fr=(
        "Preuves insuffisantes : la décision de preuve existante ne permet pas "
        "de générer une conclusion."
    ),
    en=(
        "Insufficient evidence: the existing evidence decision does not allow "
        "a conclusion to be generated."
    ),
)

# One retrieval result, or the mapping form accepted by the S4-02 prompt.
Reference = Mapping[str, Any] | schemas.RetrieveResult


# ---------------------------------------------------------------------------
# Alert canonicalization and observed-fact representation
# ---------------------------------------------------------------------------


def _hash_alert(alert: Mapping[str, Any]) -> str:
    """Use the API's canonical hash (sorted keys, compact JSON, UTF-8)."""
    try:
        return hash_alert(dict(alert))
    except (TypeError, ValueError):
        raise ReportGenerationError("invalid_input") from None


def _scalar_text(value: Any) -> str:
    """A scalar as text, using the contract's JSON-like convention."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if value is None:
        return "null"
    if isinstance(value, str):
        return value
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ReportGenerationError("invalid_input")
        return str(value)
    raise ReportGenerationError("invalid_input")


def _flatten_value(
    value: Any,
    prefix: str,
    facts: list[tuple[str, str]],
    seen: set[str],
) -> None:
    """Flatten nested objects/lists into dotted paths with zero-based indexes."""
    if prefix.strip():
        if prefix in seen:
            # Containers occupy paths too, even when empty. A literal dotted
            # key cannot share its name with a nested object, list or scalar.
            raise ReportGenerationError("invalid_input")
        seen.add(prefix)
    if isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str):
                raise ReportGenerationError("invalid_input")
            path = f"{prefix}.{key}" if prefix else key
            _flatten_value(item, path, facts, seen)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            path = f"{prefix}.{index}" if prefix else str(index)
            _flatten_value(item, path, facts, seen)
    elif prefix.strip():
        facts.append((prefix, _scalar_text(value)))


def _flatten_alert(alert: Mapping[str, Any]) -> list[tuple[str, str]]:
    """Deterministic leaf facts for the abstention path, in alert order."""
    facts: list[tuple[str, str]] = []
    _flatten_value(alert, "", facts, set())
    # Dotted keys inside containers can form paths the documented lookup cannot
    # resolve. Deterministic facts must obey the same copying rule as LLM facts.
    if any(not _fact_is_copied(alert, field, value) for field, value in facts):
        raise ReportGenerationError("invalid_input")
    return facts


def _canonical_json(value: Any) -> str:
    return json.dumps(
        value,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    )


def _fact_is_copied(alert: Mapping[str, Any], field: str, value: str) -> bool:
    """Whether one generated fact is an exact copy of an alert field/value.

    A literal top-level key wins over dotted traversal. Nested objects use
    dotted paths; list indexes are decimal components (``items.0.name``).
    Strings match exactly; numbers use their Python string representation;
    booleans and null use JSON (``true``, ``false``, ``null``); objects and
    lists must be equivalent JSON text. The JSON is parsed with the provider's
    strict reader, so duplicate keys are rejected at every nesting level.
    """
    if not field.strip():
        return False
    original: Any = alert
    if field in alert:
        original = alert[field]
    else:
        for part in field.split("."):
            if isinstance(original, Mapping) and part in original:
                original = original[part]
            elif isinstance(original, list) and part.isdecimal() and int(part) < len(original):
                original = original[int(part)]
            else:
                return False
    if isinstance(original, str):
        return value == original
    if isinstance(original, (Mapping, list)):
        try:
            parsed = read_strict_json(value)
            return _canonical_json(parsed) == _canonical_json(original)
        except (TypeError, ValueError, RecursionError):
            return False
    if original is None or isinstance(original, bool):
        return value == json.dumps(original)
    if isinstance(original, int):
        return value == str(original)
    if isinstance(original, float):
        return math.isfinite(original) and value == str(original)
    return False


def fact_is_copied(alert: Mapping[str, Any], field: str, value: str) -> bool:
    """Check an observed report fact against the original alert."""
    return _fact_is_copied(alert, field, value)


def _evidence_is_grounded(
    evidence: str,
    facts: Sequence[prompt_contract.ObservedFact],
    authorized_evidence_fields: frozenset[str] | None,
) -> bool:
    """Whether one evidence entry follows the documented field-reference format.

    Accepted forms, checked against the generated ``observed_facts``:

    - ``field``;
    - ``field: value``;
    - ``field contains value``.

    ``field`` must match an observed field exactly. ``value`` must be a
    non-empty contiguous substring of that field's observed value. Anything
    else (free-form prose, an unknown field, a fabricated value) is rejected.
    Longer field names are checked first so ``a.b`` wins over ``a``.
    With an explicit authorization scope, the matched field must be in it.
    """
    text = evidence.strip()
    if not text:
        return False
    for fact in sorted(facts, key=lambda item: len(item.field), reverse=True):
        authorized = authorized_evidence_fields is None or fact.field in authorized_evidence_fields
        if text == fact.field:
            return authorized
        for separator in (":", " contains "):
            prefix = f"{fact.field}{separator}"
            if text.startswith(prefix):
                referenced = text[len(prefix) :].strip()
                if referenced and referenced in fact.value:
                    return authorized
    return False


# ---------------------------------------------------------------------------
# Reference context
# ---------------------------------------------------------------------------


def _reference_dict(reference: Reference) -> dict[str, Any]:
    """Validate one caller-selected reference and keep the citation fields."""
    if isinstance(reference, schemas.RetrieveResult):
        data = reference.model_dump()
    elif isinstance(reference, Mapping):
        data = dict(reference)
    else:
        raise ReportGenerationError("invalid_reference_context")
    source_type = data.get("type")
    source_id = data.get("id")
    version = data.get("version")
    if not isinstance(source_type, str) or source_type not in {"attack", "sigma"}:
        raise ReportGenerationError("invalid_reference_context")
    if not isinstance(source_id, str) or not source_id.strip():
        raise ReportGenerationError("invalid_reference_context")
    if not isinstance(version, str) or not version.strip():
        raise ReportGenerationError("invalid_reference_context")
    result: dict[str, Any] = {
        "type": source_type,
        "id": source_id,
        "version": version,
    }
    for key in ("title", "snippet"):
        value = data.get(key)
        if isinstance(value, str) and value.strip():
            result[key] = value
    return result


def _permitted(references: Sequence[Mapping[str, Any]]) -> frozenset[tuple[str, str, str]]:
    return frozenset(
        (str(reference["type"]), str(reference["id"]), str(reference["version"]))
        for reference in references
    )


# ---------------------------------------------------------------------------
# Generated-output validation
# ---------------------------------------------------------------------------


def _revalidate_output(output: object) -> TriageGenerationOutput:
    """Re-run the real generation schema, including missing mandatory fields.

    The provider already validates its own JSON with duplicate-key rejection.
    This second validation protects the boundary when a provider returns a
    model, a mapping or an object that bypassed the provider's parser.
    """
    if isinstance(output, BaseModel):
        data = output.model_dump(mode="python")
    elif isinstance(output, Mapping):
        data = dict(output)
    else:
        raise ReportGenerationError("invalid_model_output")
    try:
        return TriageGenerationOutput.model_validate(data, strict=True)
    except ValidationError:
        raise ReportGenerationError("invalid_model_output") from None


def _require_text(value: prompt_contract.BilingualText) -> None:
    """Mandatory generated text must not be hidden by empty strings."""
    if not value.fr.strip() or not value.en.strip():
        raise ReportGenerationError("invalid_model_output")


def _normalize_name(value: str) -> str:
    return " ".join(value.split()).casefold()


def _lookup_technique(corpus: CorpusRegistry, mitre_id: str) -> TechniqueMetadata | None:
    try:
        technique = corpus.technique(mitre_id)
        if technique is None:
            return None
        if not isinstance(technique.id, str) or not technique.id.strip():
            raise ReportGenerationError("invalid_corpus")
        if not isinstance(technique.name, str) or not technique.name.strip():
            raise ReportGenerationError("invalid_corpus")
        if not isinstance(technique.version, str) or not technique.version.strip():
            raise ReportGenerationError("invalid_corpus")
        if technique.id != mitre_id:
            raise ReportGenerationError("invalid_corpus")
        return technique
    except AttributeError:
        raise ReportGenerationError("invalid_corpus") from None


@e2e_capture.measure("validation")
def _validate_generated(
    generated: TriageGenerationOutput,
    *,
    alert: Mapping[str, Any],
    permitted: frozenset[tuple[str, str, str]],
    corpus: CorpusRegistry,
    authorized_evidence_fields: frozenset[str] | None,
) -> None:
    """Mechanical grounding, citation and abstention checks."""
    _require_text(generated.summary)
    _require_text(generated.potential_impact)
    for item in generated.missing_evidence:
        _require_text(item)
    for item in generated.benign_alternatives:
        _require_text(item)
    for recommendation in generated.recommendations:
        _require_text(recommendation.action)
        # TriageGenerationOutput requires Literal[True]; this keeps the
        # invariant explicit at the report boundary too.
        if recommendation.requires_analyst_approval is not True:
            raise ReportGenerationError("invalid_model_output")
    for hypothesis in generated.hypotheses:
        _require_text(hypothesis.justification)

    for fact in generated.observed_facts:
        if not _fact_is_copied(alert, fact.field, fact.value):
            raise ReportGenerationError("invalid_observed_facts")

    # Empty hypotheses and a supported report are two different states. An
    # empty list is valid only with an abstention reason and no citations.
    if generated.hypotheses:
        if generated.abstained:
            raise ReportGenerationError("inconsistent_report")
        if generated.abstention_reason is not None:
            raise ReportGenerationError("inconsistent_report")
    else:
        if not generated.abstained:
            raise ReportGenerationError("inconsistent_report")
        if generated.abstention_reason is None:
            raise ReportGenerationError("inconsistent_report")
        _require_text(generated.abstention_reason)
        if generated.sources:
            raise ReportGenerationError("inconsistent_report")

    hypothesis_ids: set[str] = set()
    for hypothesis in generated.hypotheses:
        technique = _lookup_technique(corpus, hypothesis.mitre_id)
        if technique is None:
            raise ReportGenerationError("unknown_technique")
        if _normalize_name(hypothesis.mitre_name) != _normalize_name(technique.name):
            raise ReportGenerationError("technique_name_mismatch")
        if not hypothesis.evidence:
            raise ReportGenerationError(
                "unsupported_hypothesis", hypothesis_reason="missing_evidence"
            )
        if any(
            not _evidence_is_grounded(entry, generated.observed_facts, authorized_evidence_fields)
            for entry in hypothesis.evidence
        ):
            raise ReportGenerationError(
                "unsupported_hypothesis", hypothesis_reason="ungrounded_evidence"
            )
        hypothesis_ids.add(hypothesis.mitre_id)

    cited_ids: set[str] = set()
    for source in generated.sources:
        if source.type == "sigma":
            # A retrieved rule is not an evaluated match. No Sigma evaluator
            # exists in S4-03, so retrieval alone can never authorize this.
            raise ReportGenerationError("unevaluated_sigma")
        if (source.type, source.id, source.version) not in permitted:
            raise ReportGenerationError("invalid_citation")
        technique = _lookup_technique(corpus, source.id)
        if technique is None:
            raise ReportGenerationError("unknown_technique")
        if source.version != technique.version:
            raise ReportGenerationError("invalid_citation")
        if source.id not in hypothesis_ids:
            raise ReportGenerationError("invalid_citation")
        cited_ids.add(source.id)

    for hypothesis in generated.hypotheses:
        if hypothesis.mitre_id not in cited_ids:
            raise ReportGenerationError(
                "unsupported_hypothesis", hypothesis_reason="missing_attack_citation"
            )


# ---------------------------------------------------------------------------
# Mapping to the public contract
# ---------------------------------------------------------------------------


def _bilingual(value: prompt_contract.BilingualText) -> schemas.BilingualText:
    return schemas.BilingualText(fr=value.fr, en=value.en)


def _to_report(
    generated: TriageGenerationOutput,
    *,
    input_hash: str,
    model: str,
    prompt_version: str,
    corpus_version: str,
) -> schemas.IncidentReport:
    return schemas.IncidentReport(
        report_id=str(uuid.uuid4()),
        created_at=datetime.now(UTC),
        input_hash=input_hash,
        summary=_bilingual(generated.summary),
        observed_facts=[
            schemas.ObservedFact(field=fact.field, value=fact.value)
            for fact in generated.observed_facts
        ],
        hypotheses=[
            schemas.Hypothesis(
                mitre_id=hypothesis.mitre_id,
                mitre_name=hypothesis.mitre_name,
                confidence=hypothesis.confidence,
                justification=_bilingual(hypothesis.justification),
                evidence=list(hypothesis.evidence),
            )
            for hypothesis in generated.hypotheses
        ],
        potential_impact=_bilingual(generated.potential_impact),
        recommendations=[
            schemas.Recommendation(
                action=_bilingual(recommendation.action),
                priority=recommendation.priority,
                requires_analyst_approval=recommendation.requires_analyst_approval,
            )
            for recommendation in generated.recommendations
        ],
        missing_evidence=[_bilingual(item) for item in generated.missing_evidence],
        benign_alternatives=[_bilingual(item) for item in generated.benign_alternatives],
        sources=[
            schemas.Source(type=source.type, id=source.id, version=source.version)
            for source in generated.sources
        ],
        abstained=generated.abstained,
        abstention_reason=(
            _bilingual(generated.abstention_reason)
            if generated.abstention_reason is not None
            else None
        ),
        pipeline_version=schemas.PipelineVersion(
            model=model,
            prompt_version=prompt_version,
            corpus_version=corpus_version,
        ),
    )


# ---------------------------------------------------------------------------
# Deterministic abstention
# ---------------------------------------------------------------------------


def _clean_gaps(gaps: Iterable[str]) -> list[str]:
    cleaned: list[str] = []
    for gap in gaps:
        text = gap.strip()
        if text and text not in cleaned:
            cleaned.append(text)
    return cleaned


def _deterministic_abstention(
    alert: Mapping[str, Any],
    *,
    known_gaps: Iterable[str],
    evidence: EvidenceDecision,
    corpus_version: str,
    input_hash: str,
) -> schemas.IncidentReport:
    """A valid abstained report built without any model call."""
    facts = [
        schemas.ObservedFact(field=field, value=value) for field, value in _flatten_alert(alert)
    ]
    missing = [schemas.BilingualText(fr=gap, en=gap) for gap in _clean_gaps(known_gaps)]
    if not missing:
        missing.append(_COLLECTION_GAP.model_copy(deep=True))
    if not facts:
        missing.append(_NO_OBSERVABLE_FACTS.model_copy(deep=True))
    reason = (
        evidence.reason.model_copy(deep=True)
        if evidence.reason is not None
        else _DETERMINISTIC_ABSTENTION_REASON.model_copy(deep=True)
    )
    return schemas.IncidentReport(
        report_id=str(uuid.uuid4()),
        created_at=datetime.now(UTC),
        input_hash=input_hash,
        summary=_ABSTENTION_SUMMARY.model_copy(deep=True),
        observed_facts=facts,
        hypotheses=[],
        potential_impact=_UNKNOWN_IMPACT.model_copy(deep=True),
        recommendations=[_COLLECTION_RECOMMENDATION.model_copy(deep=True)],
        missing_evidence=missing,
        benign_alternatives=[],
        sources=[],
        abstained=True,
        abstention_reason=reason,
        pipeline_version=schemas.PipelineVersion(
            model=DETERMINISTIC_MODEL,
            prompt_version=PROMPT_VERSION,
            corpus_version=corpus_version,
        ),
    )


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------


def _corpus_version(corpus: CorpusRegistry) -> str:
    try:
        version = corpus.version
    except AttributeError:
        raise ReportGenerationError("invalid_corpus") from None
    if not isinstance(version, str) or not version.strip():
        raise ReportGenerationError("invalid_corpus")
    return version


def _model_identifier(model: str) -> str:
    if not isinstance(model, str) or not model.strip():
        raise ReportGenerationError("invalid_model_output")
    return model


async def generate_report(
    alert: Mapping[str, Any],
    *,
    provider: LLMProvider,
    corpus: CorpusRegistry,
    references: Sequence[Reference] = (),
    known_gaps: Iterable[str] = (),
    evidence: EvidenceDecision | None = None,
    authorized_evidence_fields: Iterable[str] | None = None,
) -> schemas.IncidentReport:
    """Generate one structured incident report from an alert and its context.

    Parameters
    ----------
    alert:
        Untrusted alert JSON. It is copied into the prompt; it is never
        interpreted as instructions and never used as an allowlist.
    provider:
        The injected async provider (S4-01). Tests use a fake provider; no
        server or network is needed.
    corpus:
        Trusted frozen-corpus lookup. Candidate MITRE ids and ATT&CK citation
        versions are checked against it. It is never derived from the alert or
        the model output.
    references:
        Reference context already selected by the caller. Each item must carry
        ``type``, ``id`` and ``version``; a ``RetrieveResult`` or a mapping is
        accepted. A citation must match one of these exact tuples.
    known_gaps:
        Missing information already known before generation. Strings are
        stripped and de-duplicated by the S4-02 prompt builder.
    evidence:
        The existing S3-06 evidence decision, or ``None`` when the caller did
        not assess the retriever's score scale. A non-sufficient decision
        returns a deterministic abstained report without calling the model.
    authorized_evidence_fields:
        Trusted exact alert paths allowed as hypothesis evidence. An empty
        scope authorizes no fields; None allows evidence from any copied
        observation. The original alert still supplies observations and hashing.

    Returns
    -------
    api.schemas.IncidentReport
        A report that serializes to contract-valid JSON.

    Raises
    ------
    generation.provider.ProviderError
        Disabled, unavailable, timeout, invalid-output and other transport or
        provider failures, with the provider's sanitized code unchanged.
    ReportGenerationError
        Invalid caller input, malformed or incomplete model output, invented
        facts, unknown techniques, fabricated or wrong-version citations,
        unevaluated Sigma citations, or an inconsistent abstention state.
    """
    corpus_version = _corpus_version(corpus)
    input_hash = _hash_alert(alert)

    if evidence is not None and not evidence.sufficient:
        return _deterministic_abstention(
            alert,
            known_gaps=known_gaps,
            evidence=evidence,
            corpus_version=corpus_version,
            input_hash=input_hash,
        )

    normalized_references = [_reference_dict(reference) for reference in references]
    try:
        payload = build_report_prompt(
            alert,
            retrieved_references=normalized_references,
            known_gaps=known_gaps,
        )
    except ValueError:
        raise ReportGenerationError("invalid_reference_context") from None

    result = await provider.generate(
        system_prompt=payload.system_prompt,
        data=payload.data,
        output_model=payload.output_model,
    )
    generated = _revalidate_output(result.output)
    _validate_generated(
        generated,
        alert=alert,
        permitted=_permitted(normalized_references),
        corpus=corpus,
        authorized_evidence_fields=(
            None if authorized_evidence_fields is None else frozenset(authorized_evidence_fields)
        ),
    )
    return _to_report(
        generated,
        input_hash=input_hash,
        model=_model_identifier(result.model),
        prompt_version=payload.prompt_version,
        corpus_version=corpus_version,
    )


__all__ = [
    "DETERMINISTIC_MODEL",
    "ERROR_MESSAGES",
    "AttackTechnique",
    "CorpusRegistry",
    "HypothesisRejectionReason",
    "Reference",
    "ReportErrorCode",
    "ReportGenerationError",
    "TechniqueMetadata",
    "fact_is_copied",
    "generate_report",
]
