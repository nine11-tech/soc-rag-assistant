# S4-03 — Structured incident-report generator

`src/generation/report.py` turns one validated model output into an
`api.schemas.IncidentReport` (contract v0.2). It sits between the S4-02 prompt
(`generation.prompts`) and the S4-01 local provider (`generation.provider`).

Status: generator library and offline tests implemented. It is **not wired into
`POST /analyze`** yet; pipeline selection, the async API bridge, retrieval
threshold recalibration and container/model runtime remain S4-07 work.

The generator does not retrieve documents, build a query, load an embedding
model, start a model server, call the HTTP API, retry, or fall back to another
engine. The caller supplies the provider, the trusted corpus lookup and the
already-selected reference context.

## 1. Interface

```python
from generation.report import (
    AttackTechnique,
    CorpusRegistry,
    ReportGenerationError,
    generate_report,
)

report = await generate_report(
    alert,  # untrusted alert JSON (Mapping)
    provider=provider,  # generation.provider.LLMProvider
    corpus=corpus,  # trusted frozen-corpus lookup
    references=references,  # caller-selected RetrieveResult or mapping
    known_gaps=known_gaps,  # strings already known to be missing
    evidence=evidence,  # retrieval.no_evidence.EvidenceDecision | None
)
```

`generate_report` is async because `LLMProvider.generate` is async. It returns a
Pydantic `IncidentReport`; serialize it with `report.model_dump_json()`.

### Trusted corpus lookup

`CorpusRegistry` is a read-only protocol implemented by the caller:

```python
class CorpusRegistry(Protocol):
    @property
    def version(self) -> str: ...  # PipelineVersion.corpus_version
    def technique(self, mitre_id: str) -> AttackTechnique | None: ...


@dataclass(frozen=True)
class AttackTechnique:
    id: str  # must equal the requested id
    name: str  # official English ATT&CK name
    version: str  # citation version used in sources
```

The registry must be built from the frozen corpus. It is never derived from the
alert or from model output. The repository does not yet ship a committed
runtime ATT&CK registry (the S2-06 export is not committed), so S4-03 defines the
interface and tests it with a fake table. The real implementation plugs in at
S4-07.

There is deliberately **no Sigma lookup**: no Sigma rule has an evaluated match
in this pipeline, so retrieval of a rule can never authorize a Sigma citation
(see section 5).

### Reference context

Each `references` item is a `schemas.RetrieveResult` or a mapping with:

| Field | Required | Use |
| --- | --- | --- |
| `type` | yes | `attack` or `sigma` |
| `id` | yes | exact knowledge-base id |
| `version` | yes | exact citation version |
| `title` | no | prompt context only |
| `snippet` | no | prompt context only |

Scores, ranks, tags and links are dropped before the prompt. A generated
citation must match one permitted `(type, id, version)` tuple exactly.

## 2. Inputs and trust boundaries

| Input | Trust | Handling |
| --- | --- | --- |
| `alert` | untrusted data | copied into the S4-02 prompt; never executed, never used as an allowlist |
| `references` | untrusted data | copied as context; only their exact citation tuples authorize a citation |
| `known_gaps` | untrusted data | stripped and de-duplicated by the S4-02 prompt builder |
| `provider` | trusted caller | injected; no network or process is started here |
| `corpus` | trusted caller | ATT&CK ids, official names and citation versions |
| `evidence` | trusted caller | existing S3-06 decision, not recomputed here |

The system prompt is the fixed S4-02 text and contains no alert content.
Generated prose is still data: no alert, report or chat text is rendered as
HTML, and alert content is never treated as instructions.

## 3. Generated-output validation

The provider output is dumped to a plain mapping and re-validated with
`TriageGenerationOutput.model_validate(..., strict=True)`. This second check
catches a provider (or fake provider) that bypassed the provider's own parser:
missing mandatory fields, wrong types, unknown fields, invalid enum values and
missing `requires_analyst_approval` are rejected. The JSON reader used for
JSON-valued facts (`read_strict_json`) rejects duplicate keys, `NaN`/`Infinity`
and non-finite numbers at every nesting level.

After schema validation, these mechanical checks run:

1. **Required text** — `summary`, `potential_impact`, every hypothesis
   justification, recommendation action, `missing_evidence` item,
   `benign_alternatives` item and abstention reason must be non-blank in both
   `fr` and `en`.
2. **Analyst approval** — every recommendation must set
   `requires_analyst_approval=true`.
3. **Observed facts** — every generated `(field, value)` pair must be an exact
   copy of the alert (section 4). Invented, altered or empty fields are
   rejected.
4. **MITRE allowlist** — every hypothesis `mitre_id` must exist in the trusted
   corpus. A pattern-valid id such as `T9999` is not enough. The generated
   `mitre_name` must match the registry's official English name after case and
   whitespace normalization.
5. **Hypothesis support** — every hypothesis needs at least one `evidence`
   entry, and every entry must use the grounded field-reference forms in
   section 3. A hypothesis must also have a matching ATT&CK citation.
6. **Citations** — every source must be an ATT&CK source whose exact
   `(type, id, version)` tuple is in the permitted reference context, whose id
   is in the corpus, whose version equals the corpus version, and whose id is
   used by a hypothesis. Unused citations are rejected.
7. **Abstention consistency** — non-empty `hypotheses` require
   `abstained=false` and a null `abstention_reason`. Empty `hypotheses` require
   `abstained=true`, a populated bilingual reason and empty `sources`. There is
   no silent default: a missing reason is not replaced.

Facts, hypotheses, citations and missing evidence stay in their own sections.
`missing_evidence` is never accepted as an observed fact, and a MITRE id is not
an observed fact.

### Observed-fact representation

A generated fact is accepted only when it reproduces the alert exactly:

| Alert value | Accepted `value` |
| --- | --- |
| string | the same string, exact characters |
| integer | `str(value)` (`2`) |
| finite float | `str(value)` (`0.5`) |
| boolean | JSON text (`true` / `false`) |
| null | JSON text (`null`) |
| object or list | JSON text equivalent to the alert value (key order and whitespace may differ) |

Field naming:

- a literal top-level key wins, so `{"a.b": 1, "a": {"b": 2}}` with field
  `a.b` matches the literal key `a.b`;
- otherwise dotted paths traverse nested objects: `network.destination_port`;
- list indexes are zero-based decimal components: `items.0.name`;
- an empty or whitespace-only field is rejected.

Object/list facts are compared after parsing both sides with the strict JSON
reader and canonicalizing key order. A JSON fact containing a duplicate key is
rejected, even when a permissive parser would keep the last value.

### Hypothesis evidence representation

Every `hypotheses[].evidence` entry must reference a field that appears in the
generated `observed_facts`, using exactly one of these forms:

| Form | Grounding check |
| --- | --- |
| `<field>` | the field name matches an observed fact exactly |
| `<field>: <text>` | the field matches, and `<text>` is a contiguous substring of its observed value |
| `<field> contains <text>` | the same substring check, with explicit containment wording |

The field is matched exactly and the value comparison is case-sensitive.
Free-form prose, a field absent from `observed_facts`, and a fabricated or
paraphrased value are all rejected with `unsupported_hypothesis`. The same
representation is stated in the S4-02 system prompt and in the
`Hypothesis.evidence` JSON Schema description, so the model and the validator
share one contract. The preserved S4-02 outputs use all three forms and replay
through the generator unchanged.

## 4. Abstention

Two distinct paths produce an abstained report:

1. **Deterministic abstention (no model call).** When the caller passes an
   `EvidenceDecision` with `sufficient=false`, `generate_report` returns a
   valid abstained report immediately. The observed facts are flattened from
   the alert with the same representation as section 3. `hypotheses` and
   `sources` are empty, the abstention reason is the existing decision reason
   (or a fixed bilingual fallback), known gaps become `missing_evidence`, and
   one collection recommendation requiring analyst approval is included.
   `PipelineVersion.model` is `none-deterministic` so provenance is honest.
   Flattened paths must be unambiguous: an alert that contains both a literal
   dotted key and a nested path with the same flattened name (for example
   `{"a.b": "literal", "a": {"b": "nested"}}`) is rejected with
   `invalid_input`. Objects and lists occupy their paths even when empty, so
   `{"a.b": {}, "a": {"b": "nested"}}` is rejected too. Every flattened fact
   is checked with the same exact-copy validator used for model output. If a
   container-valued dotted key produces an unresolvable path (for example
   `{"a.b": {"c": "value"}}` would produce `a.b.c`), the deterministic path
   raises `invalid_input` rather than returning a misleading fact. Ordinary
   nested/list paths and literal dotted keys with scalar values remain valid
   when their paths are unambiguous and resolve to the copied values.
2. **Model abstention.** When the model returns empty `hypotheses`, it must
   also return `abstained=true`, a populated bilingual `abstention_reason` and
   empty `sources`. A supported report (at least one hypothesis) must return
   `abstained=false` and a null reason.

`evidence=None` means the caller did not assess the retriever's score scale. It
does **not** assert sufficient evidence; generation may proceed, but every
citation still has to be permitted and corpus-backed. The fake retriever's
keyword scores are uncalibrated, so they are never treated as proof of
sufficiency.

## 5. Sigma

Retrieving a Sigma rule is context, not an evaluated match. S4-03 contains no
Sigma evaluator and the corpus registry has no Sigma entries. Any generated
Sigma citation is rejected with `unevaluated_sigma`; the generator never claims
that a rule fired. Sigma evaluation and threshold work belong to S4-07.

## 6. Errors

Provider failures are not converted into abstention. `generation.provider`
errors propagate unchanged, so `ProviderError.code` stays identifiable
(`provider_disabled`, `unavailable`, `timeout`, `invalid_output`,
`output_truncated`, and so on) and its sanitized message is preserved.

Generation-side failures raise `ReportGenerationError` with a fixed code and a
fixed English message. No alert value, prompt, raw response or traceback is
included.

| Code | Meaning |
| --- | --- |
| `invalid_input` | alert cannot be canonicalized (non-JSON value, non-finite number), has ambiguous flattened paths, or yields a deterministic fact that cannot be copied using the documented lookup |
| `invalid_reference_context` | reference lacks `type`/`id`/`version` or has an unknown type |
| `invalid_corpus` | corpus version or technique entry is empty or inconsistent |
| `invalid_model_output` | output fails the strict generation schema, or required text is blank |
| `invalid_observed_facts` | a fact is not an exact copy of the alert |
| `unknown_technique` | MITRE id is absent from the trusted corpus |
| `technique_name_mismatch` | generated name differs from the official corpus name |
| `invalid_citation` | citation tuple is not permitted, version differs, or citation is unused |
| `unevaluated_sigma` | report cites a Sigma rule as an evaluated detection |
| `unsupported_hypothesis` | hypothesis has no evidence, evidence is not observed, or no ATT&CK citation |
| `inconsistent_report` | abstention flag, reason, hypotheses and sources disagree |

Callers should treat `ReportGenerationError` as a rejected report (do not
publish it) and `ProviderError` as a technical failure (retry policy is outside
this module; S4-03 itself never retries).

## 7. Provenance metadata

The model never supplies these fields; the generator adds them:

| Field | Source |
| --- | --- |
| `report_id` | new UUID4 per report |
| `created_at` | timezone-aware UTC timestamp |
| `input_hash` | `api.pipeline.hash_alert` (sorted keys, compact JSON, UTF-8, SHA-256) |
| `pipeline_version.model` | actual `GenerationResult.model` from the provider, or `none-deterministic` |
| `pipeline_version.prompt_version` | S4-02 `PROMPT_VERSION` (`0.4.1`) |
| `pipeline_version.corpus_version` | caller-supplied `CorpusRegistry.version` |

The alert and reference mappings are not mutated.

## 8. Tests

`tests/generation/test_report.py` runs fully offline with a fake provider and a
fake corpus. No server, model, subprocess or network call is used. It covers
supported and abstained reports, contract serialization, every mandatory field,
strict types, observed-fact representation (nested, list, JSON, duplicate keys,
type distinctions), grounded hypothesis evidence, MITRE allowlisting,
fabricated names, citation matching, Sigma rejection, abstention consistency,
deterministic abstention (including ambiguous flattened paths), provider error
propagation, metadata, input immutability, and read-only replay of all five
preserved S4-02 outputs.

Run:

```bash
pytest -q tests/generation
```

## 9. Limitations

- The checks are mechanical. They prove that facts are copied, ids exist,
  citations match and the report is internally consistent. They do **not**
  prove that arbitrary generated prose is true, that the chosen technique is
  the best explanation, or that a recommendation is effective.
- Evidence grounding checks the referenced field and a contiguous substring of
  its observed value. It does not prove that the quoted fragment semantically
  supports the technique.
- FR/EN parity is enforced for presence and non-blank text, not for semantic
  equivalence. Meaning-level parity still needs human review and a bilingual
  benchmark.
- No hallucination rate, factual-accuracy target or latency claim is made here.
  Those require the S4-07 benchmark and reviewed reference answers.
- `evidence=None` is not a claim of sufficiency, and this module does not
  recalibrate retrieval thresholds. The S3-06 gate remains the decision
  authority.
- Only ATT&CK citations are accepted; Sigma citations require a future
  evaluator.
- The generator does not call the API, select a pipeline or run a model. A
  report produced with a real provider still needs analyst review before any
  action.

## 10. Handoff to S4-07

S4-07 must:

1. Provide the real `CorpusRegistry` from the frozen ATT&CK export, including
   the exact citation version.
2. Pass the S3-06 `EvidenceDecision` unchanged; do not infer sufficiency from
   the fake retriever's scores.
3. Call `generate_report` behind `PIPELINE`/`LLM_PROVIDER` and map
   `ReportGenerationError` and `ProviderError` to the API's sanitized error
   envelope.
4. Keep the API timeout budget: the provider default (25 s) is below
   `ANALYZE_TIMEOUT_SECONDS` (30 s), leaving room for retrieval and validation.
5. Add the report generator to the benchmark runner; do not treat schema
   validation as factual correctness. The S4-02 LSASS saved output remains
   "needs revision" for its factual error even though it validates.
