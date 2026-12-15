# Compact generation correction

This opt-in strategy addresses evidence-field drift and repeated output tokens.
It adds `generation.compact.generate_compact_report`. The S4-07 branch, existing
provider, API report schema, S4-02 prompt and S4-03 validators are unchanged.

The model receives canonical behavior-bearing facts identified as `f0`, `f1`, etc., and
caller-selected ATT&CK references verified against the trusted corpus. Its
per-request JSON Schema permits only behavior-bearing evidence IDs and candidate techniques.
It writes a compact bilingual analysis with up to two hypotheses. It does not
generate field/value copies, official names, citation versions or approval flags.
Python supplies those deterministic fields from the original facts and registry.
This is the planned representation of a new model response, not correction of
an invalid full report. Unknown IDs, malformed selections, duplicate selections,
missing required fields and contradictory abstention reasons are rejected.

Every supplied leaf observation remains in the final report; evidence IDs resolve
to its exact original field name. S4-03's existing exact-copy, evidence, MITRE,
citation and abstention checks still run. The negative evidence gate still
returns its deterministic abstention without a model call. The S4-06 provenance
check must still run in the API after generation. Unevaluated Sigma rules cannot
authorize a generated citation. There are no retries, fake success responses,
remote fallbacks or changes to timeout/recovery behavior.

The compact schema limits arrays; the provider bounds total generated tokens.
Per-string maximum lengths are deliberately avoided: a grammar cap cut a French
sentence mid-word in a preserved trial. Concision is prompted, not guaranteed.
These limits are not a latency guarantee. Raising the VM RAM does not
by itself reduce the number of decoding steps. Measure input tokens, output
tokens, prompt-evaluation time, decode time and overall elapsed time separately.
Start with the existing deadline; do not increase it to make a failure look
accepted. A deadline failure or ambiguous provider failure still requires the
existing coordinated runtime recovery before another request is admitted.

The previous import-only handoff has been withdrawn: replacing the shared
generator import affects fake and injected-provider paths and is not compatible
with the S4-07 regression suite. Integration requires an explicit real-mode
strategy selector owned by S4-07, with fake mode unchanged. Keep the original
injected provider and all admission, deadline, evidence-gate and provenance checks.
Use the entry point rather than injecting `CompactProvider` alone: generated
all results record strategy version `compact-0.6.4`, including caller gate-only
abstentions. `model=none-deterministic` still identifies every no-inference path.
No API integration is automatically enabled. S4-07 must also report its selected
strategy accurately in service-level version metadata; this module does not
change that endpoint.
The implementation reuses S4-03's internal leaf canonicalizer; compatibility
tests cover nested paths, scalars and ambiguous-path rejection.

This eliminates a mechanical source of `ungrounded_evidence`: the model can
select only original fact IDs and cannot change their field spelling or values.
It does **not** establish that a selected fact semantically supports a technique,
that arbitrary prose is true, or that French and English have identical meaning.
Human wording review remains required, including process invocation vs. effects,
LSASS access vs. dumping, confidence and recommendation priority.
Mutually exclusive schema branches require either nonempty hypotheses with a
null abstention reason or empty hypotheses with a reason. The original S4-03
consistency check remains in place after decoding.

Before binding candidates, the adapter reuses S3-06's lexical token rules:
behavior-bearing fields must share a distinctive token with the official title,
or an identifier-like token with its context. Identity fields, arbitrary messages
and destination hostnames cannot authorize a technique. This is an additional
conservative generation bound, not a new retrieval score or threshold calibration.
It can exclude a semantically related candidate that lacks lexical overlap.
All raw facts remain in the final report, but arbitrary messages and identity
strings are excluded from model input; they cannot authorize behavior and need
not consume decoding context. Free-text logs outside the supported fields are
preserved for human review, not interpreted by this opt-in strategy.
Process-access (`EventID=10` / normalized `event_id=10`) inputs are restricted to
low-confidence candidates: an access event alone cannot confirm dumping. This
strategy does not elevate confidence from unverified supplementary prose.
In addition, every `T1003.001` hypothesis is structurally capped at low confidence
regardless of EventID spelling, representation, value or absence. Compact
evidence cannot independently establish a corroborated read or dump. Other
authorized techniques retain low/medium/high choices outside the EventID 10 cap;
a mixed candidate set does not extend the LSASS-only cap to those techniques.
If this pre-inference bound leaves no supporting context, the existing S4-03
deterministic abstention is returned without a model call. It records
`model=none-deterministic` and this strategy's prompt version. No failed model
request is converted into abstention. Unknown context scores remain unknown;
the existing retrieval gate's scores and thresholds are not recalibrated.

Before adopting this strategy, record real pinned-model runs through the unchanged
validators and provenance checker, then have the S4-07 owner repeat them through
the actual endpoint with its selected dense references. Offline test success
alone is not endpoint or model-quality acceptance. Preserve both rejected and
accepted generations and do not overwrite earlier experimental evidence.

`python -m scripts.probe_compact_generation --help` describes the manual,
single-request comparison tool. It uses an already-running dedicated model on
`127.0.0.1:18080`; it never starts a server or retries a failed inference. Inputs
have `alert`, `reference_ids` and optional `known_gaps`. This controlled probe uses
manually selected official corpus references, not the dense retriever. It saves
wire requests/responses, resulting reports, source/input/model/corpus hashes and
timings into a new destination. Its source HEAD plus file hashes describe the
executing checkout; they are not runtime/loaded-weight attestation. Recover the
dedicated runtime between trials after an uncertain provider failure. Full
endpoint acceptance must be recorded separately by the integration owner.

## Review corrections and coordination

Field recognition follows case-insensitive Sysmon and normalized aliases,
including `EVENTID`, `eventid` and `event_id`. Original report paths/values stay
unchanged. Duplicate recognized aliases (even equal-valued ones) and ambiguous
dotted/list paths fail closed instead of silently choosing one spelling.

`authorized_evidence_fields` is an optional trusted list of **exact original
paths**, not input taken from the alert or model. When supplied, only those
recognized fields enter model context and evidence selection. Unknown paths
are rejected; an empty scope returns pre-inference abstention. `None` preserves
standalone behavior over all recognized fields; it does not prove query-fit
authorization. S4-07 must explicitly choose the authorized analysis scope with
SecOps. A field omitted from a retrieval query is not automatically absent from
the original alert; the integration owner must decide whether it is authorized
for generation rather than accidentally reintroducing it through this default.
SecOps' conditional integration agreement requires S4-07 to pass the exact
query-fit paths that survived fitting, never the `None` default. Fields omitted
from the query remain original report facts but cannot re-enter generation
context/evidence. Canonical query labels must be mapped unambiguously to original
paths, including casing and normalized aliases, without renaming the report facts.

Each candidate now has supporting IDs from individual authorized, non-parent
behavior fields sharing S3-06 tokens with its official corpus title. Every
selected hypothesis must cite at least one of its own supporting IDs. Parent
context alone cannot establish child PowerShell execution. Retrieved snippets
cannot expand this supporting set. This conservative lexical anchor check is
not semantic entailment: mentions in command arguments, requested flags vs.
successful effects, or ordinary binary invocation vs. abuse still need SecOps
rules and review. These proposed support rules require SecOps agreement before
activation and can exclude legitimate paraphrases or cross-event correlations.

CommandLine, retrieved snippets and known gaps remain untrusted free text. They
can still influence model prose despite the fixed system policy. Contradictory
FR/EN privilege statements can pass structural validation; a named regression
demonstrates this known limitation, not acceptable report quality. No complete
prompt-injection resistance, factual correctness or bilingual equivalence is
claimed. The API must retain final provenance checks and analyst review.

The proposed initial compact budget remains 1,200 tokens / 300 seconds from the
component probes, not an accepted deployment setting or revised timeout budget.
S4-07 owns configuration/selection, truthful version reporting on all paths and
its full regression suite, including native context preflight, cancellation,
admission, shared deadlines, fake mode and final provenance. No new inference
should be used as acceptance until this scope is agreed. The S4-07 branch was
not modified, and the original archived results remain tied to their old versions.

## Bilingual caller gaps and SecOps wording

For authorized LSASS target/access-only context, `compact-0.6.4` uses a strict
selection plan and code-owned bilingual narrative rather than model-written
prose. See [the proposed claim boundary](lsass-access-grounding.md). Extra model
prose is rejected; existing validations remain active. This changes the internal
provider output contract for that context, so integration test fixtures must be
updated explicitly before adoption. The wording still needs SecOps approval.
The basename match selects protected wording; it does not verify Windows LSASS
identity. Both languages quote the exact recorded target with reversible ASCII-only
JSON escaping (including bidi/format controls) and explicitly leave
identity unverified, even for a System32 path. T1003.001 stays a low-confidence
candidate conditional on identity verification. Directory-shaped or otherwise
ambiguous LSASS targets cannot fall through to free prose; a relevant mixed
context abstains completely before inference. See the claim boundary for the
identity matrix and the separate generation/S4-07 review responsibilities.
The [Rundll32 follow-up](rundll32-access-grounding.md) proposes paired source/trace
support, always-low confidence and technique-specific uncertainty, gaps and analyst
checks for T1218.011 in this bounded mode. The actual corrected report still needs
SecOps acceptance; this policy is not a general Rundll32 detector.

`known_gaps` now accepts `api.schemas.BilingualText` pairs as well as existing
string context. For a deterministic output, registered gap messages use explicit
French/English pairs, and recognized field identifiers use bilingual labels.
Arbitrary free-text strings need a caller-supplied pair on a no-inference path;
otherwise the helper raises sanitized `ReportGenerationError("invalid_input")`
instead of copying English into `fr`. This is a stricter draft caller requirement
that S4-07 must handle before activation. It does not automatically translate
arbitrary text. Conflicting translations and blank language fields are rejected.

```python
from api.schemas import BilingualText

known_gaps = [
    BilingualText(
        fr="Le contenu décodé de la commande n'est pas disponible.",
        en="The decoded command content is unavailable.",
    )
]
```

Localization applies only to Python-built no-inference output. Model-generated
prose is not rewritten or relabeled. The original S4-03 generator and public
API schema are unchanged; this extension belongs only to the opt-in helper.

Current guidance explicitly distinguishes PowerShell process start and encoded
arguments from decoded/embedded scripts and effects; it calls for static decoding
without execution. LSASS guidance names the access mask and unconfirmed read/dump
rather than implying access to sensitive data. These are prompt instructions,
not proof that a future model obeys them. See `compact-review-status.md` for the
actual human review of archived outputs. New real outputs require separate review;
no historical model output is edited to make it appear corrected.
