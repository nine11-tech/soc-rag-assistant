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

For a separate integration change, the S4-07 owner can explicitly replace the
generator import at its call site:

```python
from generation.compact import generate_compact_report as generate_report
```

The inputs/return type remain the same. Keep the original injected provider and
all surrounding admission, deadline, evidence-gate and provenance checks.
Use the entry point rather than injecting `CompactProvider` alone: generated
reports record prompt version `compact-0.3.0`; caller gate-only abstentions retain the
existing deterministic provenance. No API integration is automatically enabled.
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

`compact-s407.patch` is an unapplied import-only handoff prepared against
S4-07 revision `13e0136`. It changes no API behavior until the integration owner
applies it together with this module. The S4-07 branch was not modified.
