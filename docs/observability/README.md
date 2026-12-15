# Pipeline trace logging (S3-12)

**S4-13 instrumentation preparation:** `Trace` also accepts `normalization`,
`generation`, `validation`, `serialization` and `initialization`, with the same
privacy allowlist and monotonic clock. An optional operation-local `events`
list captures the same sanitized events for evaluation. S4-07 is integrated;
the analyze endpoint reports a separate operation-local pipeline duration in
`Server-Timing`, without changing the existing trace logs. Internal retrieval
and generation stages are not yet separately exposed. See
[`reports/latency-alpha.md`](../../reports/latency-alpha.md) for the blocked
campaign, measurement boundaries and integration procedure.

**Sprint 3 release update (2026-11-16):** S3-12 is closed. The shared
`/retrieve` tracing wrapper also covers the selected dense retriever when a
local active index is configured. The trace records permitted reference IDs,
version fingerprints and total stage duration; it does not isolate embedding
or Chroma search time. The discussion below describes the earlier fake-only
state and is retained as historical context.

Status: **S3-12 closed; traces cover `/retrieve` with the selected fake or
dense backend, when the local active index is available**. See the
[delivery assessment](../../reports/retrieval-eval-v1.md#actual-s3-12-instrumentation)
for the exact stage inventory and pending integration boundaries.

`observability.Trace` emits one structured JSON terminal event per entered stage,
on success, failure, cancellation or timeout. Use the standard logging configuration:

```powershell
.\.venv\Scripts\python.exe -m uvicorn api.main:app --log-config docs/observability/logging.json --no-access-log
```

The example in `synthetic-trace.json` is fictional, not a benchmark measurement.
Tracing does not change API response bodies. Invalid requests rejected before
the endpoint are outside this instrumentation. `/chat` is outside S3-12 scope.
The application does not install global logging handlers at import time.

## Fields and privacy boundary

The top-level allowlist is `schema_version`, `timestamp`, `correlation_id`, `alert_id`, `stage`,
`status`, `duration_ms`, `references`, `versions`, `error_code`, `abstained`.

- Correlation and alert IDs are independently generated UUIDs per endpoint call.
  `alert_id` identifies this ingestion, not a caller-supplied ID, content hash,
  host or account. Repeated submissions receive new IDs. Stages in one call share
  both IDs. Direct query requests also receive an operation-local alert slot ID.
- Stages are restricted to `analyze`, `query_build`, `retrieval`, `normalization`,
  `pipeline`, `generation`, `validation`, `serialization` and `initialization`; status is `ok`
  or `error`; error codes are fixed `timeout`, `execution_error`, `analysis_busy`,
  `analysis_unavailable` or `context_budget_exceeded`, never exception
  messages or class names. The last three are allowlisted only for sanitized
  boundary errors; other exceptions become `execution_error`. API response
  codes and trace codes are distinct: errors rejected before entering a stage
  produce no stage event. API timeouts preserve the existing 504 response.
- References contain only `type`, canonical ATT&CK `id` or Sigma UUID `id`, and
  a version fingerprint. Invalid reference IDs are omitted. References are IDs,
  not passages, titles, URLs, query text or backend metadata.
- Version keys are restricted to `model`, `prompt_version`, `corpus_version`,
  `attack_version`, `analysis_mode`, `index_version`, `code_revision`. Values and
  reference versions are SHA-256 fingerprints of
  UTF-8 version labels. This prevents arbitrary backend labels becoming a raw
  logging channel. Resolve fingerprints against the deployment/run manifest:
  `observability.tracing.fingerprint(label)`. No prompt content is accepted.
- `abstained` is the report boolean only for a successful analysis; null means
  no such value was recorded. It is not analyst feedback or approval.
- `code_revision` is an optional fingerprint of the operator-declared full Git
  SHA in `SOC_CODE_REVISION`; it is not independently verified.
- Durations use monotonic `perf_counter_ns`, converted to milliseconds. API stage
  durations include the await/executor overhead; they differ from the evaluator's
  backend-call timings. No start event or total end-to-end metric is claimed.
  The terminal `timestamp` is generated in UTC, independently of the monotonic clock.

No request object, log body, command, question, prompt, credential, token, user,
host, IP address or exception text is serialized. The existing unexpected-error
handler now uses a fixed message without traceback or URL path. Unexpected worker
exceptions become handled `internal_error` API responses, preventing the ASGI
server from re-logging backend exception contents. Do not enable
debug logging of request/response bodies elsewhere. The supplied start command
disables access logging, whose URLs are outside this allowlist.

## Integration boundary

`/analyze` traces the existing pipeline invocation and permitted report references
from the selected fake or real analysis path; these are not retrieval evidence.
`/retrieve` emits
`query_build` and `retrieval` with shared IDs for text, Sysmon, JSON and normalized
requests. For text/Sysmon/JSON, query construction and retrieval are timed separately.
For normalized alerts, `query_build` selects the triage path; `retrieval` times
`triage()` as a whole, including S3-04 query construction, whole-artifact fitting
and the backend call. It is not an isolated search latency measurement.
The response preserves `omitted_artifacts`; neither artifact values nor query text
are logged. Empty results retain an empty reference list.

S3-08 and `src/api/triage_orchestrator.py` are present from dev (PR #95).
The default backend remains `FakeRetriever`; `RETRIEVER=dense` selects the
local Chroma index. Separate embedding/search stage instrumentation and
multi-event benchmark aggregation are not implemented. Real retrieval
evaluation also requires adjudicated document relevance labels. Each operation
owns its trace, so concurrent requests do not share state.
Python cannot stop an executor worker at API timeout: the trace describes the
caller's timeout, not cancellation of backend work. The worker produces no late
success event through this endpoint wrapper.

Tests: `tests/test_observability.py` covers allowlists, hostile values, success,
failure, timeout and ID isolation; `tests/api/test_trace_logging.py` covers the
actual API success and failure paths, including the sanitized error handler.

`tests/api/test_retrieve.py` additionally checks normalized traces with and without
omitted artifacts, source filters, one backend call, and sanitized failures/timeouts.

For the local, aggregate control log and synthetic demo, see [monitoring](../monitoring.md).
