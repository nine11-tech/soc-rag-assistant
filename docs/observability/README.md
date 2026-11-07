# Pipeline trace logging (S3-12)

Status: **implemented on the existing API; S3-08 pipeline integration pending**.
This does not mark the ticket Done. See the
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
`status`, `duration_ms`, `references`, `versions`, `error_code`.

- Correlation and alert IDs are independently generated UUIDs per endpoint call.
  `alert_id` identifies this ingestion, not a caller-supplied ID, content hash,
  host or account. Repeated submissions receive new IDs. Stages in one call share
  both IDs. Direct query requests also receive an operation-local alert slot ID.
- Stages are restricted to `analyze`, `query_build`, `retrieval`; status is `ok`
  or `error`; error codes are fixed `timeout` or `execution_error`, never exception
  messages or class names. API timeouts preserve the existing 504 response.
- References contain only `type`, canonical ATT&CK `id` or Sigma UUID `id`, and
  a version fingerprint. Invalid reference IDs are omitted. References are IDs,
  not passages, titles, URLs, query text or backend metadata.
- Version keys are restricted to `model`, `prompt_version`, `corpus_version`,
  `attack_version`. Values and reference versions are SHA-256 fingerprints of
  UTF-8 version labels. This prevents arbitrary backend labels becoming a raw
  logging channel. Resolve fingerprints against the deployment/run manifest:
  `observability.tracing.fingerprint(label)`. No prompt content is accepted.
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

`/analyze` traces the existing pipeline invocation and report references (these
are **fake report citations**, not retrieval evidence). `/retrieve` traces query
construction and retrieval separately, and retains an empty source list on no
match. Each operation owns its trace, so concurrent requests do not share state.
No new backend or orchestrator has been introduced.

S3-08 is absent at the inspected commit. Once available, its real normalization,
embedding and retrieval stages need explicit integration and tests; those stages
are not claimed to be traced today. Python cannot stop an executor worker at API
timeout: the trace describes the caller's timeout, not cancellation of backend
work. The worker produces no late success event through this endpoint wrapper.

Tests: `tests/test_observability.py` covers allowlists, hostile values, success,
failure, timeout and ID isolation; `tests/api/test_trace_logging.py` covers the
actual API success and failure paths, including the sanitized error handler.
