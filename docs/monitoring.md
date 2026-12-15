# S6-06 demo monitoring

Related to #61. The existing `soc_assistant.trace` terminal events are the
control log; no collector, dashboard service or external destination is added.
`python -m observability.monitoring` summarizes only entered `/analyze` stages
and discards all other fields. API validation failures before the endpoint are
not counted. One event is emitted per entered stage, including an error or
cancellation. A caller timeout does not prove that a background worker stopped.

## Offline synthetic demonstration

From the checkout with the project installed, or with `PYTHONPATH=src`:

```bash
python -m observability.monitoring --demo
```

This does not start the API or a model. Its three fixed events and numbers are
**synthetic**, not observations from a demo or a campaign. The result says
`input_kind: synthetic_demo`. Tests use in-process ASGI and fake components.

## Enable logs during a controlled demo

The base Compose service does not enable the trace logger by default. To make
its control logs available, prepare an operator-owned Compose override in the
same directory as `compose.yaml` (for example `compose.monitoring.local.yaml`):

```yaml
services:
  api:
    command: ["uvicorn", "api.main:app", "--host", "0.0.0.0", "--port", "8000", "--log-config", "/app/monitoring-logging.json", "--no-access-log"]
    volumes:
      - ./docs/observability/logging.json:/app/monitoring-logging.json:ro
```

Validate the resolved Compose configuration and use the project's existing demo
runbook and safety settings before starting any service. The override changes
that configuration and must be reviewed alongside the exact demo candidate;
it is not evidence that S6-03's previous rehearsal included monitoring. With
that explicitly enabled stack, a local operator can read a snapshot using:

```bash
docker compose -f compose.yaml -f compose.monitoring.local.yaml logs --no-log-prefix api \
  | python -m observability.monitoring --stdin
```

The input may contain non-trace server lines: they are counted as unrecognized
or other and never echoed. The result is `operator_supplied_unverified`. Ensure
log collection and storage are access-controlled and avoid enabling request or
response body logging elsewhere. `--no-access-log` avoids access-log URLs; this
does not guarantee that unrelated server or infrastructure logs are private.

To record a code revision, the operator may set `SOC_CODE_REVISION` in the API
container to a lowercase full 40-character Git commit SHA. Only a valid value is
accepted, and only its SHA-256 fingerprint appears in traces. This is an operator
declaration, not proof of the running image. Unset, invalid or unavailable values
stay missing; reconcile the fingerprint and effective image with the deployment
receipt. Corpus and index values, when available, are likewise fingerprints of
version labels, not verified artifact hashes. The summarizer retains at most two
distinct fingerprints per version field and reports `single`, `mixed` or
`unknown`, without making arbitrary version strings metric labels.

## Final candidate evidence

The operator should use the exact approved candidate and existing authorized run;
collecting the logs does not require another analysis or model call. Before the
run, record the checkout SHA, deployment receipt and effective image ID/digest,
the reviewed Compose files and their hashes, the trace logger configuration,
the declared `SOC_CODE_REVISION` and the relevant non-secret activation settings.
Verify the effective API command includes the log configuration and disabled
access log, and that the mounted logging file enables `soc_assistant.trace` at
INFO. Review resolved Compose configuration privately: it may contain secrets.
Record the run identity and UTC collection window, and check for log rotation.

After the authorized run, collect a snapshot to access-controlled storage outside
Git. For example, in a Bash shell with the same Compose project and files as the
running candidate, replace the timestamps and private directory below:

```bash
docker compose -f compose.yaml -f compose.monitoring.local.yaml logs --no-log-prefix --since "$START_UTC" --until "$END_UTC" api > "$PRIVATE_DIR/api.log"
echo "collection exit: $?"
PYTHONPATH=src python -m observability.monitoring --stdin < "$PRIVATE_DIR/api.log" > "$PRIVATE_DIR/summary.json"
echo "summary exit: $?"
sha256sum "$PRIVATE_DIR/api.log" "$PRIVATE_DIR/summary.json"
```

Record the actual commands, each exit code, timestamps and hashes with the
deployment receipt; retain the raw snapshot privately, never in Git. Inspect the
summary for nonzero entered analysis events and available status, duration,
error, abstention and version values, including missing/null/invalid counters.
Reconcile version fingerprints with the manifest and effective image; declared
labels alone do not verify the runtime. A zero error count does not exercise an
error path. `feedback` remains unavailable, and absent events or incomplete logs
are not evidence of successful activation. The summary is an aggregate control
log, not an official benchmark or proof of analyst review.

## Reading the output

- `counts`: entered analysis stages, `ok`/`error`, malformed and ignored lines,
  plus missing, null and invalid durations. Counts are local to the input
  window and can be incomplete if logs rotate or collection starts late.
- `duration_ms`: observation count and arithmetic mean separately for successful
  and failed stages; no value is produced for an empty population. These are
  endpoint stage durations, not HTTP round-trip or retrieval-only latencies.
- `errors`: only the fixed timeout, busy, unavailable, context-budget and generic
  execution categories, plus `other` for missing or unrecognized trace codes;
  exception text is never included. These are stage codes, not HTTP response
  codes; rejected requests before the endpoint are not represented.
- `abstention`: yes/no and missing/null/invalid counts over successful analysis
  events. The rate is yes / (yes + no) only when that denominator is nonzero.
  It does not assess whether an abstention was justified.
- `versions`: counts of known fingerprint, missing, explicit null and invalid
  values. The summary fingerprint hashes the trace fingerprint a second time;
  compare it with `sha256(fingerprint(version_label).encode("ascii"))`.
  `unknown` is not the same as a known empty version or zero. A `mixed`
  field is not reduced to an invented single version.
- `feedback`: `unavailable` because no analyst feedback endpoint/event contract
  exists on the selected `dev`. No count or rate is invented. The existing
  `requires_analyst_approval` field means approval is required; it is not feedback
  or proof that a human reviewed a recommendation.

The summarizer ignores prompts, reports, error messages, alert/correlation IDs,
reference IDs and arbitrary metadata. Trace events themselves still follow the
existing allowlist and contain generated operation IDs and permitted reference
IDs; treat the original log stream separately from the aggregate. It is not a
full audit or an official latency/quality evaluation, and it has no feedback
integration until a separately reviewed contract and producer exist.
