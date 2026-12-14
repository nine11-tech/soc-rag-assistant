# S4-13 initial end-to-end latency evaluation

## Candidate measurement handoff (2026-12-14)

Related to [#40](https://github.com/nine11-tech/soc-rag-assistant/issues/40).
The selected candidate and additional latency budget are not approved here.
The original five-batch plan below remains unmeasured: the HTTP adapter accepts
one Sysmon event, blocks BM-005, BM-013 and BM-017 before dispatch, and sends a
normalized subset of the single event. Review the fields actually transmitted;
neither event count nor an input hash proves all source fields reached analysis.
An agreed batch contract is required to measure the original multi-event inputs.

The separate [#65](https://github.com/nine11-tech/soc-rag-assistant/issues/65)
plan uses five single-event requests: BM-001, archived Run 8, BM-012, BM-015
and BM-020, respectively; see the [candidate #65 input table](https://github.com/nine11-tech/soc-rag-assistant/blob/5922785812410ef6ba707e07194010f1ccf85782/reports/e2e-check.md#proposed-bilingual-input-set-and-review-criteria).
These are not the same inputs as the original plan
except BM-001, and use flat Sysmon requests rather than this HTTP adapter's
normalized request. Their selection and any use for #40 need review. The #65
runner saves per-scenario `timings.json` wall time and private `raw_response.json`
headers, including `Server-Timing` when present, together with request/response
identities and capture. It checks real/dense and index at preflight; it does not
automatically produce #40 campaign rows or compare `/version` after the run.
For #65, `total_wall_seconds` is client elapsed time in seconds from starting
the streamed request through reading its body or a request error. For #40,
`http_ms` is the client POST elapsed time in milliseconds and `pipeline_ms` is
the server's `soc_pipeline` interval in milliseconds, covering the analysis
call and disconnect handling but excluding HTTP input parsing and serialization.
Record each field and its own boundary; do not treat them as interchangeable.
One serial request per scenario is neither a cold/warm series nor a p95 estimate.
Use already authorized #65 evidence only if the team accepts the input, runtime,
timing boundaries and phase; do not trigger an extra request to obtain it.

### Proposed operator procedure

1. Before execution, create a private ledger of every approved planned slot,
   keyed by `scenario`, `phase`, `mode` and attempt number. This is a planning
   register, not an `attempt.json` input. Include blocked and unrun slots in the
   planned denominator. For each slot reconcile whether the CLI was invoked,
   its exit code if available, whether `attempt.json` exists, and the state:
   blocked, not run, pre-request error, or recorded result. Preserve a reason
   and supporting evidence, including when interruption prevents classification.
   Count an HTTP attempt only when supported by evidence; starting the CLI or
   setting `attempted_events` before the client call does not prove dispatch.
   Count abstentions separately only from available, reviewed outcome evidence.

   **Synthetic ledger example; no request was made:**

   | scenario | phase | mode | attempt | CLI invoked | exit | attempt.json | reconciliation | HTTP attempt |
   | --- | --- | --- | ---: | --- | ---: | --- | --- | --- |
   | SC-01 | first_call | simulated | 1 | yes | 2 | absent | pre-request error: input root was an object | no; CLI rejected input before client creation |
   | SC-02 | first_call | simulated | 1 | no | — | absent | blocked: multi-event input | no |
   | SC-03 | warm | simulated | 2 | no | — | absent | not run | no |

   All three rows remain planned; this example is not a campaign or measurement.
2. Agree the five inputs and their exact bytes, approved server and runner
   revisions and dirty states, host/operator, loopback endpoint and timeout.
   Record image IDs/digests, model and complete embedding hashes, corpus/index
   artifacts, hardware, prompt, retrieval and generation settings. Reconcile
   effective container and artifact evidence with the receipt. A `real` label
   or a response fingerprint is not runtime verification. Preserve `/version`
   before and after and reject fake retrieval or mismatched identities.
3. Propose one `first_call` and three `warm` observations per scenario, serial,
   in the same process for each scenario, with process restart and cache policy
   recorded. `first_call` is not necessarily a cold OS or model cache. The
   original proposal requires up to **20 analysis attempts** and separate
   initialization/probe/model-operation allowances; approve a dedicated budget
   and stop rules before any additional execution. Do not reuse #42 or #65
   authorization. Three warm values yield a nearest-rank p95 equal to the maximum,
   not a reliable tail estimate. Keep generation and abstention populations apart.
4. For an approved single-event array and existing endpoint, the following is
   one candidate command, not authorization. Replace every placeholder; use a
   fresh private directory for every slot. It is not the #65 request format.

   **Do not run this real-mode command before documented approval of the
   separate #40 scope.** Coordinate the scope and SecOps/budget review with
   Khalid, runtime and host suitability with Abdelhak, and operator/execution
   planning with Mo7-X; record their applicable decisions without inventing
   signatures. Consult [#64](https://github.com/nine11-tech/soc-rag-assistant/issues/64)
   for runtime and initialization-budget decisions. Before dispatch the receipt
   must record the approved endpoint and runtime identities; selected scenarios,
   phases, modes and repetitions; attempt cap; initialization, probe and model
   operation limits; stop rules and retry policy; and references to applicable
   approvals. Do not automatically reuse the #42 or #65 budgets.

   ```sh
   PYTHONPATH=src python -m scripts.latency_http --input "$INPUT_ARRAY" --url "$LOOPBACK_ORIGIN" --output "$PRIVATE_NEW_DIR" --timeout "$TIMEOUT_SECONDS" --scenario "$SCENARIO" --phase "$PHASE" --mode real
   ```

   The CLI can exit without writing `attempt.json`; reconcile every ledger slot,
   including absent files and unavailable exit codes, before summarizing.
   Preserve each row, command, exit code, exact input and output hashes, receipt,
   version snapshots, timestamps and actual settings privately. Collect the rows
   for `observability.latency.summarize` with their scenario, phase and mode;
   do not invent missing metadata. The current HTTP row does not classify
   generation versus abstention, so that comparison requires separately reviewed
   outcome evidence. The in-process stage adapter is not implemented.
5. Report planned, blocked, unrun, attempted, pre-request errors, HTTP/pipeline errors,
   timeouts, incomplete and successful counts, with raw observations and their
   denominators. Successful HTTP and `soc_pipeline` durations have separate
   populations; never substitute one for the other. Missing or invalid server
   timing is incomplete. A timeout can leave background work running: stop until
   completion/cancellation or a controlled reset is confirmed. Keep raw data
   and unrelated logs private. p95 <= 30 s and >= 95% valid completion remain
   proposals for professor review, not approved targets.

## Current update after integrating dev (2026-12-12)

S4-07 is integrated on dev (PR #118); the assessment below describes the
original pre-integration snapshot, not current status. No real five-scenario
campaign has been run. The scenarios remain unmeasured and p95 <= 30 s remains
a proposal for the professor.

With the current checkout's `src` on `PYTHONPATH`, the opt-in
`python -m scripts.latency_http --input <single-event-json-array>
--url http://127.0.0.1:8000 --output <new-directory>` measures one HTTP request
to an already running local service; it never starts a service. It normalizes
one event with the existing parser and validates the response. HTTP duration is
measured client-side; the server reports its operation-local pipeline interval
through `Server-Timing`. That interval covers the analysis call and disconnect
handling, not HTTP parsing or serialization. Missing, invalid or impossible
server timing is incomplete, never inferred.
Response version fingerprints are not independent verification of actual model,
corpus or index identity. The proposed #134 manifest is not frozen.

The endpoint accepts one alert object. For BM-005, BM-013 and BM-017 the
adapter refuses the whole multi-event input, records the count and makes zero
calls. Agree event semantics and provenance before the campaign; no aggregation
policy is assumed. Verify runtime, model, corpus, index and hardware identities,
and implement correlated internal stage timing before claiming a full stage
breakdown. A successful single request is not a five-scenario campaign.

Summaries retain observation counts, median and nearest-rank p95. With three
warm observations p95 is the maximum, not a robust estimate. Errors, timeouts
and incomplete samples remain in counts but not successful percentiles.

### Campaign accounting and runtime preflight

Each supplied row represents one planned slot: `planned` counts all rows,
including blocked slots; `blocked` counts refusals before a request;
`attempted` counts rows where an operation was actually attempted; `results`
counts non-blocked result rows, including a pre-request input error. `errors`,
`timeouts`, `incomplete` and `failed` count attempted operations only;
`unattempted_errors` reports input errors before a request separately. `successes`
counts successful attempts across scopes. The `n`, median and p95 fields use
only successful in-process samples; HTTP and server-pipeline summaries have
separate `n`, median and p95 populations. Blocked rows remain in planned
coverage and must not become request failures. These are descriptive counts,
not an approved scoring or acceptance rule.

HTTP results carry caller-supplied `scenario`, `phase` and `mode`; missing values
remain null and the campaign summary rejects such rows instead of silently
discarding or guessing them. A `real` label is a caller declaration: the HTTP
adapter does not establish that the backend is real, and a fake backend can
produce a technically valid sample. Before a future real campaign, inspect
`/version` before and after the run; verify model alias, index version and
`retrieval_backend`, reject fake mode/backend, and reconcile the actual runtime,
assets and parameters with the approved frozen configuration. #134 remains a
proposal until approved; fingerprints alone do not prove runtime identity.

The in-process stage-order check compares stage **start times**. It does not
detect a dependent stage starting before its predecessor has finished and does
not establish full dependency ordering or non-overlap. Nested or concurrent
intervals may be valid, so a stronger policy needs explicit review.

Current local validation on Windows/Python 3.12.10: focused API and latency
tests passed (131 tests); the full suite reported 2,073 passed, 32 failed,
14 skipped and 6 subtests passed. A separate run of the affected test files on
unmodified dev `3d217e5adb97b996d16bf5f37bac649041b74cf1` reproduced the same
32 failure names: Windows symlink/OS limitations, Chroma publication, path and
encoding issues, and Linux lifecycle helpers. No inference was run. Ruff and
format checks passed; full mypy on Windows reports ten POSIX-API errors in
existing deployment files, while the new HTTP evaluator's targeted mypy passes.
The full-suite run preceded the final added CLI regression test; that test was
included in the 131 targeted tests.

## Historical assessment at the original PR base

Related to [#40](https://github.com/nine11-tech/soc-rag-assistant/issues/40).

Status: **blocked, not measured**. The acceptance criterion requires real
latency on five scenarios and a target proposed to the professor. The tools,
frozen-input plan and target proposal are prepared; the five-scenario real
measurement is not demonstrated. Keep the PR in Draft and the issue open.

## Historical evidence and dependency check (2026-12-03)

The task starts independently of S4-12 at `origin/dev` commit
`4cc8d9f562cf84a88b3936eac7dfd13847e6f775`. No S4-12 commits are included.
The checks and preflight below were run in the S4-13 worktree on 2026-12-03;
results from another branch are not used as validation evidence.

| Component | Availability at the original PR base |
| --- | --- |
| S4-07, issue #34 | Open; `src/api/analyze.py` is absent. `get_pipeline()` accepts only `fake`; `POST /analyze` calls `FakePipeline.analyze` |
| Normalization and query | Real `to_normalized_alert`, Sysmon parser, S3-04 query builder and whole-artifact fitting are available in the S3-08 triage library |
| Retrieval | Dense retriever implementation exists; this worktree has no `data/index/ACTIVE.json` |
| Corpus validation | Real S4-04 library is merged; the local pinned ATT&CK export is absent, although its version manifest is tracked |
| Generation | Real S4-01 provider and S4-03 generator are merged; they are not chained into `/analyze` |
| Runtime/model | Not probed or started. No model download, inference request, paid service or remote campaign was attempted |
| Multi-event input adapter | Required for the selected benchmark batches; no reviewed adapter joins them to a complete S4-07 analysis |

At that base, `/analyze` measured a fake report. `/retrieve` could measure
real dense retrieval when an index is installed, but has no report generation.
For normalized requests, its current `retrieval` span also includes query
construction and fitting. Neither is a real complete analysis measurement.
The historical S4-02 generation runs and fictional observability trace are
preserved and excluded from this campaign. Prompt evaluation cases are not
substitutes for the five project scenarios.

## Five-scenario plan and available results

Select one existing synthetic benchmark batch per catalogue scenario. Preserve
every event in each batch; do not silently take event zero or fabricate a
flattening/merge policy. Context and gold/reference annotations are not inputs
to the timed pipeline and must not become retrieval allowlists.

| Scenario | Representative case | Source | Planned first/warm calls | Actual calls | Total/stage latency |
| --- | --- | --- | --- | --- | --- |
| SC-01 PowerShell | BM-001 | `data/benchmark/alerts/BM-001.json` | 1 / 3 | 0 | Not measured |
| SC-02 LSASS access | BM-005 | `data/benchmark/alerts/BM-005.json` | 1 / 3 | 0 | Not measured |
| SC-03 Scheduled tasks | BM-009 | `data/benchmark/alerts/BM-009.json` | 1 / 3 | 0 | Not measured |
| SC-04 Remote services | BM-013 | `data/benchmark/alerts/BM-013.json` | 1 / 3 | 0 | Not measured |
| SC-05 Defense impairment | BM-017 | `data/benchmark/alerts/BM-017.json` | 1 / 3 | 0 | Not measured |

Plan: **20 serial attempts**, five first calls and fifteen warm calls; no
automatic retries. Actual: **zero analysis attempts**, zero observed analysis
errors/timeouts, and no latency samples. Zero attempts is not a zero-percent
failure rate or a zero-millisecond latency. Preflight exit code 2 is a
dependency blocker, not a model timeout or an abstention.

The fresh [preflight manifest](latency-alpha-preflight-20261203012823/manifest.json),
[machine summary](latency-alpha-preflight-20261203012823/summary.json) and
[readable summary](latency-alpha-preflight-20261203012823/summary.md)
record UTC time, commit, dirty status, LF-normalized input/source hashes,
event counts, packages, local availability, planned settings and explicit
unknowns. Its attempts file is empty. The working-tree source hashes identify
the prepared tools even when HEAD still denotes the base commit before the
delivery commit. No fabricated measurement is stored there.

## Reproducible procedure

1. Check out the S4-13 commit and install the pinned requirements. From the
   repository root, run `python -m scripts.latency_alpha --output NEW_DIRECTORY`.
   With a shared editable environment pointing at another checkout, first set
   `PYTHONPATH` to this checkout's `src` directory (PowerShell:
   `$env:PYTHONPATH = (Resolve-Path src).Path`).
   The command is offline and exits 2 while blocked. An existing directory is
   refused; without `--output`, a new UTC timestamp/UUID directory is reserved
   under `artifacts/latency/`. Never overwrite an older run or the historical
   generation/retrieval artifacts.
2. Before real attempts, verify the merged S4-07 deployment and review the benchmark batch adapter.
   Verify that the selected pipeline invokes the real normalizer/query builder,
   dense retriever, generator and reference guardrails. Supply the frozen local
   corpus/index and an already running local runtime. Do not replace a missing
   component with `FakePipeline`, `FakeRetriever`, saved model responses or a
   mock provider. The preflight intentionally cannot certify readiness from
   file presence alone; the single-event HTTP adapter is not a batch adapter.
3. Freeze the actual commit and working-tree source hashes, model SHA-256,
   runtime image digest, prompt version, ATT&CK/Sigma manifests, index/model
   identity, CPU/RAM/GPU, OS, package versions and inference parameters. Record
   thread count, context, slots, output-token cap, seed, temperature, top-k,
   language, timeout values and concurrency. Resolve version fingerprints using
   this controlled manifest. Never export environment variables, hostnames or
   arbitrary backend labels. Current model/index/hardware identities remain
   null rather than inferred from a historical run.
4. Proposed settings are top-k 5, ATT&CK/Sigma retrieval, both languages,
   concurrency 1, temperature 0, seed 42, 2048 output tokens, 4096 context tokens,
   one runtime slot, 25 s provider deadline and 30 s outer deadline. These are
   **planned, not applied**. Record actual settings and any approved deviation;
   never silently extend a timeout until a run succeeds.
5. For each scenario, use a new application process, explicitly initialize the
   real components, and record an `initialization` Trace span separately. Then
   retain attempt 1 as `first_call` and attempts 2–4 as `warm` in that same
   process/runtime. Record process/runtime restart and cache policy; this is
   not a claim of cold OS/model caches. If an existing model runtime is reused,
   say so. No first-call sample is discarded as warmup.
6. Connect a reviewed async adapter to
   `observability.latency.measure_attempt`. The adapter receives the same
   operation-local `Trace` and wraps normalization, query building/fitting,
   retrieval/evidence gate and generation in their respective spans, once each
   over the complete batch. It must use existing generation/provenance/corpus
   validators. Do not reimplement S4-07 in the evaluator. Pass `mode="real"`
   only after these real dependencies are verified; test adapters always use
   `mode="simulated"`. This label is caller-declared, not automatic backend
   discovery or proof that a model ran.
7. Persist each returned allowlisted attempt immediately to a new campaign's
   `attempts.jsonl`, then refresh `summarize(rows, mode="real")` and
   `render_summary(rows, mode="real")`. Keep partial campaigns explicitly
   incomplete after cancellation. Record every failure and timeout; do not
   retry, drop it or relabel it an abstention. After timeout, stop the campaign
   until backend cancellation/completion is confirmed or the runtime is reset;
   Python cannot stop a worker thread, and overlapping work invalidates the
   next warm sample. No automated real campaign runner is claimed in this PR.

## Clock, boundaries and reporting

The helpers extend the existing `observability.Trace`, retaining its
`perf_counter_ns()` monotonic clock and existing privacy allowlist. UTC wall
time labels the campaign; it is never subtracted to compute latency. The
optional `events` sink is operation-local and opt-in. Existing endpoint
instrumentation keeps its current behavior.

| Span | Planned measured boundary |
| --- | --- |
| `initialization` | Component setup/index/model initialization, separately from calls |
| `normalization` | Complete input batch to normalized alerts |
| `query_build` | Artifact extraction, query rendering and whole-artifact fitting |
| `retrieval` | Real embedding/search, reference mapping and evidence gate; not just Chroma lookup |
| `generation` | Real S4-03 generation, including prompt building, provider parsing and internal grounding/corpus checks, or its genuine deterministic abstention path |
| `validation` | Additional public-contract revalidation in the measurement wrapper; does not isolate the generator's internal checks |
| `serialization` | Report JSON serialization, with output discarded |
| `analyze` total | Entire adapter call, revalidation and serialization, including instrumentation/await overhead |

This proposed total is **in-process analysis through JSON**, excluding file
loading, explicit initialization, HTTP transport, middleware/input decoding and
the UI. It must not be advertised as client-observed endpoint response time.
A later endpoint campaign must additionally time the actual HTTP request and
response and record its scope separately. Total is timed
directly; it is not calculated by adding nested or overlapping durations.

Missing/duplicate stages, a caught stage error, or a sum of child durations
exceeding the total flag an `incomplete` measurement. Other overlaps still
require adapter review. Timeout/cancellation is cooperative: blocking sync work
must be isolated and have its own deadlines. Failed calls retain partial stage
durations/statuses, without inventing zero durations for unentered stages.

Summaries separate scenario, first/warm phase and real/simulated mode.
Generated reports, model abstentions and deterministic abstentions have
separate outcome summaries (classified from trusted report metadata). Error,
timeout and incomplete counts remain visible; successful percentiles exclude
them and retain their denominators. Stage statistics use the same successful
population. Median and nearest-rank p95 reuse the existing retrieval evaluator.
With only three warm samples per scenario, p95 is the maximum and has high
uncertainty; report individual samples and do not claim a stable SLO estimate.

Trace/sample fields contain only canonical scenario labels, local attempt
numbers, generated correlation IDs, status/error categories, durations and
version fingerprints. No alert, command line, user/host/IP, input hash derived
from private data, prompt, response body or raw exception is logged. Source
hashes identify the reviewed code/manifests; input hashes cover only the known
synthetic repository fixtures. Invalid report
serializer warnings are suppressed before contract rejection to avoid echoing
malformed values. Test timings and clocks are simulated and are never written
as real campaign evidence.

## Target proposal for professor validation

**Proposed, unapproved and unverified:** on a frozen agreed local hardware
configuration, target warm pipeline p95 **at most 30 seconds**, with **at least
95% completed valid reports** and timeouts/errors reported in the denominator.
Publish generation and deterministic-abstention populations separately so fast
abstentions cannot establish the generation target. Track first-call latency
and initialization separately; agree their budgets after observing real data.

The initial diagnostic allocation is up to 25 s for generation and 5 s for the
remaining pipeline, consistent with the current provider/API deadline defaults.
Stage percentiles are not additive and this allocation is not a feasibility
claim. No measured number currently supports acceptance of this target. The
professor must approve hardware, scope, acceptable failure rate, inference
budget and whether a slower alpha baseline warrants revising the target or
runtime. No message has been sent to the professor automatically.

## Verification on this branch

Fresh baseline on the unmodified S4-13 worktree: **1261 passed, 5 failed,
13 skipped, 3 warnings, 6 subtests passed**. Outside-sandbox diagnostic of the
two affected files with a new temporary directory: **19 passed, 5 failed**.
The failures are four Windows `WinError 5` errors during Chroma directory
publication and the source-catalog forward-slash/backslash comparison.

| Check | Final result |
| --- | --- |
| `python -m pytest -q tests/test_latency_alpha.py --tb=short` | 39 passed, 0 failed, 0 skipped |
| New tests plus `tests/test_observability.py` and `tests/api/test_trace_logging.py` | 52 passed, 0 failed, 0 skipped, 2 subtests passed |
| `python -m pytest -q --tb=short` | 1300 passed, 5 failed, 13 skipped, 3 warnings, 6 subtests passed |
| `python -m ruff check src tests scripts` | Passed |
| `python -m ruff format --check` | Passed |
| `python -m mypy src tests` | Passed; 105 source files |
| `python -m mypy src tests scripts/latency_alpha.py` | Passed; 106 source files |
| `python -m pip check` | No broken requirements found |
| `git diff --check` and staged diff check | Passed |
| Preflight CLI | Native Python exit code 2; zero analysis calls; five blocked scenarios |

Environment: Windows/AMD64, Python 3.12.10, pytest 9.1.1, Pydantic 2.14.1,
Ruff 0.16.8 and mypy 2.4.0. The existing editable environment was reused with
this worktree's `src` selected explicitly for the preflight; pytest and mypy
use the repository's configured `src` import root.

The same five failures occurred before and after S4-13:

- `tests/test_knowledge_index.py::test_build_index_writes_chunks_manifest_and_provenance`
- `tests/test_knowledge_index.py::test_rebuild_records_the_previous_active_pointer`
- `tests/test_knowledge_index.py::test_simulated_update_preserves_document_ids_and_previous_index`
- `tests/test_knowledge_index.py::test_dry_run_leaves_the_active_manifest_untouched`
- `tests/test_sources.py::test_catalog_points_to_version_manifests`

The 13 unchanged skips comprise 11 local-index tests, one missing-Sigma-source
test and one symlink-privilege test. Three unchanged Chroma embedding
configuration deprecation warnings remain. No new failing test or skip was
observed. No results from S4-12 were used in this comparison.

These checks validate the harness, not model latency. The required
five-scenario real measurement remains blocked by the local
runtime/index/corpus/batch-adapter prerequisites above. CI results must be
checked separately on this PR; no green CI result is claimed here.
