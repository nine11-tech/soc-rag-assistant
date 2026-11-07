# Retrieval evaluation v1 (S3-11)

## Status and dependency evidence

**Blocked for real retrieval measurements. No recall, retrieval latency, or
acceptance result is claimed.** This is a reproducible readiness assessment and
measurement harness, not a successful S3-08 evaluation campaign.

Delivery statuses: **S3-11 blocked**; **S3-12 implemented on the existing API,
real-pipeline integration pending**. Neither ticket is marked Done.

Inspected branch: `hamza/sprint3-retrieval-observability`. Initial working tree
was clean. HEAD and the remotely checked `dev` reference both resolve to
`fa1e87f4fbbb38e3a71f9f7afb2e49ff40b4d2fe`. Changes in this delivery are uncommitted;
the preflight manifest fingerprints the source files as well as HEAD. GitHub's
connector returned HTTP 422 (repository not accessible) for issue searches.
Dependency conclusions below come from files and executable checks, not issue
closure states. The supplied sprint-plan HTML was used as context only.

| Dependency | Evidence in this checkout | Consequence |
| --- | --- | --- |
| S3-08 | No `src/api/triage_orchestrator.py`; `get_pipeline()` supports only `FakePipeline`; `get_retriever()` supports only `FakeRetriever`; `src/retrieval/` contains a placeholder | No real alert-to-retrieval pipeline to measure |
| Normalization/query | `ingestion.sysmon.parse_sysmon_event`, `NormalizedAlert`, `build_retrieval_query` exist; API has its own mock query builder | Reuse these when S3-08 supplies event aggregation and retrieval; do not silently flatten multi-event benchmark cases |
| Indexing | Chroma vector store, chunking, embedding/build code and smoke queries exist | Index smoke tests are not benchmark relevance judgments |
| S2-09 | 20 manifest cases, 20 gold records, alert/context/reference files present | Annotation data available; documentary relevance labels still missing |
| ATT&CK | Manifest pins Enterprise v20.0 and SHA-256 `81113ba98afa2928f3dcff62022539f7ce30c315c32e14422f11ff95ce534352` | Raw STIX artifact absent locally; manifest's prior verification is not a verification repeated here |
| Sigma | Five-rule selection, revision `f083329893e4f44869bf7d283c7aa001ad86a0cd`, per-artifact hashes and LICENSE exist | Rule YAML artifacts absent locally |
| Corpus/index | No local `data/index` | No measured index version; the existing builder already defines MiniLM/Chroma defaults, but no real backend has been selected for this evaluation |

### Three distinct blockers, after checking repository procedures

1. **Pipeline implementation/integration absent:** this checkout has normalization,
   a query builder and indexing components, but no real implementation wired into
   the API's `Pipeline`/`Retriever` selectors. Both selectors only accept `fake`.
   The missing orchestrator filename alone is not the basis for this conclusion.
   [The root README](../README.md) confirms that the API does not yet consume the
   index and the real retriever/mount awaits S3-08. Downloading data does not connect
   those components or define how multiple benchmark events form one query.
2. **Corpus/index not installed locally, not absent from the project:** the
   [initial build procedure](../src/knowledge_base/README.md),
   [fetch script documentation](../scripts/README.md), canonical paths in
   `src/knowledge_base/paths.py`, and
   [update runbook](../docs/runbooks/update-knowledge.md) were checked. Versioned
   manifests and the code needed to prepare the corpus exist. This checkout lacks
   the raw ATT&CK artifact, the five selected Sigma rule YAML files, normalized
   JSONL files, chunk files, versioned Chroma index and `data/index/ACTIVE.json`.
   `python scripts/fetch_sources.py --check` was executed offline and returned
   exit 1: missing `data/sources/mitre_attack/v20.0/enterprise-attack.json`.
   It stops at that first missing artifact; it does not certify the remaining
   artifacts. The missing Sigma/index/generated directories were checked separately.
   These are expected generated/gitignored artifacts on a fresh clone. The existing
   preparation commands below address this local installation gap; they do not
   resolve the other two blockers. The initial build can download the MiniLM ONNX
   model; its completion is not claimed here. Windows index-publication failures
   observed in the baseline tests also remain a risk for the local build.
3. **Case-level document relevance judgments absent:** S2-09 itself is present
   (20 gold cases). Its `allowed_mitre` entries constrain behavior mappings, and
   `sources_to_retrieve` lists operational evidence to seek. Neither is a reviewed
   set of relevant ATT&CK/Sigma document identities for each BM case. The existing
   `data/indexing/smoke_queries.yml` does contain `expected_document_ids` for
   predefined smoke queries/scenarios, including negative checks. These are useful
   index tests, not adjudicated relevance labels for BM-001 through BM-020. They
   cannot be silently substituted for benchmark gold. Reviewers still need to
   define the case-specific sets and rationales described in the next section.

Existing initial preparation procedure, translated to PowerShell (documented,
**not executed** during this follow-up; only the offline check was run):

```powershell
.\.venv\Scripts\python.exe scripts/fetch_sources.py
.\.venv\Scripts\python.exe scripts/fetch_sources.py --check
.\.venv\Scripts\python.exe -m knowledge_base
.\.venv\Scripts\python.exe -m knowledge_base.sigma
.\.venv\Scripts\python.exe -m knowledge_base.indexing --dry-run
.\.venv\Scripts\python.exe -m knowledge_base.indexing
```

Stop on a nonzero exit before proceeding to the next command. The optional dry
run creates chunks, not vectors or an active pointer. The normal build verifies
smoke queries before publishing `ACTIVE.json`; do not use `--skip-smoke` for this
evaluation. The update/rollback runbook requires an existing healthy active index,
so its snapshot/rollback steps do not apply before the first successful build.

### Actual S3-12 instrumentation

| API route | Emitted stage | What is actually timed and recorded |
| --- | --- | --- |
| `POST /analyze` | `analyze` | Await of `pipeline.analyze` and reference projection; current backend is `FakePipeline`. Report references are mock citations, not proof of real retrieval. |
| `POST /retrieve` | `query_build` | Selection of a supplied query or the existing API `build_query_from_alert`; query contents are not logged. This is not a call to the separate S3-04 query builder. |
| `POST /retrieve` | `retrieval` | Await of the selected retriever, currently `FakeRetriever`, or an empty-query short circuit; reference projection and empty results are included. |

All three emit terminal status, monotonic duration, UTC timestamp, correlation/
ingestion IDs, version fingerprints and sanitized error codes. The two `/retrieve`
stages share IDs. `/analyze` and `/retrieve` are separate requests, not a traced
end-to-end pipeline. The explicit logging configuration is required to display
INFO events; see [trace setup](../docs/observability/README.md).

Pending S3-08 integration: separate real Sysmon normalization and multi-event
aggregation stages, S3-04 query construction inside the pipeline, query embedding,
Chroma search and any subsequent source selection/linking implemented by S3-08,
plus one correlation context spanning the real orchestration. No real report
generation/internal pipeline stage or total end-to-end timing is claimed.
HTTP middleware/input validation, response serialization, `/health`, `/version`
and `/chat` have no dedicated trace stages here. The shared timeout/error wrapper
also protects `/chat` errors, but does not emit a `/chat` trace.

## Reference judgments and denominators

An allowed MITRE ID describes an acceptable behavior mapping; it is **not** an
automatic relevant-document judgment. `sources_to_retrieve` mainly asks for
incident-specific telemetry, documents or organizational evidence. These are
not interchangeable with ATT&CK/Sigma knowledge-base documents, and are not
indexed into this corpus. Gold and reserved context must never enter queries.

Before real measurement, reviewers must freeze, for every case, a set of
expected identities `source_type:document_id@source_version`, with rationale,
reviewer, review date, corpus hash and passage/section supporting relevance.
Sigma identities must use rule UUIDs, not ATT&CK tags. Distinguish `null`
(unjudged) from an explicitly adjudicated empty set (no relevant corpus source).
No such document sets are invented in this delivery. Missing operational
evidence must remain listed separately in the original gold annotations.

Planned rank cutoff is **k=5**, a measurement parameter, not an acceptance target.
Apply the cutoff to ranked hits first, then deduplicate source document identities
within those hits; several chunks of one document count once. Compare exact
source/version-qualified identities. Assess retrieved but unjudged documents
separately: absence from an incomplete relevance set does not prove irrelevance.

| Measure | Numerator / denominator | Failure/zero handling |
| --- | --- | --- |
| Input availability | Cases with required files, matching gold and alert hash / 20 | Missing or corrupt cases retained |
| Execution coverage | Cases with all planned attempts successful / 20 | Errors, timeouts and unattempted cases stay in the denominator |
| Judgment coverage | Cases with adjudicated reference sets (including explicit empty sets) / 20 | Currently 0/20 |
| Per-case recall@5 | Distinct expected documents retrieved in first 5 hits / distinct expected documents for that case | Null for unjudged or empty expected set; errors have no recall score |
| Micro recall@5 | Sum of matched expected identities / sum of expected identities over successfully executed positive-reference cases | Publish contributing case count, excluded failures and judgment coverage; null if denominator zero |
| Case hit coverage@5 | Positive-reference cases with at least one relevant hit / all positive-reference cases | Show failures/unattempted separately; null while no judged positive-reference cases exist |
| Empty-result rate | Successful calls returning no hits / successful calls | Empty is observable; source sufficiency is still unjudged without reference sets |

`score_references` and `measure_case` implement per-attempt accounting. No aggregate
quality score is produced by the preflight. There are no proposed acceptance
thresholds. The hallucination target in `docs/evaluation/protocole-v1.md` is not
a retrieval target and cannot be evaluated from these measurements.

## Latency method and retained records

The reusable harness times the synchronous retrieval adapter call and the
materialization/truncation of its returned identity list using monotonic
`perf_counter_ns`, including any query embedding/search done inside that call.
Input loading/normalization, index/model initialization and
scoring are outside that interval. The adapter must return ordered source
identities through the existing retriever interface once the real backend exists.
It must enforce backend timeouts: the harness cannot interrupt a hung call.

Planned run: fixed corpus/configuration, serial manifest order, three calls per
case, no warm-up and no automatic retry. Retain all three attempts; identify the
first separately to expose cache effects. Repetitions are measurements, not
replacement attempts. Report successful latency n, median and nearest-rank p95
(`sorted[ceil(0.95*n)-1]`), with failed-call durations separately. Three calls per
case are a small descriptive sample, not a statistically stable tail estimate.
Do not compare these backend timings directly with HTTP-stage or end-to-end timings.

The preflight writes `manifest.json` and `cases.jsonl`, keeping all 20 IDs with
explicit blockers and null retrieval measurements. It freezes configuration,
Python/platform/packages, commit/dirty state and LF-normalized SHA-256 hashes
(the existing gold-builder convention) for inputs, manifests, code and protocol.
No raw inputs, prompts, personal data or exception messages are copied into traces.
The source benchmark remains available through its checked paths and hashes.

## Reproduction (PowerShell, repository root)

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m pip install -e .
$run = 'reports/retrieval-preflight-' + (Get-Date -Format 'yyyyMMdd-HHmmss')
.\.venv\Scripts\python.exe scripts/retrieval_preflight.py --output $run
# Exit 2 intentionally means blocked; inspect both output files.
Get-Content "$run/manifest.json"
Get-Content "$run/cases.jsonl"
.\.venv\Scripts\python.exe -m pytest -v
.\.venv\Scripts\python.exe -m ruff check src tests
.\.venv\Scripts\python.exe -m ruff format --check
.\.venv\Scripts\python.exe -m mypy src tests
git diff --check
docker compose config --quiet
# Requires a running Docker engine; same startup check as CI:
docker compose up -d --build --wait --wait-timeout 120
Invoke-RestMethod http://127.0.0.1:8000/health
Invoke-RestMethod http://127.0.0.1:8501/_stcore/health
docker compose down
```

Preflight deliberately refuses to overwrite an existing run directory. It is a
snapshot for this blocked integration, not automatic detection that a future
S3-08 implementation is production-ready. After S3-08 lands, implement and review
its adapter/event aggregation, freeze a real index manifest and adjudicated
reference sets, then run the measurement harness. No new retrieval architecture
or corpus download is introduced by this work.

## Executed checks

Environment: Windows AMD64, Python 3.12.10, local `.venv`; project installed in
editable mode with the repository's pinned development requirements. The full
resolved package list is in `retrieval-eval-v1-preflight/manifest.json`.

| Executed check | Result |
| --- | --- |
| `python scripts/retrieval_preflight.py --output reports/retrieval-eval-v1-preflight` | Expected exit 2; 20 cases and 20 gold records, no input/hash errors, no duplicate or unexpected IDs; 0 retrieval attempts, all 20 documentary judgments unassigned |
| `python -m pytest -q --tb=short` | **716 passed, 5 failed, 1 skipped**, plus 6 successful subtests; 20.22 seconds for the test suite, not retrieval latency |
| New tests in `test_observability.py`, `test_retrieval_preflight.py`, `api/test_trace_logging.py` | All 14 passed within the full suite |
| `python -m ruff check src tests scripts/retrieval_preflight.py` | Passed |
| `python -m ruff format --check` | Passed, 130 files already formatted |
| `python -m mypy src tests` | Passed, 71 source files |
| `git diff --check` | Passed |
| `docker compose config --quiet` | Exit 0; sandbox warned that Docker's user configuration could not be read |
| Docker engine availability (also checked outside sandbox) | No running engine; Compose build/start/health workflow not executed |

The final full-suite failures are pre-existing in this Windows environment:

- `tests/test_knowledge_index.py::test_build_index_writes_chunks_manifest_and_provenance`
- `tests/test_knowledge_index.py::test_rebuild_records_the_previous_active_pointer`
- `tests/test_knowledge_index.py::test_simulated_update_preserves_document_ids_and_previous_index`
- `tests/test_knowledge_index.py::test_dry_run_leaves_the_active_manifest_untouched`
- `tests/test_sources.py::test_catalog_points_to_version_manifests`

The first four fail at `knowledge_base/indexing/build.py:460`, `os.replace`, with
Windows access denied during publication of a Chroma index. The fifth compares
POSIX manifest paths with Windows backslash paths. Reproduced all five using
`git archive HEAD` extracted into `.venv/sprint3-baseline`, running its unmodified
`tests/test_knowledge_index.py tests/test_sources.py`: **5 failed, 19 passed**.
The first index-publication failure also reproduces outside the sandbox with a fresh
temporary directory. These are actual failures, not skipped checks, and were
not changed as part of S3-11/S3-12.

### Independent local verification reported by Hamza Lahbal

Hamza separately reported reproducing the same five failures on Windows with
Python 3.12.10 and a dedicated `--basetemp` directory:

- Four `PermissionError: [WinError 5]` failures at
  `src/knowledge_base/indexing/build.py:460`, on `os.replace(temp_dir, final_dir)`.
- One path-separator assertion failure (`/` versus `\`) at
  `tests/test_sources.py:235`.
- Reported result: **5 failed in 3.73s**.

This is a user-reported local verification, separate from the agent's archived
starting-commit reproduction below (**5 failed, 19 passed**). The exact local
commit, complete command and temporary-directory path were not provided; this
verification is not represented as another run of the archived baseline.

For the four index failures, the confirmed observation is that Windows denied
the directory replacement at that line. A Chroma-held file or directory lock is
**not a confirmed cause**: no handle/lock inspection or other causal evidence
has been collected. Using a dedicated temporary directory does not by itself
establish the cause. Further diagnosis belongs to a separate investigation.

All five remain documented pre-existing problems, based on the starting-commit
reproduction. No fixes for them are included in the S3-11/S3-12 change scope.

### Agent reproduction on the starting commit

Durable reproduction evidence:
[baseline test output](verification/sprint3-baseline-failures.txt). The follow-up
recheck again produced **5 failed, 19 passed**, exit 1. Before running it, all
211 archived tracked files were compared with the Git blobs of the exact starting
commit, normalizing CRLF to LF (197 files differ in raw bytes only by line endings).
The imported `knowledge_base.indexing.build` and `knowledge_base.paths` locations
were verified to belong to the baseline copy, not the edited working tree.
The evidence includes the commit, environment, command, imported module locations,
failure names and diagnostics. Local absolute path prefixes are replaced with
`<workspace>` and `<temp>`; failure text is otherwise retained.

Reproduce against a fresh archive without switching branches or disturbing local
changes (run from the repository root):

```powershell
$commit = 'fa1e87f4fbbb38e3a71f9f7afb2e49ff40b4d2fe'
$python = (Resolve-Path '.venv/Scripts/python.exe').Path
$snapshot = Join-Path (Get-Location) ('.venv/baseline-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
git archive --format=zip --output="$snapshot.zip" $commit
Expand-Archive -LiteralPath "$snapshot.zip" -DestinationPath $snapshot
$previousPythonPath = $env:PYTHONPATH
Push-Location $snapshot
try {
    $env:PYTHONPATH = Join-Path $snapshot 'src'
    & $python -m pytest -q tests/test_knowledge_index.py tests/test_sources.py --tb=short
    # Observed on this Windows environment: exit 1, 5 failed, 19 passed.
} finally {
    Pop-Location
    $env:PYTHONPATH = $previousPythonPath
}
```

### Run only the newly added tests

```powershell
.\.venv\Scripts\python.exe -m pytest -q tests/test_observability.py tests/test_retrieval_preflight.py tests/api/test_trace_logging.py
```

Executed separately during the follow-up: **14 passed, 2 subtests passed**, exit 0.
These are exactly the three new test files. The two updated pre-existing privacy
regression tests are excluded from that command; to run them separately:

```powershell
.\.venv\Scripts\python.exe -m pytest -q tests/api/test_invalid_inputs.py::test_unexpected_error_gives_500_without_details tests/api/test_retrieve.py::test_broken_retriever_gives_500_without_details
```

Also executed during this follow-up: **2 passed**, exit 0.

The skipped test is `tests/test_sigma_normalize.py:342`: pinned Sigma sources
have not been fetched. Index tests use synthetic fixtures; they do not measure
the real ATT&CK/Sigma corpus. The CI file only defines the Docker Compose health
workflow; the local quality commands above come from the repository guidance.

Two existing API tests formerly required secrets to appear in server logs. Their
expectations now require sanitized error codes and absence of those secrets,
matching S3-12. The HTTP error contract is unchanged.

Artifacts: [manifest](retrieval-eval-v1-preflight/manifest.json) and
[all 20 case records](retrieval-eval-v1-preflight/cases.jsonl). Every case retains
its input hashes and explicit blockers. Recall and latency are null, not zero.
Input availability is 20/20; documentary judgment coverage is 0/20; real execution
coverage is 0/20. No claims about retrieval quality or acceptance follow from
those availability counts.

Remaining work requires a usable S3-08 backend, an agreed multi-event case
adapter, downloaded/verified corpus and index, and reviewed documentary relevance
sets. Internal real-pipeline stage tracing must then be connected. No commits,
pushes, merges, PRs or issue state changes were made.
