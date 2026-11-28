# Retrieval evaluation v1 (S3-11)

> **Sprint 3 release update (2026-11-16):** S3-01 now connects the real Chroma
> retriever to `/retrieve` through `RETRIEVER=dense` with a local active index.
> S3-11 was closed as a readiness assessment; no benchmark recall or latency
> result was produced. Complete the 20-case campaign under S5-11 (#52), after
> reviewing document relevance judgments, building an active local index and
> adding the multi-event benchmark adapter. The account below is the historical
> assessment made before S3-01 was merged; its claim that the adapter is absent
> does not describe the current code.

## Status and dependency evidence

**No benchmark recall, retrieval latency, or acceptance result is claimed.**
This is the Sprint 3 readiness assessment and measurement harness. The real
Chroma retriever is available in the API after a local index is built; the
20-case campaign still needs adjudicated document relevance labels and a
multi-event adapter. Complete the campaign under S5-11 (#52).

Delivery statuses: **S3-11 closed with the readiness assessment, benchmark
measurements deferred to S5-11 (#52)**; **S3-12 closed with the API trace
wrapper**, including the selected dense retriever. Individual embedding and
Chroma search durations are not separately traced.

Combined branch: `hamza/sprint3-retrieval-observability`, merging dev
`f0a942198ec3b89d2e6516fb4c75c9c21dc738fe` into HEAD `f42dbd4`.
S3-08's no-LLM orchestrator is now present and the normalized API path uses it.
At that historical point, the real Chroma retriever was not integrated. The
remaining campaign prerequisites are an active local index, adjudicated
document relevance labels, and a multi-event benchmark adapter.

**Historical snapshot:** `retrieval-eval-v1-preflight/manifest.json` and `cases.jsonl`
were produced before this merge, against starting commit
`fa1e87f4fbbb38e3a71f9f7afb2e49ff40b4d2fe` plus uncommitted tracing work.
Their `orchestrator_file_present: false` and `s3_08_not_integrated` blocker describe
that historical checkout only. They are retained unchanged for provenance and
are not a current assessment. The current preflight reports the missing
multi-event adapter, document judgments and active local index; it still
refuses to claim real measurements.

| Dependency | Evidence in this checkout | Consequence |
| --- | --- | --- |
| S3-08 | `src/api/triage_orchestrator.py` present (PR #95); normalized `/retrieve` uses `triage()`; selectors still support only fake backends | No real alert-to-retrieval pipeline to measure |
| Normalization/query | `ingestion.sysmon.parse_sysmon_event`, `NormalizedAlert`, `build_retrieval_query` exist; normalized API uses S3-04 through triage; Sysmon/JSON retain the flat builder | Multi-event benchmark aggregation and real retrieval still need integration; do not silently flatten cases |
| Indexing | Chroma vector store, chunking, embedding/build code and smoke queries exist | Index smoke tests are not benchmark relevance judgments |
| S2-09 | 20 manifest cases, 20 gold records, alert/context/reference files present | Annotation data available; documentary relevance labels still missing |
| ATT&CK | Manifest pins Enterprise v20.0 and SHA-256 `81113ba98afa2928f3dcff62022539f7ce30c315c32e14422f11ff95ce534352` | Raw STIX artifact absent locally; manifest's prior verification is not a verification repeated here |

| Sigma | Five-rule selection, revision `f083329893e4f44869bf7d283c7aa001ad86a0cd`, per-artifact hashes and LICENSE exist | Rule YAML artifacts absent locally |
| Corpus/index | No local `data/index` | No measured index version; the existing builder already defines MiniLM/Chroma defaults, but no real backend has been selected for this evaluation |

The ATT&CK digest in this historical snapshot was superseded by the verified
2026-11-28 v20.0 source pin. See `data/manifest.yml` for the current digest.

### Three distinct blockers, after checking repository procedures

1. **Real Chroma retriever/index integration absent:** S3-08 normalization, S3-04
   query construction and no-LLM orchestration are implemented. The API selectors
   still only accept `fake`; the Chroma index is not consumed by `/retrieve`.
   Downloading data does not connect those components or define how multiple
   benchmark events form one query.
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
| `POST /retrieve` | `query_build` | Selection of text, flat Sysmon/JSON query construction, or selection of the normalized triage path. Query contents are not logged. |
| `POST /retrieve` | `retrieval` | Normalized: await of all of `triage()`, including S3-04 construction, artifact fitting and retrieval. Other paths: await of `FakeRetriever` or empty-query short circuit. Includes reference projection; not isolated normalized search latency. |

All three emit terminal status, monotonic duration, UTC timestamp, correlation/
ingestion IDs, version fingerprints and sanitized error codes. The two `/retrieve`
stages share IDs. `/analyze` and `/retrieve` are separate requests, not a traced
end-to-end pipeline. The explicit logging configuration is required to display
INFO events; see [trace setup](../docs/observability/README.md).

Pending real-backend instrumentation: separate normalization and multi-event
aggregation stages, query embedding, Chroma search and subsequent source
selection/linking,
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
S3-08 implementation is production-ready. With no-LLM S3-08 now present, implement and review
the real Chroma adapter/event aggregation, freeze a real index manifest and adjudicated
reference sets, then run the measurement harness. No new retrieval architecture
or corpus download is introduced by this work.

## Combined-branch verification (2026-11-09)

Verified with the merge of dev `f0a9421` into `f42dbd4` still awaiting the user's
merge commit. No new merge command, commit, push, PR or ticket update was made.
All original test functions/classes from both parents of `tests/api/test_retrieve.py`
are retained. The two intentional reconciliations preserve dev's empty
`omitted_artifacts` response and the branch's sanitized backend-error assertions.
Six added parameterized cases exercise normalized traces, omissions, source filters,
a single backend call and sanitized failures/timeouts.

| Local command | Result |
| --- | --- |
| `python -m pytest -q --tb=short` | **813 passed, 5 failed, 1 skipped, 6 subtests passed**, 24.74 s; exit 1 |
| `python -m ruff check src tests scripts` | Passed; exit 0 |
| `python -m ruff format --check` | Passed; 135 files already formatted; exit 0 |
| `python -m mypy src tests` | Passed; 74 source files; exit 0 |
| `python -m pip check` | No broken requirements; exit 0 |
| `git diff --check` and `git diff --cached --check` | Passed |
| `docker compose config --quiet` | Exit 0, with sandbox warning about unreadable user Docker configuration |
| `docker info` outside sandbox | Exit 1; Docker Desktop Linux engine pipe absent; no engine available |
| Current preflight, output under ignored `.venv/retrieval-preflight-merge-review-confirm` | Expected exit 2: blocked; orchestrator present; 20 manifest/gold cases, 0 attempts, 0 judged document references |

The five full-suite failures are exactly the Windows failures listed below:
four `WinError 5` failures at index directory publication and one manifest path
separator assertion. They were not suppressed or fixed in this merge. The Sigma
test remains skipped because pinned sources are not fetched. No real retrieval
measurement or Compose runtime check was executed.

After the user commits and pushes to the existing PR targeting `dev`, check the
new commit's runs, not an earlier green run:

- `checks.yml` / `quality`: pinned Linux image, dependency check, full tests,
  Ruff, formatting and mypy. Local Windows failures do not establish a CI pass.
- `checks.yml` / `secret-scan`: pinned gitleaks scan of all Git history with redaction.
- `docker-compose.yml` / `compose-health`: configuration, build/start, both health
  endpoints and `POST /analyze` smoke test with analyst approval assertions.

These workflows were inspected locally (their static tests pass in the full
suite); execution on the combined commit is **pending the user's push**. No CI
success or secret-scan result is claimed locally.

## Historical executed checks (before the dev merge)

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
the real ATT&CK/Sigma corpus. At that historical checkout the CI file only defined Docker Compose health.
The combined branch now also defines `quality` and `secret-scan` in `checks.yml`.

Two existing API tests formerly required secrets to appear in server logs. Their
expectations now require sanitized error codes and absence of those secrets,
matching S3-12. The HTTP error contract is unchanged.

Artifacts: [manifest](retrieval-eval-v1-preflight/manifest.json) and
[all 20 case records](retrieval-eval-v1-preflight/cases.jsonl). Every case retains
its input hashes and explicit blockers. Recall and latency are null, not zero.
Input availability is 20/20; documentary judgment coverage is 0/20; real execution
coverage is 0/20. No claims about retrieval quality or acceptance follow from
those availability counts.

Remaining work requires a real Chroma retrieval backend, an agreed multi-event case
adapter, downloaded/verified corpus and index, and reviewed documentary relevance
sets. Internal real-pipeline stage tracing must then be connected. No commits,
pushes, merges, PRs or issue state changes were made.
