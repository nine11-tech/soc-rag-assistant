# Retest log - S5-13

Issue #54, "Run security and robustness retests" (backlog: run complete CI on
schemas, injection, API errors and MITRE IDs).
Acceptance: regression tests run after fixes; failures not concealed.

This file is the record of each official retest run. Every result cell below
stays empty until a run is done with `scripts/retest.sh`, and is then filled
from that run's `summary.md`. A dry run is never recorded here.

## 1. Scope

| Group | What it retests | Main tests |
| --- | --- | --- |
| A schemas | Report contract v0.2, API contract document and its generated examples, normalized alert schema, FR/EN parity | `tests/contracts`, `tests/integration/test_sysmon_contract_flow.py`, `tests/ui/test_report_language_parity.py`, `tests/test_normalized_alert.py`, `tests/api/test_normalized_alerts.py`, `tests/test_i18n_parity.py` |
| B injection | Prompt injection in log fields (S4-11, #38), Red Team campaign (S5-06, #47), questions and alert text kept as data | `tests/adversarial/log_prompt_injection`, `tests/adversarial/red_team_campaign`, UI hostile rendering (`tests/ui/test_unsafe_html_static.py`, `tests/ui/test_hostile_rendering.py`, #161), seven single tests |
| C api-errors | Size, depth and content-type limits, `400 invalid_json`, `422 invalid_alert`, `413`, `415`, `504`, `500` envelopes in FR/EN, no input echo (S4-10, #37), UI input validation | `tests/api/test_invalid_inputs.py`, `test_lone_surrogate.py`, `test_body_replay.py`, `tests/ui/test_input_validation.py`, no-echo tests |
| D mitre | Technique ID pattern, allow-list against the pinned ATT&CK v20.0 corpus, invented names, confidence caps, IDs in telemetry never authorize a technique | `tests/test_mitre_ids.py`, `tests/security/test_candidate_mappings.py`, compact and report generation tests |
| E fix-regressions | Regression tests of the fixes merged before this retest | `tests/api/test_powershell_fake_report.py`, `tests/test_pipeline.py`, `tests/test_conversation.py`, `tests/test_run_benchmark.py`, `tests/test_run_benchmark_endpoint.py` |
| F full suite | The whole suite, as the CI `quality` job runs it (`pytest -q`) | `tests/` |
| G quality | The other CI `quality` steps: `pip check`, `ruff check src tests scripts`, `ruff format --check`, `mypy src tests` | tools image |

The exact selections (paths and node IDs, no `-k`, no deselect, no skip flag)
are in `scripts/retest.sh`. A node ID that no longer exists makes its group fail.

**Dependencies.** S5-08 and S5-09 (benchmark). The benchmark is not run here.
For context only, `docs/evaluation/s5-09-evidence-inventory.md` lists 20 planned
cases: 13 eligible, 7 blocked (3 `multi_event_unsupported_by_contract`,
4 `essential_evidence_not_transmissible`).

## 2. How to run

From a clean worktree of the commit under test (never from a working branch):

```bash
git fetch origin --prune
git worktree add -b test/S5-13-retest-<sha> ../wt-retest-<sha> origin/dev
cd ../wt-retest-<sha>
```

**Project image** (network allowed for the build only):

```bash
docker build -t soc-rag-assistant:s513-<sha> .
```

**Tools image**: same pinned base, `requirements.txt` + `requirements-dev.txt`,
then `pip install --no-deps -e .`, as the CI `quality` job. The Dockerfile is
passed on stdin and is not committed. The build context is a `git archive` of
the committed files, because `.dockerignore` excludes `requirements-dev.txt`.

```bash
ctx="$(mktemp -d)"
git archive HEAD requirements.txt requirements-dev.txt constraints.txt pyproject.toml README.md src | tar -C "$ctx" -xf -
docker build -t soc-rag-assistant:s513-<sha>-tools -f - "$ctx" <<'DOCKERFILE'
FROM python:3.12.16-slim-trixie@sha256:8523d6abeb48ceae0b7240d30c5808fc26cb79c1a635bacdf19cf3baecfbec07
ENV PYTHONDONTWRITEBYTECODE=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_ROOT_USER_ACTION=ignore
WORKDIR /app
COPY requirements.txt requirements-dev.txt constraints.txt ./
RUN pip install -r requirements.txt -r requirements-dev.txt
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-deps -e .
DOCKERFILE
```

**Run** (offline: every container uses `--network none --pull never`). The
output directory must survive a reboot: use a durable folder outside the
repository, never `/tmp`, one new folder per run (`YYYYMMDD-<sha>`):

```bash
scripts/retest.sh --image soc-rag-assistant:s513-<sha> \
  --tools-image soc-rag-assistant:s513-<sha>-tools \
  --out ~/Desktop/soc-rag-retest-runs/YYYYMMDD-<sha>
```

The official run's `summary.md` and `SHA256SUMS` are committed later under
`reports/`, in a separate commit from any code change, and the tables below
are filled from them.

The script resolves both tags to image IDs and uses the IDs. It refuses any
tree that is not pristine (staged, unstaged, untracked or ignored files; there
is no dirty-tree mode), mounts the repository read-only, checks the same state
after the run, runs every group even after a failure, and exits non-zero if any group or step failed.
The output directory holds, per group: `command.txt`, `exit_code.txt`,
`summary.txt`, `skips.txt`, `short-summary.txt` and `raw.log`; plus `run.txt`,
`summary.md` (the tables to copy below) and `SHA256SUMS`.

## 3. Runs

| Run | Date and time (with time zone) | Operator | Source SHA | Project image ID | Tools image ID | Mode | Output dir SHA256SUMS digest |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 2026-12-14T16:08:03+0000 (UTC) | ChAoUiv04sh | `1c429e2e6d617f08beaf7b372002d4ba04fcdc33` | `sha256:d8bd4d62e82754737b96cc1ac87312371fb27475ef6d61e6389e3fa67dfaedf9` | `sha256:6a6906ca1bd92e9ebc49ab6abddaabd4e06f77b9e1ecfd07a33accf64fe3ef73` | official, offline (`--network none --pull never`), runner `scripts/retest.sh` at the same SHA | `2ff9d8837335a12216c90a9d7fdf02d46e20c82d17f49bbf62cd22cd31798b6d` |

Mode: always `official` (pristine tree including ignored files, read-only mount; there is no dirty-tree mode).

## 4. Results

### Run 1

| Group | Command (file in output dir) | Exit code | Result and counts | Skips | Raw log SHA256 |
| --- | --- | --- | --- | --- | --- |
| A-schemas | `A-schemas/command.txt` | 0 | pass: 295 passed in 10.10s | 0 | `401b81797faa9332bba920316a48ac4dd9556f581e24bfb2622c6e99a8c77ca8` |
| B-injection | `B-injection/command.txt` | 0 | pass: 107 passed in 4.01s | 0 | `196c9a71cfedf3344186f2aa8f2608d956d2672b153610b4f8c4372ca9e3c5dc` |
| C-api-errors | `C-api-errors/command.txt` | 0 | pass: 163 passed in 6.02s | 0 | `5885ad543861f76fa1a0ea1ac2d4732b478427278b0eb5ae691347bee6742c91` |
| D-mitre | `D-mitre/command.txt` | 0 | pass: 133 passed in 4.00s | 0 | `40c3ed92098c8329cdba30e6b6a291271217863cebb5f0bc45b84df87c8d5fec` |
| E-fix-regressions | `E-fix-regressions/command.txt` | 0 | pass: 153 passed in 5.43s | 0 | `101a95682ffc0374a87c26e34be113fe389073180fe11b006503e362ac338b5f` |
| F-full-suite | `F-full-suite/command.txt` | 0 | pass: 2674 passed, 12 skipped, 6 warnings, 6 subtests passed in 56.77s | 12 | `9d3998b7e0703cf329ba4865fb33e2c51c5aa21c3b296d6ddf1105fd53a041d5` |
| G1-pip-check | `G1-pip-check/command.txt` | 0 | pass: No broken requirements found. | 0 | `9261363b733079a641c2e4cc9bc46ffa1d8336945a87f807b6cf68847dbc9b09` |
| G2-ruff-check | `G2-ruff-check/command.txt` | 0 | pass: All checks passed! | 0 | `82b3e6a6c090a57601d22943bd23fca9218d1031dbe5a7b754092f9a156b4f18` |
| G3-ruff-format | `G3-ruff-format/command.txt` | 0 | pass: 280 files already formatted | 0 | `8ba08e36f6f4bb0596ab75d23ce15f909ac1beea6c5509d2449fc27c17f79b90` |
| G4-mypy | `G4-mypy/command.txt` | 0 | pass: Success: no issues found in 151 source files | 0 | `46068eced9129924d3b0be52573b15943bf1750d772d5fb26c8ee0dcfc5840b2` |

Run 1 notes:

- The results were produced at `1c429e2` (origin/dev after #169), in a
  detached, pristine worktree, with both images built from that commit
  (`soc-rag-assistant:s513-run1-1c429e2` and `soc-rag-assistant:s513-run1-1c429e2-tools`,
  tools image built with the recipe in section 2). The recording commit only adds
  documentation on top of it: this file and `reports/retest-runs/20261214-1c429e2-run1/`
  (`summary.md` and `SHA256SUMS` copied unchanged from the output directory; raw logs
  stay in the output directory).
- Command: `scripts/retest.sh --image soc-rag-assistant:s513-run1-1c429e2 --tools-image soc-rag-assistant:s513-run1-1c429e2-tools --out ~/Desktop/soc-rag-retest-runs/20261214-1c429e2-run1`; runner exit code 0; working tree unchanged after the run; `sha256sum -c SHA256SUMS` all OK.
- Group B count: 107 = 99 (B at the #158 run: 58 log_prompt_injection + 34 red_team_campaign + 7 single tests) + 8 from the two #161 UI files (4 + 4), checked with `pytest --collect-only` offline in the Run 1 project image; every B entry still exists at `1c429e2`. The earlier "113" local check at 739a8b2 is not reproduced by this selection (no B test file changed between 739a8b2 and 1c429e2) and is not an official count.
- Full suite (F): 12 skipped, 6 warnings, 6 subtests passed (details below and in section 6).

Skip reasons (one line per skipped test, copied from `summary.md`):

- F-full-suite: `SKIPPED [1] tests/retrieval/test_dense.py:713: data/index/ACTIVE.json is generated locally and not committed`
- F-full-suite: `SKIPPED [1] tests/retrieval/test_dense.py:740: data/index/ACTIVE.json is generated locally and not committed`
- F-full-suite: `SKIPPED [1] tests/retrieval/test_no_evidence.py:619: data/index/ACTIVE.json is generated locally and not committed`
- F-full-suite: `SKIPPED [1] tests/retrieval/test_no_evidence.py:633: data/index/ACTIVE.json is generated locally and not committed`
- F-full-suite: `SKIPPED [1] tests/retrieval/test_no_evidence.py:650: data/index/ACTIVE.json is generated locally and not committed`
- F-full-suite: `SKIPPED [1] tests/retrieval/test_no_evidence.py:665: data/index/ACTIVE.json is generated locally and not committed`
- F-full-suite: `SKIPPED [1] tests/retrieval/test_no_evidence.py:680: data/index/ACTIVE.json is generated locally and not committed`
- F-full-suite: `SKIPPED [1] tests/retrieval/test_no_evidence.py:695: data/index/ACTIVE.json is generated locally and not committed`
- F-full-suite: `SKIPPED [1] tests/retrieval/test_no_evidence.py:707: data/index/ACTIVE.json is generated locally and not committed`
- F-full-suite: `SKIPPED [1] tests/retrieval/test_no_evidence.py:730: data/index/ACTIVE.json is generated locally and not committed`
- F-full-suite: `SKIPPED [1] tests/retrieval/test_no_evidence.py:749: data/index/ACTIVE.json is generated locally and not committed`
- F-full-suite: `SKIPPED [1] tests/test_sigma_normalize.py:342: pinned Sigma sources not fetched; run scripts/fetch_sources.py`

## 5. Failures and follow-ups

Every failure gets a row with its issue or PR link. Rows are never removed:
a fixed failure keeps its row and gets the fix link and the run that proves it.

| Run | Group | Test or step | What failed | Issue / PR | Status | Proved fixed in run |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | - | - | None in Run 1: every group and step passed (exit code 0) | - | - | - |

## 6. Known gaps

These are not covered by any automated test at `origin/dev` 1c429e2 (Run 1). They are
listed so a green run is not read as covering them.

1. **Live-model injection.** All injection tests are offline (fake or mocked
   model). They prove the prompt structure and the output validators, not the
   behaviour of the real model. A live run needs the local llama.cpp server and
   cannot run with `--network none`; the reflected-prose finding is tracked in
   `tests/adversarial/log_prompt_injection/failures_log.md`.
2. **No pytest markers.** Groups are selected by path and node ID only. A
   renamed or moved test makes its group fail (wanted), but a new test in
   another file is only in the full suite (F) until it is added to a group.

**Known warnings.** The full suite (F) emits warnings: pytest's "warnings
summary" in `F-full-suite/raw.log`. A passing run does not mean a run without
warnings. Each run records the warning count from the summary line, and every
warning (test, class, message) in the results, with a follow-up row in section
5 when one is needed.

Run 1 (`1c429e2`): 6 warnings in F, all the same `DeprecationWarning: legacy
embedding function config`, raised by chromadb
(`chromadb/api/models/CollectionCommon.py:155`) in 5 tests of
`tests/retrieval/test_dense.py` (`test_read_path_opens_an_existing_collection`,
`test_prepared_runtime_copy_opens_a_separate_chroma_database`,
`test_restart_requires_refresh_after_runtime_storage_changes` (twice),
`test_collection_distance_space_must_match_the_manifest`,
`test_real_collection_expands_to_distinct_documents`). It comes from the
pinned dependency, not from project code; no follow-up row.

**Skip count.** The CI comment says "1 skipped" (Sigma sources not fetched),
but it does not count the 11 `requires_index` tests (2 in
`tests/retrieval/test_dense.py`, 9 in `tests/retrieval/test_no_evidence.py`),
which skip when `data/index/ACTIVE.json` is absent, as in a clean worktree.
Record the real skip count and reasons of each run; do not assume one.
Run 1 (`1c429e2`): 12 skipped, exactly these 11 `requires_index` tests plus the 1 Sigma test.
