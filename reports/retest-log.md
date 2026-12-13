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
| B injection | Prompt injection in log fields (S4-11, #38), Red Team campaign (S5-06, #47), questions and alert text kept as data | `tests/adversarial/log_prompt_injection`, `tests/adversarial/red_team_campaign`, seven single tests |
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
| 1 | | | | | | | |

Mode: always `official` (pristine tree including ignored files, read-only mount; there is no dirty-tree mode).

## 4. Results

### Run 1

| Group | Command (file in output dir) | Exit code | Result and counts | Skips | Raw log SHA256 |
| --- | --- | --- | --- | --- | --- |
| A-schemas | | | | | |
| B-injection | | | | | |
| C-api-errors | | | | | |
| D-mitre | | | | | |
| E-fix-regressions | | | | | |
| F-full-suite | | | | | |
| G1-pip-check | | | | | |
| G2-ruff-check | | | | | |
| G3-ruff-format | | | | | |
| G4-mypy | | | | | |

Skip reasons (one line per skipped test, copied from `summary.md`):

-

## 5. Failures and follow-ups

Every failure gets a row with its issue or PR link. Rows are never removed:
a fixed failure keeps its row and gets the fix link and the run that proves it.

| Run | Group | Test or step | What failed | Issue / PR | Status | Proved fixed in run |
| --- | --- | --- | --- | --- | --- | --- |
| | | | | | | |

## 6. Known gaps

These are not covered by any automated test at `origin/dev` ff580f1. They are
listed so a green run is not read as covering them.

1. **MITRE allow-list on the fake path.** `TechniqueValidator` (pinned ATT&CK
   v20.0 corpus) is only used by the real analysis wiring
   (`src/api/analysis_wiring.py`). With `PIPELINE=fake` (the default), report IDs
   are only checked by the `^T\d{4}(\.\d{3})?$` pattern and against the fake
   corpus. A test would run `POST /analyze` on every sample and assert each
   `mitre_id` is `valid` for `TechniqueValidator` with a pinned corpus fixture.
2. **UI hostile rendering.** No test renders the page with hostile alert,
   report or chat content (`<script>`, HTML, Markdown links) and checks it is
   shown only through `st.text`, `st.code`, `st.json` or `st.dataframe`; no test
   checks that `unsafe_allow_html` is used exactly once (the static CSS block in
   `src/ui/style.py`). A test would use Streamlit AppTest with a hostile payload
   and count `unsafe_allow_html` calls under `src/ui`.
3. **Live-model injection.** All injection tests are offline (fake or mocked
   model). They prove the prompt structure and the output validators, not the
   behaviour of the real model. A live run needs the local llama.cpp server and
   cannot run with `--network none`; the reflected-prose finding is tracked in
   `tests/adversarial/log_prompt_injection/failures_log.md`.
4. **No pytest markers.** Groups are selected by path and node ID only. A
   renamed or moved test makes its group fail (wanted), but a new test in
   another file is only in the full suite (F) until it is added to a group.

**Known warnings.** The full suite (F) emits warnings: pytest's "warnings
summary" in `F-full-suite/raw.log`. A passing run does not mean a run without
warnings. Each run records the warning count from the summary line, and every
warning (test, class, message) in the results, with a follow-up row in section
5 when one is needed.

**Skip count.** The CI comment says "1 skipped" (Sigma sources not fetched),
but it does not count the 11 `requires_index` tests (2 in
`tests/retrieval/test_dense.py`, 9 in `tests/retrieval/test_no_evidence.py`),
which skip when `data/index/ACTIVE.json` is absent, as in a clean worktree.
Record the real skip count and reasons of each run; do not assume one.
