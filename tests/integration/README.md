# S3-09 integration contract tests (#23)

These tests connect the merged Sysmon parser, normalized request schema, in-process
FastAPI endpoints, and report traceability rules. Acceptance requires all five
scenarios below to pass deterministically without external services, while the
existing suite and quality checks remain green. Only this directory is added;
production code, existing fixtures/tests, dependencies, contracts, and CI stay as-is.

## Five-scenario matrix

| Scenario | Input and workflow | Acceptance criteria |
| --- | --- | --- |
| 1. Valid PowerShell | `tests/fixtures/sysmon/powershell.json`: parser → `/analyze` → `/retrieve` → FR/EN `/chat` → `/version` | Observable facts survive; no abstention; T1059.001 has low confidence; recommendations require analyst approval; missing `parent_command_line` is explained; citations and pipeline/corpus versions agree across endpoints. |
| 2. Incomplete event | `tests/fixtures/sysmon/incomplete.json`: parser → `/analyze` → `/retrieve` → FR/EN `/chat` | Missing `user` is reported; insufficient evidence leads to abstention, no hypotheses or sources; query is `event_id=13 \| host="SOC-LAB-01"`; no retrieval candidates; chat preserves each language's missing-evidence wording. |
| 3. Canonical SHA-256 | Existing normalized PowerShell alert; submit again with reversed key order | Both hashes equal an independent SHA-256 calculation over the submitted alert, using sorted keys, compact separators, `ensure_ascii=False`, and UTF-8; exactly 64 lowercase hexadecimal characters. |
| 4. Changed evidence | In-memory copy of the normalized PowerShell alert with a changed `user` | Changed evidence gets a different independently calculated hash; repeated original evidence retains its hash; the input and fixture file remain unchanged. |
| 5. Identity and repeatability | Submit identical normalized PowerShell evidence twice; read `/version` | Distinct UUIDv4 report IDs, UTC-aware timestamps, identical evidence hashes and stable content after excluding only `report_id` and `created_at`; pipeline version matches `/version`. Timestamps need not differ. |

## Fixtures and normalized flow

The only source fixtures are the two existing Windows Event JSON files listed
above. In particular, scenario 2 does **not** use
`tests/fixtures/alerts/incomplete.json`, which describes different evidence.

`conftest.py` reads fresh fixture dictionaries for each test and calls
`parse_sysmon_event()`. The resulting `NormalizedAlert` is serialized in JSON mode,
excluding computed `missing_fields` and `completeness`, and omitting unavailable
values. Requests use `{"source": "normalized", "alert": ...}`; `/analyze` also
receives `language`. The public API accepts `sysmon`, `json`, and `normalized`;
the raw Windows Event wrapper is never submitted as `windows_event`.

Scenario 1 is a plain `-File C:\Lab\inventory.ps1` command with parent
`explorer.exe`. Its missing parent command line does not alone imply abstention.
Scenario 2 is Event ID 13: the parser retains `TargetObject` in source evidence,
but the normalized schema has no corresponding field. The test does not invent
that field or expect it in the report or retrieval query.

The client fixture supplies fresh `FakePipeline`, `FakeRetriever`, and `FakeChat`
instances and default settings. Monkeypatch restores previous components/settings
after each test; the client context closes its resources. Tests do not start a
server, load a Sigma dataset, open ChromaDB, or call an LLM/external API.

## What cross-endpoint consistency establishes

- Citations compare `(type, id, version)`. Report sources must be a subset of
  retrieval results for the same alert with `top_k=20`; equality is not required.
- Missing-evidence chat sources match report sources. French and English questions
  preserve the report's corresponding missing-evidence wording in both answer fields.
- Hypothesis/confidence answers use the report's appropriate ATT&CK citations,
  technique and evidence information. Retrieval scores are never compared with
  report confidence.
- Report pipeline metadata matches `/version`; its corpus version matches
  `/retrieve.corpus_version`. `attack_version` is separate. Chat is checked for
  explanations and sources, without expecting report metadata in its response.
- Hash expectations use a standard-library calculation, never production
  `hash_alert()`. Only the submitted alert is hashed, without its request envelope,
  Windows Event wrapper, or computed fields.

## Run in Docker from Kali Linux / Bash

Run from the repository root. This uses the project-pinned Python 3.12 image,
copies a read-only mount into a disposable workspace, and installs the existing
requirements/constraints. Dependency installation may access the network. The
bridge is then disconnected before any tests run, leaving only loopback for the
in-process client. No dependency constraints are regenerated.

```bash
s3_container="soc-rag-s3-09-review-$$"
docker run -d --name "$s3_container" \
  --mount "type=bind,source=$PWD,target=/repo,readonly" \
  --workdir /workspace \
  python:3.12.16-slim-trixie@sha256:8523d6abeb48ceae0b7240d30c5808fc26cb79c1a635bacdf19cf3baecfbec07 \
  sleep infinity
trap 'docker rm -f "$s3_container" >/dev/null' EXIT
docker exec "$s3_container" bash -euc '
  tar -C /repo --exclude=./.git --exclude=./.venv --exclude=./.env \
    --exclude=./.agents --exclude=./.codex --exclude=./.aws \
    --exclude=__pycache__ --exclude=.pytest_cache --exclude=.mypy_cache \
    --exclude=.ruff_cache -cf - . | tar -C /workspace -xf -
  pip install -r requirements-dev.txt -c constraints.txt
  pip install --no-deps -e .
'
docker network disconnect bridge "$s3_container"
docker inspect --format '{{json .NetworkSettings.Networks}}' "$s3_container"
docker exec "$s3_container" bash -euc '
  pip check
  pytest -q tests/integration
  pytest -q
  ruff check src tests scripts
  ruff format --check
  mypy src tests
'
git diff --check
for file in tests/integration/conftest.py \
  tests/integration/test_sysmon_contract_flow.py \
  tests/integration/test_report_traceability.py tests/integration/README.md; do
  git diff --no-index --check /dev/null "$file"
done
git status --short --branch --untracked-files=all
```

The final explicit checks include untracked files, which `git diff --check` alone
does not inspect. The full suite may skip the existing Sigma-source test when its
external source checkout is absent; record the actual test and subtest counts.
Do not fix unrelated failures as part of S3-09.

## Assumptions, limitations, and unresolved contract questions

Non-ASCII hash behavior is not tested in S3-09; contract clarification is required before adding that coverage.

- `/analyze` uses `FakePipeline` independently of the retrieval orchestrator.
  These checks establish consistency for these fixtures, not proof that analysis
  consumed the `/retrieve` results, or real ChromaDB/LLM performance.
- The fake retriever uses a small fixed keyword corpus. It cannot evaluate Sigma
  rules and currently has no Sigma entries; candidates are related documents,
  never evidence that a rule executed or a detection occurred.
- `attack_version` may be `null` for the fake corpus and must not be confused
  with `corpus_version` or citation `version`.
- Contract Q7 field-name equivalence remains unresolved: normalized fact names
  such as `command_line` can coexist with legacy Sysmon hypothesis evidence
  labels such as `CommandLine`. These tests do not require identical labels.
- Fake templates may contain generic scheduled-task investigation wording even
  for an `explorer.exe` parent. Assertions cover copied observables and agreed
  cross-endpoint behavior; they do not endorse every template inference.
- The full contract v0.2 lead-approval process is separate from testing merged
  behavior. The contract remains a draft; this work does not claim approval by
  all team leads.
- The `omitted_artifacts` addition has scoped acceptance for the merged S3-08
  behavior. Strict clients that reject unknown response fields need an update.
  HTTP 200 can still describe a partial search or one retaining no artifacts;
  flat `sysmon`/`json` truncation is not reported by that field. The two fixtures
  here fit the query budget; fitting/omission edge cases remain in existing tests.
