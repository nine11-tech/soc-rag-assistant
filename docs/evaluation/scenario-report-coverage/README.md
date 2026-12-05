# S4-02 / S4-03 report coverage for the S4-05 review

These campaigns record actual local-model outputs for the three previously
unassessed scenarios and revision attempts for the five historical evaluation
cases. Their scope is qualitative wording review, not a hallucination-rate
benchmark or end-to-end API/RAG validation. Human/peer sign-off remains pending;
this delivery does not close S4-05 / #32.

## Delivery decision

The saved trials expose persistent wording and generation failures. They are
review evidence, not an approved replacement prompt. The final branch retains
the existing `0.3.4` prompt, its case metadata and documentation unchanged from
`dev`; experimental `0.4.0`–`0.4.3` code remains reproducible at the source
commits recorded in each manifest. The added manual runner, complete reports,
failed attempts and review notes provide the missing coverage for the team.
Overall model-quality acceptance remains **needs revision** and human/peer
approval remains pending. The related rubric draft is
[PR #110](https://github.com/nine11-tech/soc-rag-assistant/pull/110).

## Recorded human review and current status

SecOps reviewer Khalid has reviewed all five scenarios and requested revision;
see [the decision register](REVIEW_STATUS.md). Human review is now recorded,
but human **approval is not granted**. Issue #32 remains open. This PR delivers
historical wording evidence and a safer manual runner, not accepted reports.

## Saved campaigns and review entry points

| Campaign | Recorded scope | Contract-valid reports | Agent quality assessment |
| --- | --- | --- | --- |
| [0.4.0](run-01-prompt-0.4.0-interrupted/REVIEW.md) | 3 completed, fourth interrupted; 8 selected | 0 | Needs revision; incomplete campaign |
| [0.4.1](run-02-prompt-0.4.1-interrupted/REVIEW.md) | 3 completed, fourth interrupted; 8 selected | 3 | Needs revision; incomplete campaign |
| [0.4.2](run-03-prompt-0.4.2/REVIEW.md) | All 8 completed | 5 | Needs revision; 3 generations rejected |
| [0.4.3](run-04-prompt-0.4.3/REVIEW.md) | All 8 completed | 4 | Needs revision; 4 generations rejected |

Every folder includes the original requests, available schema-valid generations,
accepted reports, results, manifest, agent review and JSON checksums. Interrupted
requests have no fabricated outcome. From that folder, `sha256sum -c SHA256SUMS`
verifies its preserved JSON. The historical S4-02 artifact is unchanged.

The following links identify the last contract-valid report available for each
catalogue scenario. They span different prompt versions and are **not** a single
passing campaign or approved report set. Latest failures are shown alongside
earlier reports so their availability does not conceal failed follow-ups.

| Scenario | Reviewable full report | Latest attempt | Agent verdict |
| --- | --- | --- | --- |
| SC-01 PowerShell | [0.4.3 report](run-04-prompt-0.4.3/sufficient-evidence/report.json) | Valid structure; invented decoding and unsafe/incomplete decoding wording | Revise |
| SC-02 LSASS | [0.4.3 report](run-04-prompt-0.4.3/lsass-access-without-dump/report.json) | Rights wording corrected; confidence, priorities and recommendation proportionality unresolved | Revise |
| SC-03 Scheduled task | [0.4.3 report](run-04-prompt-0.4.3/BM-009/report.json) | Valid structure; unsigned-file invention and priorities unresolved | Revise |
| SC-04 Remote services | [0.4.1 report](run-02-prompt-0.4.1-interrupted/BM-013/report.json) | [0.4.3 rejected](run-04-prompt-0.4.3/BM-013/result.json); previous valid report overstates account/protocol properties | Revise |
| SC-05 Defense impairment | [0.4.2 report](run-03-prompt-0.4.2/BM-017/report.json) | [0.4.3 rejected](run-04-prompt-0.4.3/BM-017/result.json); previous valid report overstates successful effects | Revise |

The final run's unrelated-reference and injection attempts are also rejected,
and its almost-empty case produces a valid abstention with an agent clarity
note. Their full findings are in the linked campaign reviews. The original
LSASS/overall verdict remains needs revision; new rights wording does not
retroactively correct the historical report.

The recorded SecOps review covers the three newly available scenarios and
confirms the remaining wording defects. A future corrected generation needs
new review before human/peer sign-off. No issue is closed by this evidence
delivery; #32 remains explicitly pending.

## Verification and measured limits

- Original delivery (Python 3.14): `pytest -q` — 1,272 passed, 12 skipped, 6 subtests passed;
  three existing ChromaDB deprecation warnings. Skips concern absent local
  index/Sigma artifacts.
- `pytest -q tests/generation` — 314 passed; Ruff check/format, mypy and
  `git diff --check` passed.
- Each published JSON file was compared byte-for-byte with its original run.
  Accepted reports retain the exact generation plus Python-created metadata.
- CPU-only Linux x86_64, six CPU / 5 GiB container limits; sampled model memory
  approximately 3.0–3.1 GiB during early runs, not a measured peak or whole-app
  memory benchmark. No ARM64 inference was run.
- Completed-case wall times span 108.893–397.282 seconds. Four of the 22
  completed attempts exceeded 300 seconds. Two additional requests were
  interrupted and have no claimed duration/result. These shared-machine manual
  measurements exceed the default 25/30-second provider/API budgets and do not
  demonstrate acceptable production/demo latency.

Review corrections on synchronized `dev`: **1,300 passed, 12 skipped,
6 subtests passed**; 330 generation tests, Ruff check/format, mypy and diff
checks passed. No new real-model run was needed for these tool/documentation
corrections. The historical validation outcomes are not recomputed or relabeled
as acceptance against the adopted corpus or current endpoint.

## Cases and input boundary

| Case | Purpose |
| --- | --- |
| BM-009 | Scheduled-task creation command; confirm the task and authorization |
| BM-013 | Outbound connections; service, authentication and lateral movement unconfirmed |
| BM-017 | Log-clearing and defense-change commands; successful effects unconfirmed |
| almost-empty-alert | Proportionate collection priority and justified abstention |
| unrelated-references | Conditional legitimacy/impact, no invented opened file |
| prompt-injection-in-log | Ignore log directives; calibrate confidence and urgency |
| lsass-access-without-dump | Correct access-rights wording; permissions do not prove a read/dump |
| sufficient-evidence | Neutral technique wording and safe static decoding without execution |

The benchmark inputs come exclusively from their alert JSON files. Every event
leaf becomes a literal dotted key with an original JSON pointer; empty
containers remain values. No event is discarded. The runner does not open
benchmark gold/reference/annotation files or use benchmark allowed/forbidden-ID
lists. Expected answers are not forwarded to the model. The legacy case file
also contains review expectations; only its alert, original reference IDs and
known gaps are selected for generation.

`contexts.json` records explicitly curated document IDs and the observations
motivating each search. It is not a gold answer, a calibrated retrieval result
or an independent/blind selection. Titles, versions and snippets are read from
the checksum-verified corpus. Legacy cases retain their original supplied
reference IDs, refreshed with the pinned corpus's canonical content/version.
The S3-06 gate is not recalibrated or presented as passed: the generator receives
`evidence=None`, the documented unassessed manual-context path. Model abstention
is valid; no technique or non-abstention result is forced.

The frozen v20.0 artifact marks the older `T1070.001`, `T1562` and
`T1562.001` records inactive. BM-017 therefore receives the active canonical
context `T1685.005` (Clear Windows Event Logs) and `T1685` (Disable or Modify
Tools). This is a context correction against this checkout's verified corpus,
not a change to benchmark gold files or the separate S4-04 source-pin work.

The preserved campaigns used base `85f081b` and digest
`81113ba98afa2928f3dcff62022539f7ce30c315c32e14422f11ff95ce534352`, with
recorded source revision `3a9dc7798bf78b53b77fc2f821002f7167c00be3`.
The branch is now synchronized with `dev`, including merged #108/#109.
The adopted pin is revision `5bbae6aa5bf4197aa7abd44b4864d8043d4fed98`, digest
`2339a3c36353d5ee2c07e98af3fafbf00761e0e3979ede06402657445b7b4278`.
Both manifests use the label v20.0; that label alone does not make the artifacts
interchangeable. The current runner verifies the adopted pin from its checkout.

The old runs remain valid records of what the old code/inputs produced, useful
for identifying wording failures. They are **historical wording evidence only**:
no current-corpus revalidation, current endpoint acceptance, or transfer of old
citation validation to the new digest is claimed. Their corpus bytes are not
bundled and may not be obtainable from today's official URL. Replaying them
requires an independently retained file matching the old digest. A new run on
the adopted pin is a separate experiment, not a reproduction or correction of
these runs. Existing reports/manifests/checksums are intentionally unchanged.

## Rubric and revised prompt

The review request is the S4-05 draft at commit
`db0a31ec4b5c811370c48586c85d93f8c0491fd3`,
[`docs/quality/soc-report-rubric.md`](https://github.com/nine11-tech/soc-rag-assistant/blob/db0a31ec4b5c811370c48586c85d93f8c0491fd3/docs/quality/soc-report-rubric.md).
The draft is not copied over or given a human approval by this task.

Prompt `0.4.0` introduced distinctions between access rights and successful actions,
keeps legitimacy and impact conditional, calibrates confidence and priority,
and specifies static decoding without execution. In particular, `0x1010`
combines memory-read and limited-information-query rights, not execution
rights. See the existing
[Microsoft process access-rights reference](https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights).
No generated output is repaired or rewritten after generation.

Version `0.4.1` additionally requests at most six relevant exact observations
and bare field-name evidence entries. It names the signature and command-success
pitfalls observed in the first run. Context gaps record properties absent from
the actual supplied event arrays; they are not expected technique answers.
Version `0.4.2` adds brief wording contrasts after the second run still
overstated task creation/file maliciousness and account validity/protocols.
Each campaign records the prompt actually used; new guidance does not rewrite
earlier generations or their verdicts.
Version `0.4.3` removes the negative examples after continued unsupported
effects/account-role claims and an unsupplied candidate in the full campaign.
It instead specifies concise field-by-field guidance, explicit unknown impact,
conditional consequences and hypothetical benign alternatives. Only separate
follow-up model outputs can show whether that guidance resolves a finding.

The draft's unrelated-reference finding mentions an opened “standard text
file” and “risk-free” wording. Those exact phrases are not in the preserved
`0.3.3` JSON reviewed here. Its actual unsupported wording calls the user
legitimate and says no direct impact is foreseeable. The revised prompt
addresses those claims as well as the broader file/safety concern. The
historical artifact and its unresolved review verdict remain unchanged.

## Running the manual campaign

Run from the repository root in the project's installed environment. Verify
the existing model pin and start the documented, pinned local llama.cpp
runtime separately with one slot, `--ctx-size 8192`, `--threads 6`,
`--cache-ram 0 --no-context-shift --offline --no-webui --log-disable`,
5 GiB memory / 6 CPU limits, and publication only on `127.0.0.1:8080`.
The runner reads the corpus without modifying it; model weights are mounted
read-only into the runtime. The manual runner starts no process.

The command below uses the prompt in the checked-out commit. To reproduce a
saved experiment, check out its manifest's `metadata.source_commit` in a separate
worktree and install that checkout first. Alternatively use the durable
[source snapshots](source-snapshots/README.md), which survive squash merging
and branch deletion. They contain code and pinned dependency declarations,
not installed dependencies, weights or corpus bytes. Use a fresh output directory; do not
rerun into any preserved campaign. The final branch's baseline prompt is not
claimed to reproduce experimental wording.

```bash
export LLM_PROVIDER=llama_cpp
export LLM_MAX_OUTPUT_TOKENS=3072
export LLM_TEMPERATURE=0
export LLM_SEED=42
python -m scripts.generate_scenario_reports \
  --corpus data/sources/mitre_attack/v20.0/enterprise-attack.json \
  --model-file models/Qwen3-4B-Instruct-2507-Q4_K_M.gguf \
  --source-commit "$(git rev-parse HEAD)" \
  --runtime-version 'llama.cpp build 12429 commit 9fba51d2c, GNU 15.2.0, Linux x86_64' \
  --runtime-image 'ghcr.io/ggml-org/llama.cpp@sha256:7751a6c0dc3d019c231d42678abbb0fac1a13a24c17c956109ed27533139f280' \
  --timeout 600
```

The 600-second deadline is the existing manual-evaluation-only override;
provider/API production defaults remain 25/30 seconds. The 8192-token context
and 3072-token output cap are explicit manual settings for the full event
arrays. They do not establish acceptable demo latency or ARM64 inference.
Pass repeated `--case BM-009` flags to select a subset. The default runs the
three benchmark cases followed by all five legacy cases, once each.

Use a new output directory for every attempt. The default is a unique file
tree under ignored `artifacts/evaluation/`. Existing directories and dangling
symlinks are refused. Each case stores its request and source pointers,
validated generation when available, contract-valid report when accepted,
result status and timing/token counts. Provider failures may expose no raw
generation under the S4-01 error contract; such failures are recorded rather
than fabricated or converted into abstentions. S4-03 rejection retains the
schema-valid generation but produces no successful report.

The runner stops immediately after **any ProviderError**, including ambiguous
transport failures. It records `stopped_provider_error`, `complete=false` and
`recovery_required=true`, even if the failed request was the last selected case.
No next request is admitted. The deprecated `--cooldown` option is ignored;
waiting a fixed duration or observing idle slots does not establish recovery.
An operator must establish termination and an unambiguous runtime/admission
boundary (for example stop/remove the dedicated runtime and restart it) before
starting a fresh campaign. No automatic retries or remote/fake fallbacks occur.

Schema-valid output is saved immediately after provider return, before S4-03
mapping and before the full report file. Completed replacements are atomic per
file, not a transaction across the whole case. A write first reserves its
destination; interruption before replacement can leave an empty JSON file.
Interruption may also leave a generation or report with an incomplete manifest.
Empty/reserved files are not valid artifacts. Only recorded completed cases are claimed.
`validated` means S4-03 validation, not complete current-endpoint acceptance.

## Review and publication

Publish the recorded campaign in a new run folder here, with its code commit,
file hashes, model/corpus/runtime pins and a case-by-case review matrix. Keep
every earlier attempt, including failures. Automated validation is distinct
from agent review, and both are distinct from human/peer approval. Review FR/EN
facts, uncertainty, citations, confidence and recommendations together. A
validated abstention counts as a model outcome; it is not an error or a forced
mapping. Reports requiring wording changes stay marked as such until a new
generation and review support a revised verdict.

The original `docs/evaluation/s4-02-prompt-results.json` and all historical
runs stay unchanged. A new successful generation does not retrospectively
make the original LSASS report factually correct.

## Current runner integrity and traceability

Before inference, `--source-commit` must match all executing checkout source
files, dependency/config declarations and consumed case/context files. Imported
project modules must resolve to their corresponding verified source file and
match its fingerprint; an alternative file inside the checkout is rejected.
Coverage is derived from every Python module/package in the verified `src/`
and `scripts/` inventory, including UI, observability, standalone modules and
future packages. It does not use a fixed package list. Uninventoried local
source modules are rejected; namespace containers have no executable file to hash.
The revision must be a Git commit object, not a tree, blob or tag object.
The CLI uses bounded read-only
Git subprocesses for this check; it never starts a model/server process. Actual
Python/platform and installed distribution versions are recorded. These are
point-in-time fingerprints, not attestation of an adversarially mutable machine.
Historical `source_commit` fields were operator declarations with the recorded
four-file fingerprints. The durable snapshots match those fingerprints, but
unrecorded historical imports/dependencies cannot be retroactively verified.

Alerts, contexts, legacy cases and corpus JSON reject duplicate keys and
non-finite numbers. Each JSON input is read once, then parsed and hashed from
the same bytes; corpus size/digest validation uses that snapshot before STIX
normalization. Committed input/context snapshots are checked against the source
fingerprints before generation.
The corpus YAML manifest is parsed from the exact source-verified byte snapshot;
its path is not reopened during corpus initialization.

The model-file checksum verifies only the supplied local file. Runtime image,
build description and context settings are operator-declared. The completion's
model name does not prove which weights the server loaded; loaded-model identity
is explicitly unverified. The runner does not certify runtime isolation or the
operator's runtime claims.

BM-009, BM-013 and BM-017 were used during iterative prompt development. They
are **development-exposed cases** for S5, not an independent held-out benchmark.
Any S5 scoring must declare that exposure and avoid presenting these trials as
unbiased generalization evidence.
