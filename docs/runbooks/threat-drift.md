# S6-07 — Threat drift monitoring and response

Related to [#62](https://github.com/nine11-tech/soc-rag-assistant/issues/62).
This procedure prepares detection, review and response; it does not assert that
an actual drift, approved baseline, campaign or human approval exists. The
thresholds and assignment of duties below are **proposals for team approval**.
A changed corpus, document, model or index is a change signal; it is not by
itself a measured quality regression or evidence of an evolving threat. A new
observed pattern requires corroborated, appropriately sanitized operational
or threat-intelligence evidence, not merely new wording in a knowledge source.

## Reference and comparison prerequisites

Before treating a signal as a regression, the evaluation owner records a reviewed
reference receipt and candidate receipt. Each identifies, separately:

- server and runner commits and dirty state, input snapshot and hashes, manifest
  revision and exact-byte digest, run IDs and report/receipt hashes;
- ATT&CK and Sigma source/version/revision and artifact digests, including rule
  UUID, status, relevant text/logic and source provenance; index manifest/version,
  embedding model and artifact hash, chunking/build settings and active pointer;
- model/provider and artifact hashes, prompt/schema versions and hashes, retrieval
  and generation settings, code/image, hardware, environment, command, timeouts,
  retry policy, operator and evidence locations;
- protocol, case IDs, language, included/blocked/failed/missing cases, judgment
  set and reviewer/adjudication identities, numerator/denominator and metric
  definitions, measurement phase and mode, time window and approval evidence.

Reconcile declared identities against the actual runtime and immutable artifacts;
version labels alone do not verify them. Preserve raw outputs and retrieval
capture under the approved access controls, with hashes and failure outcomes.
A null capture with an unavailability reason is not an empty retrieved list.
Do not include prompts, raw responses, secrets or personal data in control logs.

Use the same reviewed population, language, rubric, labels, document judgments,
rank cutoff, timing boundary, phase, mode and approved policy for both runs.
Where source revisions necessarily differ, freeze the reference **before** any
change, retain both corpus/index identities, and have SecOps and the benchmark
owner decide case by case whether inputs and judgments are still comparable.
If a required identity, observation, denominator, approval or matching population
is missing, record `not comparable` and its reason; do not calculate a change or
claim improvement/degradation. Do not selectively remove failed cases or silently
replace them. Report 20 planned cases separately from blocked, eligible, attempted,
valid, captured and independently judged cases. A zero denominator is
**not calculable**, not zero or a pass.

[Evaluation protocol](../evaluation/protocole-v1.md) is a draft proposal;
[S3-11](../../reports/retrieval-eval-v1.md) is a readiness assessment, not a
measured baseline. [#134](https://github.com/nine11-tech/soc-rag-assistant/pull/134)
is merged, but its evaluation manifest remains proposed: the final configuration
is not thereby frozen or approved. [#151](https://github.com/nine11-tech/soc-rag-assistant/pull/151)
is merged, but [#61](https://github.com/nine11-tech/soc-rag-assistant/issues/61)
remains open and monitoring activation on the final demo candidate is not yet
verified or approved. Its aggregate stage durations, abstentions and fingerprinted
versions are local controls, not an approved reference run or proof of identity.
Feedback is unavailable, not an implicit human review.

## Proposed signal and response register

The evaluation owner is Hamza; SecOps reviewers Khalid and Anass, benchmark
owner Aziz, integration/runner owner Chaoui and runtime owner Abdelhak are
proposed participants for their respective domains. These assignments do not
claim their acceptance or replace designated incident ownership.

| Signal and proposed alert | Responsible / verification | Proposed action and validation |
| --- | --- | --- |
| **ATT&CK/Sigma change:** any candidate pinned source revision, digest, rule status/logic, license or technique ID change; alert on a removed, deprecated or revoked referenced ID. | SecOps + knowledge-base owner: compare pinned before/after artifacts and authoritative provenance; inspect STIX status/relations, Sigma UUID, logsource, detection, mappings and rationale. | Register an update candidate and case-level impact; SecOps and benchmark owner review the exact behavior and evidence. A revoked-by link is a comparison candidate, not automatic equivalence. No gold/mapping migration or publish without explicit approval. |
| **New behavior signal:** a corroborated sanitized alert pattern or independent threat-intelligence report not represented by current reviewed cases. | SecOps: verify source/date, evidence quality, relevance to the environment, duplicates and whether the difference is substantive. | Record an investigation candidate and propose a separately reviewed test case. A document update alone does not prove changed threats. |
| **Model, prompt, schema, embedding, corpus or index identity/settings change:** any verified mismatch from the reference receipt. | Runtime/ML + integration owners: reconcile running image/process and artifact bytes with both receipts; inspect input/config changes and capture gaps. | Mark old/new runs non-comparable pending a controlled paired reevaluation and review. An intended source change is a candidate update, not automatically a fault. |
| **Retrieval quality:** proposed alert if paired micro recall@5 decreases by at least 10 percentage points. | Evaluation + SecOps: compare sums of matched distinct judged documents / sums of judged relevant documents on the same independently adjudicated positive-reference cases, cutoff before document deduplication; require captures and list excluded/missing/error cases. | Check identities, relevance judgments, rank and index; investigate before any update. A changed allowed MITRE ID is not a document relevance judgment. |
| **Completeness:** proposed alert if the mean per-case score decreases by at least 1 point on the proposed six-item 0–12 scale. | Evaluation + independent reviewers: require a team-approved rubric and the same reviewed cases, language and adjudications; compare paired per-case points, not unreviewed responses. | Review case-level missing facts and possible data loss. Until the rubric is approved this measure is unavailable. No acceptance threshold is invented. |
| **Latency:** proposed alert if warm p95 rises by at least 20% and 5 seconds against the reference. | Runtime + evaluation: compare same timing scope separately for client HTTP, server pipeline and retrieval, identical mode, timeout, phase and configuration; retain failures and successful n. | Investigate resources and error/timeout coverage, confirm with a repeatable controlled run. #113 proposes p95 ≤30 s and ≥95% valid completion for its campaign, subject to professor approval; neither is approved here. |
| **Abstention:** proposed alert if the abstention proportion changes by at least 10 percentage points. | SecOps + evaluation: same cases/language and policy; count abstentions / successful responses with a known abstention flag; show unknown, failed and excluded counts separately. | Review whether abstentions are justified against evidence. A rate shift alone is not quality degradation or human feedback. |
| **Claim/citation quality:** alert on a reviewed unsupported/contradictory claim or citation support/traceability deterioration under an agreed protocol. | Independent reviewers + SecOps: same claim population, source links and adjudicated labels, publish numerators and denominators and unresolved disputes. | Triage the case and decide whether to reevaluate; no automatic mapping or gold edit. The project brief's strict <5% hallucination target is distinct from retrieval/completeness and requires an approved method and valid population before acceptance. |

For the proposed numeric alerts, require **at least 20 paired judged cases** for
quality/completeness and abstention, and **at least 30 successful observations
per timing group** for latency as provisional minimums. The team must approve or
replace these sample sizes, windows and thresholds before use; neither size alone
proves statistical significance. Proposed operational windows are two
predeclared, non-overlapping seven-day UTC windows (reference and candidate)
with the same scope; for controlled paired cases record both run windows instead.
Record UTC bounds, n, missing/error counts and exclusions. If an approved candidate has fewer eligible
cases, report the partial coverage and case-level observations without triggering
these aggregate thresholds. For latency use nearest-rank `ceil(0.95*n)` with no
interpolation; do not pool cold and warm calls or client and server intervals.
Proposed thresholds are triage prompts, not production SLOs or acceptance.

## From signal to controlled response

1. **Record** a content-safe signal, timestamp, source, scope, comparison
   identities, population, calculation and uncertainty. Do not send a message or
   mutate any source automatically. Preserve the unchanged evidence and history.
2. **Verify** provenance, integrity, relevance and comparability with the named
   owners. Mark `change_only`, `investigate`, `not_comparable` or `no_signal`;
   a regression requires reviewed comparable measurements, not a version bump.
3. **Propose** the next action and owner: observe, investigate, request a reviewed
   benchmark case, request a controlled corpus/index update, or recommend rollback.
   Record who must approve it; absent decisions stay pending. Do not rewrite gold,
   migrate IDs, deploy or roll back automatically.
4. **Authorize and execute** only through the existing [knowledge update and
   rollback runbook](update-knowledge.md) and [#60](https://github.com/nine11-tech/soc-rag-assistant/issues/60)
   with the applicable operator, SecOps, deployment and evaluation approvals. The
   versioned comparison extension in [#131](https://github.com/nine11-tech/soc-rag-assistant/pull/131)
   is merged; #60 remains open pending benchmark-comparability evidence and an
   approved scoring policy. The extension is not a second executable procedure.
   A rollback recommendation is not permission to change
   `ACTIVE.json` or restore source files.
5. **Verify and close:** the authorized owner retains before/after identities,
   pointer, smoke and retrieval evidence, failures, approvals and any rollback
   result. Verify the running process reopened the intended index where applicable.
   The evaluator records whether the post-action measurement is comparable and
   obtains the designated human review. If not, keep the investigation open.

## Offline synthetic drill

Run the following from any directory with Python 3.11+. It uses only Python's
standard library, operates on in-memory fictional records and writes no file,
corpus, index or output artifact. The fake ID and revisions are not ATT&CK IDs
or evidence of an actual threat. The script checks the path signal → control →
proposed decision → planned action → verification; it does **not** authorize or
perform an update, rollback, human review or model call.

```bash
python - <<'PY'
import json

reference = {"document": "SIM-TECH-001", "status": "active", "revision": "synthetic-v1"}
candidate = {"document": "SIM-TECH-001", "status": "revoked", "revision": "synthetic-v2"}
assert reference["document"] == candidate["document"]
signal = reference["status"] == "active" and candidate["status"] == "revoked"
assert signal
receipt = {
    "evidence_kind": "synthetic_only",
    "signal": "fictional active-to-revoked source status",
    "control": "same fictional document; revisions and status compared in memory",
    "proposed_decision": "investigate; not a measured quality regression",
    "planned_action": "request SecOps and benchmark-owner review; use #60 if authorized",
    "verification": "no gold, source, index or deployment changed; approvals pending",
    "human_approval": "not provided",
}
print(json.dumps(receipt, indent=2, sort_keys=True))
PY
```

Expected output contains `synthetic_only`, `investigate`, `approvals pending` and
`not provided`. It demonstrates the procedural path only; it does not establish
benchmark comparability, operational monitoring, a real incident or completion of
#60/#61. Run history and existing evidence remain unchanged.
