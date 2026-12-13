# S5-11 quality dashboard — preparation, not results

Related to #52. **Deliverable:** `reports/quality-dashboard.md`. This is an
unpopulated comparison plan: no evaluated S5 campaign, approved result or target
attainment is asserted. The evaluation protocol `docs/evaluation/protocole-v1.md`
is version 0.2 draft; the actual run must record the reviewed protocol and its
revision. CI and synthetic tests do not constitute measurements.

| Measure | Definition, unit and population | Target status | Result / required evidence |
| --- | --- | --- | --- |
| Retrieval recall@5 | Distinct judged relevant document identities in the first five ranked hits / distinct judged relevant identities, micro-aggregated over successful captured cases with nonempty judged sets. Unit: fraction. Report excluded errors, missing capture, unjudged and explicitly empty reference sets. | No agreed retrieval threshold found. k=5 is a proposed measurement parameter, not a target. | **Blocked:** independent case-level document relevance judgments and actual captured ranked results are needed. `null` capture is unavailable, not `[]`. An empty judged set has zero denominator. |
| Judgment coverage | Cases with a documented, adjudicated relevant-document set, including explicit empty sets / 20 planned cases. Unit: cases. | No agreed target found. | **Blocked:** independent reviewer, rationale, corpus identity and per-case judgments needed. Allowed MITRE IDs are not document relevance judgments. |
| Response completeness | Proposed draft rubric: 0–2 points per each of six items, points / 12 per scorable response, with per-case scores, mean and coverage. Unit: points and fraction. Exclude missing/unusable outputs, list them separately. | No completeness threshold approved or proposed in the draft. | **Blocked:** rubric and application must be approved, then responses independently reviewed. No score is calculated here. |
| HTTP latency | Successful client HTTP observations, in milliseconds; report n, median, p95 and failures/missing timings. Denominator for distribution: successful observations with a duration. | #113 proposes p95 ≤ 30 s and ≥95% valid completion for its defined campaign, subject to professor approval; neither is approved here. | **Blocked:** real measured samples, exact timing scope, configuration, phase and mode. |
| Pipeline latency | Successful server pipeline observations, in milliseconds; n, median, p95 and failures/missing timings. Denominator: successful observations with a duration. | No approved separate pipeline target found. | **Blocked:** server timing instrumentation and real, verifiable observations. Keep distinct from HTTP and retrieval-only timing. |
| Coverage and failures | Planned, blocked, eligible, attempted cases/attempts, valid-output cases/attempts, failed attempts, captured and judged cases. Unit: cases or attempts as labeled. | No blanket success target inferred. | **Blocked for a campaign:** retained per-case outcomes, including interruptions and no response. |

All zero denominators are not calculable, never automatic zero or pass. Separate
cold/warm phases and report modes; do not merge different code, input, manifest,
model, settings, corpus or index identities. The percentile method in the
existing `observability.retrieval_eval.latency_summary` is nearest rank
`ceil(0.95*n)` with no interpolation. A small n does not give a stable tail
estimate. Missing timings and failed attempts remain visible, not silently
converted to successful timings. Retrieval judging must identify each document by
source type, ID and corpus version; unknown documents are not automatically
irrelevant. The cutoff is applied before deduplication.

## Current dependencies and evidence

- [S3-11 #25](https://github.com/nine11-tech/soc-rag-assistant/issues/25) is
  closed as a readiness assessment. `reports/retrieval-eval-v1.md` and
  `observability.retrieval_eval` provide the proposed document-level method and
  utilities. The historical preflight is not a real recall or latency campaign;
  its old blocker list must not be read as today's integration status.
- [#113 at `0701d073e75d7e3ec07bc3c4f31be4ffe4f00eae`](https://github.com/nine11-tech/soc-rag-assistant/pull/113)
  is draft. Its HTTP and server timing integration and scoped review are in
  place; runtime reconciliation, actual campaign and target decision remain.
- [#146 at `23f59a0e7bf6ea09de88dd2b762888753f38cfea`](https://github.com/nine11-tech/soc-rag-assistant/pull/146)
  is draft. Its author [reports](https://github.com/nine11-tech/soc-rag-assistant/pull/146#issuecomment-7673555994)
  deadline, counter and response-completeness corrections and a proposed evidence
  inventory: 20 planned, 13 eligible and 7 blocked (BM-005/013/017 multi-event;
  BM-001/002/014/018 essential evidence omitted). These are technical plan counts,
  not observations or reviewer approval. The rule and mapping require review.
  Per-case retrieval capture and verified runtime identity remain follow-ups.
- [#134 at `679a5bb00c7922abaa5e8de8e7773d3cdc0c5eea`](https://github.com/nine11-tech/soc-rag-assistant/pull/134)
  remains a draft configuration, not a freeze; reconcile its earlier 17/3
  candidate with the latest #146 proposal through team review. Human decisions,
  runtime/asset identities and execution receipt remain pending.
- [#149 at `f7ba5e5b976e9e4bd6d83667465edc935fb9e312`](https://github.com/nine11-tech/soc-rag-assistant/pull/149)
  is draft and unmerged. It proposes provisional claim metrics; this branch does
  not import it or its output. After merge, review the actual versioned interface,
  run/configuration and policy identity before integrating its result. Claim
  hallucination, retrieval relevance and response completeness are distinct.

## Offline synthesis adapter

`python scripts/summarize_quality.py --input path/to/run.json --output path/to/new-summary.json`
reads a **proposed interchange format**, not a claim of compatibility with an
unmerged runner. `--input` may be repeated for disjoint case partitions of the
same run; mismatched provenance or duplicate cases are refused. The output is
always provisional, carries exact input-file hashes, and is created exclusively:
existing files and historical runs are never overwritten. `PYTHONPATH=src` is
needed when the project is not installed. For example, use synthetic fixtures
and a temporary output in tests; do not use them as project results.

The JSON needs `provenance` with nonempty `run_id`, `language`, `server_commit`,
`runner_commit`, `manifest_revision`, `manifest_sha256`, `input_snapshot`,
`corpus`, `index`, `model` and `settings_sha256`. These are caller-declared
identities, not independent verification. Every input partition must repeat the
same values. Include all BM-001..BM-020 exactly once across partitions. Each case
has `case_id`, `decision` (`eligible`, `blocked` or `excluded`), a reason for a
blocked/excluded decision, and an `attempts` list. Each attempt has a unique
positive `attempt` number, `status` (`ok`, `timeout`, `execution_error`,
`invalid_output`, `empty_output`, `http_error`), nonempty `phase` and `mode`,
and `duration_ms` with optional `http`, `pipeline` and `retrieval` numbers or
null. Each timing's scope must match its label; report actual client/runner
semantics rather than assuming that `ok` proves runtime identity.

Each case also supplies `retrieved_references`: null with a nonempty
`retrieval_unavailable_reason`, or an actual ranked string list (which may be
empty) with `retrieval_attempt` identifying its successful attempt. Supply
`judged_references` as null for unjudged, or an independently adjudicated list
(which may be empty) plus `judgment_source`. The tool checks shape and source
presence, not reviewer independence, the judgment's semantic correctness or the
truth of the identities. It calls the existing `score_references` and
`latency_summary` primitives; it invents no completeness score or threshold.
Before real use, agree and review the runner-to-interchange adapter and bind all
case outcomes, capture, judgments and hashes to the frozen run receipt. Preserve
raw source artifacts and disclose all limitations in the final comparison.
