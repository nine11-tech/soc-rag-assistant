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
| Hallucination and abstention | Claim and affected-alert fractions, their denominators and abstention counts under the reviewed scoring policy. | The project brief specifies a strict <5% target; the calculator's comparison is diagnostic, not an official verdict. | **Unavailable:** #44 has no compatible reviewed metrics artifact here. An abstention is not a quality success; its quality requires review. |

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
- [#113](https://github.com/nine11-tech/soc-rag-assistant/pull/113) is merged;
  [#40](https://github.com/nine11-tech/soc-rag-assistant/issues/40) remains open
  for real measurements and the target decision. HTTP and pipeline boundaries
  are distinct; the proposed handoff in #178 is not merged.
- [#146](https://github.com/nine11-tech/soc-rag-assistant/pull/146) is merged.
  Its limited plan has 20 planned, 13 eligible and seven blocked; these are not
  completed observations. The runner records actual retrieval capture as null.
- [#134](https://github.com/nine11-tech/soc-rag-assistant/pull/134) is merged,
  but the manifest remains proposed and [#42](https://github.com/nine11-tech/soc-rag-assistant/issues/42)
  remains open. The exploratory `s5-real-20261213` run is not a frozen campaign;
  its provider calls cannot be inferred from absent logs. #177 is an unmerged
  preparation follow-up, not an approved runtime or run.
- [#149](https://github.com/nine11-tech/soc-rag-assistant/pull/149) is merged,
  but [#44](https://github.com/nine11-tech/soc-rag-assistant/issues/44),
  [#43](https://github.com/nine11-tech/soc-rag-assistant/issues/43),
  [#45](https://github.com/nine11-tech/soc-rag-assistant/issues/45) and
  [#46](https://github.com/nine11-tech/soc-rag-assistant/issues/46) remain open.
  No reviewed metrics or annotations are available here. #180 is unmerged.
  Do not combine the five #65 scenarios with the #42 benchmark population.

## Offline synthesis adapter

`python scripts/summarize_quality.py --input path/to/run.json --output path/to/new-summary.json`
reads a **proposed interchange format**. The #146 runner is merged, but its
runner-to-interchange adapter remains to be provided and reviewed. `--input` may
be repeated for disjoint case partitions of the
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
`ok` is a valid-output indicator, not a quality judgment; the interchange does
not distinguish abstentions. Preserve abstention outcomes separately from the
source run, and do not infer completeness or hallucination scores from `ok`.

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
Latency groups count failed attempts even when a duration is absent; the
`missing_failed_durations` subset makes that overlap explicit. Missing successful
durations are also counted and never added to percentile populations.
