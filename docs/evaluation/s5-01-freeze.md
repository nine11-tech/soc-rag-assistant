# S5-01 partial evaluation preparation

The manifest is **proposed**, not frozen or an execution authorization. Its
checker supports only `proposed`; do not disable it or label unresolved evidence
as verified. The candidate run is limited, not the full 20-case acceptance
target. See [the pre-execution receipt](s5-01-partial-preexecution.md).

## Gold and case-specific comparison

Keep `data/benchmark/gold-v1.jsonl` and the original references unchanged.
Khalid's [2026-12-13 decision](https://github.com/nine11-tech/soc-rag-assistant/pull/134#issuecomment-7677150139)
and [Aziz's confirmation and case evidence](https://github.com/nine11-tech/soc-rag-assistant/pull/134#issuecomment-7675603148)
support retaining gold-v1; Aziz withdrew the gold-v2 proposal. Anass's
[2026-12-12 SecOps input](https://github.com/nine11-tech/soc-rag-assistant/pull/134#issuecomment-7661069980)
supports the direction, asks Aziz and Hamza to confirm it, and requires remaining
policy and provenance decisions. It does not authorize this partial run. No
later Anass instruction explicitly accepting 13/7 or waiving missing evidence
was found in #134 or #42; obtain its link and precise scope before attributing
such a decision. Shared approval and independent review remain open.

For each compared case record historical gold ID, reported ID, exact corpus
version/digest, active status and source, submitted evidence pointers, reviewer
identities, rationale, disagreement and adjudication. Verify active status in
ATT&CK Enterprise v20.0, SHA-256
`2339a3c36353d5ee2c07e98af3fafbf00761e0e3979ede06402657445b7b4278`.
Assess behavioral support in what the model actually received. A supported
active ID is not wrong merely because the historical ID differs. `T1562` to
`T1685` and `T1070.001` to `T1685.005` are comparison leads, not automatic
equivalence or proof of success or malicious intent. The pinned bundle was not
independently downloaded or verified for this preparation.

## Runner and population

The integrated runner #146 (`2d7d74b`, merged as `c4d1fb4`) was checked offline
at candidate dev revision `220b3494a3bdb0df87f377728c97f8ca16cf90ea`.
Its evidence mapping validates against the 20 inputs and reports 13 eligible:
BM-003, BM-004, BM-006, BM-007, BM-008, BM-009, BM-010, BM-011, BM-012,
BM-015, BM-016, BM-019 and BM-020. Seven are blocked before HTTP:

| Case | Reason |
| --- | --- |
| BM-001 | Essential `IntegrityLevel` omitted. |
| BM-002 | Essential `Hashes` omitted. |
| BM-005 | Multi-event request unsupported; `TargetFilename` also omitted. |
| BM-013 | Multi-event request unsupported. |
| BM-014 | Essential `SourceHostname` omitted. |
| BM-017 | Multi-event request unsupported. |
| BM-018 | Essential `TargetObject` and `Details` omitted. |

The denominator for planned coverage is 20; the eligible population is 13.
Blocked cases are not attempted or scored. Actual attempts, recorded outcomes
and successes are separate counts; failures do not become exclusions silently.
The claim-level denominator and handling of undecidable claims, abstentions,
errors and missing outputs require agreement. Khalid accepted the limited
13/7 split with disclosures, explicitly without authorizing execution or the
full target. The runner's semantic evidence classification is human-reviewed;
its automated checks prove consistency and freshness, not semantic completeness.

## Evidence gaps and required decisions

| Missing evidence or decision | Consequence and acceptance |
| --- | --- |
| Per-case retrieval capture | `retrieved_references: null` means unavailable, not an empty list. Retrieval relevance and citation audit #46 cannot be completed from it. No waiver found. |
| Effective runtime, model, index, embeddings, prompts, schema and settings | Candidate pins do not establish serving identity, inference-time resources or repeatability. Verify exact bytes and environment; no waiver found. |
| Independent benchmark and claim review; scoring rules and adjudication | Official scoring and claim-level rates are not established; required reviewers and decisions remain pending. |
| Multi-event representation and omitted essential fields | Seven cases cannot be scored in this partial run. Khalid accepts disclosure and exclusion for his limited scope only; full-target acceptance remains pending. |
| Analyst-provided context and other omitted fields | Context is not sent and is not log evidence; it cannot establish model grounding. Acceptance of this representation and its effects on scoring remains pending. |
| Anass's exact partial-run instruction, operator, budget, receipt and authorization | No explicit 13/7 execution permission or acceptance of missing capture/runtime evidence was located in #134/#42. Obtain the source and required approvals; the draft command is not permission to run. |

The runner records client HTTP observations, not proof the server processed a
request or called a model. A technically valid response is not semantic approval.
Run `python scripts/check_eval_manifest.py` for structure and separately
`python scripts/check_eval_manifest.py --check-freeze-readiness` for blockers.
The latter must remain nonzero until its actual requirements are met and never
certifies human approvals. After an authorized run, retain raw evidence and
exact-byte hashes and separately assess repeatability; do not create simulated
results. The 13-case preparation is distinct from #65's five-scenario run.
