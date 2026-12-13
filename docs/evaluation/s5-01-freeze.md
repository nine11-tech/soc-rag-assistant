# S5-01 partial evaluation preparation

Hamza confirms, from the team discussion, that the agreements needed for the
partial run have been given and the team asks him to proceed. This is Hamza's
statement, not a fabricated individual signature or GitHub approval. The
[Khalid budget](https://github.com/nine11-tech/soc-rag-assistant/pull/134#issuecomment-7678525219)
also explicitly requires a signed receipt, exact verified runtime/assets and
host approval before dispatch. Local preflight found no usable stack or expected
assets, and no signed receipt was supplied. The run stopped before dispatch.

Anass requested a partial freeze and execution, as relayed by Hamza below. The
manifest remains **proposed** under the current checker and other required
project decisions remain outstanding. Its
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
policy and provenance decisions. Hamza subsequently relayed this exact team
discussion message from Anass (no GitHub URL or precise time provided):

> freeze #134 for a partial run today: preserve gold-v1, apply Khalid’s
> case-specific comparison rules, run the 13 eligible cases, and list
> the other 7 as blocked; record any missing runtime or retrieval
> evidence as a limitation so we can deliver today

Anass requests the partial freeze and run and accepts disclosing missing runtime
or retrieval evidence as a limitation. This does not provide effective runtime
values, an operator or a model-call budget, and does not replace other reviewers'
decisions. Hamza's later team confirmation is recorded above; independent review
of results remains separate.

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
Claim-level denominators and treatment of undecidable claims, abstentions,
errors and missing outputs must be recorded before any official score. Khalid accepted the limited
13/7 split with disclosures, explicitly without authorizing execution or the
full target. The runner's semantic evidence classification is human-reviewed;
its automated checks prove consistency and freshness, not semantic completeness.

## Evidence gaps and required decisions

| Missing evidence or decision | Consequence and acceptance |
| --- | --- |
| Per-case retrieval capture | `retrieved_references: null` means unavailable, not an empty list. Anass accepts disclosure of the missing evidence; retrieval relevance and citation audit #46 cannot be completed from it. |
| Effective runtime, model, index, embeddings, prompts, schema and settings | Anass accepts disclosure of missing evidence. Candidate pins do not establish serving identity, inference-time resources or repeatability; missing values and verification remain missing. |
| Independent benchmark and claim review; scoring rules and adjudication | Official scoring and claim-level rates are not established; reviewed results and adjudication do not yet exist. |
| Multi-event representation and omitted essential fields | Seven cases cannot be scored in this partial run. Khalid accepts disclosure and exclusion for his limited scope only; full-target acceptance remains pending. |
| Analyst-provided context and other omitted fields | Context is not sent and is not log evidence; it cannot establish model grounding. Hamza reports team agreement to the disclosed limited run; effects on official scoring remain to be established. |
| Operator, model-call budget and other required decisions | Anass's direction does not specify these. The operator and responsible reviewers must agree them; #64 and the runner contract retain their own requirements. |

The runner records client HTTP observations, not proof the server processed a
request or called a model. A technically valid response is not semantic approval.
Run `python scripts/check_eval_manifest.py` for structure and separately
`python scripts/check_eval_manifest.py --check-freeze-readiness` for blockers.
The latter must remain nonzero until its actual requirements are met and never
certifies human approvals. After an authorized run, retain raw evidence and
exact-byte hashes and separately assess repeatability; do not create simulated
results. The 13-case preparation is distinct from #65's five-scenario run.
