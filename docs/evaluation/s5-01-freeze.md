# S5-01 partial evaluation preparation

Hamza confirms, from the team discussion, that the agreements needed for the
partial run have been given and the team asks him to proceed. This is Hamza's
statement, not a fabricated individual signature or GitHub approval. The
[Khalid budget](https://github.com/nine11-tech/soc-rag-assistant/pull/134#issuecomment-7678525219)
also explicitly requires a signed receipt, exact verified runtime/assets and
host approval before dispatch. The earlier preflight on Hamza's local WSL found
no usable stack; it did not inspect the selected host. No campaign was started.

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

## Selected host and reported preparation

The team selected **Abdelhak's Linux PC**, operator **`kadir`**, as confirmed by
Hamza. The loopback runner must run on that PC. This selection is not dispatch
authorization or an independent assessment of host suitability.

[Abdelhak's startup report](https://github.com/nine11-tech/soc-rag-assistant/issues/64#issuecomment-7678977117)
describes an isolated startup of code `649bcbf54c97be629f4b23ba85089feae1ca1a0d`
with local image ID `sha256:2077a80f3bd05621dc2895a9608625dad2ad6437f8f9eedcad65dfa07553dab7`
(an image ID, not a registry digest), real/dense and compact-0.6.4. The reported
index `idx-17e1ba32b830ce09` has 2,035 vectors and 16/16 smoke queries passed;
its host-specific manifest SHA-256 is
`caf66bfce30117cee3bea11603b8724460815704d21d79e232a50d699cb9c377`.
Abdelhak reports Qwen and MiniLM hashes matching his private proposal. Exact
MiniLM file hashes in that proposal are not available here: the development-host
values in the runbook are reference values, not proof of this host's bytes.
The reported startup was isolated without a published host endpoint or an
analysis/generation request; containers were removed. Startup alone establishes
no inference peak. The private `artifacts/alternative-host-649bcbf/` bundle is
on Abdelhak's PC and was not accessed or verified here; its reported SHA256SUMS
digest is `ab5f92bdbcbf2663be06d1a08418dc775e1cc2c984e3817dddcf50c00550af75`.

A [later, separate resource test](https://github.com/nine11-tech/soc-rag-assistant/issues/64#issuecomment-7680757910)
reports one completed synthetic request with 33 samples and no reported OOM.
Its measured peaks include startup, and swap rose from 3.100 to 3.243 GiB;
this is neither a sustained/worst-case measurement nor a #42 campaign. Its
private bundle and hash have not been independently verified here. Abdelhak
reports that an independent resource review supports retaining the host
conditionally, with swap growth disclosed; suitability for the final combination
remains to be established. [Abdelhak reports](https://github.com/nine11-tech/soc-rag-assistant/pull/134#issuecomment-7681942464)
that the ZIP was sent privately to Khalid (ZIP SHA-256
`6c5f1f82300ec318ce040115c35abec7af5f274c56525238f3aecd784a4a9bbd`;
SHA256SUMS SHA-256 `eaa0a180e3f88042893126650ccf5b64c438b42c05a237d0a20d3bdc9bad9fd0`).
This reviewer did not receive or verify the bundle. No test was run in this update.

### Manual session: excluded from the benchmark

Abdelhak reports a manual-test API on `http://127.0.0.1:8000` and UI on
`http://127.0.0.1:8501`, on his selected Linux PC under `kadir`. The server is
`649bcbf`, the UI is mounted from dev `ed192564429095ca7721d1002527ec83a79eb0ac`,
and capture is disabled. **Do not dispatch the benchmark to this session.**
Its real/dense, compact-0.6.4 settings and reported asset identities are in the
manifest and receipt. The reported MiniLM `model.onnx` digest identifies that
file alone, not the other five files. None of these values was independently
measured here or establishes the final capture-enabled runtime.

[#143](https://github.com/nine11-tech/soc-rag-assistant/pull/143) merged as
`a3d2f0a338e752552f1c8b07b125a1487c03110c`; its reviewed endpoint combines
the opt-in capture context with pipeline timing. [#162](https://github.com/nine11-tech/soc-rag-assistant/pull/162)
merged as `cd11f002e73218177a2a7aa533f7feceef612921` and binds the separate
#65 runner to the approved Linux account. Khalid acknowledged the manifest's
`336e0888c55c33475f14ace6a810352e41232b3b` source identity as candidate
bookkeeping, not freeze approval. Neither merge proves deployment or the final
server/runner/capture combination. The #42 benchmark runner does not arm the
capture header or collect its private trace; it still records retrieval as null.
[#183](https://github.com/nine11-tech/soc-rag-assistant/pull/183) proposes a
runner integration, but is open with changes requested on receipt/export
integrity, attempt and interruption accounting, unavailable versus empty values,
and trace attribution. It is not an available or deployed capability for this
configuration until reviewed and integrated.

The proposed #42 configuration requires reviewed per-case retrieval capture
capability before freeze. Anass's acceptance of disclosing missing evidence is
preserved; it is not an approved exception to that requirement. Record actual
capture during the run and its exact-byte identity in the receipt. If an actual
capture is missing, record it as unavailable, not empty; do not claim the
retrieval, relevance or citation audits that require that evidence. A change to
this required-capability policy needs a separate explicit decision by the
responsible evaluation and SecOps owners and reviewers; none is recorded here.

Chaoui must confirm the final server and runner/capture revisions; `649bcbf` is
only the startup/manual candidate. Abdelhak must provide the final campaign
endpoint, remaining MiniLM identities and accessible evidence. Once that final
combination exists, complete the receipt fields and applicable approvals; do not
request a signed final receipt before it exists. If the final combination
differs, repeat identity, image, assets/index, mapping, settings, capture and
resource checks as applicable and reconcile the final receipt.

In the [#64 integration re-check](https://github.com/nine11-tech/soc-rag-assistant/issues/64#issuecomment-7707807211),
Chaoui reports execution-host evidence matching the `caf66bfc…` index manifest
and a matching rendered Compose configuration for the separate #65 candidate.
The private evidence was not inspected in this preparation and does not establish
the eventual #42 deployment. The review also leaves #65 initialization limits
to clarify; its scope and request budget are separate from #42.

## Exploratory outcome and evidence-gate limitation

[Aziz reports](https://github.com/nine11-tech/soc-rag-assistant/issues/43#issuecomment-7683088314)
that exploratory run `s5-real-20261213` returned HTTP 200 for 13 eligible
cases, with 13/13 reports abstaining and seven cases blocked. He attributes the
abstentions before the LLM to the retrieval evidence gate. The original run's
server revision, runner revision and index identity are unknown here; its
underlying per-case evidence has not been independently reviewed in this update.
This is an exploratory observation, not the frozen #42 campaign or an official
metric. [#165](https://github.com/nine11-tech/soc-rag-assistant/pull/165)
reports a retrieval-only replay of the same 13 inputs against index
`idx-17e1ba32b830ce09`, compared to baseline `12fc502`, still yielding 13/13
abstentions. Those replay identities must not be assumed to identify the
original run. #165 is a merged narrow relevance change under
[#49](https://github.com/nine11-tech/soc-rag-assistant/issues/49), not a
complete ranking/calibration resolution.

Code inspection of `src/retrieval/no_evidence.py` at this checkout confirms
the default support threshold is 0.50: Sigma results cannot establish support,
and each supporting ATT&CK result, including a lower-ranked one, must itself
meet that threshold and pass the relevance check. This confirms the mechanism,
not its causality for each exploratory case. Before finalizing the campaign
receipt, the responsible owners and reviewers must resolve the limitation or
document explicit acceptance of its consequences. Do not change the threshold
or the shared gate as part of this preparation.

The exact SHA-256 of the Git blob for
`docs/evaluation/s5-09-evidence-mapping.json` is
`c242751be6600f9f52b9b5f9f6324cd8d360795e892ecc805c547bdd198fe48e` (LF,
29,309 bytes). The Windows CRLF checkout examined here has 30,053 bytes and
exact SHA-256 `e9b88f4f8691f819dcca5e8085c2e67e3e4ddbdb838148390d5dd218f2b5e6ed`;
the runner hashes actual checkout bytes. Verify and record the exact bytes of
the checkout used for a future run, rather than treating these hashes as equal.
The manifest checker hashes the declared LF bytes, explicitly reconstructing
them from a uniformly CRLF checkout when needed and rejecting mixed line
endings. It detects a stale digest or changed file; it does not independently
read the Git blob or claim the CRLF checkout has the LF digest.

The claim-annotation checker requires one outcome for each case: `annotated`,
`abstained`, `failed`, or `missing`. An `annotated` case has at least one claim.
For `abstained`, a strictly valid report-level abstention has `abstained: true`,
an abstention reason, no hypotheses and no claim rows. Its `run_id` and
`case_id` must match the run and case, and `output_path` must name that case's
canonical report in the run, using the configured report name. The run receipt
must list that report with the SHA-256 of its exact bytes. This structural and
provenance check does not review abstention quality or automatically make it
scorable in H_alert. Do not invent claims or campaign artifacts.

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
| Per-case retrieval capture | Required capability remains pending. `retrieved_references: null` means unavailable, not an empty list. Anass accepts disclosure of missing evidence, not an exception to the capability requirement; retrieval, relevance and citation audit #46 cannot be completed without the necessary capture. |
| Effective runtime, model, index, embeddings, prompts, schema and settings | Anass accepts disclosure of missing evidence. Candidate pins do not establish serving identity, inference-time resources or repeatability; missing values and verification remain missing. |
| Independent benchmark and claim review; scoring rules and adjudication | Official scoring and claim-level rates are not established; reviewed results and adjudication do not yet exist. |
| Multi-event representation and omitted essential fields | Seven cases cannot be scored in this partial run. Khalid accepts disclosure and exclusion for his limited scope only; full-target acceptance remains pending. |
| Analyst-provided context and other omitted fields | Context is not sent and is not log evidence; it cannot establish model grounding. Hamza reports team agreement to the disclosed limited run; effects on official scoring remain to be established. |
| Selected host and final configuration | Operator `kadir` and Abdelhak's Linux PC are selected. The effective endpoint, final code combination, asset verification, resource review and signed receipt remain required; selection does not authorize dispatch. Khalid's bounded budget is recorded in the receipt. |

The runner records client HTTP observations, not proof the server processed a
request or called a model. A technically valid response is not semantic approval.
Run `python scripts/check_eval_manifest.py` for structure and separately
`python scripts/check_eval_manifest.py --check-freeze-readiness` for blockers.
The latter must remain nonzero until its actual requirements are met and never
certifies human approvals. After an authorized run, retain raw evidence and
exact-byte hashes and separately assess repeatability; do not create simulated
results. The 13-case preparation is distinct from #65's five-scenario run.
