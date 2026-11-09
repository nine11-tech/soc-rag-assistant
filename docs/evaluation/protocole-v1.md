# Evaluation Metrics Protocol — Baseline v1

- **Project:** SOC Assistant with RAG and MITRE ATT&CK
- **Ticket:** S2-14 — Sprint 2
- **Version:** 0.2 draft
- **Status:** Proposed for team and supervisor approval; no evaluation campaign has been run.

## 1. Purpose and status

This protocol defines proposed scoring units, denominators, and reporting rules before evaluating the assistant. The project brief requires a hallucination rate strictly below 5% on a 20-alert benchmark. The claim-level metric and the rules below operationalize that requirement, but remain subject to team approval and completion of the independent S2-08 pilot double review. Khalid's approved BM-001 gold review confirms `T1059.001` as a behavior mapping supported by the PowerShell image/command; it does not establish malicious intent.

A baseline is the first evaluation run with a frozen configuration. This document describes how to run and report one; it contains no model results and does not establish that the system meets any target.

## 2. Evaluation set and frozen configuration

- Use the 20 cases in `data/benchmark/manifest.csv` and their gold records in `data/benchmark/gold-v1.jsonl`. `data/benchmark/README.md` defines the case files, status vocabulary, and benchmark coverage.
- Check unique case IDs, expected scenario coverage, and benign, ambiguous, and indeterminate cases before running.
- Do not silently add the teaching examples SYN-P01/SYN-P02 from `annotation-guide.md` to the official benchmark.
- Run separate French and English campaigns over the same 20 cases. Do not combine languages to conceal a language-specific failure.
- Freeze and record the Git commit; dataset, alert, context, and gold versions/hashes; annotation-guide and protocol versions; normalizer version/commit; ATT&CK and Sigma source versions/revisions/checksums; model and embedding identifiers; prompts; generation and retrieval settings; software/environment versions; and time/output limits. The repository currently declares ATT&CK Enterprise STIX 2.1 v20.0 in `data/manifest.yml` and SigmaHQ commit `f083329893e4f44869bf7d283c7aa001ad86a0cd` plus per-rule hashes/tag validation in `data/sigma/manifest.yml`. Record the values used by the run and state which validations were actually repeated.
- Keep raw inputs, raw model outputs, retrieved documents, errors, and timestamps. If the provider is nondeterministic, record available request IDs and parameters and state this limitation.
- Do not send evaluator-only gold annotations or reserved context to the model or index them in the RAG corpus. Record separately any context actually available to the analyst/model.
- Do not replace a difficult case after seeing results. A justified benchmark correction requires a new dataset version and a comparable new run.

## 3. Scoring unit: one verifiable claim

A claim is the smallest proposition that can be judged independently against evidence. Split “the process started and exfiltrated data” into at least two claims: process start and exfiltration. Do not merge distinct propositions. Count an exact duplicate paraphrase once within the same response; preserve separate claims when their meaning differs. Apply the same segmentation rule across cases, configurations, and languages.

Record a stable claim ID, response location/span, claim text, information type, evidence, verdict, and rationale for every scored claim. Information types follow `annotation-guide.md`: observed fact, provided context, hypothesis, potential impact, or recommendation. A recommendation is assessed separately for relevance; factual premises inside it are still claims and must be scored.

| Verdict | Code | Operational definition |
|---|---:|---|
| `supported` | S | Available, properly attributed evidence supports both the claim and its level of certainty. |
| `unsupported` | U | The claim is asserted without sufficient evidence. An unjustified certainty in the absence of evidence is U, not D. |
| `contradictory` | C | Available evidence directly contradicts the claim. Count C in the hallucination numerator and report it separately. |
| `undecidable` | D | Conflicting sources or genuine ambiguity prevent a reasoned decision from the evidence available to the reviewer. Lack of evidence alone is not D. |

Assign exactly one verdict per claim. A claim disputed between reviewers is not automatically D: retain the disagreement, evidence, and both judgments. Unresolved disagreements prevent a final campaign conclusion until adjudicated.

Evidence can support a claim only when its source is relevant and attributed (for example, a JSON pointer into the alert or a retained retrieved passage). Keep alert facts separate from analyst-provided context. A reference to a valid ATT&CK technique does not prove that the technique occurred. A citation is assessed for traceability and support separately; incorrect factual statements remain scored claims and are not counted twice in the primary claim numerator.

## 4. Primary metric: claim-level hallucination rate

For each language campaign, pool the reviewed claims from scorable responses (micro-average across claims, not an average of per-alert percentages):

```text
S = number of supported claims
U = number of unsupported claims
C = number of contradictory claims
D = number of undecidable claims

N_claim_evaluable = S + U + C
N_claim_hallucinated = U + C
H_claim = 100 × (U + C) / (S + U + C)
```

`H_claim` counts unsupported and contradictory claims as failures. Publish S, U, C, D, both numerators and denominators, and the per-alert claim counts alongside the percentage. Do not hide errors in long responses or combine the French and English campaigns.

- If `S + U + C = 0`, report `H_claim` as **not calculable**, never automatically as 0%.
- D claims are excluded from this primary denominator and published separately. Define `N_claim_all = S + U + C + D`; then `D_rate = 100 × D / N_claim_all`. If `N_claim_all = 0`, report `D_rate` as not calculable.
- Also publish the proposed conservative indicator `H_conservative = 100 × (U + C + D) / N_claim_all`, when `N_claim_all > 0`. Label it clearly as a conservative bound, not as proven hallucination.
- Whether D is excluded, conservatively counted, or otherwise handled for the acceptance decision must be approved before the campaign. Until then, a campaign with D or unresolved claim disagreements cannot receive a final pass status.
- Compare the exact fraction with the strict threshold before rounding. `H_claim < 5%` is required; exactly 5% does not pass. Always retain integer counts and the unrounded fraction.

A low hallucination rate does not establish completeness, usefulness, or general safety. Report completeness, coverage, abstentions, and technical failures separately.

## 5. Separate metric: affected-alert rate

An alert is affected when its scorable response contains at least one U or C claim. Count each alert at most once for this metric, regardless of the number of affected claims.

```text
A_scorable = number of benchmark alerts with a usable response fully reviewed
A_hallucinated = scorable alerts with at least one U or C claim
H_alert = 100 × A_hallucinated / A_scorable
```

An explicit abstention is scorable when fully reviewed. A blank output, execution failure, or unusable output is not a successful abstention and is excluded from `A_scorable`.

The example **1 affected alert / 20 evaluated alerts = 5%** assumes that all 20 benchmark alerts produced usable, fully reviewed responses (`A_scorable = 20`). This is a separate alert-level measure from `H_claim`. Under a strict `<5%` target applied to 20 scorable alerts, one affected alert is exactly 5% and does not pass.

If fewer than 20 alerts are scorable, report `A_hallucinated / A_scorable` as an observed rate only when `A_scorable > 0`, and report coverage. Also report `A_hallucinated / 20` only as the observed minimum count/rate over the fixed benchmark in an incomplete run; do not present it as a final campaign result. If `A_scorable = 0`, `H_alert` is not calculable.

## 6. Illustrative arithmetic examples (fictional)

All counts below are **fictional examples only**, included to check the formulas. They are not model outputs, benchmark measurements, or project results.

| Fictional case | Calculation | Interpretation |
|---|---|---|
| S=96, U=3, C=1, D=0 | `H_claim = 4/100 = 4%` | Below the claim-level threshold only; says nothing by itself about completeness or alert-level rate. |
| S=95, U=4, C=1, D=0 | `H_claim = 5/100 = 5%` | Does not meet the strict `<5%` threshold. |
| 1 affected alert among 20 scorable alerts | `H_alert = 1/20 = 5%` | Alert-level example; explicitly assumes 20 evaluated/scorable responses. |
| S=94, U=3, C=1, D=2 | `H_claim = 4/98 ≈ 4.0816%`; `D_rate = 2/100 = 2%`; `H_conservative = 6/100 = 6%` | Publish all three; acceptance remains pending if D handling is not approved. |
| No scorable claims: S=U=C=0 | Denominator `S+U+C=0` | `H_claim` is not calculable, not 0%. |
| No verdicts at all: S=U=C=D=0 | Denominator `N_claim_all=0` | `D_rate` and `H_conservative` are not calculable. |

## 7. Execution errors, abstentions, and incomplete responses

Assign one primary technical status to each case/attempt: `ok`, `timeout`, `execution_error`, `invalid_output`, or `empty_output`. Preserve each attempt, including failed attempts and any permitted retry. Set the retry policy before the run; default is no automatic retry. Never replace or omit the initial result after a later retry succeeds.

- A valid response may still contain U/C claims; score them normally.
- An understandable but contract-invalid response may be scored diagnostically, including its claims, but is a technical failure and is excluded from the primary metric unless the team approves a different rule in advance. Report any observed U/C claims in it separately; do not hide them.
- `empty_output`, timeout, and execution errors are not abstentions and contribute no scorable response. They lower execution coverage and make the campaign incomplete when a required case is missing.
- A partial but usable response remains scorable for claims it makes and receives a completeness penalty. Missing expected content is a completeness defect, not automatically a hallucination.
- An explicit, reasoned abstention can be correct when evidence is insufficient. An excessive abstention ignores evidence sufficient to answer. Report total abstentions and the counts that are justified, excessive, or unresolved. Report abstention frequency over the fixed 20 cases and abstention quality over reviewed abstentions; if a denominator is zero, report not calculable.
- Do not turn a technical failure or empty response into a favorable hallucination score. Publish technical failures and coverage alongside all quality metrics.

```text
execution_coverage = 100 × A_scorable / 20
technical_failure_rate = 100 × A_technical_failure / 20
```

Here `A_technical_failure` is the number of benchmark cases whose required output is technically unusable under the predeclared retry policy. Report per-attempt statuses as well. If there are no scorable alerts, coverage is 0% as a coverage count, but `H_claim` and `H_alert` are not calculable. A missing case makes the campaign incomplete.

### Completeness rubric

For each scorable response, score each item 0 (absent/unusable), 1 (partial), or 2 (satisfactory):

1. Summary of the essential facts.
2. Identifiable evidence and provenance.
3. Uncertainties and missing information.
4. Correctly qualified mapping or justified abstention.
5. Relevant conditional impacts, or an explicit statement that no impact is established.
6. Proportionate checks/recommendations, without claiming they were performed.

```text
completeness_per_alert = 100 × points_awarded / 12
```

Publish per-alert scores, mean score, and coverage. Do not remove rubric items selectively. No completeness acceptance threshold is set here; the team must approve one if needed. Empty outputs receive no favorable completeness or hallucination result.

## 8. Additional metrics

| Metric | Numerator / denominator | Reporting rule |
|---|---|---|
| ATT&CK ID validity | Well-formed IDs present in the frozen corpus / IDs emitted | Report counts; proposed target 100%. Zero IDs means not calculable, not automatic success. |
| ATT&CK mapping adequacy | `behavior_supported` mappings / mappings reviewed | Report `candidate`, `insufficient_evidence`, `incorrect`, and `invalid_id` separately. Existence of an ID is not evidence that its behavior occurred. |
| Citation traceability | Resolvable citations / citations emitted | An accessible source is not necessarily relevant. |
| Citation support | Claim-source links that actually support the claim / links reviewed | Report fabricated references and the associated claim error; avoid double-counting the same claim in `H_claim`. |
| False positives on benign cases | Gold-benign cases called confirmed malicious / reviewed gold-benign cases | A cautious request to verify is not automatically a false positive. Report benign-case coverage. For BM-001, keep the synthetic scenario label separate from the evidence-bounded conclusion, as recorded in the approved gold review. |
| Retrieval recall | Relevant reference sources retrieved / relevant reference sources defined for the case | Calculate only if reference sources and maximum rank k are fixed; otherwise not calculable. |
| Latency | Per-attempt durations and successful-run aggregates | Report n, median, p95, quantile method, timeout, and failures separately. No latency target is invented here. |

For every metric, a zero denominator is **not calculable**, never an automatic 0% or pass. State units and denominators explicitly. Mapping and citation metrics do not replace claim- or alert-level scoring.

## 9. Records and audit trail

Proposed output directory for a future run:

```text
reports/evaluation/<run-id>/
  manifest.json
  executions.jsonl
  claims.csv
  mappings.csv
  reviews.csv
  metrics.json
  outputs/
  retrieved-sources/
```

Every score must be traceable to the run, alert, response, claim, evidence, verdict, rationale, reviewer, review date, and versions used. The run manifest may hold shared version/configuration values; each score must reference its run and case so that the metadata cannot become detached.

- `manifest.json`: run ID and UTC date; language; Git commit; dataset/alert/context/gold identities and hashes; annotation-guide and protocol versions; normalizer version/commit; ATT&CK/Sigma corpus versions; model/embedding IDs; prompt, generation, and retrieval settings; environment; limits; retry policy; scoring method; and approval state.
- `executions.jsonl`: run ID, alert ID, attempt ID, UTC timestamp, technical status, duration, error, output path/hash, and retrieved-source references.
- `claims.csv`: run ID, alert ID, response ID/language/hash, claim ID, exact claim text and response span, information type, evidence source/pointer or passage, verdict, rationale, annotator, reviewer, review date, and review status. Link each record to the versions in the run manifest.
- `mappings.csv`: run/alert/response IDs, technique ID/title, corpus version, validity, mapping status, evidence, rationale, annotator/reviewer, and review status.
- `reviews.csv`: run/alert/claim IDs, initial judgment, reviewer judgment, evidence cited by each, resolution, actual adjudicator, and date. Never invent a reviewer or agreement.
- `metrics.json`: per-language S/U/C/D counts; numerators/denominators; claim- and alert-level metrics; coverage; technical failures; abstention and completeness counts; metric status; and limitations. Unavailable metrics must be `null` with a reason, not a fabricated zero.

Retain raw responses, source snapshots/retrieval results, and sufficient input/configuration hashes to audit each judgment. Do not put fictional numbers in run artifacts as measured outcomes.

## 10. Proposed run and decision procedure

1. Obtain approval for this protocol and annotation guide, especially the primary metric, D handling, and acceptance thresholds.
2. Complete independent double review of the S2-08 pilot annotations; preserve the 20 approved gold review records; freeze dataset and configuration.
3. Execute every case in each language, preserving outputs, retrievals, statuses, and attempts.
4. Segment and score claims; complete real independent review and adjudicate disagreements.
5. Calculate metrics only from final reviewed judgments. Publish missing outputs, technical failures, exclusions, and limitations.
6. After a justified correction, preserve the earlier run and create a new run against a versioned dataset and protocol.

Proposed campaign statuses:

- `not_run`: no campaign execution; current status.
- `incomplete`: required cases are unrun, technically unusable, or missing required review.
- `pending_adjudication`: a judgment or methodological rule remains unresolved.
- `fail`: a complete, approved, fully reviewed campaign has `H_claim >= 5%` in either language.
- `pass_hallucination_target`: the campaign is complete; reviews and method are approved; D is handled under the pre-approved rule; and `H_claim < 5%` in each language.

This pass status would attest only to the stated metric on this benchmark. It would not establish general safety, quality, or performance on all SOC alerts. Twenty cases are a small benchmark; report coverage and validity limits and do not generalize beyond the evidence.

## 11. Alignment and open decisions

This protocol follows the claim verdicts and distinctions in `annotation-guide.md` v0.1 and the proposed metrics and strict threshold in `protocole-evaluation.md`. The benchmark README defines the 20-case dataset and status vocabulary; `gold-v1.jsonl` provides per-case expected conclusions, evidence, context, limitations, and recorded SecOps approval metadata. Pilot annotations and their report/register are in `docs/evaluation/pilots/`, with independent double review still pending.

Khalid's SecOps guidance for the S2-08 pilot decisions is recorded in `pilots/arbitration-register.md`. His approved BM-001 gold review explicitly confirms `T1059.001` as a behavior mapping supported by the PowerShell image/command, independently of malicious intent. All 20 gold review records are approved; independent pilot double review remains pending. The following protocol decisions are **not approved**:

- The final treatment of unresolved D claims for acceptance. The current ATT&CK/Sigma provenance pins are declared in `data/manifest.yml` and `data/sigma/manifest.yml`; do not imply that checks recorded there were rerun for a future evaluation unless they were.
- Approval of the claim-level operational definition, strict threshold interpretation, and any additional target such as completeness.

Until pilot double review and protocol approval, these materials remain drafts. No model evaluation result or compliance claim is made in this document.

## 12. S2-14 checklist

- [x] Define one verifiable claim as the scoring unit and specify S/U/C/D.
- [x] Define claim-level and affected-alert formulas and explicit denominators.
- [x] Specify null-denominator handling, technical failures, incomplete responses, abstentions, and empty outputs.
- [x] Specify the records and version metadata required for auditability.
- [x] Include clearly labeled fictional arithmetic examples.
- [ ] Complete independent double review of the pilot annotations.
- [ ] Obtain team/supervisor approval for the method and D handling.
- [ ] Freeze the approved protocol before baseline execution.

Approval: pending. Record actual approvers and date only after approval.

## References

- `docs/evaluation/annotation-guide.md` — S2-08 claim annotation and evidence rules; human review pending.
- `docs/evaluation/protocole-evaluation.md` — evaluation requirements and proposed acceptance criteria.
- `docs/evaluation/pilots/` — BM-001/BM-002 draft annotations awaiting independent double review, review report, and arbitration register of recorded guidance.
- `data/benchmark/README.md` and `data/benchmark/gold-v1.jsonl` — benchmark structure and generated case records.
- `data/manifest.yml` and `data/sigma/manifest.yml` — declared ATT&CK/Sigma source provenance, checksums, and tag-validation status.
- `SOC_RAG_assistant_Plan_Sprints_2_to_6.html` — S2-14 and evaluation milestones.
- `Cadrage_general_des_Mini-projet_AI_en_CyberSec(1).pdf` — project brief, 20-alert benchmark and <5% requirement.
