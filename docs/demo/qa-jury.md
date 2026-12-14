# Jury questions and evidence limits (S6-13)

Use this sheet with the exact version shown by `/version`. It describes the evidence currently in the repository; it is not a claim that the final campaign passed.

## Is this a reliable autonomous SOC analyst?

No. The system drafts a report for analyst review and performs no containment or host action. The API requires analyst approval for recommendations. Follow-up chat is deterministic and explains the current report; it is not an open-ended LLM analyst. The live demo should say this explicitly.

## Why can an alert with PowerShell or LSASS telemetry abstain?

Retrieval similarity does not prove that an ATT&CK technique occurred. The evidence gate can withhold citations and hypotheses when the available source is weak or unrelated. A retrieved Sigma rule is not an evaluated rule match. In the local real-mode demonstration, the supplied encoded-PowerShell sample returned insufficient evidence, while the LSASS sample produced low-confidence investigation hypotheses. These are examples, not measured campaign rates. See [the evidence-gate contract](../../src/retrieval/no_evidence.py) and [the demo alert review](demo-alert-review.md).

## What is known about hallucinations?

The project validates report structure, MITRE IDs, citation provenance and selected deterministic claims. These checks do not prove that every sentence is factually supported. The [claim metric procedure](../evaluation/s5-03-claim-metrics.md) is preparation, not a measured final hallucination rate. The [Red Team report](../reports/red-team-evaluation.md) records exploratory live results and open findings; do not quote them as a frozen quality score.

## What about false positives?

The [false-positive analysis](../../reports/false-positives.md) records scenario-level concerns and candidate mitigations. A benign-looking alert can still need investigation, and a suspicious command alone does not establish impact. Until adjudicated outputs from the frozen benchmark exist, do not state a false-positive rate.

## Are the citations trustworthy?

ATT&CK IDs and source versions are checked against the pinned corpus in the real path. This proves that a cited record exists; it does not prove that the alert satisfies the technique. Sigma retrieval supplies context only. The final case-level citation audit remains open under [S5-05](https://github.com/nine11-tech/soc-rag-assistant/issues/46).

## What did the security evaluation find?

The [pre-demo security check](../../reports/final-security-check.md) is a draft with sign-off pending. The [live campaign note](../../reports/final-security-check-live-campaign.md) records open findings and limited capture. The report must not be presented as a clean security sign-off. Use synthetic data in the demonstration.

## Why use a local model?

Local inference keeps the synthetic demo alert and generation request on the operator's machine and avoids a remote per-token service. It still uses CPU, RAM, disk and time. The pinned model and runtime are documented in the [provider guide](../generation/provider.md); local operation does not establish production performance or generalization.

## What must be completed before operational use?

Finish the frozen evaluation and citation audit, adjudicate open Red Team findings, run the final five-scenario end-to-end check, complete a fresh-clone deployment test, and obtain team sign-off. Record the exact code, model, index and corpus versions for each result. The [release checklist](../release/checklist.md) tracks these gates.
