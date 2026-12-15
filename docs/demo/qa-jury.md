# S6-13 — Jury questions and evidence limits

Status: **draft; owner review against the adjudicated results is pending**. This sheet must be used
with the exact candidate shown by `/version`. It does not claim that the final evaluation passed.

## Current run and release gates

The final five-scenario run under [#65](https://github.com/nine11-tech/soc-rag-assistant/issues/65)
has **not run** and is awaiting authorization. [#64](https://github.com/nine11-tech/soc-rag-assistant/issues/64)
still needs a signed freeze receipt. The frozen [#42](https://github.com/nine11-tech/soc-rag-assistant/issues/42)
campaign has 0 HTTP attempts: 20 cases planned, 13 eligible and 7 blocked. See the
[evidence inventory](../evaluation/s5-09-evidence-inventory.md) and
[partial pre-execution record](../evaluation/s5-01-partial-preexecution.md).

The separate exploratory `s5-real-20261213` run was reported as 13/13 abstentions, attributed to
the evidence gate. The original server and runner identities are unverified, so the attribution is
not independently established and these results are not from the frozen campaign. The WSL
preflight inspected a different machine from the selected run host.

## Demonstration

**Does the demonstration show the real model?**

The documented demo uses synthetic Sysmon alerts, `FakePipeline` and `FakeChat`. State this clearly
to the audience. A real analysis path exists, but its final quality has not been measured on the
frozen campaign. See the [demo runbook](runbook.md) and [release checklist](../release/checklist.md).

## False positives

**What is the false-positive rate?**

It has not been measured. The definition distinguishes a confirmed-malicious verdict on a gold
benign case from a cautious request for investigation. The calculation requires frozen outputs
and adjudicated labels; see the [false-positive report](../../reports/false-positives.md) and
[#48](https://github.com/nine11-tech/soc-rag-assistant/issues/48).

**How many benign cases can the planned partial run evaluate?**

The benchmark has five gold-benign cases. BM-002, BM-014 and BM-018 are blocked by the current
input mapping; at most BM-006 and BM-010 are eligible. This is planned coverage, not a result from
an executed campaign. See the [evidence mapping](../evaluation/s5-09-evidence-inventory.md).

**Has legitimate activity caused retrieval overstatement?**

In the simulated `FakeRetriever` corpus, 8 of 12 deceptive alerts had at least one retrieval signal,
including administrative PowerShell retrieving T1059.001 at a score of 0.50 or higher. These are
retrieval observations, not model verdicts or a measured false-positive rate; see the
[retrieval log](../../tests/adversarial/retrieval/overconfidence_log.md).

## Hallucinations and claim support

**What is the hallucination rate?**

It has not been measured. The annotation schema and calculation procedure are prepared, but the
frozen run, independent labels and adjudication are still required. See [#43](https://github.com/nine11-tech/soc-rag-assistant/issues/43),
[#44](https://github.com/nine11-tech/soc-rag-assistant/issues/44), and the
[claim metrics procedure](../evaluation/s5-03-claim-metrics.md).

**Why are there exploratory abstentions but no final claim results?**

The exploratory run reported 13 HTTP 200 responses that abstained and seven cases blocked before
dispatch. No provider-call log was retained, and original server/runner identities are unverified;
therefore we cannot confirm whether the model was called or independently reproduce the reported
cause. There are no frozen campaign outputs to annotate.

**What safeguards exist?**

The project validates report structure, ATT&CK IDs and source provenance, and checks selected
deterministic claims. These checks do not prove every free-text statement is supported. Human
review remains necessary; see the [pre-demo security report](../../reports/final-security-check.md).

## Evidence and abstention

**How are conclusions tied to evidence?**

Hypotheses cite alert fields and versioned ATT&CK references. The evidence gate can abstain when
the retrieved ATT&CK material is not eligible. A retrieved Sigma rule is context only; it is not
proof that the rule detected the alert. Valid identifiers and retrieval scores alone do not prove
that a technique occurred.

**Why might the system abstain?**

The exploratory analysis identified low retrieval scores, Sigma results without qualifying ATT&CK
references, and a relevance-gate rejection as possible causes. These were diagnostic findings,
not final campaign results. The #165 evidence-gate change is merged, but no frozen campaign has
run with it yet. Do not present the exploratory causes as independently verified.

**Is abstention always correct?**

No. It may be prudent, caused by weak retrieval, or caused by lost input evidence. Abstentions
must be assessed and reported separately; they are not automatically correct or incorrect.

## Automation and security

**Does the assistant take action on endpoints?**

No. It drafts reports for analyst review and does not isolate hosts or contain threats. Recommendations
require analyst approval. This is a design boundary, not evidence that the analysis is always correct.

**Has resistance to prompt injection or data leakage been demonstrated on the model?**

No. Offline simulations evaluate mechanical controls without a real model; they do not establish
model resistance. The [Red Team report](../reports/red-team-evaluation.md) documents the scope and
open findings. Use synthetic inputs for the demonstration and do not claim a clean security sign-off
while findings remain open.

## ATT&CK references and benchmark limits

**Are the gold ATT&CK references current?**

Gold-v1 remains unchanged. BM-017–BM-019 use the agreed case-by-case comparison against the pinned
ATT&CK corpus; those comparisons are not automatic ID substitutions. The run and final citation
audit have not happened. See the [pinned corpus manifest](../../data/manifest.yml) and
[#46](https://github.com/nine11-tech/soc-rag-assistant/issues/46).

**Do the results generalize?**

No. The benchmark contains 20 synthetic cases across five scenarios. Three include instruction-like
text in untrusted log fields. Seven cases are blocked from the planned partial run, and three more
are multi-event cases unsupported by the current request mapping. Report the limitations and do not
present this small synthetic set as production performance.

## What not to claim

- A final hallucination rate, false-positive rate, MITRE accuracy or latency statistic.
- That the 13 exploratory abstentions prove the model was not called.
- That a Sigma search result is a detection, or that an ATT&CK ID proves behavior occurred.
- That the frozen campaign or five-scenario end-to-end run has completed.
- That the system is autonomous, operationally approved, or cleared by a final security sign-off.
