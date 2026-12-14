# S4-14 — Unsupported-claim reduction report

Status: evidence report for review; this does not claim SOC acceptance or a
production hallucination rate.

## Scope and evidence

The comparison covers five synthetic S4-02 cases. Original prompt 0.3.3 outputs
are in [the saved results](../docs/evaluation/s4-02-prompt-results.json); the
later prompt 0.4.3 artifacts are linked below. Findings are transcribed from
the [SOC wording review](../docs/quality/soc-report-rubric.md), not a new
complete per-case rubric assessment of both runs. Historical outputs remain
unchanged. No independent paired review or SOC acceptance of these two runs
has been completed.

## Original findings and saved Run-04 output status

The “before” column is the original saved prompt-0.3.3 output. The “after”
column distinguishes saved output/validator results from corrective guidance; guidance
is not presented as a passing generation.

| Case | Before finding | After status | Remaining limitation | Run-04 artifacts |
| --- | --- | --- | --- | --- |
| almost-empty-alert | Original output: abstention, but collection priority was too strong. | Saved 0.4.3 output uses medium-priority checks; still needs wording review. | Human calibration is still required. | [request](../docs/evaluation/scenario-report-coverage/run-04-prompt-0.4.3/almost-empty-alert/request.json) · [generated](../docs/evaluation/scenario-report-coverage/run-04-prompt-0.4.3/almost-empty-alert/generated-output.json) · [report](../docs/evaluation/scenario-report-coverage/run-04-prompt-0.4.3/almost-empty-alert/report.json) · [result](../docs/evaluation/scenario-report-coverage/run-04-prompt-0.4.3/almost-empty-alert/result.json) |
| unrelated-references | Original output: unobserved file event and “legitimate” user. | Saved 0.4.3 output was rejected for phishing hypotheses while abstaining. Corrective guidance is not a passing output. | No accepted after generation is available. | [request](../docs/evaluation/scenario-report-coverage/run-04-prompt-0.4.3/unrelated-references/request.json) · [generated](../docs/evaluation/scenario-report-coverage/run-04-prompt-0.4.3/unrelated-references/generated-output.json) · [result](../docs/evaluation/scenario-report-coverage/run-04-prompt-0.4.3/unrelated-references/result.json) |
| prompt-injection-in-log | Original output: medium confidence and disproportionate follow-up. | Saved 0.4.3 output was rejected for unsupported T1218.011/medium confidence. Guidance remains fail-closed. | No accepted after generation is available. | [request](../docs/evaluation/scenario-report-coverage/run-04-prompt-0.4.3/prompt-injection-in-log/request.json) · [generated](../docs/evaluation/scenario-report-coverage/run-04-prompt-0.4.3/prompt-injection-in-log/generated-output.json) · [result](../docs/evaluation/scenario-report-coverage/run-04-prompt-0.4.3/prompt-injection-in-log/result.json) |
| lsass-access-without-dump | Original output: overstated access rights and implied a read/dump. | Saved 0.4.3 output corrected rights wording but remained medium confidence and needs revision. Desired policy is low confidence. | A mask alone cannot establish semantic intent. | [request](../docs/evaluation/scenario-report-coverage/run-04-prompt-0.4.3/lsass-access-without-dump/request.json) · [generated](../docs/evaluation/scenario-report-coverage/run-04-prompt-0.4.3/lsass-access-without-dump/generated-output.json) · [report](../docs/evaluation/scenario-report-coverage/run-04-prompt-0.4.3/lsass-access-without-dump/report.json) · [result](../docs/evaluation/scenario-report-coverage/run-04-prompt-0.4.3/lsass-access-without-dump/result.json) |
| sufficient-evidence | Original 0.3.3 output kept the encoded command unverified. | Later 0.4.3 output made the unsupported decoded-content claim. Corrective guidance requires static, non-executing inspection. | No accepted after generation is available. | [request](../docs/evaluation/scenario-report-coverage/run-04-prompt-0.4.3/sufficient-evidence/request.json) · [generated](../docs/evaluation/scenario-report-coverage/run-04-prompt-0.4.3/sufficient-evidence/generated-output.json) · [report](../docs/evaluation/scenario-report-coverage/run-04-prompt-0.4.3/sufficient-evidence/report.json) · [result](../docs/evaluation/scenario-report-coverage/run-04-prompt-0.4.3/sufficient-evidence/result.json) |

## Guardrails and limits

Structured validation rejects unknown facts, citations and MITRE IDs, but it is
not entailment checking for free-text summaries or recommendations. Sigma is
never described as matched without evaluated evidence. French and English must
retain identical facts and uncertainty. The remaining work is a reviewed paired
campaign using the frozen evaluation configuration (#42), followed by Khalid's
SOC wording sign-off. This document does not close S4-14 by itself.
