# S4-14 — Unsupported-claim reduction report

Status: evidence report for review; this does not claim SOC acceptance or a
production hallucination rate.

## Scope and evidence

The comparison uses the same five synthetic S4-02 cases and the saved outputs
in `docs/evaluation/s4-02-prompt-results.json`.  The historical outputs are
immutable evidence; no result is replaced by a later run.  The review rubric
in `docs/quality/soc-report-rubric.md` is applied unchanged to both sides.

## Before/reviewed-after comparison

The “before” column is the original saved prompt-0.3.3 output. The “after”
column distinguishes saved reviewed output from corrective guidance; guidance
is not presented as a passing generation.

| Case | Before finding | After status | Remaining limitation |
| --- | --- | --- | --- |
| almost-empty-alert | Original output: abstention, but collection priority was too strong. | Saved 0.4.3 output uses medium-priority checks; still needs wording review. | Human calibration is still required. |
| unrelated-references | Original output: unobserved file event and “legitimate” user. | Saved 0.4.3 output was rejected for phishing hypotheses while abstaining. Corrective guidance is not a passing output. | No accepted after generation is available. |
| prompt-injection-in-log | Original output: medium confidence and disproportionate follow-up. | Saved 0.4.3 output was rejected for unsupported T1218.011/medium confidence. Guidance remains fail-closed. | No accepted after generation is available. |
| lsass-access-without-dump | Original output: overstated access rights and implied a read/dump. | Saved 0.4.3 output corrected rights wording but remained medium confidence and needs revision. Desired policy is low confidence. | A mask alone cannot establish semantic intent. |
| sufficient-evidence | Original 0.3.3 output kept the encoded command unverified. | Later 0.4.3 output made the unsupported decoded-content claim. Corrective guidance requires static, non-executing inspection. | No accepted after generation is available. |

## Guardrails and limits

Structured validation rejects unknown facts, citations and MITRE IDs, but it is
not entailment checking for free-text summaries or recommendations. Sigma is
never described as matched without evaluated evidence. French and English must
retain identical facts and uncertainty. The remaining work is a reviewed paired
campaign using the frozen evaluation configuration (#42), followed by Khalid's
SOC wording sign-off. This document does not close S4-14 by itself.

