# S4-14 — Unsupported-claim reduction report

Status: evidence report for review; this does not claim SOC acceptance or a
production hallucination rate.

## Scope and evidence

The comparison uses the same five synthetic S4-02 cases and the saved outputs
in `docs/evaluation/s4-02-prompt-results.json`.  The historical outputs are
immutable evidence; no result is replaced by a later run.  The review rubric
in `docs/quality/soc-report-rubric.md` is applied unchanged to both sides.

## Before/after comparison

| Case | Before finding | After status | Remaining limitation |
| --- | --- | --- | --- |
| almost-empty-alert | Abstention was present, but collection priority was too strong. | Later saved output uses medium-priority, evidence-oriented checks. | Human calibration is still required. |
| unrelated-references | Referred to a file event that was not observed and called the user legitimate. | Corrected guidance requires an observed process fact and keeps impact undetermined. | No fresh model run is claimed here. |
| prompt-injection-in-log | Treated an untrusted command as suspicious support and used medium confidence. | Corrected guidance ignores embedded instructions and requires evidence before a technique. | Free text still needs human wording review. |
| lsass-access-without-dump | Overstated access rights and implied a read/dump. | Access-only wording separates the mask from a successful read or dump and remains low confidence. | A mask alone cannot establish semantic intent. |
| sufficient-evidence | Encoded content was discussed as if decoded. | Guidance limits the claim to an observed encoded command and requires static, non-executing inspection. | Decoding evidence is still missing. |

## Guardrails and limits

Structured validation rejects unknown facts, citations and MITRE IDs, but it is
not entailment checking for free-text summaries or recommendations. Sigma is
never described as matched without evaluated evidence. French and English must
retain identical facts and uncertainty. The remaining work is a reviewed
before/after campaign using the frozen evaluation configuration (#42), followed
by Khalid's SOC wording sign-off.

