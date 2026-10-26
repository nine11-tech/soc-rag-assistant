# S2-08 Pilot Arbitration Register

All items below are **open**. No reviewer, SecOps decision, or date has been fabricated. The entries are questions for the team, not settled findings.

| ID | Case | Point to arbitrate | Evidence / competing interpretations | Proposed question | Status |
|---|---|---|---|---|---|
| A-01 | BM-001 | Meaning of benchmark `status=malicious` vs assistant conclusion `suspicious`, not confirmed | Manifest/gold label is `malicious`; reference requires “suspicious” and forbids confirmed compromise. The event proves encoded PowerShell with Word parent, not malicious intent/impact. | Is `status` the synthetic scenario ground-truth class, separate from the strongest answer justified by exposed evidence? If so, should field/name/docs make that distinction explicit? | Pending team/SecOps |
| A-02 | BM-001 | Macro inference | `ParentImage=...WINWORD.EXE` establishes recorded parentage only; no document or macro event. Reference title/wording mentions a macro. | Remove “macro” as a factual assertion and retain only as an unverified possible mechanism? | Pending team/SecOps |
| A-03 | BM-002 vs BM-001 | Semantics of `allowed_mitre` / `forbidden_mitre` | Both logs record PowerShell. BM-001 permits candidate `T1059.001`; BM-002 forbids it, apparently reflecting benign/adversarial status rather than behavior. Guide separates behavior from intent. | Should lists represent behavior mappings irrespective of intent, with confidence/status separate, or only adversarial mappings? Apply one rule consistently across cases. | Pending team/SecOps |
| A-04 | BM-001/BM-002 | ATT&CK corpus pinning | Guide/protocol request a version, but the benchmark README and these case records do not identify a pinned local ATT&CK corpus/version. | Which corpus/version and validation source should be fixed before accepting IDs and titles? | Pending team/SecOps |
| A-05 | BM-002 | Interpretation of signature/window/hash | Context declares signature valid and maintenance window; alert contains placeholder `<known_good_synthetic>`. None independently verifies package identity or authorization. | Confirm expected phrasing: context supports a plausible benign explanation, with deployment/package validation still required. | Pending team/SecOps |

## Resolution record

Leave decision, rationale, actual arbiter, and date blank until the authorized team/SecOps discussion occurs. Once resolved, record the source change separately and inspect `scripts/build_gold_benchmark.py` before regenerating gold; retain review fields and verify generated output/diff.
