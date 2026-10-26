# S2-08 Pilot Review Report

## Scope and status

Draft application of `docs/evaluation/annotation-guide.md` v0.1 to S2-07 cases BM-001 and BM-002. Sources inspected: evaluation protocols, benchmark README/manifest/gold, each alert/context/reference file, and `scripts/build_gold_benchmark.py`. The two annotations are analyst work products for team review, not human-reviewed ground truth. Double review and SecOps adjudication remain pending. S2-08 remains open.

## Findings

| Case | Consistent evidence | Discrepancy / limitation | Status |
|---|---|---|---|
| BM-001 | Alert fields agree with generated gold values. Candidate `T1059.001`; no impact evidence. | Reference says “macro” in title/phrasing, but only `WINWORD.EXE` parent is observed; macro is unproven. Manifest label is `malicious`, while expected conclusion/reference require “suspicious, not confirmed.” Hash and payload are placeholders. | Draft; label semantics and macro wording need team decision/correction. |
| BM-002 | Alert fields and context strings agree with gold; context is explicitly separate from alert. | Hash is `<known_good_synthetic>`, not a real known-good digest. Signature/window are declared context, not independently verified. Manifest forbids `T1059.001` despite observed PowerShell, unlike BM-001. | Draft; MITRE list policy needs team decision. |

## Integrity and pointers

`build_gold_benchmark.py` constructs evidence from the JSON alert array and records pointers rooted at `#/0/Event/...`; it copies `provided_context` from the context JSON. It normalizes CRLF to LF before hashing. It also derives conclusion status and MITRE lists from the manifest, and limitations from the reference’s `Uncertainties` section. Therefore changing a reference or manifest can change regenerated gold fields. No benchmark source was edited and gold was not regenerated.

The exact field pointers and copied values in both gold records were checked against the alert JSON. The reference files’ shorthand pointers such as `/Event/EventData/...` omit the outer event array and should be corrected in a future source change. The supplied gold alert hashes match the builder’s LF-normalized hash method (verified in this review workflow).

Placeholders are deliberately treated as non-evidence of real content/reputation: BM-001 `<synthetic_b64>` and `SHA256=<synthetic>`; BM-002 `<known_good_synthetic>`. They are fixture markers, not real payloads or hashes.

## Required team/SecOps decisions

See `arbitration-register.md`. Most important: define label semantics for BM-001 and whether MITRE allow/deny lists describe observed technical behavior or adversarial behavior. No answer is assumed here.

## Verification status

The user ran `py -m pytest tests/test_benchmark_cases.py tests/test_gold_benchmark.py -v` in their Windows terminal with Python 3.12.7 and reported **102 passed in 0.99s**. This is user-provided test evidence, not a test run performed in this review environment. A PowerShell structural check in the review environment resolved every evidence pointer/value for both gold entries and recomputed both alert hashes using CRLF-to-LF normalization; both passed (7 evidence items per alert). `git diff --check` passed for tracked changes, and a separate trailing-whitespace check passed for the pilot files. These checks do not establish human agreement, correctness of scenario labels, or ATT&CK version validity. The ATT&CK corpus/version is not pinned in these source materials; mapping validation remains pending.
