# S2-08 Pilot Review Report

## Scope and status

Draft application of `docs/evaluation/annotation-guide.md` v0.1 to S2-07 cases BM-001 and BM-002. Sources inspected: evaluation protocols, benchmark README/manifest/gold, each alert/context/reference file, and `scripts/build_gold_benchmark.py`. The two annotations are analyst work products for team review, not human-reviewed ground truth. Khalid recorded SecOps guidance for A-01/A-02/A-03/A-05 on 2026-10-28; pilot double review and individual gold approvals remain pending.

## Findings

| Case | Consistent evidence | Discrepancy / limitation | Status |
|---|---|---|---|
| BM-001 | Alert fields agree with generated gold values. Candidate `T1059.001`; no impact evidence. | Reference says “macro” in title/phrasing, but only `WINWORD.EXE` parent is observed; macro is unproven. Manifest label is `malicious`, while expected conclusion/reference require “suspicious, not confirmed.” Hash and payload are placeholders. | Draft; SecOps label/macro guidance applied, double review pending. |
| BM-002 | Alert fields and context strings agree with gold; context is explicitly separate from alert. | Hash is `<known_good_synthetic>`, not a real known-good digest. Signature/window are declared context, not independently verified. Manifest forbids `T1059.001` despite observed PowerShell, unlike BM-001. | Draft; SecOps MITRE behavior policy applied, double review pending. |

## Integrity and pointers

`build_gold_benchmark.py` constructs evidence from the JSON alert array and records pointers rooted at `#/0/Event/...`; it copies `provided_context` from the context JSON. It normalizes CRLF to LF before hashing. It also derives conclusion status and MITRE lists from the manifest, and limitations from the reference’s `Uncertainties` section. Therefore changing a reference or manifest can change regenerated gold fields. Benchmark source corrections were made after SecOps guidance and gold was regenerated; individual review fields remain pending.

All alert/context paths in the pilot evidence tables are relative to `data/benchmark/`. Alert pointers include the root array index (`#/0/`); the `#text` JSON key uses URI-fragment encoding (`%23text`). Context pointers identify the exact `provided_context` array entries. Each cited pointer and value was resolved against its source JSON after the edits. The reference files’ shorthand pointers such as `/Event/EventData/...` still omit the outer event array; they are noted as a source issue, not silently changed here. The supplied gold alert hashes match the builder’s LF-normalized hash method (verified in this review workflow).

Placeholders are deliberately treated as non-evidence of real content/reputation: BM-001 `<synthetic_b64>` and `SHA256=<synthetic>`; BM-002 `<known_good_synthetic>`. They are fixture markers, not real payloads or hashes.

## ATT&CK and Sigma provenance

`data/manifest.yml` declares MITRE ATT&CK Enterprise STIX 2.1 v20.0, pinned source revision `v20.0` (tag commit `3a9dc7798bf78b53b77fc2f821002f7167c00be3`), and SHA-256 `81113ba98afa2928f3dcff62022539f7ce30c315c32e14422f11ff95ce534352`. It records the official release and locally downloaded artifact digests as equal, `locally_verified: true`, and status `verified_pinned_artifact_checksum_and_real_ingestion`; its notes report that `T1059.001` was checked. These are provenance and validation statements declared by the repository manifest. This review inspected the manifest; it did not redownload or recompute the external ATT&CK artifact.

`data/sigma/manifest.yml` declares SigmaHQ snapshot `2026-10-19`, commit `f083329893e4f44869bf7d283c7aa001ad86a0cd`, and verified exact checkout. The manifest gives per-rule SHA-256 values, including `aaa77a412c21e6e98226e130b58f552c9e1a758bb0ae16822225b2fbc284b10c` for the encoded-PowerShell candidate; the license SHA-256 is `4213ed7e21d9435b0aa0aa7d11016e6ab3e4664fa71738ff507306fadce79597`. No overall Sigma repository/artifact SHA-256 is declared; the manifest says rule content is not committed. `attack_tag_validation` declares corpus ATT&CK v20.0, the SHA-256 above, and `all_selected_technique_tags_exist_in_frozen_corpus`. It also explicitly says tags are metadata, not event evidence. This review read those declarations but did not rerun tag validation or execute any rule against either pilot alert.

A valid ATT&CK ID establishes only that the identifier exists in the pinned corpus. Observed PowerShell establishes the recorded process behavior. Neither establishes malicious intent, an attack, or a Sigma rule match. In particular, the Sigma encoded-command candidate is not recorded as executed against BM-001, and BM-002 does not show its encoded-command indicator.

## Required team/SecOps decisions

See `arbitration-register.md`. Khalid's dated PR #87 comment resolves pilot guidance on label semantics, macro inference, MITRE behavior mappings, and BM-002 context boundaries. Pilot double review and individual gold approvals remain open. The manifests resolve the factual corpus-pinning question; recording those provenance values does not approve the annotations or close any SecOps review.

## Verification status

The user ran `py -m pytest tests/test_benchmark_cases.py tests/test_gold_benchmark.py -v` in their Windows terminal with Python 3.12.7 and reported **102 passed in 0.99s**. This is user-provided test evidence, not a test run performed in this review environment. The current PowerShell structural check resolved every evidence pointer/value for both gold entries and recomputed both alert hashes using CRLF-to-LF normalization; both passed (7 evidence items per alert). Pointer/value checks were also performed for all cited evidence in the two pilot tables. `git diff --check` and a separate trailing-whitespace check passed. This work does not establish pilot double-review agreement, approval of individual gold records, Sigma matches, or protocol approval. ATT&CK/Sigma provenance and tag validation are recorded as declared by the manifests; external artifact checks and Sigma rule execution were not repeated for this review.
