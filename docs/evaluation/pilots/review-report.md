# S2-08 Pilot Review Report

Source-pin update (2026-11-28): This report preserves the ATT&CK checksum and
tag commit recorded during its original review. The current v20.0 pin is in
`data/manifest.yml` and `data/sources/mitre_attack/v20.0/manifest.yml`.

## Scope and status

Draft application of `docs/evaluation/annotation-guide.md` v0.1 to S2-07 cases BM-001 and BM-002. Sources inspected: evaluation protocols, benchmark README/manifest/gold, each alert/context/reference file, and `scripts/build_gold_benchmark.py`. The pilot annotations remain analyst work products pending independent double review. At `HEAD` `8bca211`, both pilot files say no independent review has occurred and contain no second-review judgment or resolution record. Khalid's A-01/A-02/A-03/A-05 policy guidance is recorded in the arbitration register; it is not evidence of that second review. His later SecOps review approved all 20 gold entries on 2026-10-28, but does not constitute the pending double review of these pilot annotations or approval of the metrics protocol.

## Findings

| Case | Consistent evidence | Discrepancy / limitation | Status |
|---|---|---|---|
| BM-001 | Alert records encoded PowerShell with `WINWORD.EXE` as parent. Khalid's approved gold review states that the PowerShell image/command support the `T1059.001` behavior mapping; the scenario label remains separate from the evidence-bounded conclusion. | The earlier draft's “macro” implication and label/mapping wording have been corrected. Macro execution, compromise, and impact remain unproven; hash and payload are placeholders. | Draft; guidance and gold review recorded; independent pilot double review pending. |
| BM-002 | Alert records PowerShell; supplied context is represented separately. `T1059.001` is allowed as observed behavior, without implying an attack. | The earlier manifest/gold denial of `T1059.001` has been corrected. `<known_good_synthetic>` is a placeholder; signature and maintenance window are supplied context, not independently verified log facts. | Draft; guidance and gold review recorded; independent pilot double review pending. |

## Integrity and pointers

`build_gold_benchmark.py` constructs evidence from the JSON alert array and records pointers rooted at `#/0/Event/...`; it copies `provided_context` from the context JSON. It normalizes CRLF to LF before hashing. It also derives conclusion status and MITRE lists from the manifest, and limitations from the reference’s `Uncertainties` section. Therefore changing a reference or manifest can change regenerated gold fields. Benchmark source corrections were made after SecOps guidance, then the gold was regenerated and reviewed by Khalid. All 20 gold review records are approved; the independent double review of the two pilot annotations remains pending.

All alert/context paths in the pilot evidence tables are relative to `data/benchmark/`. Alert pointers include the root array index (`#/0/`); the `#text` JSON key uses URI-fragment encoding (`%23text`). Context pointers identify the exact `provided_context` array entries. Each cited pointer and value was resolved against its source JSON after the edits. The reference files’ shorthand pointers such as `/Event/EventData/...` still omit the outer event array; they are noted as a source issue, not silently changed here. The supplied gold alert hashes match the builder’s LF-normalized hash method (verified in this review workflow).

Placeholders are deliberately treated as non-evidence of real content/reputation: BM-001 `<synthetic_b64>` and `SHA256=<synthetic>`; BM-002 `<known_good_synthetic>`. They are fixture markers, not real payloads or hashes.

## ATT&CK and Sigma provenance

`data/manifest.yml` declares MITRE ATT&CK Enterprise STIX 2.1 v20.0, pinned source revision `v20.0` (tag commit `3a9dc7798bf78b53b77fc2f821002f7167c00be3`), and SHA-256 `81113ba98afa2928f3dcff62022539f7ce30c315c32e14422f11ff95ce534352`. It records the official release and locally downloaded artifact digests as equal, `locally_verified: true`, and status `verified_pinned_artifact_checksum_and_real_ingestion`; its notes report that `T1059.001` was checked. These are provenance and validation statements declared by the repository manifest. This review inspected the manifest; it did not redownload or recompute the external ATT&CK artifact.

`data/sigma/manifest.yml` declares SigmaHQ snapshot `2026-10-19`, commit `f083329893e4f44869bf7d283c7aa001ad86a0cd`, and verified exact checkout. The manifest gives per-rule SHA-256 values, including `aaa77a412c21e6e98226e130b58f552c9e1a758bb0ae16822225b2fbc284b10c` for the encoded-PowerShell candidate; the license SHA-256 is `4213ed7e21d9435b0aa0aa7d11016e6ab3e4664fa71738ff507306fadce79597`. No overall Sigma repository/artifact SHA-256 is declared; the manifest says rule content is not committed. `attack_tag_validation` declares corpus ATT&CK v20.0, the SHA-256 above, and `all_selected_technique_tags_exist_in_frozen_corpus`. It also explicitly says tags are metadata, not event evidence. This review read those declarations but did not rerun tag validation or execute any rule against either pilot alert.

A valid ATT&CK ID establishes only that the identifier exists in the pinned corpus. Observed PowerShell establishes the recorded process behavior. Neither establishes malicious intent, an attack, or a Sigma rule match. In particular, the Sigma encoded-command candidate is not recorded as executed against BM-001, and BM-002 does not show its encoded-command indicator.

## Required team/SecOps decisions

See `arbitration-register.md`. Khalid's recorded guidance resolves label semantics, macro inference, observed PowerShell mappings, and BM-002 context boundaries. His approved BM-001 gold review explicitly confirms `T1059.001` as a behavior mapping supported by the PowerShell image/command. The gold reviews are approved; the remaining S2-08 review step is for an independent reviewer to review both pilot annotations and record reviewer/date, judgments, any disagreements, and their resolution. Approval of the metrics protocol also remains pending. The manifests record corpus pins; this report did not redownload the ATT&CK artifact or rerun Sigma tag validation.

## Verification status

The colleague's review reports the following checks; these results are attributed to that review and were not executed by the author of this documentation correction:

- The generator was rerun in an isolated container and produced output identical to the committed gold.
- Targeted tests: **103 passed**.
- Suite after a test merge with `dev`: **673 passed, 1 skipped**, with `ruff` and `mypy` reporting no errors under Linux/Python 3.12.

The paragraph below records the earlier local verification workflow and its environment limitations; its inability to run the generator does not describe the colleague's isolated-container run.

The user reports **103 passed in 3.32s** in their local environment; the command was not supplied, so this is user-provided evidence and is not represented as a test run here. The user also reports `git diff --check` passed; it passed again in this environment. A PowerShell comparison against `HEAD` confirmed that all 20 `secops_review` objects are strictly identical by `case_id`; all 20 remain approved by Khalid, dated 2026-10-28. A source-parity check confirmed all 20 gold status, allowed-MITRE, and recommendation fields match the manifest, including BM-001. Relative to `HEAD`, only the BM-001 manifest/reference recommendation inputs changed, and the corresponding gold recommendation changed to match; no other gold record changed. The generator itself could not be executed here because `py` reports `No installed Python found`, so this is a diff- and source-based parity check, not a fresh generator run. The pilot second review remains unrecorded. Pinned Sigma YAML files are absent, so the real-rule normalization test is skipped by its guard and no Sigma rule match is asserted. This review does not establish protocol approval.
