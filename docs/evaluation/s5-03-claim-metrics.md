# S5-03: preparing claim-level metrics

Issue #44 requests `reports/metrics.json`; this tool prepares its calculation but
creates no result by default. The protocol in `protocole-v1.md` is proposed, and
#42/#134, the receipt layout, annotation process and scoring policies are not
approved. All output of this tool is `provisional_not_official`; it never decides
that the project met the target. No fixture or CI result represents a campaign.

## Inputs and command

Use S5-02's exact claim CSV and 20-case outcomes CSV described in
[claim-annotation-schema.md](claim-annotation-schema.md), including a reviewed
label for every claim, a third-party adjudication for disagreements, an outcome
for every case and a run receipt listing exact report-byte hashes. An annotated
outcome's `output_path` must equal its rows' report path. The checker validates
source alert hashes, report hashes, pointers, evidence, reviewers, duplicates and
MITRE categories; it cannot establish semantic correctness, complete extraction
or independent review. Its frozen-corpus checks are pending without the pinned
STIX bundle. Compare that bundle with the eventual approved run manifest.

The required coverage JSON supplements, rather than replaces, the S5-02 outcomes:

```json
{
  "run_id": "synthetic-example",
  "language": "en",
  "configuration": {"description": "synthetic example; no real run"},
  "cases": [
    {"case_id": "BM-001", "category": "abstention", "reason": "synthetic example"}
  ]
}
```

This snippet illustrates the shape only: the input must list all 20 IDs exactly
once. Categories are `annotated`, `abstention`, `failed`, `missing`, `blocked`
and `excluded`. `annotated` corresponds to S5-02 `annotated`, and `abstention`
corresponds to `abstained`;
`failed` corresponds to `failed`; the remaining categories correspond to
`missing`. A failed, missing, blocked or excluded case needs a reason, and
S5-02's own evidence rules still apply. An abstained outcome has no claim rows;
the checker validates its case-specific report, receipt digest and report-level
abstention. Its quality is not assessed. Supply the configuration's manifest revision,
exact byte hash and runtime identities in the configuration object when known;
they are declarations, not verified by this tool. Use one file per language and
run. A pointer explicitly naming the other language is rejected; neutral or
parent pointers cannot establish language, so independent review is required.

```bash
python scripts/calculate_claim_metrics.py --root . \
  --annotations path/to/claim-annotations.csv \
  --outcomes path/to/claim-annotation-cases.csv \
  --coverage path/to/coverage.json \
  --undecidable exclude --attack-stix path/to/enterprise-attack-20.0.json \
  --output path/to/new-provisional-metrics.json
```

All paths passed to the command are relative to the working directory unless
absolute; `--root` locates benchmark inputs and run artifacts for the checker.
The output must not exist: it is opened exclusively and never overwrites a
previous result. `--undecidable` can be omitted; then H_claim, H_alert and the
threshold comparison are null. `exclude` and `count_as_error` are alternative
caller-selected exploratory policies, not approval. Use synthetic inputs and a
temporary destination for tests; do not create `reports/metrics.json` until the
team has approved the real run, annotations, decisions and destination.

## Arithmetic and limits

All listed claim kinds are included in this provisional calculation; the team
must approve the claim population, including recommendations and abstentions.
Let S/U/C/D be the final supported/unsupported/contradictory/undecidable counts.
For `exclude`, H_claim = (U+C)/(S+U+C); for `count_as_error`, it is
(U+C+D)/(S+U+C+D). The latter is a conservative diagnostic, not proof that D is
hallucinated. D_rate = D/(S+U+C+D). H_conservative is (U+C+D)/(S+U+C+D).
A zero denominator yields null, never zero. Counts and exact numerator/denominator
are preserved; displayed numeric values are convenience approximations.

H_alert is affected scorable responses / scorable responses, counting each case
once. Under the current input contract, only `annotated` cases count as scorable;
`abstention` cases are excluded because neither the coverage supplement nor the
checker records a review of abstention quality. Checker validation of the report
and receipt is not a quality judgment. `abstention_quality` is `not_assessed`;
no justified/excessive/unresolved classification is inferred. If there are no
annotated cases, H_alert is not calculable. An affected response has U or C, and
under `count_as_error` also D; when D is excluded, a D-only reviewed response
remains in the alert denominator. The supplement distinguishes abstentions,
failed cases, blocked cases, missing outputs and exclusions. It reports their
counts and abstention frequency over the fixed 20 planned cases, not abstention
quality. A future reviewed-abstention contract and policy would require review.
The current [#146 technical plan](s5-09-evidence-inventory.md) has 20 planned cases, 13
technically eligible and seven blocked: BM-005, BM-013 and BM-017 are
multi-event; BM-001, BM-002, BM-014 and BM-018 lose essential evidence in the
submitted representation. This plan is not a record of execution or a freeze
decision. The checker requires the full 20-case inventory, and the calculator
uses that validated planned inventory as the abstention-frequency denominator;
it does not use 13 eligible cases or establish that this population is approved
for a particular run. Report the eligible and blocked counts separately. A
different planned population requires a reviewed contract change. A strict `<5%` comparison uses
integer arithmetic (`numerator * 20 < denominator`) and is diagnostic only;
`official_target_pass` is always null. Complete reviewed populations, approved
policy and separate language results remain human acceptance prerequisites.

Results include source CSV/configuration/receipt and report identities, label
and review counts, per-case claim counts and the coverage supplement. Exact
semantic duplicate paraphrases may have different text or pointers; the tool
only detects duplicate IDs and exact normalized text at the same pointer.
Independent review must confirm extraction and deduplication. Future work must
reconcile the final receipt, frozen runtime/configuration, exclusions, legacy
ATT&CK policy and undecidable/claim-kind rules before official metrics are made.
