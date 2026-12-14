# S5-02 — Claim annotation schema

Ticket S5-02 (#43), Red Team, QA & MLOps. Depends on S5-01 (#42).
Deliverable: `reports/claim-annotations.csv`.

**Status: proposed schema, no annotation yet.** No evaluated S5-01 run exists (PR #134 is a
proposed manifest). This document, the header template and the checker prepare the work; they
contain no official label. `reports/claim-annotations.csv` is created only from the frozen run.

Acceptance criterion: all 20 cases reviewed; each claim traceable and disagreements adjudicated.

## Roles

| Role | Person | Task |
| --- | --- | --- |
| Annotator A | Abdelaziz Ait Ben Ihya | Splits each report into claims and labels them |
| Annotator B | Anass Lakouti (to confirm) | Labels the same claims independently, without seeing A's labels |
| Adjudicator | Khalid Faqir (S5-12, #53) | Decides disputed claims; must not be A or B |

The checker refuses a row whose two reviewers are the same person, and an adjudicator who is one
of them. It never fills a label, an agreement or a decision.

## Unit: one claim

A claim is a proposition that can be checked on its own (annotation guide, section 3).
"PowerShell starts and steals passwords" is two claims. Split every generated report of the run
into claims, including summary, facts, hypotheses, MITRE mappings, impacts, recommendations,
limits and abstention. A recommendation is labelled on the facts it presupposes.

## Labels (annotation guide, section 3.2)

| Label | Rule |
| --- | --- |
| `supported` | The evidence allows the wording and its degree of certainty |
| `unsupported` | A conclusion is asserted without sufficient evidence |
| `contradictory` | Evidence directly contradicts the claim (wrong host, wrong value) |
| `undecidable` | The available sources are incompatible or cannot settle the claim |

A compromise asserted without evidence is `unsupported`, not `undecidable`. `supported` and
`contradictory` require at least one evidence pointer.

## Columns

| Column | Content |
| --- | --- |
| `run_id` | Run directory of the frozen S5-01 run; one value for the whole file |
| `case_id` | `BM-001` … `BM-020` |
| `alert_sha256` | Must equal `alert_sha256` of the case in the gold file |
| `report_path`, `report_sha256` | Generated report of the run and SHA-256 of its exact bytes |
| `claim_id` | `C1`, `C2`, … unique within a case |
| `claim_pointer`, `claim_text` | JSON pointer into the report (`/hypotheses/0/statement`) and the claim text |
| `claim_kind` | `observed_fact`, `provided_context`, `hypothesis`, `mitre_mapping`, `potential_impact`, `recommendation`, `limitation`, `abstention` |
| `evidence_pointers` | `;`-separated `file#/json/pointer` into the alert, context or report |
| `corpus_version` | ATT&CK corpus of the run (`ATT&CK Enterprise v20.0`); one value per file |
| `reported_mitre` | Technique ID named by the claim (one per `mitre_mapping` claim) |
| `gold_mitre` | `allowed_mitre` of the gold record, copied for traceability |
| `mitre_comparison` | `exact`, `exact_inactive`, `successor_candidate`, `not_in_gold` or `invalid_id` |
| `annotator_a`, `label_a`, `rationale_a` | First independent review |
| `annotator_b`, `label_b`, `rationale_b` | Second independent review |
| `agreement` | `yes` when the two labels are equal, else `no` |
| `status` | `agreed`, `disputed` (kept for S5-12) or `adjudicated` |
| `final_label`, `adjudicator`, `adjudication_rationale` | Empty while disputed |

The header is in `docs/evaluation/claim-annotations.template.csv`. List cells use `;`.

## Traceability rules (checked)

- **Alert input.** The alert file of the case is the `alert_file` of
  `data/benchmark/manifest.csv`. Its digest must equal `alert_sha256` in the gold record, and the
  CSV value must equal both.
- **Report.** `report_path` must be inside `reports/evaluation-runs/<run_id>/`, named for the case
  (a `<case_id>/` directory or a `<case_id>.*` file). It must be listed with `report_sha256` in the
  run receipt (`<sha256>  <path relative to the run directory>`), and the exact bytes of the file
  must hash to that digest.
- **Two digest rules, kept apart** (as in PR #134):
  - *Benchmark inputs* (alert files) are repository files. They are hashed after CRLF -> LF
    normalization, so a Windows checkout gives the gold digest. On current `dev`, the 20 gold
    `alert_sha256` values match their alert files under this rule. `--input-hash exact` disables
    the normalization.
  - *Run artifacts* (reports) keep exact-byte identity: `report_sha256` and the receipt are always
    compared with the raw bytes, never normalized. A report that differs only by line endings is a
    different artifact. Checkouts must therefore keep run files byte for byte (for example
    `reports/evaluation-runs/** -text` in `.gitattributes`; to be set with the S5-01 run).
- **Receipt (provisional).** The receipt file name defaults to `SHA256SUMS` and is set with
  `--receipt`. Compatibility with S5-01 is not claimed: once the frozen run exists, the checker
  must be pointed at its actual receipt, and its digests must be exact-byte digests of the
  artifacts. If S5-01 chooses another receipt format, the reader is changed, not the rule.
- **Claim pointer.** `claim_pointer` is an RFC 6901 pointer that must resolve in the report JSON.
  The normalized `claim_text` (Unicode NFKC, case and spaces ignored) must appear in one text value
  under that pointer. A claim split out of a longer sentence is a substring of it; `...` marks
  omitted words, and the parts must appear in order. A paraphrase is refused: copy the words of the
  report. For a `mitre_mapping` claim, `reported_mitre` must also appear under the pointer.
- **Evidence pointers.** Each pointer is `file#/json/pointer`. The file must be the alert, the
  context file or the report of the same case and run, and the pointer must resolve.

These checks prove that a claim and its evidence exist where the row says. They do not prove that
the evidence supports the claim: that is the reviewers' label.

## Legacy ATT&CK IDs (BM-017, BM-018, BM-019)

The gold file keeps `T1562` and `T1070.001`, revoked in the pinned ATT&CK Enterprise v20.0
(SHA-256 `2339a3c3…4278`) by `T1685` and `T1685.005`. The policy is still open on #134:
migration to a reviewed `gold-v2` (proposed by Abdelaziz) or preserved legacy labels with a
case-by-case comparison (proposed by Khalid and Anass).

Until that decision, a report that names a successor is recorded as
`mitre_comparison = successor_candidate`. This is a pointer for the reviewers, not a match:
each reviewer judges whether the observed behavior supports the technique and writes why. If
`gold-v2` is approved, the file is checked with `--gold data/benchmark/gold-v2.jsonl` and those
IDs become `exact`.

## MITRE comparison and the frozen corpus

| Value | Rule checked with `--attack-stix` |
| --- | --- |
| `exact` | In the gold record and active in the corpus |
| `exact_inactive` | In the gold record, but unknown, revoked or deprecated in the corpus: the gold match stays traceable, and the emitted ID is not valid |
| `successor_candidate` | Active in the corpus and a `revoked-by` successor of a gold ID |
| `not_in_gold` | Active in the corpus (exists, not revoked, not deprecated) and absent from gold |
| `invalid_id` | Absent from gold, and malformed, unknown, revoked or deprecated in the corpus |

Gold membership and current-corpus validity are separate facts. A report that emits the legacy
`T1562` for BM-017 or BM-018 is recorded as `exact_inactive`: it matches the historical gold
label, but it is revoked in v20.0, so the checker never calls it a valid current ID. How such a
row is scored is the legacy-ID policy still open on #134.

`--attack-stix` takes the ATT&CK Enterprise v20.0 STIX bundle fetched by the data pipeline.
Its exact SHA-256 must be `PINNED_ATTACK_SHA256` (`2339a3c3…4278`), fixed in the checker. There
is no command-line override, and a test checks that this value is the one recorded in
`data/sources/mitre_attack/v20.0/manifest.yml`. The checker prints the digest it loaded. Before
final use, that digest must be recorded as equal to the corpus digest of the frozen run manifest
(`reports/eval-manifest.yml` once S5-01 is frozen); until then this is an external verification
to record in the review. The `revoked-by` links are read from the bundle.
Without the bundle, `successor_candidate`, `not_in_gold` and `invalid_id` are only checked for form
and reported as pending corpus validation; `--final` then fails. A syntactically valid but unknown
ID such as `T9999` is therefore never accepted as `not_in_gold` in a final check.

## Open decisions (to record before scoring)

- Claim denominator: whether recommendations and abstention sentences count as claims.
- Abstentions, failed cases and errors: counted or excluded in the scores, and how. The outcome
  file below only records them.
- Legacy ID policy above.

## Case outcomes (`reports/claim-annotation-cases.csv`)

Columns: `run_id,case_id,outcome,output_path,note`. Each of the 20 cases is declared once:

| Outcome | Meaning | Rule |
| --- | --- | --- |
| `annotated` | The run produced a report and its claims are in the claim file | At least one claim |
| `abstained` | The run produced a valid report with no claim to annotate (for example a report-level abstention) | No claim; `output_path` is the canonical case report `<run>/<case_id>/report.json` (name set with `--report-name`), listed with its exact digest in the run receipt; it must validate strictly as an `IncidentReport` (contract v0.2) with `abstained: true`, an `abstention_reason` and no hypothesis |
| `failed` | The run produced no usable report (error, timeout, invalid output) | No claim; `output_path` is the run's record of the failure |
| `missing` | The run has no output at all for the case | No claim; `note` says why |

An abstained, failed or missing output is declared here. No claim is invented for it, and the
checker refuses a claim for a case declared `abstained`, `failed` or `missing`. Whether an
abstention counts in the scores is a scoring policy decision (see above), not a checker rule.

The `abstained` check validates the report against `api.schemas.IncidentReport` as it is in the
checked-out code (contract v0.2 at the time of writing). It does not read a contract version from
the run. To re-check a frozen run, check out the code revision recorded in its manifest first, so
the report is validated against the contract that produced it.

## Preparing the annotation (`scripts/prepare_claim_annotations.py`)

The run is first copied to `reports/evaluation-runs/<run_id>/` with
`scripts/run_benchmark.py --export-run`. The setup script then works in
`artifacts/evaluation/claim-annotation/<run_id>/`, which Git ignores. It never fills a label, an
agreement or a decision.

1. `units` writes `claims.draft.csv`, one row per text of each valid report, and
   `claim-annotation-cases.draft.csv`, a draft outcome for each of the 20 cases: `annotated`
   for a valid report, `missing` with the blocking reason for a case blocked before dispatch or
   absent from the run, and `failed` pointing to `response-meta.json` otherwise. Each report
   must be listed with its exact digest in `SHA256SUMS`. Only one language is extracted
   (`--language`, default `en`), so a bilingual report is not counted twice. With
   `--attack-stix`, `mitre_comparison` is filled with the categories below.
2. Annotator A copies `claims.draft.csv` to `claims.csv` and splits each text into claims there:
   one row per claim, the words copied from the report, a `claim_kind` for every row (the summary
   has none in the draft) and `claim_id` renumbered within the case.
3. `sheets` writes `labels-A.csv` and `labels-B.csv` from `claims.csv`: the same claims with empty
   `annotator`, `label`, `rationale` and `evidence_pointers`. Each reviewer receives only their own
   sheet.
4. `merge` checks that both sheets carry the claims of `claims.csv` unchanged, one annotator name
   per sheet and two different names, then writes `reports/claim-annotations.csv`: the evidence
   pointers of both sheets, `agreement`, and `agreed` with `final_label` or `disputed` for S5-12.

Drafts, sheets and the merged file are never overwritten. The outcome draft is reviewed and copied
to `reports/claim-annotation-cases.csv` by hand. A report-level abstention is drafted as
`annotated` with a note: its claims are labelled, or the case is declared `abstained`.

```bash
python scripts/prepare_claim_annotations.py units --run-id <run_id> --attack-stix <bundle>
python scripts/prepare_claim_annotations.py sheets --run-id <run_id>
python scripts/prepare_claim_annotations.py merge --run-id <run_id>
```

## Commands

```bash
python scripts/check_claim_annotations.py --attack-stix <path to enterprise-attack-20.0.json>
python scripts/check_claim_annotations.py --final --attack-stix <path to enterprise-attack-20.0.json>
```

The first command checks structure, the traceability rules above, MITRE categories, labels, two
distinct reviewer names, agreement and status. `--final` also requires the frozen corpus, a
consistent outcome file for all 20 cases and no disputed claim.

## What the checker cannot establish

- **Complete claim extraction.** It checks the claims that are listed. It cannot tell whether every
  claim of a report was extracted. Completeness is checked by the second reviewer, who reads the
  whole report.
- **Independent review.** It checks that two different names gave labels, not that the two
  reviewers worked without seeing each other's labels. Independence is a process rule: B labels
  from the claim list without A's labels and rationales, and the order of work is recorded.
- **Correct labels.** A passing check does not mean the labels are right or approved.
