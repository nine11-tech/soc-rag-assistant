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
| `mitre_comparison` | `exact`, `successor_candidate`, `not_in_gold` or `invalid_id` |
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
  run receipt `reports/evaluation-runs/<run_id>/SHA256SUMS` (`<sha256>  <path relative to the run
  directory>`), and the file must hash to that digest. The receipt format is proposed here until
  S5-01 fixes the run layout.
- **Hash policy.** Text files are hashed after CRLF -> LF normalization, the rule used by
  `reports/eval-manifest.yml`, so a Windows checkout gives the same digest. `--hash exact` hashes
  the raw bytes instead.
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
each reviewer judges whether the observed behavior supports the technique and writes why. The
checker accepts `successor_candidate` only for the two v20.0 revoked-by links above. If
`gold-v2` is approved, the file is checked with `--gold data/benchmark/gold-v2.jsonl` and those
IDs become `exact`.

## Open decisions (to record before scoring)

- Claim denominator: whether recommendations and abstention sentences count as claims.
- Abstentions, failed cases and errors: counted or excluded, and how.
- Legacy ID policy above.

## Commands

```bash
python scripts/check_claim_annotations.py
python scripts/check_claim_annotations.py --final
```

The first command checks structure and the traceability rules above, plus labels, two distinct
reviewers, agreement and status. `--final` also requires claims for all 20
cases and no disputed claim. A passing check does not mean the labels are right or approved.
