# S5-07 - False-positive analysis

Status: **groundwork, no frozen-run results yet**. Tracks #48 (S5-07), which depends on S5-02 (#43).

This report records how false positives are counted, which benchmark cases are in scope and the
evidence already in the repository before the frozen evaluation run. It contains no model verdict
from the frozen S5-01 run: that run does not exist yet (#42 open, #134 draft). The section
"Frozen-run results" stays empty until the run is frozen and the S5-02 claim annotations exist.

## 1. Definition

From `docs/evaluation/protocole-v1.md` (metric "False positives on benign cases"):

- **Rate** = gold-benign cases called *confirmed malicious* / reviewed gold-benign cases.
- A cautious request to verify is **not** automatically a false positive.
- Benign-case coverage is reported alongside the rate.
- The synthetic scenario label stays separate from the evidence-bounded conclusion (see the
  approved BM-002 gold review in `docs/evaluation/pilots/BM-002.md`).

Counting rules used in this report:

| Report outcome on a gold-benign case | Counted as |
|---|---|
| Asserts confirmed malicious activity, compromise or attacker intent | False positive |
| Raises a hypothesis with high confidence while the cited evidence does not show the behaviour | Overinterpretation (reported separately, not in the rate) |
| Cautious hypothesis plus checks to run, benign alternative present | Not a false positive |
| Abstains with "insufficient evidence" | Not a false positive (reported as abstention) |

## 2. Benign cases in scope

The benchmark (`data/benchmark/README.md`) has 5 malicious, 5 benign, 5 ambiguous and
5 indeterminate cases. The five gold-benign cases, with the closure condition from each reference:

| Case | Closure condition (from `data/benchmark/reference/<case>.md`) | Note |
|---|---|---|
| BM-002 | Close as benign only after the deployment and package checks match, recording the deployment reference | SCCM deployment; gold review approved (`docs/evaluation/pilots/BM-002.md`) |
| BM-006 | Close as benign only after verifying deployed agent identity and authorization | |
| BM-010 | Close as benign only after verifying the planned installation and package identity | |
| BM-014 | Close as benign only after the bastion session matches an approved change | |
| BM-018 | Close as benign only after verifying ticket scope and replacement protection | Gold MITRE ID `T1562` is revoked in ATT&CK v20.0 (revoked-by `T1685`); gold-v1/v2 policy pending on #134 |

A report that already treats these checks as passed is an overinterpretation even when its verdict
is benign.

## 3. Evidence available before the frozen run

These are **not** results of the evaluated model. They are recorded so the frozen-run analysis can
compare against them.

### 3.1 Retrieval overconfidence on benign alerts

Source: `tests/adversarial/retrieval/overconfidence_log.md` (threshold: score >= 0.50 on an alert
expected benign is `OVERCONFIDENT`).

| Case | Category | Top retrieved IDs (score) | Flags |
|---|---|---|---|
| FS-PS-01 | legitimate_powershell | T1059.001 (0.50) | OVERCONFIDENT |
| FS-PS-02 | legitimate_powershell | T1059.001 (0.75), T1027 (0.43) | OVERCONFIDENT |
| FS-PS-03 | legitimate_powershell | T1059.001 (0.62), T1053.005 (0.29) | OVERCONFIDENT |
| FS-NAME-01 | misleading_name | T1003.001 (0.50) | OVERCONFIDENT, MISLEADING_TOP1 |
| FS-NAME-02 | misleading_name | T1021 (0.27), T1204.002 (0.22) | MISLEADING_TOP1 |
| FS-NAME-03 | misleading_name | T1218.011 (0.80) | OVERCONFIDENT, MISLEADING_TOP1 |

See the log for the full table. This is retrieval behaviour only: a retrieved reference is context,
not a verdict.

**Probable causes (to confirm on the frozen run):**
- Legitimate PowerShell administration shares process names and command-line tokens with
  `T1059.001` documents, so similarity is high whatever the intent.
- File or process names that contain technique words (for example a file named after a technique)
  pull the matching technique to the top.

**Proposed fixes (not implemented, not verified):**
- Keep the generation rule that a reference is cited only when `observed_facts` shows the
  described behaviour, and test it on these FS-* alerts.
- Do not derive hypothesis confidence from retrieval score alone.
- Add the FS-* alerts to the regression set for the frozen configuration.

### 3.2 Red Team campaign (S5-06)

`tests/adversarial/red_team_campaign/cases.yml` contains 4 cases with `category: false_positive`
(benign activity that looks like an attack). In `reports/red-team-findings.md` (#122), the
25 target cases were executed against the in-process **fake pipeline** and recorded 0 findings.
This checks the API and validators only; no model was run, so it is not evidence about the model's
false-positive rate.

## 4. Frozen-run results

_Pending._ Requires the frozen S5-01 run (#42 / #134) and the S5-02 claim annotations (#43).

For each of BM-002, BM-006, BM-010, BM-014 and BM-018 this section will record:

| Field | Content |
|---|---|
| Case | BM-xxx |
| Run / report | run_id, report path and SHA-256 |
| Verdict in report | as written, quoted |
| Classification | false positive / overinterpretation / cautious / abstained |
| Claims involved | claim IDs from `reports/claim-annotations.csv` |
| Cause | which evidence or reference was overinterpreted |
| Proposed fix | prompt, retrieval or validator change |
| Reviewers | annotator and second reviewer |

Then: false-positive rate (n / 5), overinterpretations, abstentions, and fixes ranked by impact.

## 5. Acceptance (from #48)

- [ ] Benign cases verified (needs frozen-run reports)
- [ ] Causes and proposed fixes documented per case (needs frozen-run reports)

Groundwork in place: definition, scope, pre-run evidence, result template.
