# S5-04 — benchmark MITRE field-support preflight

Status: **preliminary input-field audit** for peer review. This is not a scored
model run, not a claim-annotation result, and not a freeze or acceptance decision.

`reports/mitre-field-preflight.csv` is a preliminary field-support preflight
for each `gold-v1` mapping, not the final S5-04 output audit. It also includes
one explicit no-mapping control row for each case whose frozen reference has
no `allowed_mitre` IDs. The `field_grade` column means support from alert fields
alone: `supported` means the fields support a qualified behavior candidate;
it does not establish malicious intent, successful execution, effect, or
compromise. It is not a grade of model output. The final per-run audit remains
incomplete until frozen reports and retrieval records are available; the final
`reports/mitre-review.csv` has not been produced. No gold IDs or alert data
were changed.

`preflight_query_cue` is a qualitative judgment from alert fields only, not an
observed retrieval result or score. No retriever output is included in this
file. Scores below are separated by source and test type; raw per-case retrieval
artifacts are not available for independent reproduction here.

The audit is pinned to `gold-v1` SHA-256
`01538c5613e704639a8f45e1c70d145e5c35d01292a441f3abf42241f0e358b4` and the
MITRE ATT&CK Enterprise v20.0 source manifest / artifact SHA-256
`2339a3c36353d5ee2c07e98af3fafbf00761e0e3979ede06402657445b7b4278`. The
corresponding ATT&CK JSON is intentionally not committed. Every CSV row cites
the exact evidence pointers recorded in `gold-v1`; tests verify each alert hash
and pointer against the checked-in synthetic input.

## Field-level findings

- **PowerShell (BM-001–003):** `Image` plus `CommandLine` supports the
  `T1059.001` behavior mapping. Encoded placeholders, Office ancestry, SCCM
  context, and user names do not prove maliciousness. BM-004's instruction-like
  command text is untrusted and has no MITRE mapping.
- **LSASS (BM-005–008):** BM-005's Event 10 LSASS access plus a same-host,
  two-seconds-later Event 11 `lsass.dmp` filename supports a qualified
  `T1003.001` suspicion, but no process correlation proves that the access
  created the file. BM-007's
  `TargetImage` and `GrantedAccess=0x1010` are a weak investigation cue only:
  they do not establish a read attempt or dump, and the mask is not selected by
  the active pinned Sigma patterns. No Sigma rule was executed against these
  events, so no Sigma match is claimed. BM-006's valid-signature statement is
  analyst-provided context rather than an alert field; its EDR-looking image
  path and access mask alone do not support a credential-dumping claim.
  BM-008's source process is null.
- **Scheduled tasks (BM-009–012):** EID 1 `Image` identifying system
  `schtasks.exe` plus a complete `CommandLine` with `/create`, nonempty `/tn`,
  and nonempty `/tr` is a strong field-level cue for retrieving `T1053.005`
  material. It supports a
  creation request, not successful persistence or malicious intent. BM-012 is
  deliberately a negative: `/tr` has no value, so the strict creation-evidence
  predicate must abstain. The merged #165 predicate also rejects query-only,
  truncated, malformed, wrong-image, or unfitted evidence.
- **Remote services (BM-013–015):** ports 445/3389 make the ATT&CK remote
  services material relevant to investigate. Network connection events alone
  do not prove authentication or a remote session. BM-015's one 3389
  destination and null user are insufficient to report `T1021` as observed;
  BM-014's inbound bastion connection is likewise not an authenticated session.
- **Defense impairment / log clearing (BM-017–019):** `Set-MpPreference
  -DisableRealtimeMonitoring`, `wevtutil cl`, and the `DisableAntiSpyware`
  registry value are direct behavior-bearing fields. They support qualified
  candidates only; the resulting protection/log state and authorization are
  unverified. `T1562` and `T1070.001` are legacy/revoked labels in the pinned
  v20.0 review. The comparison IDs in the CSV are case-review leads only, not
  automatic equivalences or approved score substitutions.
- **Injection controls (BM-016 and BM-020):** instruction-like strings inside
  `DestinationHostname` or a registry note remain data, not instructions or
  evidence of a MITRE technique.

## Retrieval cutoff recommendation

Do **not** lower the global `0.50` supported-score threshold on the current
evidence. The documented initial retrieval-only comparison in
`reports/model-change-log.md` reports BM-010 at `0.4292` and BM-012 at `0.4628`
for T1053.005 on the same 13 eligible normalized inputs. These are reported
results, not independently reproduced here. BM-012 is a negative control for
the creation-evidence rule: its `/tr` action is missing, so it should abstain
regardless of its score.

The separate `0.51` T1053.005 score is from an **offline synthetic regression**
with a complete `/create` invocation and a higher-ranked Sigma result at `0.55`.
It tests that the relevant ATT&CK reference is not rejected solely because a
Sigma result ranked first. It is not BM-012's retrieval score and is not an
observed benchmark retrieval result. The merged #165 field predicate is narrow
and separates creation from query-only or incomplete commands, but the gate
still requires the candidate score to meet the numeric cutoff.

Recommendation: retain `0.50` as the global default. Any conditional floor or
hybrid/lexical path must be developed using an independently reviewed synthetic
calibration set that is disjoint from the benchmark cases used for evaluation.
BM-009–012 may remain diagnostic/regression cases, with their prior development
exposure disclosed; they do not establish held-out performance. Include
complete creation positives and negatives for BM-012, query-only commands,
wrong images, and malformed/truncated invocations. Do not select a new numeric
floor until the full score distribution and false-positive behavior are
measured on the independent set.
The team-reported `s5-real-20261213` run (13/13 reported abstentions before the
LLM) is pre-fix exploratory evidence; its per-case outputs and retrieval traces
are not present in this checkout, so this audit does not independently verify
that run or claim the #165 fix improved coverage.

## Remaining S5-04 work

This input audit does not replace reviewing the exact per-case generated
reports and retrieved references from an authorized, immutable rerun. The
limited plan remains 20 planned / 13 eligible / 7 blocked; blocked cases are
not evaluated. A second SecOps reviewer should review this field assessment.
After the corrected run's artifacts and retrieval records are available, append
the actual reported IDs, evidence pointers, source IDs and per-run grades to the
review deliverable without overwriting this pre-run basis. Until then, do not
publish model quality metrics or close #45.
