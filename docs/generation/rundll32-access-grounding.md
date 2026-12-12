# Rundll32 rationale in bounded LSASS-access reports

This generation-only correction starts from `dev` at `7aca39d` and records
`compact-0.6.4`. It addresses [Khalid's actual-report review](https://github.com/nine11-tech/soc-rag-assistant/issues/34#issuecomment-7499392881):
the compact-0.6.3 report selected T1218.011 but used a generic investigation/no-read
justification. Code-owned wording, rather than model selection alone, caused
the missing technique-specific explanation.

## Proposed support policy for SecOps review

Within the existing bounded LSASS-access mode, T1218.011 needs both **authorized**
artifacts: a SourceImage with recorded terminal basename `rundll32.exe`, and a
CallTrace containing `comsvcs.dll` and `rundll32.exe` module-plus-hex-offset frames.
Both original field IDs must be selected; neither a source name alone, a trace
alone, another field nor a retrieved snippet can substitute. Quoted/case variants
use the same recorded-basename rules as the existing target selector. No filesystem
or network lookup authenticates either process. This policy intentionally describes
the reported comsvcs/rundll32 process-access case, not all legitimate Rundll32
behavior or a universal ATT&CK detector.

These are investigation leads only. Even the paired records do not establish
which DLL/export was invoked, malicious proxy execution, intent, successful
memory access, or genuine Windows binary identity. Low confidence is mandatory
for T1218.011 in this mode even if EventID is absent or differs from numeric 10.
The existing event-wide confidence cap remains unchanged.

The provider schema limits this hypothesis's evidence to the two required IDs,
with exactly two items. The existing duplicate-selection rejection enforces
distinctness after generation; a nonconforming injected provider is rejected too.
If the pair is absent or excluded by query fitting, T1218.011 is ineligible. When
no candidate remains, abstention occurs before any provider call. Independently
supported candidates retain their existing policy; ambiguous LSASS contexts still
abstain for the **whole alert**, including mixed candidates.

The selector, corpus/name/citation checks, exact fact copying, fitted-field
authorization, analyst approval, strict extra-field rejection and final provenance
checks are preserved. The model still selects IDs or abstains; it has no narrative
slots in this mode. No rejected completion is rewritten into an accepted report.

## Paired narrative when T1218.011 is selected

The technique-specific justification says, in both languages:

- The recorded Rundll32 source and comsvcs/rundll32 trace warrant investigating
  possible proxy execution via Rundll32.
- Malicious proxy execution, the invoked DLL/export and intent are unconfirmed.
- Neither a memory-read attempt, successful read nor dump is established.

The added gap and low-priority analyst-approved recommendation request verification
of the source command line, invoked DLL/export, parent, binary identity and
authorization context. They do not assert that these fields are missing from every
possible alert, or invent their values. A model-abstaining plan gets no selected
Rundll32 narrative, citation or targeted recommendation. The existing LSASS identity
uncertainty and ASCII-escaped target observation remain unchanged.

Other selected techniques retain their existing behavior; this correction does
not claim complete semantic checking of every hypothesis or caller-supplied gap.
The public report schema, full-generation prompt, provider timeout and runtime
configuration are unchanged. Only bounded-plan strategy metadata advances.

## Evidence and handoff

The saved 18.103829-second report and the earlier 125.924-second wording failure
must remain preserved. The implementation is corrected in Python and tested with
injected selections; it does not modify either archived report or relabel either
as accepted. Mechanical acceptance is separate from SOC review of actual output.

The user supplied the original package and its separate seven-file controlled-run
procedure after code delivery. All 48 package hashes and all seven procedure hashes
matched. A subsequent **single native generation replay** used its exact alert,
fitted field scope and frozen reference context; it did not reuse the local legacy
index/corpus or modify the original deployment. Separately provisioned corpus bytes
matched the accepted `2339...` pin. See the preserved
[actual report and capture](../../reports/rundll32-generation/README.md).

- Abdelhak: generation patch, regressions and the revised actual native report
  are delivered in this PR; keep the report marked pending until human acceptance.
- Khalid: confirm the proposed two-artifact support policy and paired wording,
  then review the new actual FR/EN report; code approval is not output acceptance.
- Chaoui: the preserved input/report/runtime package and exact procedure were
  supplied; retain integration ownership and run the checks
  appropriate to the final change. The generation patch is tested separately on
  top of PR #118, without modifying or pushing its branch.

The new run selected T1218.011 and T1003.001, both low confidence, in 29.749935492
seconds with 800 input/92 output tokens and zero provenance findings. This is a
generation-boundary observation, not a new dense-retrieval/API endpoint run or a
latency distribution. The original endpoint procedure's accepted deployment IDs
were not forged or weakened. No endpoint activation, timeout increase, production
fallback, original-artifact overwrite, merge or issue closure occurred. Issues
#32 and #34 remain open pending actual-output acceptance and integration checks.

## Offline verification

Local environment: Python 3.14.8 with the repository's existing virtual environment.

- 36 new offline cases cover paired selection, source-only/trace-only refusal,
  field authorization, duplicate/foreign evidence, aliases, confidence, model
  abstention, unchanged LSASS candidates and a real provider with mocked HTTP.
- Generation branch full suite: 1,661 tests and 6 subtests passed, 12 skipped.
- Exact PR #118 head `c9294aad2e94d13328c2d41e0369882264ca3b21` plus the
  generation patch and new tests in a separate detached checkout: 1,991 tests
  and 6 subtests passed, 12 skipped. No integration fixtures needed adaptation.
- The 12 skips need a generated dense index (11) or fetched Sigma sources (one).
  These are not asset-backed zero-skip results.
- Ruff, repository-wide formatting and mypy passed in both checkouts; whitespace
  checks passed. The source branch's original alert/report artifacts, API,
  retrieval, full prompt, provider, validators and deployment files are unchanged.

The injected-provider tests validate Python rendering and enforcement, not a new
native model completion, GBNF equivalence result or approved SOC output.

## Evidence secret-scan false positives

Publishing the immutable evidence exposed two `generic-api-key` false positives:
the SHA-256 of the original `token-usage.json`, and the SHA-256 of the executed
`access_claims.py` source. Both values were verified against their respective
files before being classified as digests rather than credentials. Their evidence
files and the original run checksums are unchanged.

`.gitleaks.toml` inherits every default rule and extends only `generic-api-key`.
Each exception requires **both** one exact historical evidence-file path and one
exact verified digest. It excludes no complete path, commit, source tree or rule;
other values in the same files remain subject to scanning. A regression locks
these bounds and the default-rule inheritance. The syntax follows the
[pinned Gitleaks v8.30.1 configuration](https://github.com/gitleaks/gitleaks/blob/v8.30.1/README.md#configuration).
This adds one offline configuration test; the generation implementation and its
isolated #118 verification result are unchanged.

Verification after this addition: 1,662 tests and six subtests passed, 12 skipped;
Ruff, formatting and mypy passed. The pinned Gitleaks container scanned 229 local
commits with `--all --full-history -m` and found no leaks using this configuration.
A deliberate stdin control containing the same known digest outside its approved
evidence path was still detected (exit 1), confirming the exception is not global.
