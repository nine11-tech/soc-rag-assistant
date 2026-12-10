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

The original package `S4-07-compact-0.6.3-SOC-acceptance.Z0fUmD9b` is referenced by
the review but was not available in this checkout or the local files inspected.
Its archive digest is recorded in the SecOps rubric as
`8625206a04e37d50f995e5694468352cba393063ba80f94a8088c31d1380fc3f`.
The local legacy corpus/index also uses the superseded `81113...` digest and is
not suitable for a current-corpus endpoint replay. Neither limitation is bypassed.

- Abdelhak: supply this generation patch, regression results and revised actual
  output once the original package and controlled-run inputs are available.
- Khalid: confirm the proposed two-artifact support policy and paired wording,
  then review the new actual FR/EN report; code approval is not output acceptance.
- Chaoui: supply/link the preserved input/report/runtime package and exact
  controlled-run procedure; retain integration ownership and run the checks
  appropriate to the final change. The generation patch is tested separately on
  top of PR #118, without modifying or pushing its branch.

No live inference, endpoint activation, timeout increase, production fallback,
artifact overwrite, merge or issue closure is claimed by this correction. Issues
#32 and #34 remain open pending their actual acceptance criteria.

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
