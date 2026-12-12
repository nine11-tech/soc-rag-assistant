# LSASS access-only claim boundary — proposed correction

The original compact-0.6.3 generation component described below was approved and
merged in PR #117. The current [compact-0.6.4 Rundll32 follow-up](rundll32-access-grounding.md)
preserves these LSASS identity/read boundaries and proposes a technique-specific
source/trace policy and narrative. That follow-up and actual output require their
own review; the historical test counts below concern the preceding correction.

The access-plan implementation from PR #116 is merged. This identity follow-up
starts from dev `da38eb3` and records `compact-0.6.3`. It changes the generation
library only. The S4-07 branch, API schemas, timeout/admission/runtime controls,
evidence gate and existing report/provenance validators are unchanged. No real
inference or activation was performed. The new identity wording/policy still
requires SecOps review; the prior approval covered compact-0.6.1 only.

## Trigger and planned representation

The compact helper selects a bounded mode whenever **authorized** behavior
fields contain a terminal TargetImage basename of `lsass.exe`. This selects a
**protective wording route, never proof of genuine Windows LSASS identity**. Surrounding
whitespace and one matching outer quote pair are recognized; original paths
and values remain unchanged. This route is independent of EventID and mask
representation, including decimal/malformed/missing GrantedAccess. Neither field
can cause a return to free prose. Casing/normalized aliases use existing recognition.

If an authorized T1003.001 candidate or LSASS token is present but the target
cannot be interpreted unambiguously, generation abstains **before inference**
with an explicit ambiguity reason. It does not prune LSASS then expose the mixed
context to free prose. This conservative decision can abstain for an otherwise
supported second technique. Khalid confirmed this whole-alert abstention tradeoff
in [the PR #116 follow-up](https://github.com/nine11-tech/soc-rag-assistant/pull/116#issuecomment-7467088127).
Excluded fields are never inspected to widen authorization or trigger a candidate.

### Proposed identity policy for Khalid's review

Use the second option from the SecOps follow-up: retain the exact observed path
and explicitly leave genuine Windows LSASS identity unverified. Do not introduce
a trusted-directory allowlist: even the conventional System32 path alone does
not authenticate a running process. There is no new identity-verification input
or claim in this release.

| Authorized target representation | Routing and permitted interpretation |
| --- | --- |
| `C:\Windows\System32\lsass.exe` (including case variants) | Bounded plan; original path recorded, genuine identity unverified |
| `C:\Temp\lsass.exe`, another drive, or `\\server\share\lsass.exe` | Same bounded plan and uncertainty; never identified as genuine Windows LSASS |
| Bare `lsass.exe`, device/prefixed or environment-variable paths | Same bounded plan and uncertainty; no path expansion, filesystem lookup or identity attestation |
| Matched outer quotes or surrounding spaces | Recognized only for routing; original wrappers/spaces preserved in observations and quoted narrative |
| Directory-shaped suffix (`lsass.exe\`, `lsass.exe/`, `lsass.exe\.`), malformed quotes, stream/backup names | Not an unambiguous executable target; LSASS-relevant mixed context abstains before inference |
| Excluded/unauthorized target | Cannot authorize identity or a candidate; existing evidence restrictions still apply |

The summary quotes the original target value using **ASCII-only JSON string
escaping** in both languages (`ensure_ascii=True`). Bidi and other Unicode format
controls are visible literal escapes, such as `\u202e` and `\u2066`, rather than
active controls that could reorder surrounding warnings. Other non-ASCII path
characters are escaped too; decoding the quoted JSON value recovers the exact
original target. The source value is not interpreted as narrative instructions,
and the observed fact remains byte-for-byte unchanged. This protects the narrative
copy only; raw `observed_facts` retain their existing data-display trust boundary.
T1003.001 remains only a
low-confidence investigation candidate **conditional on verifying target
identity**, never an assertion of genuine LSASS access or credential dumping.
The paired identity gap and analyst recommendation explicitly require that check.
The access mask still establishes neither an attempted read, successful read nor
dump. No free-prose slot or new identity-evidence authorization is introduced.

Here Qwen receives a strict **selection plan** schema: hypotheses contain only
`mitre_id`, `confidence` and evidence IDs. The model can select candidates or
return an empty list. It cannot supply summary, justification, impact, advice,
missing-evidence prose, benign explanations or an abstention reason. Extra prose
is rejected, including from an injected provider that skips validation. No text
from a rejected completion is edited into an accepted report.

After validating the plan, Python renders those narrative slots using the paired
statements in `generation/access_claims.py`. This is an explicit new generation
representation, not a claim that Qwen wrote or correctly interpreted that prose.
The real provider identity/usage remain unchanged; only genuine pre-inference
abstention uses `none-deterministic`. All paths record `compact-0.6.3`.

The justification states that neither a memory-read **attempt**, successful read
nor dump is established. Summary quotes the recorded target while explicitly
leaving genuine Windows LSASS identity unverified. Impact is conditional; recommendations ask for analyst review
and independent telemetry, with approval required. Benign alternatives are empty
instead of inventing an authorized explanation. Caller-supplied localized gaps
retain their existing trust boundary and are not semantic proof of their content.

Every T1003.001 candidate remains structurally low confidence. EventID 10's
existing broader low cap remains; other techniques retain their previous options
outside that cap. Exact fact copying, per-technique anchors, authorization,
duplicate rejection, corpus/name/citation checks and final provenance still apply.
PowerShell and other contexts retain the preceding compact representation.

For the event-wide cap, finite decimal representations numerically equal to 10
share the same constraint (`10`, raw `10.0`, `"10.0"`, `"1e1"`, whitespace/sign or
leading-zero variants). Decimal comparison avoids rounding/coercion in fact data;
the original representation is preserved. Booleans, malformed/nonfinite values
are not decimal 10. This does not relax REST/normalized input validation: strict
canonical integer EventIDs still belong at the S4-07 boundary. This is the
proposed F02 normalization policy for SecOps confirmation before activation;
T1003.001 remains low regardless, while other techniques outside the numeric-10
cap retain their prior options.

## Targeted limits

This is a conservative access-only narrative policy, not universal semantic
validation. It cannot establish why a binary accessed another process, whether
an ATT&CK hypothesis is semantically relevant, whether a caller gap is true, or
that an independently corroborated read/dump occurred. An access mask never
authorizes a stronger claim in this representation. A future representation for
verified read/dump telemetry requires a separate explicit policy; untrusted
CommandLine or snippet prose cannot promote this one.

This mode bounds all model-authored narrative slots, including mixed candidate
sets, so a read-attempt assertion cannot move from justification to summary or
impact. Source fact values and caller gap pairs are still displayed as supplied
data. This does not make arbitrary input truthful or establish complete injection
resistance. Scope detection is deliberately narrow; unmatched contexts retain
free-prose limitations documented in `compact.md`.

Arbitrary caller gaps need explicit `BilingualText` pairs (or registered
messages/field identifiers) before the access plan is sent. Missing translations
fail closed with `invalid_input`, without a model call. No automatic translation,
retry, post-generation narrative repair or fallback report is introduced.

## Team handoff and verification

- Abdelhak: bounded plan/renderer and offline regressions in this branch.
- Khalid: review the new identity wording in both languages and confirm the
  conditional candidate/target representation policy above. Prior approval is
  not treated as approval of this follow-up.
- Chaoui: retain S4-07 ownership; adopt only after scope agreement, update its
  injected-provider fixtures to the selection contract and preserve runtime checks.
  Independently test ambiguous LSASS plus an otherwise supported second technique
  through the real pipeline's mocked endpoint: whole-report abstention, zero
  provider calls, deterministic model sentinel and no citations. The generation
  regression here proves that behavior at the library boundary, with a passing
  PowerShell-only control and an explicitly sufficient evidence decision; it does
  not replace Chaoui's integrated test.

Activation and real inference remain blocked pending identity correction/review
and integrated mixed-context regression. Preserve the existing Docker/runtime
and all previous experimental artifacts. This change does not alter either.

The 125.924-second endpoint run is reported by the team as technically successful
but failed SOC wording. Its exact input/report location has not yet been supplied
here. Synthetic access fixtures exercise the reported failure pattern; no claim
of exact endpoint replay is made. Existing experiments and their checksums remain
unchanged. No new model performance or S4-05 acceptance result is claimed.

Offline tests cover positive access selection, correct negation/uncertainty,
French/English attempted-read claims rejected as unexpected prose, invalid IDs,
confidence and evidence, duplicate selections, explicit authorization, negative
gate behavior, model abstention, timeout propagation and the actual mocked HTTP
schema. Run a single preserved endpoint experiment only after policy review and
integration regression checks. Keep S4-05/#32 open until new output is reviewed.

For the identity follow-up including bidi hardening: 219 focused compact/access
tests passed; the full offline suite passed with 1,625 tests and 6 subtests,
with 12 skips (11 require a
generated dense index; one requires fetched Sigma sources). Ruff, repository-wide
formatting, mypy and `git diff --check` passed. No real inference, integrated
S4-07 acceptance or human approval of these revised texts is claimed.

The 36 format-control regressions cover U+202E/U+2066 and other bidi/format
controls, including a supplementary-plane control, with both selected and
model-abstaining plans. They assert no active format control in either summary,
ASCII-only reversible quoted data, exact original UTF-8 observation bytes, and
unchanged provenance. The regression failed on the previous renderer before
applying the fix. This does not claim that raw evidence views sanitize controls.
