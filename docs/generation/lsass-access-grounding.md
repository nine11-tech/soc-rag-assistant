# LSASS access-only claim boundary — proposed correction

This follow-up starts from dev `79bb789`, after PR #115 merged. It changes the
generation library only. The S4-07 branch, API schemas, timeout/admission/runtime
controls, evidence gate and existing report/provenance validators are unchanged.
No real inference or activation was performed. Wording/policy approval is pending.

## Trigger and planned representation

The compact helper selects a bounded mode when **authorized** behavior fields
contain an exact terminal TargetImage of `lsass.exe`, plus either EventID 10
metadata or a hexadecimal GrantedAccess observation. Casing/normalized aliases use
the existing canonical recognition; original observation paths/values remain
unchanged. Fields outside the caller's authorized scope do not trigger this mode.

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
abstention uses `none-deterministic`. All paths record `compact-0.6.0`.

The justification states that neither a memory-read **attempt**, successful read
nor dump is established. Summary identifies the recorded target without inferring
memory activity. Impact is conditional; recommendations ask for analyst review
and independent telemetry, with approval required. Benign alternatives are empty
instead of inventing an authorized explanation. Caller-supplied localized gaps
retain their existing trust boundary and are not semantic proof of their content.

Every T1003.001 candidate remains structurally low confidence. EventID 10's
existing broader low cap remains; other techniques retain their previous options
outside that cap. Exact fact copying, per-technique anchors, authorization,
duplicate rejection, corpus/name/citation checks and final provenance still apply.
PowerShell and other contexts retain the preceding compact representation.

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
- Khalid: review both language texts, the trigger and acceptable candidate wording.
- Chaoui: retain S4-07 ownership; adopt only after scope agreement, update its
  injected-provider fixtures to the selection contract and preserve runtime checks.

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
