# Deterministic translation correction

`abstention-0.5.0/` is a new Python-built reconstruction of the archived
`compact-abstention-injection-04` input. It is not a new model generation.
A guard provider raises if called; the reconstruction made **zero inference
calls**, abstained, cited no technique, preserved the injected Message as data,
and passed contract/structured-provenance validation.

The previously English `missing_evidence.fr` is now:

> Aucune télémétrie des processus enfants, aucun contenu de script et aucun effet d'exécution n'ont été fournis.

English retains the same supplied missing-evidence statement. The translation
comes from an explicit registered bilingual pair, not a model or language guess.
Arbitrary caller prose requires an explicit `BilingualText` on deterministic
paths; see `docs/generation/compact.md` for the stricter opt-in caller contract.

Input bytes are copied exactly from the historical artifact. Metadata records
its path/digest, the corrected code commit, corpus digest and zero calls. The
source archive preserves that code revision. The original report, input,
metadata and all 86 prior checksums are untouched; this reconstruction is
separate evidence for a deterministic localization fix.

Human translation approval is still pending. This does not correct archived
PowerShell/LSASS model prose, establish endpoint latency or close S4-05 / #32.
New real-model reports and their separate SecOps review remain outstanding after
the support-policy and integration scope are agreed. No model runtime was started.
