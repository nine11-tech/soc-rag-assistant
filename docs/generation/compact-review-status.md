# SecOps review of archived compact outputs

Khalid's [review of PR #115](https://github.com/nine11-tech/soc-rag-assistant/pull/115#pullrequestreview-6205364182)
concerns the archived prompt versions 0.1.1–0.3.0. It does not approve 0.4.0,
0.5.0 or any future model output. His decisions are recorded here without
modifying the historical reports, metadata, results or their checksums.

| Archived output | Human finding | Status |
| --- | --- | --- |
| PowerShell -02 through -04 | Process start, encoded argument and Word parent are observed; decoded content, embedded script and effects are not established. Keep T1059.001 bounded and T1027 tentative; recommend static decoding without execution. | Needs revision |
| LSASS -01 through -03 | GrantedAccess is an access mask, not proof of reading sensitive memory. No successful read/dump is evidenced; keep impact conditional and confidence low. The medium-confidence -01 needs recalibration. | Needs revision |
| Injection abstention -04 | Facts preserved, abstention and empty citations are appropriate; French missing-evidence text is English. | Translation needs correction |

The current helper corrects deterministic gap localization without a model call.
The separate `reports/compact-review-corrections/abstention-0.5.0/` reconstruction
demonstrates the translation with zero provider calls; its human review is pending.
The prompt also includes the specific PowerShell/LSASS wording constraints.
These code changes are not new model evidence and do not revise the saved outputs'
verdicts. New PowerShell/LSASS generation and SecOps review remain outstanding
after support-policy and S4-07 integration scope agreement.

The five catalogue scenarios, S4-05 / #32, free-text factual accuracy, full
FR/EN equivalence, endpoint acceptance and demo latency remain pending. The
existing 86 archived checksums are preserved. No new inference is authorized or
claimed by this review record.

## Conditional generation-policy agreement

Khalid's subsequent policy review on [PR #115](https://github.com/nine11-tech/soc-rag-assistant/pull/115)
is a conditional agreement on trust boundaries, not approval of report wording
or endpoint behavior. S4-07 must explicitly authorize surviving query-fit paths,
pass bilingual gaps/registered messages and preserve input validation and all
runtime controls. Lexical anchors are a prefilter, not semantic proof.

Following Chaoui's supplied coordination message, `compact-0.5.1` binds the low
confidence constraint directly to every T1003.001 schema variant, independent
of event identity/representation. Other techniques retain their prior confidence
options outside the EventID 10 cap. Normalized target_image/granted_access aliases
and collisions have focused coverage. Full and compact prompt text are unchanged
from the preceding revision. No new inference or activation was performed.

Chaoui reports independently reviewed integration patches with 1,661 tests;
those patches have not yet been supplied on the published S4-07 branch for an
exact comparison here. These reported counts are not this branch's verification
results. The S4-07 branch remains untouched; patch reconciliation and full
integration acceptance remain pending.
