# Human review decisions — acceptance remains pending

Source: [PR #111 reviews](https://github.com/nine11-tech/soc-rag-assistant/pull/111),
reviewed head `b7e72947d396d4c581beeacf7e35fd0687788c9b`.
This register transcribes the posted decisions; it does not claim a new review
by the document author or approval of subsequent changes.

| Reviewer | Submitted (UTC) | Decision/source |
| --- | --- | --- |
| nine11-tech | 2026-12-03 00:12:11 | [Changes requested](https://github.com/nine11-tech/soc-rag-assistant/pull/111#pullrequestreview-6161386544) |
| khalidfaqir | 2026-12-03 21:20:59 | [Changes requested — five scenarios reviewed](https://github.com/nine11-tech/soc-rag-assistant/pull/111#pullrequestreview-6178776643) |
| ChAoUiv04sh | 2026-12-03 22:36:15 | [Changes requested — independent technical verification](https://github.com/nine11-tech/soc-rag-assistant/pull/111#pullrequestreview-6179825458) |

SecOps reviewer **khalidfaqir** explicitly reviewed all five scenarios and
requested changes. The report links are the review entry points in this PR's
scenario table; earlier failures and later rejected generations remain visible.

| Scenario | Recorded SecOps decision | Remaining finding |
| --- | --- | --- |
| SC-01 PowerShell | Needs revision | Claims unverified decoding. |
| SC-02 LSASS | Needs revision | Medium confidence and disproportionate recommendations remain despite corrected 0x1010 wording. |
| SC-03 Scheduled task | Needs revision | Invents an unsigned-file property. |
| SC-04 Remote services | Needs revision | Infers service/account properties from ports. |
| SC-05 Defense impairment | Needs revision | Asserts effects not shown by process-creation events. |

Reviewer **nine11-tech** requested synchronization, corpus reconciliation and
human review; **ChAoUiv04sh** independently verified historical internal
consistency and requested the runner's technical corrections. Their technical
verification does not constitute wording approval. All three reviews requested
changes. This register therefore records reviewed-but-unapproved evidence.

Issue #32 remains open. Corrected outputs must be separately generated and
re-reviewed before any S4-05 acceptance claim. The twelve full reports span
four historical experiments and are not one passing campaign. No historical
artifact is relabeled as current-corpus validation or current endpoint success.
