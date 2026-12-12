# First attempt: rejected and interrupted

This is preserved evidence, not an accepted report campaign. Prompt `0.4.0`
ran from commit `bb23aa359b340e892b5fa9852210b8b1edeaf2b6` using the model,
corpus and runtime pins in `manifest.json`. Three cases completed; the
campaign was deliberately interrupted while `almost-empty-alert` was pending.
The manifest correctly remains `in_progress`, `complete=false`, with three
completed cases out of eight selected. The pending case has a request but no
claimed result. No later case was attempted in this campaign.

| Case | Mechanical result | Additional agent wording findings |
| --- | --- | --- |
| BM-009 | `unsupported_hypothesis` | Evidence split field names from `contains` fragments. Summary/impact invented an unsigned executable; task command success and logon vs. system startup were overstated; high-priority collection was unjustified. |
| BM-013 | `unsupported_hypothesis` | Evidence split field names from standalone values. Ports were treated as protocol identity; temporary blocking was recommended without corroborated harm. |
| BM-017 | `unsupported_hypothesis` | Evidence split field names from standalone command strings. Missing-evidence wording implied knowledge of previous logs; command success and actual defense state were not established. |

S4-03 rejected every completed generation. Consequently there is no
`report.json` in these case folders. The schema-valid `generated-output.json`
files remain unchanged for inspection. These failures motivated prompt
`0.4.1`'s literal field-name evidence, signature/success reminders and explicit
input gaps. The correction is evaluated only through separate new generations.

Agent inspection is recorded here for handoff; human/peer review is pending.
Neither this attempt nor the historical `0.3.3` artifact is retrospectively
accepted by a later run.
