# Citation audit preparation (S5-05)

This procedure prepares issue #46. It does not report an evaluated run or close
the issue. Begin the final audit only after the S5-01 configuration and scoring
decisions are approved and the actual campaign outputs are available.

## Required input

Keep the frozen evaluation manifest and run receipt, the exact code and
manifest commits, the manifest digest, the ATT&CK and Sigma source versions and
checksums, the active index manifest, and the per-case input, context, output,
and retrieval records. Verify the hashes against the receipt. Preserve each
event in a multi-event case. Record a missing or failed execution rather than
omitting it; do not invent a citation for an empty output or an abstention.
Analyst-provided context is not a log observation.

If an output, source snapshot, retrieval record, checksum, or case input is
unavailable or does not match, record the gap and mark affected checks pending.
Do not infer that a reference was retrieved from the report's `sources` array
alone. Keep raw artifacts and their hashes so another reviewer can reproduce
the assessment.

## Per-case review

1. Reconcile all 20 case IDs and all attempts with the run journal. Record
   technical errors and identify cases with no report separately.
2. For each emitted `sources[]` entry, record its report pointer, type, ID and
   version. Check the exact type, ID and version against retained retrieval
   records and the corresponding pinned source. Record the title and URL from
   the source, if available, and whether they resolve to that identity.
3. For each `hypotheses[]` entry, check that its ATT&CK ID exists and is active
   in the run's corpus; record an absent or inactive ID as a finding. Check
   whether the cited ATT&CK source is present and resolves. Check each evidence
   entry against the actual event fields, and assess separately whether those
   fields support the claimed behavior and confidence. A valid ID alone does
   not establish an observed technique or successful effect.
4. For Sigma, verify the rule ID, source revision, rule content and provenance
   against the pinned manifest and retained retrieval. A retrieved rule or
   ATT&CK tag is not evidence that the rule was evaluated or matched an event.
   Flag any unsupported claim that it detected activity.
5. Inspect free-text factual claims in both languages against the inputs and
   retained passages. Structured provenance checks do not verify every claim.
   Leave semantic disagreements pending for the independent reviewer and
   adjudication process.
6. Apply the approved case-specific policy for legacy IDs in BM-017–BM-019.
   Preserve historical reference IDs, record any current successor and corpus
   version, and judge behavior support independently. A revoked-by relationship
   alone is not proof of case-level equivalence.

## Audit record

Write the final `reports/citation-audit.csv` from the real campaign, with a
row for each emitted source or ATT&CK hypothesis and an explicit case-level
record when no report or no source exists. At minimum record:

`run_id`, `case_id`, `attempt_id`, `report_path`, `report_sha256`,
`report_pointer`, `entry_type`, `source_type`, `source_id`, `source_version`,
`source_title`, `source_url`, `corpus_or_revision`, `retrieval_pointer`,
`input_evidence_pointer`, `identity_status`, `retrieval_status`,
`evidence_status`, `finding`, `rationale`, `reviewer`, `review_date`, and
`review_status`.

Use distinct statuses such as `verified`, `invalid`, `missing`, `pending`,
and `not_applicable`, with a rationale; avoid treating missing evidence as a
pass. Include any additional fields required by the approved scoring protocol.
Link to the frozen run, scoring policy and reviewer decisions. Report the number
of expected and attempted cases, valid reports, failures, abstentions, emitted
citations and reviewed citations, and state denominators for any rates.

The issue is ready to close only when every evaluated output has been accounted
for, missing sources are flagged, no nonexistent ATT&CK IDs remain in the
evaluated outputs, and the audit and outstanding limitations have received the
required review. If an output contains a nonexistent ID, record the failure and
keep the issue open until the agreed corrective action and re-evaluation have
been reviewed. Preserve the original failed run and identify any corrected run
separately. Report inactive IDs separately under the approved scoring policy.
