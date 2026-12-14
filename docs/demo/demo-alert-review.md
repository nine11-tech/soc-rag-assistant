# S6-04 — Provisional synthetic demo alert

Status: **candidate for review**, not the final demo selection. This candidate
uses the synthetic BM-001 event and a flat Sysmon API request for the current
contract. It has not been approved as the final real-model demo or graded in a
frozen benchmark run. S6-04 remains open pending the S5-04 mapping audit, a
review of the actual output and peer review.

## Source and format

- Candidate request: [BM-001.json](candidates/BM-001.json). It is kept outside
  `data/samples` while provisional: adding a JSON sample there changes the
  generated API-contract examples. The final #59 deliverable is still the
  planned `data/samples/demo-alert.json`, subject to contract-owner coordination.
- Original event: [BM-001](../../data/benchmark/alerts/BM-001.json), event 0.
- Existing reference: [BM-001 reference](../../data/benchmark/reference/BM-001.md).
- The original benchmark file is an array containing one Windows Event JSON
  object. The demo request converts its event fields to the API's flat Sysmon
  alert shape; it is not a byte-for-byte copy of that original file.
- The command argument `<synthetic_b64>` and hash are placeholders. Do not
  execute the command or represent a decoded payload as observed.
- The existing [demo runbook](runbook.md) uses another PowerShell sample and
  fake analysis. Its rehearsal does not validate this candidate's output.

## Analyst explanation

**Observed:** the event records PowerShell starting with an encoded-command
argument and Word as its parent. It also records a user, a host, a time and a
medium integrity level. These are synthetic event fields, not independently
verified real-world facts.

**Hypothesis:** this process chain is worth investigating. Approved Office
automation is another possibility. The pinned reference associates the
observed PowerShell behavior with ATT&CK `T1059.001`; that association alone
does not prove a malicious attack or compromise. No Sigma rule match is claimed.

**Missing evidence:** the placeholder does not reveal a payload. The event
does not establish a macro, decoded content, exfiltration or impact. Relevant
next checks include PowerShell logs, the document's origin, related process,
file or network activity, and approved automation records. If actual encoded
content is available, analyze it as text without executing it. The analyst
decides on any response.

## Presentation wording

**EN:** “This synthetic event records Word starting PowerShell with an encoded
command argument. That is a reason to investigate, not proof that a malicious
payload ran. The payload shown here is a placeholder. We would review related
logs, the document and approved automation before drawing a conclusion.”

**FR:** « Cet événement synthétique montre Word lançant PowerShell avec un
argument de commande encodée. C'est un motif d'investigation, mais pas une
preuve qu'une charge malveillante s'est exécutée. Le contenu affiché est
fictif. Nous vérifierions les journaux associés, le document et les
automatisations approuvées avant de conclure. »

## Before final selection

- Complete the S5-04 mapping audit against the frozen evaluation and approved
  reference policy; review this candidate's evidence and technique mapping.
- Verify the exact candidate request and actual FR/EN report on the chosen
  final revision. Record model, corpus, report identity and SOC review.
- Agree whether the presentation uses the real endpoint or fake mode. Label a
  fake-mode demonstration as simulated and do not present it as live inference.
- Obtain peer review and update the runbook only after the team selects this
  exact candidate. Do not close #59 on the strength of this draft alone.
- Coordinate the final sample placement and generated contract-example update
  with the API contract owner before delivering `data/samples/demo-alert.json`.
