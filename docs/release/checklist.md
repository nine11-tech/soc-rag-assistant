# Final rehearsal and sign-off checklist (S6-14)

This is a preparation checklist. An unchecked item is not evidence of completion. Record the tested commit, runtime `/version`, operator, date, artifact link and reviewer before changing any item to complete.

| Gate | Evidence required | Current status |
| --- | --- | --- |
| Demonstration | FR/EN walkthrough and controlled errors from [runbook](../demo/runbook.md), with screenshots and timings | Pending: final candidate selection and rehearsal evidence |
| Real end-to-end | Five reviewed scenarios and safe insufficient-evidence refusal under [#65](https://github.com/nine11-tech/soc-rag-assistant/issues/65) | **Not run; awaiting authorization.** #64 still needs a signed freeze receipt. The [operator procedure and inputs](../../reports/e2e-check.md) are prepared. The frozen #42 campaign has 0 HTTP attempts: 20 cases planned, 13 eligible and 7 blocked. The [evidence inventory](../evaluation/s5-09-evidence-inventory.md) and [partial pre-execution record](../evaluation/s5-01-partial-preexecution.md) document the limits. Aziz's separate exploratory run reported 13/13 abstentions attributed to the evidence gate; original server and runner identities are unverified, so that attribution is not independently established. |
| Fresh clone | Independent deployment record under [#67](https://github.com/nine11-tech/soc-rag-assistant/issues/67) | Partial: [committed receipt](../../reports/fresh-clone-partial-receipt.md) records Aziz's reported steps 0–5 pass in fake mode at `2f0ad37` on a previously used WSL2 Ubuntu 24.04 host. It is not an independent clean-machine result. Independent clean-machine run, UI walkthrough, offline drill and step 7 remain |
| Security | Reviewed [pre-demo check](../../reports/final-security-check.md) and disposition of open findings | Official offline retest passed at 1c429e2 ([Run 1](../../reports/retest-runs/20261214-1c429e2-run1/summary.md)); final security disposition/sign-off remains pending |
| Evaluation and citations | Frozen run, adjudication, metrics and [citation audit](https://github.com/nine11-tech/soc-rag-assistant/issues/46) | Pending: #42/#134 is not frozen and the final run/citation audit is unavailable |
| Documentation | [README](../../README.md), release materials, licenses and links checked at the release commit | In progress: inventory and license register are prepared; final screenshots, rights resolution and release receipt remain |
| Limitations | [jury Q&A](../demo/qa-jury.md) reviewed against final evidence | Draft; Aziz's owner review against adjudicated results remains |
| Git release | Tag points to the approved commit; link tag and release artifacts here | Pending |

## Speaking order (proposed; confirmations pending)

1. Anass Lakouti: project scope, provenance and demonstration limits.
2. Abderrahmane Chaoui: UI/API walkthrough and integration path.
3. Abdelhak Ait Kadir: corpus, embeddings, retrieval and model runtime.
4. Mohamed (Mo7-X): operator procedure and run evidence.
5. Khalid FAQIR: SecOps interpretation, evidence and analyst-review boundaries.
6. Hamza Lahbal: evaluation design, measured results and remaining gaps.
7. Abdelaziz Ait Ben Ihya: Red Team findings, false positives and residual risks.

This is a proposed order based on current ticket ownership, not a record of
acceptance. Confirm availability and sequence during the rehearsal. Record
attendance, each person's acceptance or objection, tested commit and evidence
links in the final rehearsal notes. Do not infer sign-off from a merged PR or a
passing CI run.

## Go / No-Go

**Go for an academic prototype demonstration** only if the exact demo stack starts, both languages and the selected scenario are rehearsed on the chosen host, the operator has a working offline fallback, and the presenter discloses deterministic chat, non-evaluated Sigma retrieval, and unmeasured final quality metrics.

**No-Go for a claim of operational SOC readiness** while the end-to-end, security, citation and evaluation gates above are pending. A Git tag is created only after the team approves the candidate and records the approval here.
