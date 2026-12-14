# Final rehearsal and sign-off checklist (S6-14)

This is a preparation checklist. An unchecked item is not evidence of completion. Record the tested commit, runtime `/version`, operator, date, artifact link and reviewer before changing any item to complete.

| Gate | Evidence required | Current status |
| --- | --- | --- |
| Demonstration | FR/EN walkthrough and controlled errors from [runbook](../demo/runbook.md), with screenshots and timings | Pending final rehearsal |
| Real end-to-end | Five reviewed scenarios and safe insufficient-evidence refusal under [#65](https://github.com/nine11-tech/soc-rag-assistant/issues/65) | Pending |
| Fresh clone | Independent deployment record under [#67](https://github.com/nine11-tech/soc-rag-assistant/issues/67) | Partial run only |
| Security | Reviewed [pre-demo check](../../reports/final-security-check.md) and disposition of open findings | Sign-off pending |
| Evaluation and citations | Frozen run, adjudication, metrics and [citation audit](https://github.com/nine11-tech/soc-rag-assistant/issues/46) | Pending |
| Documentation | [README](../../README.md), release materials, licenses and links checked at the release commit | Pending |
| Limitations | [jury Q&A](../demo/qa-jury.md) reviewed against final evidence | Draft |
| Git release | Tag points to the approved commit; link tag and release artifacts here | Pending |

## Speaking order (proposed; confirm with all seven)

1. Anass: scope, provenance and the limits of the demonstration.
2. Integration owner: deployment, dashboard and API path.
3. Data/ML owner: corpus, embeddings, retrieval and evidence gate.
4. Generation owner: local model, structured report and citation checks.
5. SecOps owner: scenario interpretation and analyst review.
6. QA/MLOps owner: evaluation design, observed results and remaining gaps.
7. Red Team owner: security findings and residual risks.

Record each person's name and acceptance in the final rehearsal notes. Do not infer sign-off from a merged PR or a passing CI run.

## Go / No-Go

**Go for an academic prototype demonstration** only if the exact demo stack starts, both languages and the selected scenario are rehearsed on the chosen host, the operator has a working offline fallback, and the presenter discloses deterministic chat, non-evaluated Sigma retrieval, and unmeasured final quality metrics.

**No-Go for a claim of operational SOC readiness** while the end-to-end, security, citation and evaluation gates above are pending. A Git tag is created only after the team approves the candidate and records the approval here.
