# Release documentation inventory (S6-11)

This inventory is a draft for the final repository handoff. The release commit and evidence must be frozen before it is marked complete.

| Item | Current location | Gate |
| --- | --- | --- |
| Scope, setup and API/UI entry points | [README](../../README.md) | Recheck commands on the final tagged commit |
| Real local deployment | [real deployment runbook](../runbooks/real-deployment.md) | Reproduce on the selected host |
| FR/EN demonstration | [demo runbook](../demo/runbook.md) | Final rehearsal screenshots and timing pending |
| API and report contracts | [triage API contract](../contracts/triage-api.md) | Verify examples against the release commit |
| Model and data provenance | [model card](../architecture/model-card.md), [source manifest](../../data/manifest.yml) | Verify exact hashes and licenses in the release receipt |
| License and attribution inventory | [third-party notices register](third-party-notices.md) | Inventory recorded; project license and component-level redistribution review remain unresolved |
| Security and Red Team | [pre-demo check](../../reports/final-security-check.md), [Red Team report](../reports/red-team-evaluation.md) | Review open findings and obtain sign-off |
| Evaluation | [evaluation freeze](../evaluation/s5-01-freeze.md), [quality dashboard](../../reports/quality-dashboard.md) | Final scored run pending |
| Citations | [audit procedure](../evaluation/citation-audit-procedure.md) | Case-level audit pending |
| Limitations and decision | [jury Q&A](../demo/qa-jury.md), [release checklist](checklist.md) | Team review pending |

## Before tagging

1. Confirm all links and documented commands against the candidate commit.
2. Resolve the project license and verify each included dependency, model, runtime, and source license at its pinned revision. Complete a release receipt with the notices actually required; this register is an inventory, not legal clearance.
3. Capture screenshots from the final candidate using synthetic alerts and record the browser, viewport, date and `/version` response. Do not label a screenshot from another commit as final evidence.
4. Check that no model weights, private alerts, credentials, local index or personal paths are committed.
5. Link the completed evidence and named reviewer sign-offs in [checklist.md](checklist.md), then tag only the approved commit.

The current repository is a research prototype. This inventory does not assert completion of the gates above.
