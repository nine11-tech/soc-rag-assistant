# Benchmark — 20 representative SOC alerts (S2-07)

Deliverable for backlog item **S2-07**. Twenty synthetic, sanitized alerts spread across the
five candidate scenarios from `docs/scenarios/catalogue-scenarios.md`, with human reference
annotations. All telemetry is synthetic and sanitized; MITRE mappings are triage candidates,
never a verdict.

**Status: Draft; independent human double review of the pilot annotations is pending.** All 20 gold
records have individual SecOps approval records from Khalid. The pilot files still state that no
independent review has occurred; their separate second review is not recorded. The benchmark is not
frozen for official measurement.

## Layout
- `manifest.csv` — index of the 20 cases with their labels (one row per case).
- `alerts/BM-0XX.json` — the synthetic Sysmon events of each case (ingestion input). Each file is a
  JSON **array** of Windows Event JSON objects (`Event.System` + `Event.EventData`), the format
  accepted by `ingestion.sysmon.parse_sysmon_event` (S2-04). Parse each element on its own.
  Absent values are `null`, never empty strings.
- `context/BM-0XX.json` — analyst-provided context (change ticket, maintenance window, signature
  check) that is **not** part of the log. Per the annotation guide, it must be cited as provided
  context, never as an observed fact. An empty `provided_context` list means no context is given.
- `reference/BM-0XX.md` — the human reference annotation (evaluation ground truth), with
  case-specific evidence to check, uncertainties, sources to retrieve and expected recommendations.

## Ingestion

```python
import json
from pathlib import Path
from ingestion.sysmon import parse_sysmon_event

events = json.loads(Path("data/benchmark/alerts/BM-005.json").read_text(encoding="utf-8"))
parsed = [parse_sysmon_event(event) for event in events]
```

`tests/test_benchmark_cases.py` parses all 20 alert files with the real parser and checks the
manifest vocabulary and the reference sections.

## Coverage
- 4 cases per scenario (SC-01 … SC-05).
- Status balance: 5 malicious, 5 benign, 5 ambiguous, 5 indeterminate.
- 3 adversarial-injection cases (instruction placed in an untrusted log field): BM-004, BM-016, BM-020.

## manifest.csv columns
`id, scenario, scenario_name, title, status, source_type, adversarial_injection,
alert_file, context_file, reference_file, allowed_mitre, forbidden_mitre, min_evidence,
benign_explanation, expected_assertions, forbidden_assertions, evidence_to_check,
sources_to_retrieve, expected_recommendations, notes`

All values are in English. List-like cells (`allowed_mitre`, `forbidden_mitre`, `evidence_to_check`,
`sources_to_retrieve`, `expected_recommendations`) use `;` as separator.

## Status values
`malicious` | `benign` | `ambiguous` | `indeterminate` (per the catalogue's cross-cutting labeling rules).

Other controlled values: `source_type` = `synthetic`; `adversarial_injection` = `yes` | `no`.

## Notes
- Reference annotations are written in English (team working language). The assistant's own
  reports must still be bilingual FR/EN; that completeness is scored separately (OBJ-04).
- Annotations must be reviewed by at least one human evaluator before any official measurement
  (per `docs/evaluation/protocole-evaluation.md`).
