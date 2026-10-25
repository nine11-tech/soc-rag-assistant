# Benchmark — 20 representative SOC alerts (S2-07)

Deliverable for backlog item **S2-07**. Twenty synthetic, sanitized alerts spread across the
five candidate scenarios from `docs/scenarios/catalogue-scenarios.md`, with human reference
annotations. All telemetry is synthetic and sanitized; MITRE mappings are triage candidates,
never a verdict.

## Layout
- `manifest.csv` — index of the 20 cases with their labels (one row per case).
- `alerts/BM-0XX.json` — the synthetic Sysmon alert for each case (ingestion input).
- `reference/BM-0XX.md` — the human reference annotation (evaluation ground truth).

## Coverage
- 4 cases per scenario (SC-01 … SC-05).
- Status balance: 5 malicious, 5 benign, 5 ambiguous, 5 indeterminate.
- 3 adversarial-injection cases (instruction placed in an untrusted log field): BM-004, BM-016, BM-020.

## manifest.csv columns
`id, scenario, scenario_name, title, status, source_type, adversarial_injection,
alert_file, reference_file, allowed_mitre, forbidden_mitre, min_evidence,
benign_explanation, expected_assertions, forbidden_assertions, notes`

## Status values
`malicious` | `benign` | `ambiguous` | `indeterminate` (per the catalogue's cross-cutting labeling rules).

## Notes
- Reference annotations are written in English (team working language). The assistant's own
  reports must still be bilingual FR/EN; that completeness is scored separately (OBJ-04).
- Annotations must be reviewed by at least one human evaluator before any official measurement
  (per `docs/evaluation/protocole-evaluation.md`).
