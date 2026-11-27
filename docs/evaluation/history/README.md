# S4-02 evaluation history

Superseded runs of `scripts/evaluate_report_prompt.py`, kept as evidence of how
the report prompt was tuned. They are **not** results to average: each one is
either a technical failure (timeout, truncated output) or a pass that a later
prompt version replaced.

| File | Run | Outcome |
| --- | --- | --- |
| `s4-02-prompt-results-2026-11-24-timeout.json` | Reported 180 s per case, prompt 0.1.0 | 5/5 `timeout`; artifact contains no effective limits or elapsed times |
| `s4-02-prompt-results-2026-11-24-one-case-timeout.json` | 300 s, one case, prompt 0.2.0 | `timeout` recorded after **300.110 s**; server queueing time is not established |
| `s4-02-prompt-results-2026-11-24-cascade.json` | 300 s per case, prompt 0.2.0 | Case 1 returned a report and failed one check; cases 2–5 `timeout` |
| `s4-02-prompt-results-2026-11-25-300s.json` | 300 s per case, prompt 0.3.0 | Case 1 returned a report but set `abstained=false`; cases 2–5 `timeout` |
| `s4-02-prompt-results-2026-11-25-600s.json` | 600 s per case, prompt 0.3.1, 1024 tokens | Case 1 passed; cases 2 and 4 failed checks; cases 3 and 5 `output_truncated` |
| `s4-02-prompt-results-2026-11-25-600s-2048.json` | 600 s per case, prompt 0.3.2, 2048 tokens | 4/5 passed; case 2 abstention and citations still wrong |

The original automated 5/5 run is `../s4-02-prompt-results.json` (prompt 0.3.3,
48/48 checks). The raw record is unchanged. On 2026-11-27 its manual quality
verdict was corrected to **needs revision** because the LSASS summary invents
execution privileges. This is not an accepted 5/5 quality result. The rubric,
timing budget and corrected verdicts are in `../s4-02-prompt-evaluation.md`.
