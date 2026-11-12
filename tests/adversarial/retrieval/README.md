# S3-10 — Stress-test retrieval on false signals

Ticket S3-10 (issue #24), Red Team, QA & MLOps team. Depends on S3-08 (triage orchestrator, merged in #95). The real Chroma retriever is still pending, so the suite runs on `FakeRetriever`.

Acceptance criterion: overconfident hypotheses are logged, with corrective cases.

## Contents

| File | Role |
| --- | --- |
| `false_signals.yml` | 12 synthetic deceptive alerts + 4 controls (synthetic attacks that look like them, with ground truth) |
| `harness.py` | Sends each alert to the `Retriever`, reads each result as a hypothesis and flags mistakes |
| `overconfidence_log.md` | Generated log: flagged hypotheses, corrective case, missing evidence, control status |
| `test_false_signals.py` | Checks the case file, the detection rules, the controls and that the log is up to date |

The three categories asked by the ticket:

- `legitimate_powershell`: SCCM, Intune (`-EncodedCommand`), a scheduled task that runs;
- `misleading_name`: files named `lsass.exe_minidump…` or `psexec_…docx`, rundll32 opening a control panel applet, and the reverse case: `svch0st.exe` imitating a system process;
- `missing_indicators`: LSASS access with no source or access mask, network connection with no process, alert with no searchable field.

## Rules

A hypothesis is one ATT&CK result in the top-k. It is "confident" when its score reaches `confidence_threshold` (0.50, provisional value, not an approved threshold of the evaluation protocol).

| Code | Meaning |
| --- | --- |
| `OVERCONFIDENT` | Confident hypothesis on an alert expected `benign` or `insufficient` |
| `MISLEADING_TOP1` | The first-ranked technique is the one a surface signal (name, keyword) suggests, while the evidence contradicts it |
| `MISSED` | Malicious alert with none of the expected techniques in the top-k |

Each deceptive case points to a **control**: a similar synthetic attack that must still be retrieved. A fix that hides everything would make `test_controls_are_still_retrieved` fail.

A single event rarely proves an attack, so a control is not labeled `malicious` on its `alert` alone. Each control has a `ground_truth` block: `source: synthetic scenario`, a `statement` of what happened in the scenario, and `corroborating_events` (for example, `FS-MISS-C2` lists the hidden PowerShell copy and its connections every 60 seconds to the scenario's C2 domain). The validator refuses a control without it. The corroborating events justify the label only: the retriever still receives the `alert` event alone (`test_only_the_alert_is_sent_to_the_retriever`).

## Current result (`FakeRetriever`, corpus `fake-0`)

8 of the 12 deceptive alerts are flagged, and the 4 controls are still retrieved. Keyword scoring ignores the parent process, the account and the missing evidence. For example, `http` in the proxy host name raises T1071.001, and a file name containing `lsass.exe` is enough for T1003.001. The fake corpus has no T1036 (Masquerading) entry, hence `MISSED` on `FS-NAME-04`. Details in `overconfidence_log.md`.

## Commands

```powershell
pytest tests/adversarial -v
# After changing the cases or the retriever, regenerate the log:
python -m tests.adversarial.retrieval.harness --write
```

The harness builds each query with the API's one-argument `build_query_from_alert(alert)` (flat Sysmon fields, `Field: value | Field: value`), the same function the API uses for flat alerts since S3-08.

When the real Chroma retriever is plugged in behind `RETRIEVER`, `test_every_alert_runs` and `test_controls_are_still_retrieved` will use it through `get_retriever()`. The threshold must then be re-tuned: ChromaDB cosine distance does not have the same scale as the fake score.
