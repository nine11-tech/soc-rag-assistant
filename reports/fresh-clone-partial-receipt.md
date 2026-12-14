# S6-12 fresh-clone smoke: partial reported receipt

Status: **partial, reported by the operator, not independently reproduced**. This receipt records
the available result from [issue #67](https://github.com/nine11-tech/soc-rag-assistant/issues/67).
The underlying per-step artifacts and screenshots were not committed, so this document is a
traceable summary, not a substitute for the complete evidence bundle.

| Field | Reported value |
| --- | --- |
| Mode | Fake mode, Part A of the S6-12 procedure |
| Tested commit | `2f0ad37` |
| Host | WSL2 Ubuntu 24.04, Docker Desktop; Docker 29.9.1, Compose 5.6.0 |
| Prior use | The host had already built and run the real project stack; this was a new clone/directory, not a clean machine |
| Steps reported passed | 0–5, including stack health, `/version` reporting `none-fake`, four `/analyze` responses, quality suite, source fetch/check, and the 6.1/6.2 health and 6.5 controlled-error checks |
| Not completed | UI screenshots, FR/EN walkthroughs, offline fallback drill, step 7 cleanup/checksums, and independent clean-machine reproduction |

The result was reported by Aziz on 14 December 2026 in the issue discussion. Chaoui confirmed that
steps 0–5 count as partial evidence and that the previously used host does not satisfy the clean
machine criterion. See the [operator report](https://github.com/nine11-tech/soc-rag-assistant/issues/67#issuecomment-7684640373)
and [reviewer follow-up](https://github.com/nine11-tech/soc-rag-assistant/issues/67#issuecomment-7701380630).
S6-12 remains open until the independent clean-machine run and remaining rehearsal evidence are
complete.
