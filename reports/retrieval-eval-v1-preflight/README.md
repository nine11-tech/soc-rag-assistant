# Historical preflight snapshot

`manifest.json` and `cases.jsonl` predate the merge of dev `f0a9421` into
`hamza/sprint3-retrieval-observability`. Their hashes and environment describe
the original run at `fa1e87f` with uncommitted tracing changes.

The recorded absence of the orchestrator and `s3_08_not_integrated` blocker
are historical. S3-08's no-LLM orchestrator now exists and normalized `/retrieve`
uses `triage()`. Real Chroma retriever/index integration and adjudicated document
relevance labels remain blocking. No real retrieval measurements were executed.

These records are retained unchanged for provenance. See the current assessment
and reproduction commands in [the report](../retrieval-eval-v1.md).
