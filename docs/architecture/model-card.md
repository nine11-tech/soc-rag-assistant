# Model and runtime card — S6-09

Status: candidate configuration for review. This is not a freeze approval and
does not claim ARM64 performance or a completed endpoint campaign.

## Candidate models

| Component | Candidate and identity | Role |
| --- | --- | --- |
| Generation | Qwen3-4B-Instruct-2507 GGUF, `Q4_K_M`; local file SHA-256 `3605803b982cb64aead44f6c1b2ae36e3acdb41d8e46c8a94c6533bc4c67e597` | Structured FR/EN report generation |
| Runtime | llama.cpp image digest `sha256:7751a6c0dc3d019c231d42678abbb0fac1a13a24c17c956109ed27533139f280` | Offline OpenAI-compatible local endpoint |
| Embeddings | `all-MiniLM-L6-v2`, 384 dimensions, local ChromaDB | Dense retrieval |
| Corpus | ATT&CK Enterprise v20.0, SHA-256 `2339a3c36353d5ee2c07e98af3fafbf00761e0e3979ede06402657445b7b4278` | Trusted technique names and IDs |

## Candidate settings

Context 8192, one slot, six CPU threads, 5 GiB memory limit, temperature 0,
seed 42, maximum 1200 output tokens, shared 300-second provider deadline,
offline networking and loopback-only access. API and deployment defaults are
not changed by this document.

## Re-execution record

For a stable run, record the application commit, model and corpus hashes, prompt
version, effective settings, input/request/response hashes, timestamps, outcome,
and machine/OS. Use one request per synthetic scenario, no automatic retries,
and preserve interrupted artifacts. A run is not accepted merely because JSON
schema validation succeeds: bilingual wording and evidence grounding require
human review.

## Requirements, cost and limitations

The configuration is architecture-independent at the Python/API layer, but
the GGUF runtime and measured latency must be verified separately on AMD64 and
ARM64. Local inference has no API-key cost; it consumes host CPU/RAM and may
exceed the 300-second budget on small machines. MiniLM/ChromaDB also requires
local storage and writable runtime files. No remote fallback is allowed.

This candidate remains pending the #42 evaluation freeze, a reproducible
controlled run, and team sign-off on the limitations above.

