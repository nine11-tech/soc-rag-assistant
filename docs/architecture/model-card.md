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

Both modes use an 8192-token context, one slot, six CPU threads, a 5 GiB
container memory limit, temperature 0, seed 42, offline networking and
loopback-only access. Compact mode uses a maximum of 1,200 output tokens; the
documented full-mode default is 2,048. The shared provider deadline is 300
seconds. API and deployment defaults are not changed by this document.

## Re-execution record

For a stable run, record the application commit, model and corpus hashes, prompt
version, effective prompt and response-schema hashes, settings, input/request/
response hashes, timestamps, outcome, and machine/OS. Record the exact clean
application commit, selected full/compact mode and effective output limit.
Record the exact execution command and output locations (including the private
request/response evidence directory). A run is not accepted merely because JSON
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

## Required freeze record before #65

This card must not authorize a live campaign by itself. The final reviewed
record must attach one immutable receipt containing:

- application commit, full versus compact generation mode, prompt version and
  response-schema version;
- verified embedding model, active-index manifest, ATT&CK corpus and model-file
  fingerprints;
- host OS/WSL and runtime versions, CPU count, total RAM, container limits,
  operator and private evidence location;
- at most one model call per eligible scenario, the SC-03 insufficient-evidence
  no-call decision, timeout, and an explicit no-retry policy. If SC-03 remains
  a no-call control, five inputs permit at most four model calls; the final
  budget still requires team agreement;
- effective prompt/schema hashes, the execution command, and output locations.

The 5 GiB LLM container limit is only one process limit; it is not a statement
of the total RAM required by the host or by other services. Khalid's SecOps
review and the operator's machine check must be recorded with the receipt.
