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
loopback-only access. Compact mode defaults to 1,200 output tokens; the
documented full-mode default is 2,048. `LLM_MAX_OUTPUT_TOKENS` can override
the default; record the effective limit in the receipt. The shared provider deadline is 300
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

Issue #42 governs its own evaluation freeze. The separate five-scenario #65
verification requires a signed #64 runtime receipt, a host-suitability decision
and separate campaign execution approval. Neither track authorizes the other.
Stable re-execution and team sign-off remain pending.

## Required freeze record before #65

This card must not authorize a live campaign by itself. The final reviewed
record must attach one immutable receipt containing:

Use the [candidate S6-10 operator receipt](https://github.com/nine11-tech/soc-rag-assistant/blob/bd464d937b902232dbc2f412c4ff2801818e3d60/reports/e2e-check.md)
from PR #143 as the field-level reference; reconcile it with the final reviewed
revision before signing. Record verified values only.

- application commit, full versus compact generation mode, prompt version and
  response-schema version;
- verified embedding model, active-index manifest, ATT&CK corpus and model-file
  fingerprints, complete ATT&CK and Sigma source identities (versions,
  revisions and checksums), application and llama.cpp image identities, and
  the five-input manifest hash;
- host OS/WSL and runtime versions, CPU count, total RAM, container limits,
  operator and private evidence location;
- a proposed ceiling of five endpoint requests, at most one per scenario,
  no retries and stop on the first failure. SC-03 consumes one endpoint
  request and must make zero token-count calls and zero completion calls.
  If the other four scenarios all generate, the maximum is four completion
  calls; generating requests may also perform token counting. Record the
  effective timeouts and the final agreed budget;
- effective prompt/schema hashes, the execution command, and output locations.

Record named Abdelhak and Khalid sign-off and the operator's identity with
the final receipt; unverified fields and missing approvals remain pending.

The 5 GiB LLM container limit is only one process limit; it is not a statement
of the total RAM required by the host or by other services. Khalid's SecOps
review and the operator's machine check must be recorded with the receipt.

## Linux resource evidence and current handoff

One bounded synthetic SC-02 request completed on Abdelhak's Linux host at
application revision `649bcbf54c97be629f4b23ba85089feae1ca1a0d`, using application
image `sha256:2077a80f3bd05621dc2895a9608625dad2ad6437f8f9eedcad65dfa07553dab7`.
The run used real/dense retrieval, compact-0.6.4 and index
`idx-17e1ba32b830ce09`. Capture was disabled. HTTP 200 took 31.311 seconds;
one completed request does not establish a latency distribution or sustained
capacity. The private resource bundle's SHA256SUMS digest is
`eaa0a180e3f88042893126650ccf5b64c438b42c05a237d0a20d3bdc9bad9fd0`.
Original requests, responses and resource samples remain outside Git.

Across 33 samples, minimum host MemAvailable was 3.679 GiB. Kernel memory
peaks, including startup, were 2.980 GiB for llama.cpp, 0.502 GiB for the API
and 0.078 GiB for the UI. Recorded OOM counters were zero. Host swap use
started at 3.100 GiB and reached 3.243 GiB; the increase cannot be attributed
solely to the application. Sampling may miss short host-memory troughs.
API/UI had no hard memory limits in the saved inspection.

Khalid's supplied private review accepts this bounded evidence and finds no
blocking SOC wording issue in that single report. It supports retaining the
host for a proposed sequential campaign, subject to the final receipt and
separate execution conditions. It does not complete S4-05 or the evaluation.

PR #143 now proposes server, runner and capture integration at
`336e0888c55c33475f14ace6a810352e41232b3b`, including the #162 local-operator
binding and the #165 retrieval corrections. Its three CI checks passed.
This source revision differs from the resource-tested build above. Before
dispatch, record the reviewed final revision and its actual application image,
verify runtime assets and effective prompt/schema identities on the selected
host, and reconcile capture-enabled operation with the historical test.
Neither the earlier image identity nor its resource observations attest this
new combination. SC-03 must still abstain before token counting or generation.

The separate historical 13-case evaluation returned only abstentions. The
merged retrieval correction does not establish improved campaign coverage;
that requires an agreed, preserved rerun. No quality metric or new execution
approval is implied by this card.
