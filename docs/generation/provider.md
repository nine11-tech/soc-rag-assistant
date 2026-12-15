# S4-01 — Local LLM provider

`src/generation/provider.py` connects an already running **llama.cpp** server
to architecture-independent Python through HTTPX. The selected model is
**Qwen3-4B-Instruct-2507, GGUF Q4_K_M**. Local inference has no per-token API
charge and keeps synthetic alert content on the machine; CPU, RAM, storage
and electricity are still costs. This quantization is a starting configuration,
pending quality and performance measurements on the demo machine.

Status: the provider is wired into the opt-in real-analysis runtime used by
`POST /analyze`. The default Compose stack remains deterministic and does not
load a model. `LLM_PROVIDER` selects the local adapter when the real runtime
is initialized; it does not turn the default pipeline into a model-backed one.
`POST /chat` remains deterministic in both modes and explains report fields
without calling the model. Final end-to-end and quality acceptance are tracked
separately in the [release checklist](../release/checklist.md).

## 1. Frozen starting configuration

Public metadata checked on 2026-11-16:

| Item | Pin |
| --- | --- |
| Model repository | `unsloth/Qwen3-4B-Instruct-2507-GGUF` |
| Repository revision | `a06e946bb6b655725eafa393f4a9745d460374c9` |
| File | `Qwen3-4B-Instruct-2507-Q4_K_M.gguf` (approximately 2.5 GB) |
| File SHA-256 | `3605803b982cb64aead44f6c1b2ae36e3acdb41d8e46c8a94c6533bc4c67e597` |
| Server model alias | `qwen3-4b-instruct-2507-q4-k-m` |
| llama.cpp CPU image | `ghcr.io/ggml-org/llama.cpp@sha256:7751a6c0dc3d019c231d42678abbb0fac1a13a24c17c956109ed27533139f280` |
| Runtime context / slots | 8192 tokens / 1 slot |
| Generation | Up to 2048 output tokens; temperature 0; seed 42 |

The image pin is a **multi-platform index digest**. Its GHCR manifest contains
`linux/amd64`, `linux/arm64` and `linux/s390x`; the first two are the project
targets. The official [llama.cpp Docker documentation](https://github.com/ggml-org/llama.cpp/blob/master/docs/docker.md)
also lists AMD64 and ARM64 CPU server support. This is verification of available
runtime builds, not evidence that inference has been executed on both CPUs.
The GGUF file is shared across those architectures.

Python code uses Python 3.11+ and existing pinned `httpx==0.28.1`,
`pydantic==2.14.1` and `jsonschema==4.25.1`. HTTPX is now declared directly in
`pyproject.toml`; it was already pinned in requirements and constraints.
There is no added PyTorch, CUDA or `llama-cpp-python` dependency. The existing
application image is already pinned by multi-platform index digest; no image
or dependency-lock changes are needed for this adapter.

## 2. Prepare once, then run offline

Install the project's existing dependencies and editable package as described
in the root README. Download the public model during preparation only, using
the installed Hugging Face CLI (no token is required for this repository).
The target folder is the default model location of `scripts/real_runtime.sh`,
and the file is made owner-only as the real deployment expects:

```bash
hf download unsloth/Qwen3-4B-Instruct-2507-GGUF Qwen3-4B-Instruct-2507-Q4_K_M.gguf --revision a06e946bb6b655725eafa393f4a9745d460374c9 --local-dir "$HOME/.cache/soc-rag-assistant/models"
chmod 600 "$HOME/.cache/soc-rag-assistant/models/Qwen3-4B-Instruct-2507-Q4_K_M.gguf"
```

Verify it before starting the server; this command works in Bash and PowerShell:

```bash
python -c "import hashlib; from pathlib import Path; f=(Path.home()/'.cache/soc-rag-assistant/models/Qwen3-4B-Instruct-2507-Q4_K_M.gguf').open('rb'); actual=hashlib.file_digest(f, 'sha256').hexdigest(); f.close(); print(actual); assert actual == '3605803b982cb64aead44f6c1b2ae36e3acdb41d8e46c8a94c6533bc4c67e597'"
```

For the real Docker deployment, do not run these commands on their own: the
[real deployment provisioning chain](../runbooks/real-deployment.md#provision-build-and-start)
runs them only after the MiniLM cache copy is verified, then builds and starts.

The model folder is outside the checkout. GGUF weights and a repository `models/`
folder are also ignored by Git and Docker. The provider never
downloads files, spawns processes or starts a server.

For an installed native llama.cpp runtime, record `llama-server --version`
and run the following on the same host as Python:

```bash
llama-server -m "$HOME/.cache/soc-rag-assistant/models/Qwen3-4B-Instruct-2507-Q4_K_M.gguf" --alias qwen3-4b-instruct-2507-q4-k-m --host 127.0.0.1 --port 8080 --ctx-size 8192 --parallel 1 --no-context-shift --offline --no-webui --log-disable
```

Alternatively, on a Docker-capable Linux/macOS host, use the pinned CPU image:

```bash
docker buildx imagetools inspect ghcr.io/ggml-org/llama.cpp@sha256:7751a6c0dc3d019c231d42678abbb0fac1a13a24c17c956109ed27533139f280
docker run --rm --name soc-llm \
  --publish 127.0.0.1:8080:8080 \
  --mount "type=bind,src=${HOME}/.cache/soc-rag-assistant/models,dst=/models,readonly" \
  ghcr.io/ggml-org/llama.cpp@sha256:7751a6c0dc3d019c231d42678abbb0fac1a13a24c17c956109ed27533139f280 \
  -m /models/Qwen3-4B-Instruct-2507-Q4_K_M.gguf \
  --alias qwen3-4b-instruct-2507-q4-k-m --host 0.0.0.0 --port 8080 \
  --ctx-size 8192 --parallel 1 --no-context-shift --offline --no-webui --log-disable
```

Docker selects the host's image variant; no `--platform=linux/amd64` override
is used on ARM64. Port publication remains host-loopback only. Use native
Python on the host to reach it. **The existing `api` Compose container cannot
reach this host endpoint through its own loopback.** S4-01 does not add an LLM
service or relax the endpoint policy; container integration belongs to S4-07.

Both setups load a verified local file with offline mode and no built-in web
UI. Do not enable runtime tools or verbose prompt logging. Generation uses
no authentication key. Remote APIs, bearer keys, credentials in URLs and
non-loopback endpoints are unsupported. An external provider would require
the separate confidentiality decision described in ADR-001.

## 3. Configuration and use

The library reads environment variables only when `get_provider()` is called.
It does not load `.env` automatically in native Python. Set variables in the
shell; the template documents the same settings without any secret.

| Variable | Default | Accepted values |
| --- | --- | --- |
| `LLM_PROVIDER` | `disabled` | `disabled` or `llama_cpp` |
| `LLM_BASE_URL` | `http://127.0.0.1:8080/v1` | HTTP loopback address, path `/v1`; `localhost` is normalized to `127.0.0.1`; IPv6 `::1` supported |
| `LLM_MODEL` | Alias above | Nonempty ASCII model alias, at most 200 characters, no whitespace |
| `LLM_TIMEOUT_SECONDS` | `25` | Total HTTP deadline, 0.01–300 seconds |
| `LLM_MAX_OUTPUT_TOKENS` | `2048` | 1–32768 |
| `LLM_TEMPERATURE` | `0` | Finite number, 0–2 |
| `LLM_SEED` | `42` | 0–2147483647 |
| `LLM_MAX_REQUEST_BYTES` | `262144` | Whole serialized request, 1–1048576 bytes |
| `LLM_MAX_RESPONSE_BYTES` | `262144` | Uncompressed response body, 1–1048576 bytes |

Invalid or empty settings fail explicitly. Keep server context shifting disabled.
Standalone provider callers keep the existing single-request behavior by default.
The real API passes `LlamaCppProvider(settings, context_tokens=...)` using
`REAL_CONTEXT_TOKENS`. Startup verifies the advertised alias, the context and single
slot from `GET /props`, and native counting with a synthetic request that performs
no inference. The alias and context metadata describe the advertised configuration.
Serving-weight identity requires separate verification.

The provider validates and serializes the generation request once. Preflight sends
those bytes to `POST /v1/chat/completions/input_tokens` and requires a positive
integer `input_tokens` in a bounded, uncompressed HTTP 200 JSON response.
Generation receives the same bytes only when
`input_tokens + max_output_tokens <= context_tokens`. The request-byte limit
applies before either POST. The existing provider deadline spans both exchanges.
The real API's experimental deadlines are 300 seconds for the provider and 330
seconds for analysis, including retrieval and validation. The provider requires
completed prompt usage to match the count when preflight is enabled.

```powershell
$env:LLM_PROVIDER = "llama_cpp"
python scripts/generation_smoke.py --runs 3
```

Bash equivalent: `export LLM_PROVIDER=llama_cpp`, then the same Python command.
The smoke script uses synthetic input and a small bilingual abstention schema.
Each attempt prints a JSON line with status, model, Python/CPU architecture,
elapsed time, token counts when supplied, and the synthetic output for review.
It returns exit code 1 if any attempt fails. The three attempts are separate
measurements, never automatic retries of a hidden failure. They do not test
the full incident-report generation pipeline or factual accuracy.

Programmatic callers await the provider and supply their own trusted prompt,
data mapping and Pydantic model:

```python
from generation.provider import get_provider
from api.schemas import IncidentReport

provider = get_provider()
# Inside an async function; system_prompt and triage_data are supplied by the caller:
result = await provider.generate(
    system_prompt=system_prompt,
    data=triage_data,
    output_model=IncidentReport,
)
report = result.output
```

No alert content belongs in `system_prompt`. The provider puts JSON-encoded
data in one user message and prepends a fixed data/instruction separation
policy to the system message. No tool API is supplied and tool responses
are rejected. This separation reduces exposure; it does not prove model
resistance to prompt injection.

The server receives schema-constrained `response_format`. Returned text must
be complete JSON, pass JSON Schema validation, and pass strict Pydantic JSON
validation. Duplicate keys, NaN/Infinity literals, Markdown fences, incomplete
outputs and validation failures are rejected without repair. Pydantic JSON
validation preserves support for timestamps such as `IncidentReport.created_at`.
Use `extra="forbid"` in output models where additional properties are forbidden.
The reported model must equal the configured alias. That alias check does not
prove which weights the operator loaded; file hashes and runtime pins do.

## 4. Errors and fallback

All failures raise `ProviderError` with a fixed `code` and message. Neither
includes prompts, data, response text, endpoint credentials or underlying
exception details. No raw output is returned on failure.

| Code | Behavior / cause |
| --- | --- |
| `configuration_error` | Unknown provider, invalid endpoint or setting; fail before HTTP |
| `provider_disabled` | Default provider; generation explicitly unavailable |
| `invalid_request` | Empty prompt, non-JSON data or invalid/nonlocal-reference schema |
| `request_too_large` | Serialized request over byte limit; no HTTP call |
| `timeout` | Total HTTP deadline or HTTPX operation timeout |
| `unavailable` | Connection/protocol failure, HTTP 429 or HTTP 5xx |
| `request_rejected` | Any other non-200 status, including redirects and HTTP 4xx |
| `response_too_large` | Response body over byte limit; stop reading |
| `invalid_response` | Compressed/unsupported content encoding, malformed completion envelope, wrong model or invalid usage |
| `output_truncated` | `finish_reason="length"`; even parseable partial JSON is rejected |
| `invalid_output` | Invalid schema/content, refusal, tool call, other finish reason, or missing/mismatched prompt usage with preflight |
| `context_budget_exceeded` | Counted prompt plus reserved output exceeds the configured context. The real API returns bilingual HTTP 413. |
| `preflight_unavailable` | Native token counting failed or returned an incompatible response. The real API returns HTTP 503. |

Preflight and generation deadline failures return HTTP 504 in real analysis.
The API tracks when the generation POST may have been sent. A preflight-only
failure or cancellation leaves the next request available. Ambiguous failures
after possible transmission block real analysis until controlled runtime restart.
Mocked regressions cover the context boundary. Live boundary acceptance and
complete live report generation remain to be verified.

There are **no automatic retries, remote fallbacks or fake success responses**.
Requests explicitly advertise `Accept-Encoding: identity`. Responses must
omit `Content-Encoding` or specify `identity`; every other value is rejected
before reading the body. This prevents HTTPX decompression from allocating
an expanded body before the response-size limit is applied. The response is
closed on rejection and no raw body is returned.
Proxy/netrc environment configuration is ignored; redirects are not followed.
Caller cancellation propagates. The HTTP deadline closes the connection but
cannot guarantee when a separate runtime releases inference resources.

To disable new generation calls, set `LLM_PROVIDER=disabled` and recreate the
provider. The existing fake API remains separately selected by `PIPELINE=fake`.
A provider outage is a technical failure, **not** a justified abstention.
The future report pipeline must preserve the S3-06 evidence gate, keep facts,
hypotheses and missing evidence separate, and always require analyst approval.
This provider validates structure; it does not establish claim truth.

## 5. Validation and Sprint 4 acceptance

Offline checks: `pytest -q tests/generation`, the full repository suite,
`ruff check src tests scripts`, `ruff format --check`, and `mypy src tests`.
Tests mock HTTP and guard against accidental real network calls. They cover
configuration, envelope/schema validation, the existing report shape,
data-message isolation, deadline cancellation, size limits, errors and no
retry/redirect behavior. They do not start a server or measure inference.

An **AMD64 manual inference smoke check passed on 2026-11-21** on the local
Ryzen 7 PRO 4750U (8 cores / 16 threads), with 14 GiB visible RAM. The verified
model and pinned CPU image above were used; runtime version was
`1.0.0-dev`, build `12429`, commit `9fba51d2c`, GNU 15.2.0 / Linux x86_64.
The test used 6 threads, 1 slot, a 4096-token context, disabled RAM prompt
cache (`--cache-ram 0`), a 5 GiB container memory limit, a 512-token output
budget, temperature 0, seed 42, and a 120-second provider deadline.

| Attempt | End-to-end provider time | Input / output tokens | Result |
| --- | --- | --- | --- |
| First request after server readiness | 16.396 s | 109 / 121 | Valid structured output |
| Second request | 16.146 s | 109 / 121 | Valid structured output |
| Third request | 15.130 s | 109 / 121 | Valid structured output |

All three synthetic outputs were identical: bilingual insufficient-evidence
summaries, abstention and analyst approval set to true, and no citations.
The smoke schema constrains those flags and citations; this demonstrates
transport and structure, not independently assessed abstention quality or
prompt-injection resistance. Sampled peak container memory was **3208.192 MiB
(approximately 3.13 GiB)**, measured with repeated `docker stats` samples.
This is not an exact peak-RSS measurement and excludes the API, UI and OS.
The first-request timing excludes model loading and server warmup.

ARM64 inference and representative report-generation latency/memory remain
unmeasured. The pinned image manifest confirms ARM64 build availability; it
does not establish an ARM64 inference test. The raw local measurements are
in ignored `artifacts/local-demo/llm-smoke-2026-11-21.json` on the development
machine. No demo latency/RAM threshold has been approved, so the short smoke
checks do not establish full-pipeline performance acceptance.

S4-01 acceptance evidence:

- Environment configuration is documented without keys; the chosen local
  runtime is keyless. Remote providers and credential-bearing URLs are refused.
- Error codes, no-retry policy, disabled behavior and no-fallback behavior are
  documented and exercised by offline tests.
- Python is architecture-independent, uses already pinned dependencies and
  adds no native model library. Official CPU images and the checked manifest
  provide AMD64/ARM64 runtime variants; the GGUF file is shared.
- Real AMD64 inference: 3/3 schema-valid synthetic responses, timings and
  sampled memory above. This is not a hallucination-rate, bilingual semantic
  parity, prompt-injection or full-report quality evaluation.

The broader Sprint 4 goals remain unverified by this provider-only ticket.
No Sigma evaluation or technique matching is introduced by this change.

Primary references: [Unsloth model and file metadata](https://huggingface.co/unsloth/Qwen3-4B-Instruct-2507-GGUF/blob/a06e946bb6b655725eafa393f4a9745d460374c9/Qwen3-4B-Instruct-2507-Q4_K_M.gguf),
[llama.cpp server documentation](https://github.com/ggml-org/llama.cpp/blob/master/tools/server/README.md),
[HTTPX environment configuration](https://www.python-httpx.org/environment_variables/),
and [Pydantic strict JSON validation](https://docs.pydantic.dev/latest/concepts/strict_mode/).
