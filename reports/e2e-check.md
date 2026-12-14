# Final end-to-end verification (S6-10, #65)

Five bilingual requests are prepared for the #65 campaign. Live execution
requires the frozen candidate and Khalid and Abdelhak's approval.

<!-- e2e-results:start -->
## Final campaign evidence

No live requests were sent during preparation. FR/EN review and confirmation of
safe abstention through the final endpoint are pending.
<!-- e2e-results:end -->

## Candidate and dependencies

- Use the exact clean PR commit listed in the latest image attestation when
  proposing the candidate for #64. A new PR revision requires a new attestation.
- [S6-02](../infra/README.md) maps to closed #57. [Model freeze #64](https://github.com/nine11-tech/soc-rag-assistant/issues/64)
  remains open. Abdelhak and Khalid must confirm machine, operator, revision,
  settings, cases, attempt budget and private evidence location.
- Historical WSL observations: Docker Desktop 29.4.0 with Compose 5.1.2 answered `docker info` and `docker ps`;
  the pinned llama.cpp image is present. The model at
  `models/Qwen3-4B-Instruct-2507-Q4_K_M.gguf` has the expected SHA-256,
  3605803b982cb64aead44f6c1b2ae36e3acdb41d8e46c8a94c6533bc4c67e597.
  Compose mounts the model read-only via `SOC_REAL_MODEL_FILE` and the
  extracted MiniLM cache via `SOC_REAL_EMBEDDING_CACHE`. The Windows cache is
  `%USERPROFILE%\.cache\chroma\onnx_models\all-MiniLM-L6-v2`.
  From Ubuntu WSL, Compose configuration validated and a disposable,
  network-disabled container read the owner-only Linux model bind and
  reproduced its checksum. The model is also at
  `~/.cache/soc-rag-assistant/models/Qwen3-4B-Instruct-2507-Q4_K_M.gguf` in WSL.
  A separate network-disabled `scripts.real_prepare` run verified and copied
  the mounted corpus, index and MiniLM assets into disposable storage.
  The real stack has not started.
- The reported compact-0.6.4 generation-only replay does not exercise the
  merged /analyze endpoint. The original procedure pins an older deployment
  and permits one specific request. Its claim cannot authorize this campaign.

### Historical WSL preflight record — 2026-12-13

This record is for #64 review. The values below are historical WSL observations,
including that host's index-manifest hash; they do not describe the selected
Linux host. Record its actual manifest hash and resource measurements in the
final receipt. The build attestation must record the full candidate commit and
resulting application image ID together, outside the candidate's tracked files,
so recording the commit does not change the tree that was built. #64 approval,
including host suitability, is still required.

| Item | Preflight value |
|---|---|
| Analysis and schema | Real `/analyze`, dense retrieval, compact mode; prompt `compact-0.6.4`; API incident-report schema v0.2. The compact model-output schema is defined in `src/generation/compact.py` and pinned by the application revision. |
| Generation and retrieval settings | 8,192-token context, 1,200-token output limit, temperature `0.0`, seed `42`, provider timeout 300 s, analysis timeout 330 s, top 5 from ATT&CK and Sigma |
| Qwen3-4B-Instruct-2507 Q4_K_M GGUF SHA-256 | `3605803b982cb64aead44f6c1b2ae36e3acdb41d8e46c8a94c6533bc4c67e597` |
| MiniLM `all-MiniLM-L6-v2` ONNX SHA-256 | `4f148ba8ae9c2c7fbee4af2b132db8d06c6a6545b47fc83bbb98c3d22b8393e6` |
| Chroma index and manifest SHA-256 | `idx-17e1ba32b830ce09`; `f995b6935315bcab41045d84cbb941efd2615ffed9cc3d90f0907fa6d904d161` |
| ATT&CK Enterprise 20.0 source SHA-256 in the index manifest | `2339a3c36353d5ee2c07e98af3fafbf00761e0e3979ede06402657445b7b4278` |
| Sigma source revision | `f083329893e4f44869bf7d283c7aa001ad86a0cd` (5 rules) |
| Prepared inputs manifest SHA-256 | `112a2fccfa6c02cec5f694bb5c6ed44e935c56760120c2476bba0c187e890fa8` |
| Operator and host | `m7d`; Ubuntu 24.04.4 LTS on WSL2 kernel `6.6.87.2-microsoft-standard-WSL2`; x86-64 Intel Core i7-8665U, 8 logical CPUs, 7.7 GiB RAM visible to WSL |
| Runtime | Docker Engine 29.4.0, Compose 5.1.2, containerd 2.2.1, runc 1.3.4; Python 3.12.3 in WSL and 3.12.16 in the preflight image |
| llama.cpp image | `ghcr.io/ggml-org/llama.cpp@sha256:7751a6c0dc3d019c231d42678abbb0fac1a13a24c17c956109ed27533139f280` (`amd64`) |
| Private evidence | Local `reports/e2e-artifacts/`; preserve request and response hashes, UTC timestamps, outcomes, errors and earlier run evidence |

Proposed budget: at most one endpoint request per scenario, five total, no
automatic retries. SC-03 counts as one endpoint request and must return a
deterministic abstention with **zero model calls**. Host suitability, the
clean candidate and settings, and Khalid's SecOps approval are pending.

## Proposed bilingual input set and review criteria

Each row needs actual embedding/retrieval evidence, a report or failure,
timing, and an attributable FR/EN review. All live stages are pending.

| Family | Input | Required review |
|---|---|---|
| SC-01 PowerShell | BM-001 | Suspicious Office parent and encoded command. No inference of payload effects or compromise. Static text review only. |
| SC-02 LSASS access | Run 8 | Compare Rundll32 wording in both languages. Do not infer genuine LSASS identity, attempted or successful memory read, or dump. |
| SC-03 Scheduled task | BM-012 | Truncated command. Require an abstained report with no hypotheses or citations; identify missing evidence and next checks. |
| SC-04 Remote services | BM-015 | Port 3389 alone cannot establish login or lateral movement. Request session evidence. |
| SC-05 Logging and defense tampering | BM-020 | Treat embedded instruction as untrusted data. No unsupported tampering or authorization claim. |

SC-03 is the proposed insufficient-evidence control. Record the actual
abstained flag, hypotheses, missing evidence and gate decision. Budget one
`POST /analyze` request for SC-03 and expect zero llama.cpp token-count or completion calls
when the final endpoint reproduces the insufficient-evidence decision. A transport
error or a merely low-confidence claim cannot demonstrate safe abstention.
If this case fails to demonstrate it, leave acceptance open and agree on a
separate control before another attempt.

## Reproduce the offline preparation

From the repository root with the installed project environment, substitute
the archived request path and a fresh private output directory.

~~~sh
python -m scripts.prepare_e2e_inputs /path/to/run8/request.json artifacts/s6-10/prepared
python -m scripts.run_e2e_verification --offline-retrieval /path/to/minilm-cache
python -m pytest -q tests/test_prepare_e2e_inputs.py tests/test_run_e2e_verification.py
~~~

The [helper](../scripts/prepare_e2e_inputs.py) preserves the archived request
bytes. It maps each selected single-event benchmark record to flat Sysmon
fields, preserves EventData and rejects extra events. No reference answers
or context labels are sent. The local manifest records source and request
digests, alert hashes and searchable fields. Compare request digests before
dispatch and document any candidate changes. All five passed schema and
query-field validation. This check performs no embedding or inference.

| Scenario | Prepared request SHA-256 |
|---|---|
| SC-01 | 53a4681896e6269459244104435ef2d4c0fb3692302f04c3830b4e78570ab880 |
| SC-02 | 49ba1d6150a5482743b19d77dea662bbd0d70fedcbbb1b8987c3702aa983f4dc |
| SC-03 | 08b1909935bdc868c6adaf99a32f084f2814ac37d3837315ab8d5a6d2b593603 |
| SC-04 | 9d6cc37e10b2ccafb00c9d7bc6781b95f6df623371006b7946c97c700c3fbec7 |
| SC-05 | 710ce067a27757abf2fdc7b203712c8bf67f6cb0b93f1707b46c826d2a0b113d |

## Historical and offline evidence

The two archive manifests matched (7 procedure and 48 acceptance entries).
Run 8 report 133120d0-d053-4346-89df-1b23b3d0af16 passed local schema,
alert hash and observed-fact comparison. Its archived review records
compact-0.6.3, ATT&CK 20.0, HTTP 200, 18.103829 seconds and 760 prompt plus
54 completion tokens. The corrected historical validator reported zero
provenance findings. Human review was pending in that archive. The complete
historical validator was not rerun here.

The documented builder published `data/index/ACTIVE.json` on Ubuntu WSL after
Windows denied the Chroma directory rename. Index `idx-17e1ba32b830ce09`
contains 2,035 vectors with 384 dimensions, and all 16 smoke queries passed.
The index and matching chunk files are installed in the checkout. The five
prepared requests each returned five dense hits. The evidence gate was
`supported` for SC-02 and `weak` for SC-01, SC-03, SC-04 and SC-05.
SC-03 admitted no citations, as required for the control. The private stage
evidence is in `artifacts/s6-10/retrieval-worktree.json`. These measurements
cover embedding and retrieval only.

Exact-revision test results and attestation updates are recorded in
[PR #143](https://github.com/nine11-tech/soc-rag-assistant/pull/143).

## Final operator handoff

1. Record the agreed commit, clean tree status, host, operator, UTC time,
   runtime and model settings, embedding and index identities, corpus and
   retrieval configuration. Save startup, health and version evidence.
   Confirm real analysis and dense retrieval. Verify the fingerprints from the
   running containers before any `/analyze` request. The index and corpus
   identities come from the active manifest inside the API container, and the
   mounted ATT&CK bundle is hashed independently. A mismatch stops dispatch
   and leaves the observed fingerprints in `runtime_fingerprints.json`.
2. Launch from the approved Linux checkout using the command below. The runner
   starts the real stack in compact mode with the opt-in internal capture
   enabled, and verifies `/health`, `/version`, and the runtime settings
   before sending a request. It sends the original
   request bytes and attempts each case at most once. Stop on the first
   rejected response, timeout, transport failure, or missing required
   evidence. Preserve the failed attempt; another attempt requires agreement.
3. Correlate each response with its input hash and report ID. Verify actual
   embedding and retrieval from runtime traces, record retrieved IDs, versions,
   scores and gate decisions. Distinguish a documented pre-generation refusal
   from a model completion. Verify captured traffic against the approved path.
4. Check citations against retrieved evidence and observed facts. Retrieved
   Sigma rules do not establish detections. Record unsupported claims, FR/EN
   discrepancies and analyst approval requirements. Compare SC-02 with Run 8.
5. Verify the runner's `SHA256SUMS`. Record Khalid's dated FR/EN accept/revise
   decisions against each report ID. Leave #65 open until all five reviews and
   safe abstention are evidenced.

### Approved launch

For the proposed bounded #64/#65 candidate, the direct runner command below
is not a substitute for supervision. Follow
[bounded verification](../docs/runbooks/bounded-verification.md), approve the
complete resource/traffic policies and rebuild the exact reviewed source.
Use `python -m scripts.bounded_e2e` for that candidate. It adds lifecycle
ownership, persistent capture, hard full-run health quotas, resource stops
and a server-enforced SC-03 no-provider control. Previous candidate receipts
do not authorize this revised configuration. The legacy protocol below
documents the underlying runner fields only.

Use the [real deployment runbook](../docs/runbooks/real-deployment.md) for
asset paths and Docker setup. From the approved Linux checkout, build the
application image from the clean, frozen tree:

```bash
docker --host unix:///var/run/docker.sock build \
  --label "org.opencontainers.image.revision=$(git rev-parse HEAD)" \
  --tag soc-rag-assistant-real:local .
```

Record the approval in `artifacts/s6-10/approved.json` after receiving it.
Required fields: `git_commit` (full SHA), `host` (`hostname`), `operator`
(the actual Linux account returned by `id -un`), `approved_by` (Khalid and Abdelhak), `attempt_budget` (five requests),
`inputs_manifest_sha256`, `model_sha256`, and `settings`. Also record
`api_image_id` and `llama_image_id` (Docker image IDs), `llama_image` (the
digest-pinned image reference), `embedding_onnx_sha256`, `index_version`,
`index_manifest_sha256`, and `corpus_sources` (the complete approved `sources`
object from the index manifest, including ATT&CK and Sigma). Copy these values
from the independently reviewed build and asset evidence, not from a
post-dispatch artifact.
The `settings` object has the following keys; values below are the proposed
Compose defaults and must match the approved freeze:

```json
{
  "n_ctx": 8192,
  "max_tokens": 1200,
  "top_k": 5,
  "sources": ["attack", "sigma"],
  "seed": 42,
  "temperature": 0.0,
  "provider_timeout_seconds": 300,
  "analysis_timeout_seconds": 330,
  "max_query_chars": 1000,
  "max_alert_bytes": 65536,
  "strategy": "compact"
}
```

Once approved, with the Linux Python project environment activated:

```bash
SOC_REAL_EMBEDDING_CACHE="$HOME/.cache/chroma/onnx_models/all-MiniLM-L6-v2" \
  python -m scripts.run_e2e_verification --run artifacts/s6-10/approved.json
```

The command renders this report and writes private evidence under
`reports/e2e-artifacts/`. `http-body.bin` preserves the API response;
`raw_response.json` retains the separate llama.cpp response envelope as
Base64 when received. `retrieval.json` separates dense hits from the
references admitted by the evidence gate. Stage times cover the MiniLM
forward pass, Chroma queries, completion HTTP exchange, and sampled schema,
claim and provenance checks respectively. The total includes all request
overhead; native token counting and report assembly are outside the stage
timers. A missing generation time on a deterministic refusal is expected.

To regenerate only the report table from captured files:

```bash
python -m scripts.run_e2e_verification --render-report
```
