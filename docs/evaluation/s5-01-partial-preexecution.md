# S5-01 partial run: draft pre-execution receipt

**Not authorized, not frozen, not executed.** This receipt is a proposal for
review, not a claim that a host or asset was verified. No output directory has
been created. This 13-case candidate is distinct from #65's five-scenario run.

| Item | Candidate or required confirmation |
| --- | --- |
| Runner/server code candidate | `220b3494a3bdb0df87f377728c97f8ca16cf90ea`; #146 merged in `c4d1fb46a1fb37a75810913538c5441132a71c12`. Verify runner and server revisions and dirty states independently on the actual host. |
| Benchmark baseline | `85f081ba8e5312ad15a48e24eded7a6c115d2ec0`; all 20 input/reference hashes are in the manifest. Gold-v1 LF-normalized SHA-256 `01538c5613e704639a8f45e1c70d145e5c35d01292a441f3abf42241f0e358b4`. |
| Manifest identity | `reports/eval-manifest.yml`, exact-byte SHA-256 `dc0241e8f35e3def5a00f774593b188a23917e418499b3e17bc89e9e2acb475a`, Git blob `ebf069de9bfdf9edc76201118b0318359c769182`. Record the containing Git commit separately at approval and execution. A changed byte requires a new receipt and review. |
| Model/provider candidate | llama.cpp; `Qwen3-4B-Instruct-2507-Q4_K_M.gguf`, expected SHA-256 `3605803b982cb64aead44f6c1b2ae36e3acdb41d8e46c8a94c6533bc4c67e597`; image digest in manifest. Neither serving model nor host has been verified. |
| Configuration | `normalized`, `both`; strategy, effective prompt/schema, retrieval parameters, generation settings, embedding, runtime and hardware must be selected and verified. Defaults in the manifest are candidates, not observations. |
| Corpus/index | ATT&CK v20.0 expected SHA-256 `2339a3c36353d5ee2c07e98af3fafbf00761e0e3979ede06402657445b7b4278`; Sigma revision `f083329893e4f44869bf7d283c7aa001ad86a0cd`. Active index identity and asset bytes are unverified and must be captured. |
| Operator and approval | Not assigned; Anass's claimed partial-run instruction and actual authorization have not been located. Required operator, SecOps, benchmark, runtime and independent approvals remain pending. |
| Destination | `artifacts/evaluation/s501-partial-20261213-01/`, local restricted-access candidate. Confirm it does not exist and reserve a fresh ID if it does. The runner creates it; do not pre-create it. |
| Deadlines and retries | Candidate 360 seconds total per HTTP operation, including connect, headers and body. Server candidate timeouts are 300 seconds provider and 330 seconds analysis, unverified on host. One attempt per eligible case; no runner retry or redirect. Upper bound from 13 HTTP timeouts is 4,680 seconds plus overhead; not a whole-campaign deadline. |
| Budget and counts | At most 13 runner HTTP attempts, seven blocked without requests. Client starts, HTTP response headers and recorded outcomes are separate counts. Neither client hooks nor headers establish server processing or a model call. Server-side model-call count and possible internal behavior require separate instrumentation; 13 HTTP attempts alone does not prove a model-call bound. Approve a model-call and cost budget before execution. |
| Retrieval and output | Per-case actual retrieval capture is absent, not an empty retrieval. Citation/relevance audit cannot be completed without evidence. Raw response/report, failures, receipt hashes and decisions are post-run artifacts, none currently exists. |

Candidate command, **for review only**; do not execute while prerequisites are
unresolved. It invokes the runner's development endpoint mode, which explicitly
does not establish a frozen evaluated campaign:

```bash
python scripts/run_benchmark.py --endpoint http://127.0.0.1:8000 --inputs-are-synthetic --confirm-live-endpoint --run-id s501-partial-20261213-01 --output-dir artifacts/evaluation --timeout 360
```

Before any future execution, capture the approved manifest revision and its
exact bytes, operator and review decisions, actual host/runtime identity, asset
and index hashes, request budget, effective parameters and evidence location.
Either provide per-case retrieval capture and verified runtime gate or obtain an
explicit decision on each limitation and its consequences; no such waiver is
currently recorded. The development runner itself says evaluated runs await
#134 and #64 and lacks those integrations. Do not infer that an external
decision changes that contract without an approved implementation or procedure.
