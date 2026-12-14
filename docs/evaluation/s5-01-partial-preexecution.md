# S5-01 partial run: draft pre-execution receipt

**Team confirmation relayed by Hamza; pre-dispatch checks failed; not executed.**
Hamza relayed the exact team message recorded in `s5-01-freeze.md`: Anass asks
for the partial freeze and run and accepts disclosure of missing runtime or
retrieval evidence. This receipt is not a claim that a host or asset was verified.
No output directory has
been created. This 13-case candidate is distinct from #65's five-scenario run.

| Item | Candidate or required confirmation |
| --- | --- |
| Code identities | Startup candidate `649bcbf54c97be629f4b23ba85089feae1ca1a0d`, reported by Abdelhak. #146 merged in `c4d1fb46a1fb37a75810913538c5441132a71c12`; #143 merged in `a3d2f0a338e752552f1c8b07b125a1487c03110c` and #162 in `cd11f002e73218177a2a7aa533f7feceef612921`. The manifest's `336e0888c55c33475f14ace6a810352e41232b3b` is a reviewed candidate source identity, not the final runtime. Chaoui and the operator must confirm the final server, runner and capture revisions and dirty states. |
| Benchmark baseline | `85f081ba8e5312ad15a48e24eded7a6c115d2ec0`; all 20 input/reference hashes are in the manifest. Gold-v1 LF-normalized SHA-256 `01538c5613e704639a8f45e1c70d145e5c35d01292a441f3abf42241f0e358b4`. |
| Manifest identity | Proposed `reports/eval-manifest.yml` Git blob `e458442577c9ab52b48158440aaa65c60bd340ac`, exact LF blob SHA-256 `061f7aafd062ae5f6b42a4618ed9f9493f776d632fa637e5a62d6b6c0ee7c847` (45,122 bytes). Record the containing Git commit separately and hash the exact bytes of the eventual operator checkout: line-ending conversion can produce a different digest. A changed byte requires a new receipt. |
| Reported manual assets | Qwen SHA-256 `3605803b982cb64aead44f6c1b2ae36e3acdb41d8e46c8a94c6533bc4c67e597`; MiniLM `model.onnx` SHA-256 `4f148ba8ae9c2c7fbee4af2b132db8d06c6a6545b47fc83bbb98c3d22b8393e6`. The other five MiniLM files remain unidentified. These are reported identities, not independent verification or a final runtime. |
| Reported startup | real/dense, compact-0.6.4, context 8192, output 1200, temperature 0, seed 42, provider timeout 300 s, analysis timeout 330 s. These are startup reports, not attestation of the final run. Local image ID `sha256:2077a80f3bd05621dc2895a9608625dad2ad6437f8f9eedcad65dfa07553dab7` is not a registry digest. |
| Corpus/index | ATT&CK v20.0 SHA-256 `2339a3c36353d5ee2c07e98af3fafbf00761e0e3979ede06402657445b7b4278`; Sigma five rules at revision `f083329893e4f44869bf7d283c7aa001ad86a0cd`. Abdelhak reports index `idx-17e1ba32b830ce09`, 2,035 vectors, 16/16 smoke queries and manifest SHA-256 `caf66bfce30117cee3bea11603b8724460815704d21d79e232a50d699cb9c377`; its bytes were not verified here. |
| Reported manual endpoints | API `http://127.0.0.1:8000`, UI `http://127.0.0.1:8501`, server `649bcbf`, UI mounted from `ed192564429095ca7721d1002527ec83a79eb0ac`, capture disabled. Abdelhak explicitly forbids benchmark dispatch to this manual session. These are not final campaign endpoints. |
| Reported llama.cpp pin | `ghcr.io/ggml-org/llama.cpp@sha256:7751a6c0dc3d019c231d42678abbb0fac1a13a24c17c956109ed27533139f280` is a registry digest; the application image ID in the startup row is local. Neither was inspected here. |
| Operator and agreement | Team-selected host: Abdelhak Linux PC; operator `kadir`, runner on that PC. Hamza confirms the necessary team agreements and request to proceed. No signed final receipt was supplied; selection is not dispatch authorization. |
| Destination | `artifacts/evaluation/s501-partial-20261213-01/`, local restricted-access candidate. Confirm it does not exist and reserve a fresh ID if it does. The runner creates it; do not pre-create it. |
| Deadlines and retries | Candidate 360 seconds total per HTTP operation, including connect, headers and body. Server candidate timeouts are 300 seconds provider and 330 seconds analysis, unverified on host. One attempt per eligible case; no runner retry or redirect. Upper bound from 13 HTTP timeouts is 4,680 seconds plus overhead; not a whole-campaign deadline. |
| Budget and counts | [Khalid's decision](https://github.com/nine11-tech/soc-rag-assistant/pull/134#issuecomment-7678525219): at most 13 HTTP attempts, one token count and one completion per request, at most 26 local model operations; no retry, redirect, restart or replay, no remote fallback. Record errors and continue under runner behavior. No calls were made. Client hooks do not establish server processing or a model call. |
| Retrieval and output | Reviewed per-case capture capability is required before freeze and remains pending. #183 proposes integration but is open with changes requested; it is not an integrated or deployed capability. Record actual capture and exact-byte receipt identity during the run. Missing capture is unavailable, not an empty retrieval; retrieval, relevance and citation audits requiring it cannot be completed. Anass accepts disclosure of missing evidence, not an approved exception to the capability requirement. Raw response/report, failures, receipt hashes and decisions for the future frozen #42 campaign do not yet exist. |
| Exploratory limitation | [Aziz reports](https://github.com/nine11-tech/soc-rag-assistant/issues/43#issuecomment-7683088314) `s5-real-20261213`: 13/13 HTTP 200 reports abstained and seven cases blocked; he attributes abstention before the LLM to the evidence gate. Original run server/runner revisions and index are unknown here; causality and artifacts were not independently verified. This is not the frozen #42 campaign. Resolve the gate limitation or record explicit acceptance of its consequences by the responsible owners and reviewers **before finalizing this receipt**; track #49 and merged #165. |
| Mapping identity | Git blob exact LF SHA-256 `c242751be6600f9f52b9b5f9f6324cd8d360795e892ecc805c547bdd198fe48e`; the Windows CRLF checkout inspected here has exact SHA-256 `e9b88f4f8691f819dcca5e8085c2e67e3e4ddbdb838148390d5dd218f2b5e6ed`. Record actual bytes on the eventual run host. |
| Case outcomes | Record each case as `annotated`, `abstained`, `failed`, or `missing`. For `abstained`, the strict report-level abstention must have a reason, no hypotheses and no claim rows; preserve run and case IDs, use that case's canonical report path in the run, and list the report's exact-byte SHA-256 in the run receipt. This does not review abstention quality or automatically make it scorable in H_alert. No campaign output or hash is asserted here. |

The earlier preflight on Hamza's separate WSL machine observed no running containers, no API on loopback ports 8000 or
8080, no expected Qwen or MiniLM asset at the WSL deployment paths, and no active
index in the audited checkout. Docker is reachable but the inspected local
image list contains no application or llama.cpp image. Runtime provider, image,
model, configuration, server identity and endpoint on that machine were unverified. It was not an inspection of Abdelhak's selected host. Khalid
requires a signed receipt, exact verified identities and host approval before
dispatch; none was demonstrated. No startup, inference, run directory, export,
or run SHA256SUMS was created by that preflight. For the future frozen #42
campaign: planned 20, blocked by plan 7, HTTP attempted 0, recorded outcomes 0,
valid reports 0, model operations 0, interrupted 0; all 13 eligible cases remain
unattempted in that campaign. This does not erase Aziz's reported exploratory run.
On the selected host Abdelhak reports an
isolated startup with no published port and no analysis/generation call; later
he reports a separate one-request resource test, not a #42 campaign. See
[the procedure](s5-01-freeze.md) for source, limits and inaccessible private
evidence. Abdelhak reports privately sending Khalid the resource ZIP (SHA-256
`6c5f1f82300ec318ce040115c35abec7af5f274c56525238f3aecd784a4a9bbd`;
SHA256SUMS SHA-256 `eaa0a180e3f88042893126650ccf5b64c438b42c05a237d0a20d3bdc9bad9fd0`).
This reviewer did not receive or verify it. He reports a conditional host
resource review with swap growth disclosed. Sample peaks do not establish
sustained or worst-case inference. Final combination and receipt remain pending.

Before any endpoint execution, the following offline check must succeed on the
intended runner checkout:

```bash
python scripts/run_benchmark.py --check-evidence-mapping
```

Candidate command, **for review only**; do not execute while prerequisites are
unresolved. It invokes the runner's development endpoint mode, which explicitly
does not establish a frozen evaluated campaign:

```bash
python scripts/run_benchmark.py --endpoint http://127.0.0.1:<PORT-TO-CONFIRM> --inputs-are-synthetic --confirm-live-endpoint --run-id s501-partial-20261213-01 --output-dir artifacts/evaluation --timeout 360
```

Before any future execution, confirm the selected operator's endpoint and runnable
configuration and manifest revision. Prepare the receipt fields now; after the
final combination exists, complete its signed receipt and host decision as
required by Khalid. Record effective identities and values; Anass accepts
disclosing missing runtime/retrieval evidence, not labeling them verified.
The merged development runner lacks runtime gating and retrieval capture; the
merged #143 capture hook is not armed or collected by it. The #183 runner change
is proposed, not merged or ready for this configuration. Resolve that contract and other
reviewers' outstanding decisions; Anass's direction does not itself change the
runner or establish their agreement.
