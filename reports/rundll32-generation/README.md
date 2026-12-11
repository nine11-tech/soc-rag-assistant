# Actual compact-0.6.4 report — SOC review requested

**Status: mechanical checks passed; Khalid's whole-report FR/EN SOC acceptance is pending.**

The generation correction is in PR #119. This is one actual local Qwen completion,
using the exact alert and frozen retrieval context captured in the supplied
compact-0.6.3 endpoint package. It is **not** a new `/analyze` deployment test or
dense retrieval benchmark. Chaoui retains final endpoint integration ownership.

## Result and review targets

| Item | Recorded result |
| --- | --- |
| Report | [run-01/report.json](run-01/report.json) |
| Report ID | `1588854f-f0d2-4fb4-a5cc-e6f46f24f8cb` |
| Strategy | compact-0.6.4 |
| Exact original request SHA-256 | `49ba1d6150a5482743b19d77dea662bbd0d70fedcbbb1b8987c3702aa983f4dc` |
| Alert hash | `c4b82ea9854976e1bbf3b4890847c7115a524f096b29c1fbdaa289e843e8bef7` |
| Native selection | T1218.011 with SourceImage + CallTrace; T1003.001 with TargetImage; both low confidence |
| Native usage | 800 input, 92 output, 892 total, zero cached tokens |
| Generation boundary duration | 29.749935492 seconds, including provider count/completion and report mapping |
| Dispatches | One native count POST, one native completion POST, **zero API POSTs** |
| Structured provenance | Zero findings; exact original observations preserved |
| Attempt policy | One attempt, no retry; retained single-attempt claim |

Qwen selected the hypotheses/evidence. Python rendered the bounded bilingual
prose. Both selected candidates, rather than only the originally selected
T1218.011, need human review. The T1218.011 justification now explains possible
Rundll32 proxy execution while explicitly leaving malicious proxy execution,
the invoked DLL/export and intent unconfirmed. The targeted gaps and analyst-led
advice request the source command line, DLL/export, parent, binary identity and
authorization context. T1003.001 remains conditional on verifying target identity.
Neither candidate asserts a memory-read attempt, successful read or dump.

Khalid: please review **the actual report's entire FR/EN content**, including both
candidates, conditional impact, gaps and proportional recommendations. Mechanical
schema/provenance success is not SOC acceptance or a hallucination-rate result.

## Inputs and immutable original evidence

The supplied package `S4-07-compact-0.6.3-SOC-acceptance.Z0fUmD9b` passed all
48 manifest entries before and after this run. All seven files in the second
procedure package matched its manifest and the first package's
`original/procedure.SHA256SUMS` exactly. See [procedure-checksums.json](procedure-checksums.json).
The published ZIP hashes are reference identifiers; this run verified extracted
file manifests, not unavailable ZIP byte streams.

The original [request](run-01/request.json), [report](run-01/original-report.json)
and [native request](run-01/original-native-request.json) are preserved byte for
byte as review inputs. The original 18.103829-second run remains historical
endpoint evidence with failed whole-report wording acceptance. The earlier
125.924-second wording failure is not overwritten or replaced by this run.

The captured native user-data context was reused **unchanged**, including the two
retrieved snippets, original evidence IDs and fitted behavior-field scope. No
new query, score, evidence decision or dense-index validation is claimed. The
original snippets were checked against canonical technique names and IDs from
the checksum-verified pinned ATT&CK v20.0 corpus; they remain reference context,
not evidence of attack execution.

## Runtime and scope differences

The original procedure is deliberately tied to its original daemon/container
IDs, startup records, observer PID and single-use deployment claim. That accepted
deployment is absent here. Those checks were neither weakened nor forged and
the original scripts were not executed against an unrelated deployment.

The generation-only replay instead used:

- Original integration source `c9294aad2e94d13328c2d41e0369882264ca3b21` plus the
  two generation files from `9c204ec7743996c9bbda2c2a8495bde3a65abca1`, in a separate
  detached checkout. Loaded project module paths and all src Python/JSON files
  were matched against those exact Git blobs; see the saved source fingerprints.
- Pinned llama.cpp image digest `sha256:7751a6c0dc3d019c231d42678abbb0fac1a13a24c17c956109ed27533139f280`
  and model SHA-256 `3605803b982cb64aead44f6c1b2ae36e3acdb41d8e46c8a94c6533bc4c67e597`.
  The model checksum matched before and after the run. The local legacy index
  and corpus were not used; a separately provisioned corpus matched
  `2339a3c36353d5ee2c07e98af3fafbf00761e0e3979ede06402657445b7b4278`.
- 8,192 context tokens, one slot, six threads, CPU cap six, 5 GiB RAM/no extra
  swap, 1,200 output tokens, temperature zero, seed 42, cache_prompt false,
  unchanged 300-second shared provider deadline and native token-count preflight.
- A new read-only, non-root, capability-dropped runtime on an internal Docker
  network. A temporary host relay bound only to `127.0.0.1:18087` and forwarded
  solely to the native container. No original project container or claim changed.

See [runtime-before.json](runtime-before.json) and [runtime-after.json](runtime-after.json).
The slot was idle before and after; there were no container restarts or OOMs.
The temporary runtime, network and relay were stopped/removed after capture.
Different host/runtime startup and the narrower boundary mean **29.75 seconds
cannot be compared as an endpoint improvement over the original 18.10 seconds**.
It is one observation, not median/p95, production latency or ARM64 acceptance.

## Capture and reproducibility

[run-01/runner.py](run-01/runner.py) is the exact manual runner executed, preserved
as evidence rather than application code. It uses the real S4-07 provider with
native context preflight and the corrected compact generator. Its real HTTP
transport limits responses to the provider byte bound and records request/response
bytes; it is not a mock transport. Count/completion bodies must be byte-identical,
with one POST each and no retries. Native bodies, HTTP statuses, usage, final
report and mechanical result are retained. This is application-level capture,
not an independent packet capture or reproduction of the original ingress chain.

To reconstruct the source, start at integration commit `c9294aa` in an isolated
checkout and replace only `src/generation/access_claims.py` and
`src/generation/compact.py` with the blobs from generation commit `9c204ec`.
Run the saved runner **from that checkout's src directory**, with local packages
available and separately verified assets:

```bash
python -c 'import runpy; runpy.run_path("/absolute/path/to/run-01/runner.py", run_name="__main__")' \
  --package /absolute/path/to/S4-07-compact-0.6.3-SOC-acceptance.Z0fUmD9b \
  --corpus-manifest /absolute/path/to/verified-corpus/manifest.yml \
  --output /absolute/path/to/a-new-review-directory \
  --base-url http://127.0.0.1:18087/v1
```

This command sends a real completion: rerun only under an explicitly agreed
controlled-run authorization, never delete a consumed claim, and never overwrite
run-01. It does not start a server or fix a deployment. Revalidate the source,
model, runtime, idle slot, corpus and scope before dispatch.

Offline integrity checks require no runtime:

```bash
cd reports/rundll32-generation
sha256sum --strict -c SHA256SUMS
cd run-01
sha256sum --strict -c SHA256SUMS
```

Actual-report SOC review and Chaoui's final integration checks remain open;
neither #32 nor #34 is closed by this evidence.
