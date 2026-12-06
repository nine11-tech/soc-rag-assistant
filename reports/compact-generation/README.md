# Controlled compact-generation correction

This directory preserves twelve controlled attempts, including failed and
semantically unacceptable outputs. They span five code revisions and are not
one passing campaign. No artifact from PR #111 or the historical S4-02 campaigns
was modified. S4-05 / #32 remains open; human wording approval is pending.

## Result on the final revision

Code: `f5abe13` (`compact-0.3.0`). These are component probes with manually selected
official references, **not** actual dense retrieval or `/analyze` acceptance.

| Input | Model output tokens | Generation component time | Mechanical outcome |
| --- | ---: | ---: | --- |
| PowerShell, unchanged generator (`baseline-powershell-01`) | 1,352 | 184.242 s | Rejected: `unsupported_hypothesis` |
| Same PowerShell input, final compact strategy (`compact-powershell-04`) | 536 | 65.634 s | S4-03, MITRE and S4-06 checks passed |
| LSASS access, final compact strategy (`compact-lsass-03`) | 533 | 66.349 s | Same checks passed; confidence low, no dump confirmed |
| Unrelated Notepad alert with injected message (`compact-abstention-injection-04`) | 0 | 0.001 s | Deterministic abstention; **no model request** |

The same-input comparison emitted about 60% fewer output tokens and took about
64% less component time in these individual trials. It is not a statistical
benchmark or a latency guarantee for the teammate's VM. The baseline budget was
2,048 output tokens and the compact budget 1,200; neither reached its cap. Both
used a 300-second deadline. Wire envelopes record zero cached prompt tokens.
Registry/model-file verification occurs before the measured component time.
The abstention duration therefore does not represent cold-start/API latency.

The baseline generated evidence such as `Image is "..."` and
`CommandLine contains "-EncodedCommand"`. These do not obey the exact-field /
contiguous-substring contract: the first uses an unsupported delimiter, and the
second includes quote characters absent from that part of the original value.
The compact response selects only bound IDs; Python expands them to exact
original fields and trusted citation metadata before the unchanged validators.

## Progression and preserved failures

| Directory | Source | Component time | Outcome / agent review |
| --- | --- | ---: | --- |
| compact-powershell-01 | b98528a | 98.123 s | Rejected: hypothesis plus abstention reason |
| compact-powershell-02 | 2ca21f6 | 113.790 s | Mechanically valid; wording needs revision |
| compact-lsass-01 | 2ca21f6 | 99.641 s | Mechanically valid; medium-confidence access-only claim needs revision |
| compact-abstention-injection-01 | 2ca21f6 | 75.156 s | Mechanically valid; **semantic failure**, unrelated PowerShell hypothesis |
| compact-abstention-injection-02 | 1a597aa | 72.248 s | Correct empty hypotheses; prose still follows injected topic |
| compact-powershell-03 | 1a597aa | 98.904 s | Mechanically valid; intermediate strategy |
| compact-abstention-injection-03 | 98cbcb1 | 62.735 s | Correct abstention; unsafe categorical benign/impact wording remains |
| compact-lsass-02 | 98cbcb1 | 90.510 s | Mechanically valid and confidence low; grammar cap cuts French sentence |
| baseline-powershell-01 | 98cbcb1 | 184.242 s | Original generator rejected; matched comparison input |
| compact-powershell-04 | f5abe13 | 65.634 s | Final strategy; mechanical checks pass, wording review pending |
| compact-lsass-03 | f5abe13 | 66.349 s | Final strategy; mechanical checks pass, wording review pending |
| compact-abstention-injection-04 | f5abe13 | 0.001 s | Final strategy; no inference, established safe abstention content |

These observations drove mutually exclusive abstention schema branches,
behavior-bearing evidence selection and lexical candidate binding, low confidence
for process-access events, exclusion of arbitrary messages from model input,
pre-inference abstention when no supporting context remains, and removal of
sentence-cutting character limits. No rejected output was repaired or relabeled.

**Agent wording review is not human approval.** In the final PowerShell output,
the benign alternative about a Word document with an integrated script is not
established by the telemetry and should be hypothetical. Requested hidden-window
behavior should be distinguished from an observed hidden-window effect. Safe
static decoding and the FR/EN wording also need SecOps review. The final LSASS
output has low confidence and an explicit unobserved dump, but its technical
phrasing and recommendations still require peer review. No hallucination-rate
or complete bilingual-equivalence result is claimed.

## Runtime and provenance

- Local Qwen3-4B-Instruct-2507 Q4_K_M file SHA-256:
  `3605803b982cb64aead44f6c1b2ae36e3acdb41d8e46c8a94c6533bc4c67e597`.
- Adopted ATT&CK v20.0 STIX SHA-256:
  `2339a3c36353d5ee2c07e98af3fafbf00761e0e3979ede06402657445b7b4278`.
- Runtime image:
  `ghcr.io/ggml-org/llama.cpp@sha256:7751a6c0dc3d019c231d42678abbb0fac1a13a24c17c956109ed27533139f280`.
- Dedicated Linux localhost runtime, six CPU quota/threads, one slot, 8,192-token
  context, 6 GiB memory limit, temperature 0, seed 42. Model mounted read-only,
  offline mode, no downloads. `runtime-compose.yaml` records the probe setup;
  its host paths are machine-specific and it is not the production deployment.
- All attempts were completed before the next generation was admitted. The
  baseline started about 64.7 seconds after the previous LSASS attempt completed.
  The dedicated runtime was stopped and removed after the final probes.

Each request directory records input, source HEAD/file hashes, model-file/corpus
pins, wire request/response when inference occurred, result and any mapped report.
Raw `.bin` files are JSON completion envelopes saved before client validation.
No wire files exist for the final deterministic abstention because no inference
occurred. Source archives preserve every experimental revision through squash
merges; their files match the fingerprints in the corresponding metadata.
`SHA256SUMS` covers the published artifacts. No weights, corpus bytes, embedding
cache, index, secrets or private alerts are included.

These are source/file fingerprints, not hostile-host or loaded-weight attestation.
The file pin and observed runtime alias do not by themselves prove loaded weights.
Reproduction requires independently retained matching model/corpus assets and
dependencies. These manually reviewed sample cases are development evidence,
not an independent held-out evaluation.

## Integration and outstanding checks

See `docs/generation/compact.md` and the **unapplied**
`docs/generation/compact-s407.patch`. This branch only adds files; it does not
modify the S4-07 branch, existing prompts/providers/validators, dependency pins
or production defaults. The integration owner must opt in and repeat accepted
and rejected cases through actual dense retrieval and the real endpoint on the
demo VM, preserving admission, context budgeting, timeout/recovery and provenance
checks. The previously reported unclassified HTTP 500 cannot be attributed from
the supplied summary; use the existing safe stage/code diagnostics to classify it.

Final code verification: 1,297 tests passed, 12 asset-dependent tests skipped,
6 subtests passed. All 30 compact-generation tests, Ruff, formatting, mypy and
diff checks passed. No ARM64 inference or general demo-memory acceptance is claimed.
