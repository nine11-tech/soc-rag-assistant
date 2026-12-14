# Proposed bounded #64 / #65 verification

Status: implementation for review. This changes the candidate source and
Compose configuration; the earlier a3d2f0a build/receipt cannot authorize it.
No inference, deployment activation or issue closure is part of this change.
The numerical policies below need Khalid's explicit approval before use.

## Initialization budget

| Operation | Maximum per single approved startup |
| --- | --- |
| Provider readiness | 120 attempts total, 119 retries, shared 120-second deadline; first limit reached wins |
| Readiness HTTP | At most 360 GETs (health/models/props) and 120 native input_tokens POSTs; failed attempts may send fewer |
| API Docker health probes | 60 HTTP-producing checks, at most 120 GETs |
| UI Docker health probes | 60 HTTP-producing checks, at most 60 GETs |
| Ingress Docker health probes | 30 HTTP-producing checks, at most 60 GETs |
| llama.cpp Docker health probes | Disabled |
| Runner preflight | One GET /health and one GET /version; no retry |
| llama.cpp warmup | Zero; tracked command includes --no-warmup |

Thus initialization permits at most 602 GETs and 120 readiness token-count
POSTs. These are ceilings, not measured counts. Readiness sleeps 0.5 seconds
between retryable failures. Native readiness counting is separate from scenario
completion and never calls the completion endpoint. No automatic container
restart is configured. There is one lifecycle start, with Compose's 300-second
wait bound and the runner's outer 340-second startup timeout.

Bounded health HTTP accounting is opt-in through
`SOC_INITIALIZATION_BOUNDED=1`, propagated by the lifecycle script. Docker may
invoke the health command again after its quota is exhausted, but it returns
failure without HTTP. Each invocation reserves its quota slot before sending
HTTP, including failing checks. After startup preflight, the supervisor records
reserved counts and places a container-local completion marker before the
first scenario. Ordinary liveness health polling continues at the Compose
intervals after this boundary; it is not counted as initialization or scenario
traffic. The 2,100-second supervisor deadline bounds the full controlled run.

## Scenario budget and evidence scope

At most five POST /analyze requests, one per prepared scenario, with no retries
or replacement inputs. SC-03 must have zero token-count/completion calls.
At most four completions if the other four generate; each generating request
also performs its own native input-token count. With the current offline gate
outcomes, only SC-02 is expected to reach generation. Record all actual outcomes
and obtain bilingual review; four abstentions plus one generated report are a
limited integration check, not a five-scenario generation-quality assessment.

SC-02 prompt/schema hashes remain explicitly offline construction evidence.
Dispatch-time prompt/schema identities are not captured by the current hook.
No runtime hook is injected to change that evidence scope.

## Resource policy and cleanup

The new `scripts.bounded_e2e` supervisor samples Linux cgroup-v2 and host memory
every second from before startup until scenario processing/evidence capture
finishes. It records host availability and swap use, current/peak container
memory and OOM counters. Stop on:

- MemAvailable below 1 GiB;
- host swap growth exceeding 256 MiB relative to the pre-start baseline;
- llama.cpp current memory at or above 4.75 GiB;
- any sampled oom/oom_kill counter greater than zero;
- unavailable resource observation or a missing running service after initialization;
- the full-run 2,100-second deadline, or any normal runner/preflight rejection.

The observer interrupts running project containers on a resource failure; the
pre-dispatch guard prevents further scenarios after the stop is observed. Like
all sampled monitoring, short troughs may be missed. The observer cannot undo
a request already dispatched. The one-second interval is the polling target;
Docker inspection/stop latency adds delay, so the wall/resource stop is enforced
when observed rather than claiming an instantaneous kernel hard deadline.
Host-wide swap growth is not attributed solely
to this application. API/UI retain no hard memory limits; llama.cpp keeps 5 GiB.

The supervisor refuses an already existing canonical project and does not
recover volumes automatically. It preserves scoped logs and private API /tmp
before shutdown, including after failed startup/preflight. Capture directories
are on tmpfs: removing the API container discards them after the copy attempt.
Cleanup runs on success and exceptions, removes the canonical containers/network,
retains volumes, records cleanup status and seals supervisor evidence with
SHA256SUMS. Preservation or cleanup failure remains an error, never success.
Resource sampling ends before shutdown to avoid treating deliberate removal
as an unexpected service loss. No automatic repeat is permitted.

## Proposed invocation after review only

Build a new clean candidate and record its exact source/image/asset identities.
The runner-compatible approval must additionally contain `resource_policy`
and `initialization_policy`, exactly matching the dictionaries in
`scripts/bounded_e2e.py`, and the separately recorded Abdelhak/Khalid approvals.
Absence or mismatch rejects before Docker or scenario dispatch.

```bash
python -m scripts.bounded_e2e --approval /private/approved.json \
  --inputs /private/prepared-inputs --output /private/new-bounded-run
```

Use the reviewed candidate checkout and model/cache environment from the final
receipt. Verify the canonical image tag's ID/revision before startup. Approve
the supervisor's host Python environment as well as the container image. Keep
raw logs, /tmp exports and receipts outside Git. The old unbounded runner CLI
alone is not an approved substitute for this proposed bounded procedure.
