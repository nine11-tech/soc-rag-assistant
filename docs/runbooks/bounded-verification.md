# Proposed bounded #64 / #65 verification

Status: implementation for review. This changes the candidate source and
Compose configuration; the earlier a3d2f0a build/receipt cannot authorize it.
No inference, deployment activation or issue closure is part of this change.
The numerical policies below need Khalid's explicit approval before use.

## Full controlled-run traffic budget

| Operation | Maximum per single controlled run, including startup |
| --- | --- |
| Provider readiness | 120 attempts total, 119 retries, shared 120-second deadline; first limit reached wins |
| Readiness HTTP | At most 360 GETs (health/models/props) and one terminal native input_tokens POST; counting failures do not retry |
| API Docker health probes, entire run | 480 HTTP-producing checks, at most 960 GETs |
| UI Docker health probes, entire run | 480 HTTP-producing checks, at most 480 GETs |
| Ingress Docker health probes, entire run | 240 HTTP-producing checks, at most 480 GETs |
| llama.cpp Docker health probes | Disabled |
| Runner preflight | One GET /health and one GET /version; no retry |
| llama.cpp warmup | Zero; tracked command includes --no-warmup |
| Local MiniLM startup work | Two forwards: preparation and API initialization |
| Scenarios | Five POSTs; at most five MiniLM query forwards, four native token-count POSTs and four completion POSTs |
| Query-fit tokenization | At most 55 local MiniLM query-fit tokenizer calls for the fixed five inputs |

The shared health quotas persist through scenario five and cleanup; there is
no post-marker unbudgeted HTTP. Overall ceilings are 2,282 GET attempts and
14 POST attempts (one readiness count plus five analyze, four count and four
completion), or 2,296 application/model HTTP attempts. Docker management calls
are separate. High-level model work is at most 16 operations (two startup
embeddings, five query embeddings, one readiness count, four scenario counts,
four completions), plus up to 55 query-fit tokenizer calls. These are conservative
ceilings, not observations or allowances for reruns. Readiness sleeps 0.5 seconds
between retryable failures. Native readiness counting is separate from scenario
completion and never calls the completion endpoint. No automatic container
restart is configured. There is one lifecycle start, with Compose's 300-second
wait bound and the runner's outer 340-second startup timeout.

Bounded health HTTP accounting is opt-in through
`SOC_INITIALIZATION_BOUNDED=1`, propagated by the lifecycle script. Docker may
invoke the health command again after its quota is exhausted, but it returns
failure without HTTP. Each invocation reserves its quota slot before sending
HTTP, including failing checks; proxying and redirects are disabled. Reservations
and budget snapshots share a container-local file lock. No completion marker
bypasses the quota. The supervisor snapshots remaining capacity before and after
each scenario and checks again at the actual send point, failing on exhaustion.
The larger full-run quotas accommodate the 2,100-second supervisor window.

## Scenario budget and evidence scope

At most five POST /analyze requests, one per prepared scenario, with no retries
or replacement inputs. SC-03 must have zero token-count/completion calls.
For SC-03 the operator additionally arms a one-shot provider-forbidden control
bound to the canonical input hash. On the server, input mismatch or an unexpected
sufficient gate rejects before generation. The real-provider boundary also
refuses both native counting and completion for this locally armed control.
A request header alone cannot arm it. Post-response evidence checks still apply.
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

The supervisor acquires the same exclusive lifecycle directory lock used by
real_runtime.sh before inspecting canonical state. Competing starts fail before
Docker access. The inherited descriptor permits the owned start/shutdown while
other canonical lifecycle invocations remain serialized. Existing containers,
networks and retained canonical volumes are refused, with no automatic recovery.
Every owned container carries a unique run label. Stops select only that label;
project-wide shutdown is refused if any foreign project container is present.

In bounded mode capture is stored in the persistent runtime volume at
`/runtime/e2e`, not API tmpfs. Initial and provider-entry checkpoints distinguish
incomplete traces from completed capture. A durable stop record is fsynced on
the host before interrupting the startup process group and owned containers.
The volume is exported privately with a network-disabled helper even after API
stop; it remains retained if export fails. Incomplete captures never prove a
zero-call outcome. No raw evidence is published automatically.

Startup runs in its own process group; timeout or host cancellation terminates
that group, preventing an orphan Compose client from continuing startup.
SIGINT/SIGTERM/SIGHUP trigger owned cleanup; subsequent signals during cleanup
are deferred. SIGKILL, host power loss and Docker daemon failure cannot be made
recoverable by a Python finally block and require explicit reconciliation.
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
raw logs, runtime capture exports and receipts outside Git. The old unbounded runner CLI
alone is not an approved substitute for this proposed bounded procedure.
