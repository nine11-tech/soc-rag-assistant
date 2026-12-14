# Local real-mode Docker deployment

The opt-in project `soc-rag-assistant-real` serves the API at
`http://127.0.0.1:8000` and Streamlit at `http://127.0.0.1:8501`. Use the
existing [triage API contract](../contracts/triage-api.md) and report schema.
Real-mode analysis uses dense retrieval and one local llama.cpp inference slot.

## Provision the host and assets

- Use a Linux host with local, rootful Docker Engine and Compose. The network
  design was exercised with Docker 29.10.1 and Compose v5.8.1. Install Compose
  as a system Docker CLI plugin and have Bash, `flock`, `realpath`, and
  `mktemp` available. Use one non-root operator with access to
  `/var/run/docker.sock`. Keep Docker user namespace remapping disabled so a
  container process using the host UID can read the model's owner-only file.
- Allow six CPUs and 5 GiB of RAM for the llama.cpp container, plus memory for
  Docker, the API, MiniLM, and Streamlit. The LLM has no additional swap
  allowance. Keep space for the model, images, and two copies of the selected
  Chroma index. Free host loopback ports 8000 and 8501 before starting.
- Provide a Python 3.12 environment on the host for the provisioning steps
  that run outside Docker: `scripts/fetch_sources.py`, the index build, and
  the Hugging Face `hf` CLI used for the model download. From the checkout
  root:

  ```bash
  python3.12 -m venv .venv
  . .venv/bin/activate
  pip install -r requirements.txt -r requirements-dev.txt
  pip install -e .
  ```

  `requirements-dev.txt` applies `constraints.txt`, which pins
  `huggingface_hub`, the package that provides `hf`.
- Provision the verified canonical corpus and its active index. On a fresh
  clone, `data/index/ACTIVE.json` does not exist yet: run the
  [initial index build](../../data/README.md#construire-lindex-local-clone-neuf).
  Use the [knowledge-base update workflow](update-knowledge.md) only for later
  changes to an existing active index. The checkout must contain
  `data/sources`, `data/normalized`, `data/chunks` and `data/index`.
  The current reference build uses ATT&CK Enterprise 20.0, Sigma revision
  `f083329893e4f44869bf7d283c7aa001ad86a0cd`, and 2,035 vectors of
  384 dimensions. Deployment follows `ACTIVE.json` and its manifest.
  Use the repository layout and repo-relative index provenance recorded by the
  standard builder. Close any process writing the corpus or canonical index
  before starting this project.
- Pre-provision the MiniLM cache at
  `$HOME/.cache/soc-rag-assistant/chroma/onnx_models/all-MiniLM-L6-v2`.
  It must contain the extracted `onnx` directory with `model.onnx`,
  `config.json`, `special_tokens_map.json`, `tokenizer_config.json`,
  `tokenizer.json` and `vocab.txt`. The loader warms up locally. The initial
  index build downloads MiniLM through ChromaDB to its default cache,
  `$HOME/.cache/chroma/onnx_models/all-MiniLM-L6-v2`, not to the path above.
  After the build, the provisioning chain below copies the extracted `onnx`
  directory (the archive is not needed) with `scripts/copy_minilm_cache.sh`
  and verifies it. The script refuses an existing destination `onnx`
  directory, because copying into it would keep stale files. Nothing is
  deleted automatically: move an existing directory aside yourself, then
  rerun the chain. The script checks that the source has the six required
  files, copies them, then `diff -r` reports any extra, missing, or different
  file, and `sha256sum -c` compares the six files of the source against the
  destination. On success it prints `MiniLM cache copied and verified`; on
  any failure it prints a `Stop:` line and exits non-zero.
  `scripts/copy_minilm_cache.sh --help` lists the source and destination
  overrides.

  The deployment does not pin these files, and the values below are not a
  freeze. They were observed on a development host on 2026-12-13, for
  information only. A campaign host must verify its own copy with the check
  in the script. The authoritative values will come from a future approved
  freeze receipt: #64 is an unsigned proposal and #134 is a draft, so neither
  is approved yet.

  | File | SHA-256 observed on a development host on 2026-12-13, for information only |
  | --- | --- |
  | `onnx/config.json` | `b567c7d5a55b636c95186aaf993f9a8920842b7e05a9e703e68b23cab2c3a670` |
  | `onnx/model.onnx` | `4f148ba8ae9c2c7fbee4af2b132db8d06c6a6545b47fc83bbb98c3d22b8393e6` |
  | `onnx/special_tokens_map.json` | `b6d346be366a7d1d48332dbc9fdf3bf8960b5d879522b7799ddba59e76237ee3` |
  | `onnx/tokenizer_config.json` | `7702051bbc4953b94d47fa1d61b42ed4cbb3c71b501a8dd7183a823f8bea1f20` |
  | `onnx/tokenizer.json` | `da0e79933b9ed51798a3ae27893d3c5fa4a201126cef75586296df9b4d2c62a0` |
  | `onnx/vocab.txt` | `07eced375cec144d27c900241f3e339478dec958f92fddbc551f295c992038a3` |

- Provision `Qwen3-4B-Instruct-2507-Q4_K_M.gguf` at
  `$HOME/.cache/soc-rag-assistant/models/Qwen3-4B-Instruct-2507-Q4_K_M.gguf`
  using the [pinned provider assets](../generation/provider.md). Its SHA-256
  must be `3605803b982cb64aead44f6c1b2ae36e3acdb41d8e46c8a94c6533bc4c67e597`.
  The provisioning chain below runs the download, `chmod`, and checksum
  commands of the provider guide; do not run them separately here.
  The non-root operator must own and be able to read the file. Owner-only
  permissions such as `0600` work. Keep the model, corpus, index, and cache
  under trusted ownership and stable throughout preparation and service.
  Optional `SOC_REAL_MODEL_FILE` and `SOC_REAL_EMBEDDING_CACHE` overrides
  must name existing absolute, symlink-free paths.

## Provision, build, and start

Build and pull during intentional provisioning. Both Docker commands use the
local daemon. The application Dockerfile pins Python 3.12.16 and installs with
`constraints.txt`. From the checkout root, with the virtual environment above
active, run the whole block below as one command. It is a single `&&` chain:
if any step fails, nothing after it runs. Fix the cause and rerun the whole
chain, never a later step on its own. Only commands inside this chain are
gated. Any other command block in this runbook (for example Inspect and stop
or Recovery) still runs if pasted on its own; if the chain failed, stop, fix
the cause and rerun the whole chain before running anything else. This chain
is the only documented way to provision the model, build, pull, and first
start the real project.

```bash
./scripts/copy_minilm_cache.sh && \
  hf download unsloth/Qwen3-4B-Instruct-2507-GGUF Qwen3-4B-Instruct-2507-Q4_K_M.gguf --revision a06e946bb6b655725eafa393f4a9745d460374c9 --local-dir "$HOME/.cache/soc-rag-assistant/models" && \
  chmod 600 "$HOME/.cache/soc-rag-assistant/models/Qwen3-4B-Instruct-2507-Q4_K_M.gguf" && \
  python -c "import hashlib; from pathlib import Path; f=(Path.home()/'.cache/soc-rag-assistant/models/Qwen3-4B-Instruct-2507-Q4_K_M.gguf').open('rb'); actual=hashlib.file_digest(f, 'sha256').hexdigest(); f.close(); print(actual); assert actual == '3605803b982cb64aead44f6c1b2ae36e3acdb41d8e46c8a94c6533bc4c67e597'" && \
  docker --host unix:///var/run/docker.sock build --tag soc-rag-assistant-real:local . && \
  docker --host unix:///var/run/docker.sock pull \
    ghcr.io/ggml-org/llama.cpp@sha256:7751a6c0dc3d019c231d42678abbb0fac1a13a24c17c956109ed27533139f280 && \
  ./scripts/real_runtime.sh start && \
  ./scripts/real_runtime.sh status && \
  curl --fail http://127.0.0.1:8000/health && \
  curl --fail http://127.0.0.1:8000/version && \
  curl --fail http://127.0.0.1:8501/_stcore/health
```

After a failure later in the chain, the verified `onnx` copy from that run
already exists and the script refuses it: move it aside, then rerun the whole
chain. If the stack had started, run coordinated recovery first.

## Inspect and stop

These commands do not provision or start anything. Use them on a stack
already started by the chain above or by coordinated recovery.

```bash
./scripts/real_runtime.sh status
curl --fail http://127.0.0.1:8000/health
curl --fail http://127.0.0.1:8000/version
curl --fail http://127.0.0.1:8501/_stcore/health
./scripts/real_runtime.sh shutdown
```

Use the lifecycle wrapper for changes to the running project. It uses the
fixed project name, ignores the checkout's `.env` and user Docker client
proxy configuration, and serializes operations through
`/run/lock/soc-rag-assistant-real`. Runtime startup uses images already on
the daemon. The wrapper waits up to 300 seconds for Compose readiness.
`status` should show `prepare` exited successfully, `llm` running, and
`api`, `ui`, and `ingress` healthy. The API startup checks llama.cpp
health, alias, context, slots, and native token counting within 120 seconds.
The HTTP health checks exercise availability without generating completions.
Real analysis allows 330 seconds, the provider allows 300 seconds, and the UI
allows 335 seconds including its existing five-second margin.

Real deployment selects `full` report generation by default. The wrapper passes
`SOC_REAL_REPORT_GENERATION` into the API's `REAL_REPORT_GENERATION` setting.
`compact` selects compact evidence-ID generation and reserves 1,200 output tokens.
Full generation reserves 2,048. `/version` reports the initialized strategy's
prompt version. Change strategies through coordinated recovery and startup.

`prepare` runs with networking disabled. Its canonical corpus, index, MiniLM
cache, and model mounts are read-only. After verifying pinned asset checksums
and the active index, it creates a read-only reference copy of the selected
index, ATT&CK corpus, and extracted MiniLM cache. The reference copy lets UID
10001 read the required inputs even when the host corpus or index permissions
are owner-only. A separate writable copy of the selected index and a startup
guard directory belong to UID and GID 10001. The API validates the writable
index against the reference using the usual active-index contract. Neither
preparation nor serving changes the original host assets or their permissions.

The model bind in `prepare` and `llm` uses the same exact host file path.
The SHA-256 verification covers that file at preparation time. The image
digest pins the runtime, and the reported alias
`qwen3-4b-instruct-2507-q4-k-m` is a readiness check. Serving weights have
no cryptographic attestation. Keep the host file unchanged and in place
between preparation and use.

## Network boundary

| Service | Network and access |
| --- | --- |
| `prepare` | No network. Reads canonical assets and initializes the deployment volumes. |
| `api` | Isolated internal IPv4 backend bridge. Shares its own loopback with `llm`. |
| `llm` | Uses the API network namespace and listens on `127.0.0.1:8080`. No host publication. |
| `ui` | Isolated backend only. Calls `http://api:8000` by Docker DNS. |
| `ingress` | Connected to both bridges. Publishes only host loopback ports 8000 and 8501. |

The relay forwards only to `api:8000` and `ui:8501`. It passes bytes in
both directions, including WebSocket upgrades, and leaves active and idle
connections open. A total of 128 concurrent connections are admitted and
upstream connection attempts have a three-second deadline. Kernel IPv4
forwarding is disabled in ingress. The relay mounts no deployment assets,
runtime volumes, or credentials and does not log payloads.

The isolated bridge has no IPv4 gateway address or default route for API or
UI. IPv6 is disabled on both project bridges. Docker's embedded DNS
resolves service names. The Compose services explicitly set upstream DNS to
their own loopback, where they have no DNS listener. External name resolution
should fail. DNS behavior depends on the Docker engine and host
configuration. Ingress has a regular bridge on its other interface and can
have an IPv4 default route and numeric-address egress. Treat ingress as a
network-facing component with access to both bridges. The route and DNS
properties do not cover a compromised ingress or Docker administrator.
See the Docker documentation on
[embedded DNS](https://docs.docker.com/engine/network/) and
[isolated gateway mode](https://docs.docker.com/engine/network/port-publishing/).

## Coordinated recovery

`shutdown` stops and removes the real project containers. It retains
`soc-rag-assistant-real_runtime` and `soc-rag-assistant-real_reference`.
The API commits a single-use marker before executing Uvicorn. The marker
survives startup failure, timeout, cancellation, container recreation, and
ordinary shutdown. API-only restart or recreation with retained state fails
closed. The marker protects against accidental independent restarts. A
privileged Docker administrator can bypass it.

To prepare fresh state after downtime or startup failure on a host where the
provisioning chain has already succeeded, run the following commands in
order. After an asset change, such as a new MiniLM cache or model, run
`./scripts/real_runtime.sh recover`, move the old asset aside, and rerun the
whole provisioning chain instead.

```bash
./scripts/real_runtime.sh status
./scripts/real_runtime.sh recover
./scripts/real_runtime.sh start
```

`recover` stops the stack and checks that **all** containers with the
project label, including API and LLM, are gone. It then verifies Compose
ownership and removes only the two real project volumes. If shutdown,
container verification, or volume ownership verification fails, resolve the
reported error and rerun `recover`. Never remove the guard manually.
The recovery operation preserves the host assets and fake deployment.

| Symptom | Check |
| --- | --- |
| Preparation fails | Inspect `prepare` logs for missing, unsafe, or mismatched assets, write permissions, or insufficient disk space. Recover after correcting the cause. |
| API readiness expires | Check whether the llama.cpp container ran, loaded within the readiness deadline, and had enough memory. Check the API logs for alias, slot, or context incompatibility. Recover the entire stack. |
| API startup guard refuses | Check for a previous attempt or a retained deployment volume. Recover the entire stack. |
| Ingress cannot bind | Look for existing listeners, including the default deployment, on the two loopback ports. Free the ports and recover the real stack. |
| Shutdown leaves containers | Inspect the project label and Docker daemon state. Keep both volumes until the scoped container verification succeeds. |

## Independent live checks

Run these checks during deployment acceptance without sending analysis
requests. Use a shell in the checkout root to define a scoped Compose
inspection command. The inspection command can use placeholder paths for
inputs unavailable after shutdown.

```bash
export SOC_REAL_UID="$(id -u)" SOC_REAL_GID="$(id -g)"
export SOC_REAL_MODEL_FILE="${SOC_REAL_MODEL_FILE:-$HOME/.cache/soc-rag-assistant/models/Qwen3-4B-Instruct-2507-Q4_K_M.gguf}"
export SOC_REAL_EMBEDDING_CACHE="${SOC_REAL_EMBEDDING_CACHE:-$HOME/.cache/soc-rag-assistant/chroma/onnx_models/all-MiniLM-L6-v2}"
real() {
  docker --host unix:///var/run/docker.sock compose --env-file /dev/null \
    --project-name soc-rag-assistant-real --file compose.real.yaml "$@"
}
real ps --all
real port ingress 8000
real port ingress 8501
real port llm 8080
```

- The two ingress ports should report `127.0.0.1` bindings. The LLM port
  lookup should fail. Verify host loopback health requests and any attempted
  connection from a separate host to the Docker host's non-loopback address.
- Check the Streamlit page in a browser. The developer tools Network panel
  should show a successful `101 Switching Protocols` for `/_stcore/stream`.
  Keep the page idle, then interact with it to verify the session remains
  connected.
- Inspect mount flags with
  `docker inspect -f '{{range .Mounts}}{{println .Destination .RW}}{{end}}' "$(real ps --all --quiet prepare)"`
  and repeat for `api` and `llm`. The original bind mounts, LLM model, and
  API reference volume should report `false`. The API's `/runtime` should
  report `true`. Compare host asset hashes before and after the check.
- Verify backend DNS, routes, and LLM reachability with the commands below.
  API loopback should reach llama.cpp. An `api:8080` connection from
  either UI or ingress should fail. Test egress against a controlled IPv4
  endpoint reachable from the Docker host for a positive control. The ingress
  result can differ from API and UI.

```bash
real exec -T api python -c "from urllib.request import urlopen; print(urlopen('http://127.0.0.1:8080/health',timeout=2).read())"
for service in api ui ingress; do
  real exec -T "$service" python -c "import socket; print(socket.gethostbyname('api')); print(open('/proc/net/route').read())"
  real exec -T "$service" python -c "import socket; socket.gethostbyname('example.com.')"  # Expect failure
done
for service in ui ingress; do
  real exec -T "$service" python -c "import socket; socket.create_connection(('api',8080),2)"  # Expect failure
done
real exec -T ingress python -c "print(open('/proc/sys/net/ipv4/ip_forward').read().strip())"  # Expect 0
```

In a disposable live acceptance deployment, record the LLM container ID and
the guard contents. Restart the API container through Docker and check that
it exits with a guard refusal while the old LLM container ID still exists.
Then run coordinated recovery and confirm that both old containers and both
volumes are absent before `start`. The next successful start uses new
containers and consumes a fresh guard.

The deployment pytest suite uses synthetic weights, mocked embedding loading
for preparation unit tests, and a stub Docker CLI for failure paths. It tests
ingress data and disconnect handling with local sockets. Live Docker
acceptance uses the checks above to validate the host's network and runtime.
