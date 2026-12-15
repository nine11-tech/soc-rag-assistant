# SOC RAG Assistant

**Academic research prototype · ENSA Agadir · SITCN · Subject 2.1: GenAI & SOC Automation**

SOC RAG Assistant is a local research prototype for helping a Level 1 Security Operations Center (SOC) analyst examine synthetic Windows/Sysmon alerts. It retrieves context from MITRE ATT&CK and Sigma, applies evidence and provenance checks, and can produce a structured French or English incident report for analyst review.

The system is an aid to investigation. It does not establish malicious intent, execute response actions, or replace analyst judgment.

## Project status

Two execution modes are provided:

| Mode | What it demonstrates | What it does not demonstrate |
| --- | --- | --- |
| **Demo mode** ([default Compose stack](compose.yaml)) | The dashboard, API, deterministic sample triage, report display, and report follow-up chat. | The local RAG index or language model. Results are rule-based and illustrative. |
| **Real local analysis** ([real Compose stack](compose.real.yaml)) | Dense retrieval from the locally built ATT&CK/Sigma index and Qwen inference through llama.cpp for report generation. | Production readiness or validated final accuracy. Follow-up chat remains deterministic and explains the current report. |

The real analysis path is implemented, but its final report path has not passed end-to-end verification. On 2026-12-15, the synthetic LSASS sample retrieved `T1003.001` and reached Qwen; the generated citation then failed final validation (`invalid_citation`), so the API returned no report. This confirms model invocation, not successful real-mode triage. The known prompt and grounding limitation is recorded in the [prompt evaluation](docs/evaluation/s4-02-prompt-evaluation.md).

The release checklist also records the final five-scenario run, frozen benchmark metrics, citation audit, independent fresh-clone acceptance, and security sign-off as incomplete. The 20-case evaluation set currently has 13 eligible cases and 7 blocked cases. No final quality or hallucination rate is claimed. Use demo mode for a reproducible dashboard walkthrough; do not describe real-mode report quality as validated. See the [release checklist](docs/release/checklist.md) and [evaluation evidence](reports/quality-dashboard.md).

**Scope of this release candidate:** the deterministic demo path only. The real-mode stack is available for technical inspection, but it is not accepted as a working analyst-report demonstration until the citation-validation failure is resolved and the real-mode acceptance gates pass.

## How the system works

The diagram shows the real local analysis path. Demo mode uses deterministic sample logic in place of retrieval and model generation.

~~~mermaid
flowchart LR
  subgraph Sources[Knowledge preparation]
    A[MITRE ATT&CK and Sigma sources] --> B[Verify and normalize]
    B --> C[Chunk and embed with MiniLM]
    C --> D[(Versioned local ChromaDB index)]
  end

  U[Analyst in Streamlit] -->|Synthetic alert JSON| API[FastAPI validation and orchestration]
  API --> N[Normalize alert and extract evidence]
  N --> R[Retrieve related ATT&CK and Sigma context]
  D --> R
  R --> G{Evidence sufficient?}
  G -->|Yes| P[Build evidence-grounded prompt]
  P --> L[Local Qwen model through llama.cpp]
  L --> V[Validate report schema and structured provenance]
  G -->|No| X[Abstain and list missing evidence]
  V --> O[Structured French or English report]
  X --> O
  O --> U
  U --> H[Human analyst review]
  U -. Follow-up questions use deterministic report chat .-> CHAT[Explain report fields; no LLM call]
  CHAT --> U
~~~

ATT&CK and Sigma search results provide context; they are not proof that an attack or rule match occurred. The report records evidence gaps and benign alternatives, and recommendations require analyst approval.

## Inspect the project

For an academic review, this reading path gives the design, implementation, evidence, and limits in that order.

| Review focus | Start here |
| --- | --- |
| Academic report in French | [Report source](docs/report/main.tex), [build instructions](docs/report/README.md), and [render and validation record](docs/report/VALIDATION.md) |
| System design and API | [Architecture notes](docs/report/technical/02-systeme.tex), [RAG chapter](docs/report/technical/03-rag.tex), [LLM chapter](docs/report/technical/04-llm.tex), and [API contract](docs/contracts/triage-api.md) |
| Run the local model and RAG | [Real deployment runbook](docs/runbooks/real-deployment.md) and [model/provider details](docs/generation/provider.md) |
| Data provenance and indexing | [Source manifest](data/manifest.yml), [data setup](data/README.md), and [knowledge-base implementation](src/knowledge_base/README.md) |
| Evaluation and security | [Evaluation protocol](docs/evaluation/protocole-evaluation.md), [LLM prompt evaluation](docs/evaluation/s4-02-prompt-evaluation.md), [quality dashboard](reports/quality-dashboard.md), [Red Team report](docs/reports/red-team-evaluation.md), and [release checklist](docs/release/checklist.md) |
| Contribution and test rules | [Contributor guide](CONTRIBUTING.md) and [pull request template](.github/pull_request_template.md) |

The report is a fixed submission snapshot and records the application revision it describes. The repository can continue to evolve independently; use the source revision and evidence cited by each report section when comparing report statements with current code. The rendered PDF is generated locally and is not stored in Git.

## Run the dashboard in demo mode

This is the shortest way to inspect the interface. It uses Docker Compose and synthetic sample alerts; it does not download model weights or create a RAG index.

**Requirements:** Docker Engine or Docker Desktop with Docker Compose 2.24 or newer.

~~~bash
git clone https://github.com/nine11-tech/soc-rag-assistant.git
cd soc-rag-assistant
cp .env.example .env
docker compose up -d --build --wait
~~~

Open the [Streamlit dashboard](http://127.0.0.1:8501). The API is at [http://127.0.0.1:8000](http://127.0.0.1:8000), with interactive documentation at [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs).

In the dashboard, choose one of the bundled synthetic alerts, inspect its report, then ask a follow-up question such as “What evidence is missing?”. Demo-mode responses are deterministic. The chat in both modes is also deterministic and only explains fields already present in the current report.

Check service health and stop the demo:

~~~bash
curl --fail http://127.0.0.1:8000/health
curl --fail http://127.0.0.1:8501/_stcore/health
docker compose down
~~~

Compose publishes the UI and API on loopback only. The default stack uses fake analysis and retrieval engines; it is intentionally not the full model demonstration.

## Run local RAG and model inference

The real mode is an opt-in, Linux Docker deployment. It requires a built local knowledge index, the MiniLM embedding cache, the pinned Qwen GGUF model (approximately 2.5 GB), and the pinned llama.cpp image. The documented runtime allocates six CPU cores and 5 GiB of memory to the model, in addition to resources for the API, index, and dashboard. Reserve additional disk for the corpus, index, caches, and container images.

Start with the [real deployment runbook](docs/runbooks/real-deployment.md). It documents the supported host, source and index preparation, model checksum, provisioning sequence, startup, health checks, and recovery. Follow its complete provisioning chain; do not start the services by manually mixing the default and real Compose files.

After startup, inspect the GET /version response to verify the selected model, prompt, corpus, index, and retrieval backend. The UI remains available at port 8501. Model weights and generated indexes are not committed to the repository.

## API

| Endpoint | Purpose |
| --- | --- |
| GET /health | Liveness check |
| GET /version | Mode and active pipeline version information |
| POST /analyze | Turn a validated alert into a bilingual structured incident report |
| POST /chat | Explain the current report using deterministic report-field logic |
| POST /retrieve | Search ATT&CK/Sigma references; results are context, not a rule verdict |

All recommendations require human approval. The API has no capability to isolate hosts, stop processes, or execute commands. Input limits, error handling, report fields, and examples are specified in the [triage API contract](docs/contracts/triage-api.md).

## Data, evaluation, and reproducibility

The source manifest records versions, checksums, provenance, and licensing information for the public knowledge sources. A fresh clone does not contain the downloaded corpus or active vector index. Build those assets using the steps in [data setup](data/README.md); the index pointer and local model files remain outside Git.

The evaluation materials distinguish planned, eligible, and blocked cases and record what the available evidence supports. In particular, multi-event inputs are outside the current alert contract, and some cases lack evidence that can be passed through that contract. The frozen final campaign, final citation audit, and independent real-mode reproduction have not been completed. These limits are part of the result and should be preserved when presenting metrics.

Run the automated checks in a Python 3.12 environment with the pinned development dependencies installed:

~~~bash
python -m pytest -q
ruff check src tests scripts
ruff format --check
mypy src tests
~~~

The equivalent containerized check sequence and GitHub Actions jobs are documented in [infrastructure checks](infra/README.md). Report generation is separate from application testing; follow the [LaTeX build instructions](docs/report/README.md).

## Repository map

| Path | Contents |
| --- | --- |
| src/api/ | FastAPI routes, request validation, fake and real analysis orchestration |
| src/ui/ | Streamlit dashboard and French/English interface |
| src/ingestion/ | Sysmon parsing and normalized alert models |
| src/knowledge_base/ | Source verification, normalization, chunking, embeddings, and index building |
| src/retrieval/, src/generation/, src/guardrails/ | Dense search, local model provider, evidence and provenance validation |
| data/ | Synthetic sample alerts, manifests, and indexing configuration |
| docs/ | Architecture, API, evaluation, deployment, and academic report sources |
| reports/ | Evaluation and reproduction evidence |
| CONTRIBUTING.md | UI safety, runtime boundaries, test requirements, and issue/PR rules |
| tests/ | Unit, API, security, contract, integration, and deployment checks |

## Safety and limitations

- Use only the bundled synthetic alerts for demonstrations. Do not submit personal, organizational, or production telemetry.
- The model and retrieval system may produce incomplete or unsupported results. Verify cited evidence and report provenance before relying on a conclusion.
- A valid MITRE ATT&CK identifier does not establish that an event is malicious. A Sigma reference is not a rule execution or detection.
- The project is an academic prototype, not a production SOC service or an autonomous response system.
- The report documents generated illustrative artwork and the third-party template and data sources. Consult the [third-party notices register](docs/release/third-party-notices.md) before redistributing project assets.
