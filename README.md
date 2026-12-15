# SOC RAG Assistant

**Evidence-grounded alert review for a Level 1 Security Operations Center**

*Academic project · ENSA Agadir · SITCN · Subject 2.1: GenAI & SOC Automation*

## Abstract

SOC RAG Assistant is a local research prototype for helping an analyst review synthetic Windows and Sysmon alerts. It combines a bilingual Streamlit interface, a FastAPI service, retrieval over MITRE ATT&CK and Sigma references, and a locally hosted language model in the optional real-analysis path. Reports are structured to show observed facts, evidence, uncertainty, benign alternatives, and analyst-reviewed recommendations.

The project studies how retrieval and provenance checks can support an investigation while keeping decisions with a human analyst. It does not determine malicious intent, execute response actions, or replace security expertise.

## Research scope and current status

The repository contains two distinct execution paths. Their results must not be conflated.

| Path | What it demonstrates | Current acceptance |
| --- | --- | --- |
| **Deterministic demo** — default Compose configuration | Dashboard, API, synthetic alert triage, report display, and follow-up questions based on report fields. | Suitable for a reproducible interface walkthrough. It does not load the RAG index or call an LLM. |
| **Real local analysis** — opt-in Compose configuration | Dense retrieval from a locally prepared ATT&CK/Sigma index and Qwen inference through llama.cpp. | Implementation is available for technical inspection. Real report generation is not accepted as successful. |

In the tested real-mode LSASS scenario on **15 December 2026**, retrieval returned ATT&CK technique T1003.001 and the request reached Qwen. The generated citation failed strict final validation with `invalid_citation`, so the API returned no report. The validator remains enabled. This result verifies retrieval and model invocation for that case; it does not verify a complete real-mode analysis.

The 20-case evaluation set currently contains 13 eligible cases and 7 blocked cases. The final benchmark, citation audit, independent clean-machine acceptance, and security sign-off remain incomplete. No final accuracy or hallucination rate is claimed. See the [release checklist](docs/release/checklist.md), [evaluation protocol](docs/evaluation/protocole-evaluation.md), and [quality evidence](reports/quality-dashboard.md).

## System architecture

The analyst submits a synthetic alert through the dashboard. The API validates and normalizes it. Demo mode follows deterministic sample logic; real mode retrieves local references and may invoke Qwen. Both paths produce an output for human review. Follow-up chat explains report fields deterministically.

~~~mermaid
flowchart LR
  A["Synthetic Windows / Sysmon alert"] --> UI["Streamlit dashboard"]
  UI --> API["FastAPI validation and orchestration"]
  API --> N["Normalize alert and extract evidence"]
  N --> MODE{"Execution mode"}
  MODE -->|"Demo"| D["Deterministic sample triage"]
  MODE -->|"Real local"| R["Retrieve ATT&CK and Sigma context"]
  IDX[("Versioned local ChromaDB index")] --> R
  R --> G{"Evidence sufficient?"}
  G -->|"Yes"| P["Build grounded prompt"]
  P --> Q["Local Qwen through llama.cpp"]
  Q --> V["Validate schema and structured provenance"]
  G -->|"No"| X["Abstain and state missing evidence"]
  D --> O["French or English structured report"]
  V --> O
  X --> O
  O --> H["Human analyst review"]
  H --> C["Deterministic report follow-up chat"]
~~~

### Retrieval-augmented generation flow

![Diagram of the local RAG flow from alert through the corpus and evidence sufficiency decision to Qwen or abstention, followed by validation and analyst review](docs/report/figures/abdelhak/abdelhak-rag.png)

*Figure 1. Evidence selection and abstention path. This pedagogical diagram uses synthetic inputs and illustrates the intended design; it is not an evaluation result.*

### Model and report flow

![Diagram of the system prompt and alert documents entering the Qwen provider, passing Python controls, producing a bilingual report for analyst review](docs/report/figures/abdelhak/abdelhak-canaux.png)

*Figure 2. Conceptual model-to-report flow, authored for the academic report. The real-mode citation failure described above remains part of the current result.*

The diagrams are by Abdelhak Ait Kadir; their source and export details are recorded in the [figure provenance notes](docs/report/figures/abdelhak/README.md).

## Interface

The following captures show the deterministic demo using synthetic data. They document the interface and report presentation; they are not outputs from Qwen or the real RAG path.

![Streamlit dashboard showing the synthetic alert queue in French](docs/report/figures/chaoui/ui-alerte.png)

*Figure 3. Synthetic alert inbox in demo mode. Captured 14 December 2026; the input is `sysmon_network_unknown.json`.*

![Streamlit dashboard showing the French incident report for a synthetic alert](docs/report/figures/chaoui/ui-rapport.png)

*Figure 4. Example simulated report with an explicit evidence-limited outcome. Captured 14 December 2026; identifiers were masked in the displayed interface. See the [screenshot provenance note](docs/report/figures/chaoui/README.md).*

## Academic review guide

For a structured review of the project, follow this sequence:

1. **Read the submitted report.** Start with the [report source](docs/report/main.tex), [build instructions](docs/report/README.md), and [render validation record](docs/report/VALIDATION.md). From the repository root, build it with `./docs/report/build.sh`; the PDF is written to `docs/report/build/main.pdf`. The report is a fixed submission snapshot and identifies the source revision it describes.
2. **Inspect the system design.** Read the [system chapter](docs/report/technical/02-systeme.tex), [RAG chapter](docs/report/technical/03-rag.tex), and [LLM chapter](docs/report/technical/04-llm.tex), then compare them with the [API contract](docs/contracts/triage-api.md).
3. **Trace the data.** Review the [source manifest](data/manifest.yml), [data preparation guide](data/README.md), and [index implementation](src/knowledge_base/README.md).
4. **Assess the evidence and limitations.** Read the [prompt evaluation](docs/evaluation/s4-02-prompt-evaluation.md), [evaluation protocol](docs/evaluation/protocole-evaluation.md), [quality dashboard](reports/quality-dashboard.md), [Red Team report](docs/reports/red-team-evaluation.md), and [release checklist](docs/release/checklist.md).
5. **Inspect implementation and tests.** The source map below identifies the application layers. Test and contribution rules are in [CONTRIBUTING.md](CONTRIBUTING.md).

The report PDF is generated locally and is not stored in Git. Its conclusions should be compared with the exact application revision and evidence identified in the report rather than assumed to describe every later repository change.

## Technology stack

| Layer | Technology | Role |
| --- | --- | --- |
| Analyst interface | Streamlit | Bilingual dashboard, alert input, report display, and deterministic follow-up chat |
| API | FastAPI and Pydantic | Request validation, analysis routes, response schemas, and runtime metadata |
| Knowledge sources | MITRE ATT&CK and Sigma | Versioned public references used as retrieval context |
| Embeddings and index | MiniLM and ChromaDB | Local vector representation and dense retrieval in real mode |
| Language model | Qwen GGUF served by llama.cpp | Optional local report generation in real mode |
| Runtime | Docker Compose | Isolated dashboard, API, index, and optional model services |
| Quality and reproducibility | pytest, Ruff, mypy, manifests, and evaluation records | Regression checks, static analysis, data provenance, and experiment traceability |

Retrieved ATT&CK or Sigma references are context, not proof of an attack or a rule match. A valid ATT&CK identifier does not establish that behavior occurred.

## Reproduce the deterministic demo

**Requirements:** Docker Engine or Docker Desktop with Docker Compose 2.24 or newer.

~~~bash
git clone https://github.com/nine11-tech/soc-rag-assistant.git
cd soc-rag-assistant
cp .env.example .env
docker compose up -d --build --wait
~~~

Open the [dashboard](http://127.0.0.1:8501). The API is available at [http://127.0.0.1:8000](http://127.0.0.1:8000), with interactive documentation at [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs).

Choose a bundled synthetic alert, inspect the report, and ask a follow-up question such as “What evidence is missing?”. The demo results are deterministic. Ports are bound to loopback.

~~~bash
curl --fail http://127.0.0.1:8000/health
curl --fail http://127.0.0.1:8501/_stcore/health
docker compose down
~~~

## Inspect the real local-analysis path

The real deployment is opt-in and documented for Linux with Docker. It requires the locally prepared knowledge index, MiniLM assets, the pinned Qwen GGUF model (approximately 2.5 GB), and the pinned llama.cpp image. The runbook allocates six CPU cores and 5 GiB of memory to the model, in addition to resources for the API, index, and dashboard. Reserve disk for model weights, source data, the index, caches, and container images.

Use the complete [real deployment runbook](docs/runbooks/real-deployment.md), which covers host preparation, source and index setup, checksums, startup, health checks, and recovery. Do not mix the default and real Compose configurations manually. After startup, inspect `GET /version` for the selected model, prompt, corpus, index, and retrieval backend.

The real stack is available for implementation inspection. Its report-generation path remains outside the accepted demonstration scope until the citation-validation failure is resolved and the real-mode acceptance gates pass.

## API surface

| Endpoint | Function |
| --- | --- |
| `GET /health` | Service health |
| `GET /version` | Active mode and pipeline version information |
| `POST /analyze` | Validate an alert and return a structured incident report |
| `POST /retrieve` | Search ATT&CK and Sigma context |
| `POST /chat` | Explain fields in the current report using deterministic logic |

Recommendations are advisory and require analyst approval. The service does not isolate hosts, stop processes, or execute commands.

## Repository map

| Location | Contents |
| --- | --- |
| `src/api/` | FastAPI routes, validation, and real/demo orchestration |
| `src/ui/` | Streamlit interface and French/English locales |
| `src/ingestion/` | Sysmon parsing and normalized alert models |
| `src/knowledge_base/` | Source verification, normalization, chunking, embeddings, and index building |
| `src/retrieval/`, `src/generation/`, `src/guardrails/` | Search, local provider, report generation, evidence and provenance validation |
| `data/` | Synthetic samples, source manifests, and indexing configuration |
| `docs/` | Architecture, API, evaluation, deployment, and report sources |
| `reports/` | Evaluation results and reproduction evidence |
| `tests/` | Unit, API, contract, security, integration, and deployment tests |

## Safety and limitations

- Use synthetic alerts for demonstrations. Do not submit personal, organizational, or production telemetry.
- Treat generated reports as investigation aids. Verify sources and provenance before relying on any claim.
- The system may abstain or return incomplete results when evidence is insufficient.
- Recommendations require human review; no automated containment or response action is implemented.
- This is an academic prototype, not a production SOC service.
- Review the [third-party notices register](docs/release/third-party-notices.md) before redistributing report assets.
