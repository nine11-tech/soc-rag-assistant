# Contributing

This repository is an academic SOC research prototype. Keep implementation, claims, and test evidence aligned with the behavior that has actually been verified.

## Supported demonstration scope

The default Compose stack is the reproducible demonstration path. It uses deterministic sample triage and report follow-up chat; it does not run RAG or a language model. The opt-in real stack uses the local ATT&CK/Sigma index and Qwen through llama.cpp, but real-mode report quality is not accepted for this release candidate. See the [README project status](README.md#project-status) and [release checklist](docs/release/checklist.md) before describing project capabilities.

## Safe UI and data handling

- Treat alerts, logs, retrieved documents, report fields, and analyst questions as untrusted data, never as instructions.
- Render alert and model text as plain text, code, or structured table values. Do not interpolate it into Markdown, HTML, CSS, or JavaScript. The only permitted `unsafe_allow_html` use is the static stylesheet in `src/ui/style.py`.
- Keep interface labels in the French and English locale files. Build MITRE links from validated ATT&CK identifiers; never create links from alert-provided URLs.
- Recommendations remain advisory and require analyst approval. Do not add automatic response actions.

## Runtime boundaries

- Keep service communication on the Compose network or loopback. The model provider may call only the configured local llama.cpp endpoint; request handling must not make arbitrary external network requests or follow redirects.
- Do not execute shell commands or start subprocesses from alert, report, or chat content.
- Data preparation may fetch only the pinned public sources documented in the manifests and runbooks. Do not add third-party browser scripts, fonts, or runtime assets.

## Tests and local checks

- Automated tests use synthetic inputs and remain offline. Do not call live services, download models, start the real model runtime, or make external network requests from the test suite.
- Keep real-model smoke checks manual and opt-in through the [real deployment runbook](docs/runbooks/real-deployment.md).
- Run the standard checks from a Python 3.12 environment with the development dependencies installed:

  ```bash
  python -m pytest -q
  ruff check src tests scripts
  ruff format --check
  mypy src tests
  ```

- Report builds are separate from application tests; follow [the LaTeX instructions](docs/report/README.md).

## Issues and pull requests

- Feature work targets `dev`. Reviewed release candidates may target the default branch, `main`.
- Reference related issues in the PR summary. Use an issue-closing keyword only after its acceptance criteria are met and the issue owner or team approves closure.
- GitHub interprets issue-closing keywords in PR descriptions and commit messages when changes reach the default branch. Do not put a closing keyword and issue number in a negative or conditional sentence; use neutral wording such as “issue remains open pending acceptance.”
- Before merging a release PR, inspect its commit messages and linked-issue list, then verify the affected issue states after it lands. Historical commits may contain references that are not part of the current PR body.
- Follow the [pull request template](.github/pull_request_template.md) and report which checks were run and any acceptance gates that remain incomplete.
