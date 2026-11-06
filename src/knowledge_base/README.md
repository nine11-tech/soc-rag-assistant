# MITRE ATT&CK ingestion and knowledge index

This package reads a local, pinned MITRE ATT&CK Enterprise STIX 2.1 JSON bundle and exports deterministic JSONL technique records (S2-06). Since S2-11 it also builds canonical knowledge chunks, embeds them locally with MiniLM, indexes them in ChromaDB, and runs retrieval smoke tests with provenance. It does not expose an API, generate reports, or infer technique mappings from alert content.

## Pinned source artifacts (dataset layout v2)

`python scripts/fetch_sources.py` downloads or verifies the pinned MITRE release and the five selected Sigma YAML files into `data/sources/<source>/<version>/`, using the version manifests and their SHA-256 values. `--check` verifies existing files offline. The raw files stay outside Git; the manifests and the DRL-1.1 licence are committed.

The defaults now read `data/sources/`, `data/normalized/`, `data/chunks/` and `data/index/`. The legacy `data/external/` and `data/processed/` files are retained for rollback. See [the migration plan](../../docs/architecture/dataset-layout-migration.md).

## Sigma metadata links

`knowledge_base.linker.link_sigma_hit()` exposes verified metadata for a Sigma retrieval hit:
the rule ID and title, ATT&CK tags, rule and corpus versions, limitations, and only the pinned
Sigma source, license, and official MITRE technique links. A returned hit has `detection_status` set to
`not_evaluated` until events are associated, then `rule_evaluation_required`. Neither status is a
detection claim: a Sigma hit or ATT&CK tag is never proof that a rule matched or a technique occurred.

## Reproduce locally

Use Python 3.11+ (3.14 tested locally; 3.12 is the project reference) and install the pinned dependencies:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

The source manifests pin MITRE ATT&CK Enterprise v20.0 and the Sigma commit. Fetch and verify the artifacts, then normalize ATT&CK:

For a controlled source or index update, follow the [knowledge-base update runbook](../../docs/runbooks/update-knowledge.md) before changing the active index.

```bash
python scripts/fetch_sources.py          # downloads missing files, verifies SHA-256
python scripts/fetch_sources.py --check  # offline verification
python -m knowledge_base
```

The ingest command reads the MITRE input and output paths from [data/manifest.yml](../../data/manifest.yml), verifies the pinned SHA-256 digest, and writes `data/normalized/mitre/techniques.jsonl`. Neither downloaded source data nor generated output is committed.

To use a different local path or preserve inactive records for an archival export (custom input paths require an explicit version and source URL; the manifest checksum applies only to the pinned default input):

```bash
python -m knowledge_base --input /path/to/enterprise-attack.json --version 20.0 --source-url https://example.org/pinned.json --output /tmp/attack.jsonl
python -m knowledge_base --include-inactive --output /tmp/attack-archive.jsonl
```

The CLI fails with a non-zero exit status on invalid JSON, malformed or ambiguous ATT&CK IDs, duplicate STIX/ATT&CK IDs, or invalid output paths. It writes output atomically so a failed parse does not leave a partial index. Only `external_references` whose `source_name` is exactly `mitre-attack` supply the technique ID; other references are retained as provenance only. Records are sorted by ATT&CK ID and JSON keys are sorted for reproducible diffs.

By default, revoked and `x_mitre_deprecated` attack patterns are excluded. `--include-inactive` includes them with `revoked`, `deprecated`, and `active` flags. Parent techniques are resolved from STIX `subtechnique-of` relationships. Tactic records are derived from MITRE ATT&CK kill-chain phases and tactic objects.

## Sigma normalization (dataset layout v2)

```bash
# Requires the pinned YAML: run scripts/fetch_sources.py first
python -m knowledge_base.sigma
```

The normalizer reads the S2-05 selection manifest and the pinned YAML, verifies every file against the version manifest, and writes `data/normalized/sigma/rules.jsonl` (gitignored). Each record preserves the official ID and title, description, author and dates, logsource, tags (including ATT&CK techniques), false positives, references, related rules, the exact `detection:` block (comments included) and its parsed form, the curated required/alternative/filter fields, and the full provenance (URL, revision, licence, retrieval date, file SHA-256, detection SHA-256). The build fails if the YAML ID, title, status, level, logsource, ATT&CK tags or file hash disagree with the manifests.

Chunking now consumes the normalized Sigma records; the S2-05 selection manifest remains the selection policy and provenance source.

## S2-11 — Knowledge index

The index builder consumes `data/normalized/mitre/techniques.jsonl` and `data/normalized/sigma/rules.jsonl`. It follows the contract in [knowledge-index.md](../../docs/architecture/knowledge-index.md) and the store/model decision in [ADR-002](../../docs/decisions/ADR-002-vector-store.md).

```bash
# validate chunks only; writes chunk files and a chunks-only manifest, no vectors
python -m knowledge_base.indexing --dry-run

# build chunks, embed, publish a versioned index, and run the retrieval smoke tests
python -m knowledge_base.indexing
```

The first run downloads the local MiniLM ONNX model (~80 MB) into Chroma's cache. No API key or network call is needed at query time. On a fresh clone no active index exists yet: run `scripts/fetch_sources.py`, `python -m knowledge_base`, `python -m knowledge_base.sigma` and then `python -m knowledge_base.indexing`. The build creates `data/index/ACTIVE.json`; it is generated locally and never committed.

Generated artifacts (all git-ignored, including the active pointer):

| Path | Content |
| --- | --- |
| `data/chunks/attack_chunks.jsonl` | Canonical ATT&CK chunks, deterministic order. |
| `data/chunks/sigma_chunks.jsonl` | Canonical Sigma chunks with detection logic. |
| `data/index/<index-version>/manifest.json` | Index version, sources, embedding model, counts, token stats, smoke-test results, previous pointer. |
| `data/index/<index-version>/chroma/` | Persistent ChromaDB storage for that version. |
| `data/index/ACTIVE.json` | Local pointer to the active index version; created by the build, absent before the first build. |

Useful flags: `--attack-input PATH`, `--sigma-input PATH`, `--attack-chunks-output PATH`, `--sigma-chunks-output PATH`, `--index-root PATH`, `--active-index PATH`, `--index-version ID`, `--collection NAME`, `--top-k N`, `--embedding-batch-size N`, `--skip-smoke`, and `--smoke-queries PATH`.

Design rules enforced by the builder:

- one chunk set per active ATT&CK record and per selected Sigma rule; parents are metadata, never merged into a child;
- Sigma rules are `full`: the condition and detection sections are indexed, split at selection/filter or list-item boundaries, never truncated;
- deterministic chunk IDs versioned by source, SHA-256 over content and sources, and no silent truncation;
- token-aware splitting at paragraph, sentence, then clause boundaries with the MiniLM tokenizer; each part repeats ID/title/source and carries `chunk_part`/`chunk_count`;
- the index version is content-addressed; a build writes to `data/index/.tmp-*`, runs smoke tests, then publishes by atomic rename and updates `ACTIVE.json`; previous versions are retained for rollback;
- every expected smoke-test match must expose `source_id`, `source_version`, `source_url`, `source_sha256`, and `content_sha256`.

The smoke queries live in [`data/indexing/smoke_queries.yml`](../../data/indexing/smoke_queries.yml). They cover SC-01 to SC-05 for ATT&CK techniques, Sigma rules and Sigma detection logic, plus one unrelated negative control. Detection queries assert the presence of the selection text, `content_completeness: full` and a non-empty `rule_content_sha256`. The real-corpus result is recorded in the index manifest; unit tests use a deterministic hash embedder and never download a model.

## Tests

Install development dependencies and run the checks:

```bash
python -m pip install -r requirements-dev.txt
python -m pytest -ra -q
ruff check src tests scripts
ruff format --check src tests scripts
mypy src tests
```

The unit fixtures are synthetic and explicitly not copied MITRE ATT&CK content. `tests/fixtures/synthetic_attack_index_stix.json` and `tests/sigma_fixtures.py` cover the full ATT&CK → Sigma → chunk → ChromaDB path without a network download. The ChromaDB integration tests inject a deterministic bag-of-words embedder; they do not validate semantic quality, only storage, filtering, provenance, manifest writes, versioned publishing, rollback pointers, and dry-run behaviour. `tests/test_sources.py` verifies the pinned-source manifest rules and atomic fetch behaviour offline.

For a dataset integration check, run `scripts/fetch_sources.py --check`, `python -m knowledge_base`, `python -m knowledge_base.sigma`, then `python -m knowledge_base.indexing`; record the versions, checksums, record/chunk counts and smoke-test results from the generated manifest.
