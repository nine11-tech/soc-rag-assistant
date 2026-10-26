# MITRE ATT&CK ingestion and knowledge index

This package reads a local, pinned MITRE ATT&CK Enterprise STIX 2.1 JSON bundle and exports deterministic JSONL technique records (S2-06). Since S2-11 it also builds canonical knowledge chunks, embeds them locally with MiniLM, indexes them in ChromaDB, and runs retrieval smoke tests with provenance. It does not expose an API, generate reports, or infer technique mappings from alert content.

## Pinned source artifacts (dataset layout v2)

`python scripts/fetch_sources.py` downloads or verifies the pinned MITRE release and the five selected Sigma YAML files into `data/sources/<source>/<version>/`, using the version manifests and their SHA-256 values. `--check` verifies existing files offline. The raw files stay outside Git; the manifests and the DRL-1.1 licence are committed.

The S2-06 and S2-11 defaults still read `data/external/` and `data/processed/` until the dataset migration switches the readers. Keep the legacy files for rollback. See [the migration plan](../../docs/architecture/dataset-layout-migration.md).

## Reproduce locally

Use Python 3.12 and install the lightweight runtime dependency:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

The current source manifest pins MITRE ATT&CK Enterprise v20.0. Download its raw release file into the ignored external-data directory and verify the published SHA-256 before ingesting:

```bash
mkdir -p data/external/mitre
curl --fail --location --output data/external/mitre/enterprise-attack-v20.0.json \
  https://raw.githubusercontent.com/mitre-attack/attack-stix-data/v20.0/enterprise-attack/enterprise-attack-20.0.json
echo '81113ba98afa2928f3dcff62022539f7ce30c315c32e14422f11ff95ce534352  data/external/mitre/enterprise-attack-v20.0.json' | sha256sum --check
python -m src.knowledge_base
```

The default command reads the MITRE input path and output path from [data/manifest.yml](../../data/manifest.yml), verifies the input against the manifest's pinned SHA-256 digest, and then normalizes it. The normalized JSONL output is written to the ignored `data/processed/mitre_enterprise_active.jsonl` path. Neither downloaded source data nor generated output should be committed. The checksum command above provides a separate manual verification step.

To use a different local path or preserve inactive records for an archival export (custom input paths require an explicit version and source URL; the manifest checksum applies only to the pinned default input):

```bash
python -m src.knowledge_base --input /path/to/enterprise-attack.json --version 20.0 --source-url https://example.org/pinned.json --output /tmp/attack.jsonl
python -m src.knowledge_base --include-inactive --output /tmp/attack-archive.jsonl
```

The CLI fails with a non-zero exit status on invalid JSON, malformed or ambiguous ATT&CK IDs, duplicate STIX/ATT&CK IDs, or invalid output paths. It writes output atomically so a failed parse does not leave a partial index. Only `external_references` whose `source_name` is exactly `mitre-attack` supply the technique ID; other references are retained as provenance only. Records are sorted by ATT&CK ID and JSON keys are sorted for reproducible diffs.

By default, revoked and `x_mitre_deprecated` attack patterns are excluded. `--include-inactive` includes them with `revoked`, `deprecated`, and `active` flags. Parent techniques are resolved from STIX `subtechnique-of` relationships. Tactic records are derived from MITRE ATT&CK kill-chain phases and tactic objects.

## Sigma normalization (dataset layout v2)

```bash
# Requires the pinned YAML: run scripts/fetch_sources.py first
python -m knowledge_base.sigma
```

The normalizer reads the S2-05 selection manifest and the pinned YAML, verifies every file against the version manifest, and writes `data/normalized/sigma/rules.jsonl` (gitignored). Each record preserves the official ID and title, description, author and dates, logsource, tags (including ATT&CK techniques), false positives, references, related rules, the exact `detection:` block (comments included) and its parsed form, the curated required/alternative/filter fields, and the full provenance (URL, revision, licence, retrieval date, file SHA-256, detection SHA-256). The build fails if the YAML ID, title, status, level, logsource, ATT&CK tags or file hash disagree with the manifests.

The S2-11 index still reads `data/sigma/manifest.yml`; the dataset migration will switch chunking to the normalized records in the next phase.

## S2-11 — Knowledge index

The index builder consumes the normalized ATT&CK JSONL from S2-06 and the verified Sigma manifest from S2-05. It follows the contract in [knowledge-index.md](../../docs/architecture/knowledge-index.md) and the store/model decision in [ADR-002](../../docs/decisions/ADR-002-vector-store.md).

```bash
# validate chunks only; writes a .chunks_only manifest and no vectors
python -m src.knowledge_base.indexing --dry-run

# build chunks, embed, index, and run the retrieval smoke tests
python -m src.knowledge_base.indexing
```

The first run downloads the local MiniLM ONNX model (~80 MB) into Chroma's cache. No API key or network call is needed at query time. The default path expects `data/external/mitre/enterprise-attack-v20.0.json` to exist; run the S2-06 command above first if needed.

Generated artifacts (all git-ignored):

| Path | Content |
| --- | --- |
| `data/processed/knowledge_chunks.jsonl` | One canonical chunk per line, deterministic order. |
| `data/processed/knowledge_index_manifest.json` | Active pointer: index version, source versions/checksums, embedding model, counts, token stats, smoke-test results, previous collection. |
| `data/processed/chroma/` | Persistent ChromaDB storage; one collection per index version. |

Useful flags: `--attack-input PATH`, `--index-version ID`, `--collection NAME`, `--top-k N`, `--embedding-batch-size N`, `--skip-smoke` (development only; manifest status becomes `unverified`), and `--smoke-queries PATH`.

Design rules enforced by the builder:

- one chunk per active ATT&CK record, one chunk per verified Sigma rule; parents are metadata, never merged into a child;
- Sigma rules stay `metadata_only` until their exact YAML is pinned;
- deterministic chunk IDs versioned by source, SHA-256 over content and sources, and no silent truncation;
- token-aware splitting at paragraph, sentence, then clause boundaries with the MiniLM tokenizer; each part repeats ID/title/source and carries `chunk_part`/`chunk_count`;
- a new collection is written for each build and the manifest is replaced atomically; the previous collection is retained for rollback;
- every expected smoke-test match must expose `source_id`, `source_version`, `source_url`, `source_sha256`, and `content_sha256`.

The smoke queries live in [`data/indexing/smoke_queries.yml`](../../data/indexing/smoke_queries.yml). They cover SC-01 to SC-05 for both ATT&CK techniques and Sigma rules, plus one unrelated negative control. The real-corpus result is recorded in the generated index manifest; the unit tests use a deterministic hash embedder and never download a model.

## Tests

Install development dependencies and run the standard-library test runner:

```bash
python -m pip install -r requirements-dev.txt
PYTHONPATH=src python -m pytest -q
python -m unittest discover -s tests -p 'test_knowledge_base_ingest.py' -v
ruff check .
PYTHONPATH=src mypy
```

The unit fixtures are synthetic and explicitly not copied MITRE ATT&CK content. `tests/fixtures/synthetic_attack_index_stix.json` covers every technique tag used by the Sigma manifest, so the full S2-06 → S2-11 path is exercised without a network download. The ChromaDB integration tests inject a deterministic bag-of-words embedder; they do not validate semantic quality, only storage, filtering, provenance, manifest writes, rollback pointers, and dry-run behaviour.

For a dataset integration check, follow the pinned-download steps above, run the S2-06 CLI, then run the S2-11 CLI; record the release, checksum, record/chunk counts and smoke-test results alongside the generated manifest.
