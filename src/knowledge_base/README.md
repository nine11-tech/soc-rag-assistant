# MITRE ATT&CK Enterprise ingestion

This package reads a local, pinned MITRE ATT&CK Enterprise STIX 2.1 JSON bundle and exports deterministic JSONL technique records. It does not create embeddings, use a vector database, perform retrieval, or infer technique mappings from alert content.

## Sigma metadata links

`knowledge_base.linker.link_sigma_hit()` exposes verified metadata for a Sigma retrieval hit:
the rule ID and title, ATT&CK tags, rule and corpus versions, limitations, and only the pinned
Sigma source, license, and official MITRE technique links. A returned hit has `detection_status` set to
`not_evaluated` until events are associated, then `rule_evaluation_required`. Neither status is a
detection claim: a Sigma hit or ATT&CK tag is never proof that a rule matched or a technique occurred.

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

## Tests

Install development dependencies and run the standard-library test runner:

```bash
python -m pip install -r requirements-dev.txt
python -m unittest discover -s tests -p 'test_knowledge_base_ingest.py' -v
```

The unit fixture is synthetic and explicitly not copied MITRE ATT&CK content. For a dataset integration check, follow the pinned-download steps above and run the CLI; record the release, checksum, record counts and selected sample mappings alongside the result.
