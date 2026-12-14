# Update the knowledge base (S3-13)

This runbook covers a controlled update of the pinned MITRE ATT&CK and selected Sigma sources, their normalized records, and the local ChromaDB index. Run it from the repository root in a Python 3.12 environment with the project installed (`pip install -e .` and `pip install -r requirements-dev.txt`). It requires an existing active index. On a fresh clone, first follow the [initial build procedure](../../src/knowledge_base/README.md); there is no previous version to compare or roll back to.

**Owner:** SecOps & Knowledge Base. **Review before publication:** a SecOps reviewer checks changed Sigma rule status, detection logic, ATT&CK mappings, licenses, and any removed IDs. A passing retrieval smoke test establishes index integrity and expected retrieval, not that a Sigma rule matched an event or that a technique occurred.

## 1. Record the current state

Do this before changing source manifests or normalized files. Keep the snapshot outside `data/index/` so a rebuild cannot overwrite it. Run the later commands in the same shell, or export the printed snapshot path again in a new shell.

```bash
export KB_UPDATE_SNAPSHOT="$(mktemp -d /tmp/soc-kb-update.XXXXXX)"
echo "Snapshot: $KB_UPDATE_SNAPSHOT"
cp data/index/ACTIVE.json "$KB_UPDATE_SNAPSHOT/ACTIVE.before.json"
python - <<'PY'
import json
import os
from pathlib import Path

from knowledge_base.indexing.store import ChromaIndex

root = Path('data/index')
snapshot = Path(os.environ['KB_UPDATE_SNAPSHOT'])
pointer = json.loads((root / 'ACTIVE.json').read_text(encoding='utf-8'))
version = pointer['index_version']
directory = root / version
manifest = json.loads((directory / 'manifest.json').read_text(encoding='utf-8'))
assert pointer['index_dir'] == str(directory)
assert pointer['collection'] == manifest['vector_store']['collection']
assert manifest['status'] == 'active_full' and manifest['smoke_tests']['passed'] is True
assert (directory / 'chroma').is_dir()
snapshot.joinpath('manifest.before.json').write_text(
    json.dumps(manifest, indent=2, sort_keys=True) + '\n', encoding='utf-8'
)
for name in ('attack', 'sigma'):
    path = Path('data/chunks') / f'{name}_chunks.jsonl'
    chunks = [json.loads(line) for line in path.read_text(encoding='utf-8').splitlines()]
    ids = {chunk['document_id'] for chunk in chunks}
    snapshot.joinpath(f'{name}-ids.before.json').write_text(
        json.dumps(sorted(ids), indent=2) + '\n', encoding='utf-8'
    )
    if name == 'attack':
        assert chunks, 'No retained ATT&CK chunk available for rollback validation'
        snapshot.joinpath('known-chunk.before.json').write_text(
            json.dumps(chunks[0], indent=2, sort_keys=True) + '\n', encoding='utf-8'
        )
    print(f'{name}: {len(ids)} document IDs')
known = json.loads(snapshot.joinpath('known-chunk.before.json').read_text(encoding='utf-8'))
index = ChromaIndex(
    directory / 'chroma',
    pointer['collection'],
    index_version=version,
    embedding_model=manifest['embedding']['model_id'],
    chunk_schema_version=manifest['chunk_schema_version'],
    embedding_dimension=manifest['embedding']['dimension'],
)
assert index.count() == manifest['vector_store']['count'] > 0
hit = index.get(known['chunk_id'])
assert hit is not None and hit.document_id == known['document_id']
assert hit.document == known['content']
print(f'active version: {version}; vectors: {manifest["vector_store"]["count"]}')
PY
```

Stop if `ACTIVE.json` or the retained chunk files are missing. Establish a healthy initial build before using this update procedure.

## 2. Review and pin the proposed sources

Make source changes in a reviewed PR. Record exact versions, revisions, artifact URLs, SHA-256 digests, licenses, retrieval date, and selection rationale in `data/manifest.yml`, the version manifests under `data/sources/`, and `data/sigma/manifest.yml` as applicable. A Sigma revision must be a full Git commit. Check the changed rule's ID, status, logsource, detection condition, false positives, ATT&CK tags, and `attack_tags_are_evidence: false`. Do not silently replace or remove an existing ATT&CK technique or selected Sigma rule ID. Document any intentional retirement and obtain SecOps approval before treating it as an accepted exception.

Review the diff, then fetch and verify the pinned artifacts:

```bash
git diff --check
python scripts/fetch_sources.py
python scripts/fetch_sources.py --check
```

`--check` is offline and fails on a missing file or checksum mismatch. Do not continue on failure. Raw sources and generated files under `data/` are ignored by Git; commit only the reviewed manifests, code, and documentation.

## 3. Normalize and stage the candidate

```bash
python -m knowledge_base
python -m knowledge_base.sigma
python -m knowledge_base.indexing --dry-run
```

The dry run validates chunks and writes generated chunk files plus a `chunks_only` manifest. It does **not** build vectors or change `ACTIVE.json`. It can update the shared `data/chunks/` files, so keep the previous ID snapshot from step 1. Verify the candidate still contains all existing document IDs:

```bash
python - <<'PY'
import json
import os
from pathlib import Path

snapshot = Path(os.environ['KB_UPDATE_SNAPSHOT'])
for name in ('attack', 'sigma'):
    before = set(json.loads(snapshot.joinpath(f'{name}-ids.before.json').read_text(encoding='utf-8')))
    path = Path('data/chunks') / f'{name}_chunks.jsonl'
    after = {json.loads(line)['document_id'] for line in path.read_text(encoding='utf-8').splitlines()}
    removed = sorted(before - after)
    added = sorted(after - before)
    print(f'{name}: {len(before)} before, {len(after)} after; added={added}; removed={removed}')
    if removed:
        raise SystemExit(f'STOP: {name} document IDs disappeared: {removed}')
PY
```

The stable identity here is `document_id` (ATT&CK technique ID or Sigma rule UUID). `chunk_id` and `index_version` may change when source text or chunk boundaries change. Review added IDs and their provenance. For an intentional retirement, retain the recorded before/after diff and the explicit SecOps decision; do not bypass this check silently.

## 4. Build, verify, and publish locally

```bash
python -m knowledge_base.indexing
```

Use the normal build command, with its default smoke queries. Do **not** use `--skip-smoke` for publication: that produces an `unverified` index. The builder creates a temporary index, checks vector count and retrieval smoke queries, then publishes a content-addressed version under `data/index/<version>/` and atomically updates `data/index/ACTIVE.json`. A failed smoke test leaves the old pointer in place and records a `*.failed.json` manifest. A repeat build of identical content may reuse the same version; it does not demonstrate a source change.

Check the published pointer and manifest, including the pinned source versions, embedding configuration, counts, and every smoke result:

```bash
python - <<'PY'
import json
from pathlib import Path

root = Path('data/index')
pointer = json.loads((root / 'ACTIVE.json').read_text(encoding='utf-8'))
directory = root / pointer['index_version']
manifest = json.loads((directory / 'manifest.json').read_text(encoding='utf-8'))
assert pointer['index_dir'] == str(directory)
assert pointer['collection'] == manifest['vector_store']['collection']
assert pointer['status'] == manifest['status'] == 'active_full'
assert manifest['smoke_tests']['passed'] is True
assert manifest['vector_store']['count'] == manifest['chunks']['counts']['total']
assert (directory / 'chroma').is_dir()
print('version:', pointer['index_version'])
print('sources:', json.dumps(manifest['sources'], indent=2, sort_keys=True))
print('embedding:', json.dumps(manifest['embedding'], indent=2, sort_keys=True))
print('vectors:', manifest['vector_store']['count'])
print('smoke:', sum(q['passed'] for q in manifest['smoke_tests']['queries']),
      '/', manifest['smoke_tests']['query_count'])
print('previous:', manifest['previous'])
PY
```

Compare the output with the reviewed manifest diff and ID report. Confirm the old index directory still exists and that `previous.index_version` points to the expected old version. Run `pytest -q tests/test_knowledge_index.py tests/test_sources.py tests/test_sigma_normalize.py` and the normal repository quality checks before approving the update. Record the command outputs, old/new version, source revisions and checksums, ID differences, smoke result, reviewer, and date in the update PR.

## 5. Roll back if validation or use fails

Stop use of the candidate index. Verify the saved pointer refers to a retained, healthy old directory and matching collection. Open that Chroma collection and check its vector count and a saved chunk **before** replacing the pointer:

```bash
python - <<'PY'
import json
import os
from pathlib import Path

from knowledge_base.indexing.store import ChromaIndex

root = Path('data/index')
snapshot = Path(os.environ['KB_UPDATE_SNAPSHOT'])
saved = snapshot / 'ACTIVE.before.json'
pointer = json.loads(saved.read_text(encoding='utf-8'))
directory = root / pointer['index_version']
manifest = json.loads((directory / 'manifest.json').read_text(encoding='utf-8'))
assert pointer['index_dir'] == str(directory)
assert pointer['collection'] == manifest['vector_store']['collection']
assert manifest['status'] == 'active_full' and manifest['smoke_tests']['passed'] is True
assert (directory / 'chroma').is_dir()
known = json.loads(snapshot.joinpath('known-chunk.before.json').read_text(encoding='utf-8'))
old_index = ChromaIndex(
    directory / 'chroma',
    pointer['collection'],
    index_version=pointer['index_version'],
    embedding_model=manifest['embedding']['model_id'],
    chunk_schema_version=manifest['chunk_schema_version'],
    embedding_dimension=manifest['embedding']['dimension'],
)
assert old_index.count() == manifest['vector_store']['count'] > 0
hit = old_index.get(known['chunk_id'])
assert hit is not None and hit.document_id == known['document_id']
assert hit.document == known['content']
temporary = root / '.ACTIVE.rollback.json'
temporary.write_bytes(saved.read_bytes())
os.replace(temporary, root / 'ACTIVE.json')
print('restored:', pointer['index_version'])
PY
```

Verify the restored pointer and a representative retrieval before resuming use. Retain both index directories and the failure evidence. If the old source/normalized/chunk files are needed for further work, restore them from the pinned previous revision; changing `ACTIVE.json` alone does not restore those generated files. A process that already opened Chroma may need to reopen its index after the pointer changes.

## Simulation evidence

`tests/test_knowledge_index.py::test_simulated_update_preserves_document_ids_and_previous_index` performs an offline update with synthetic ATT&CK data and a deterministic embedder. It changes the synthetic source version and one description while keeping technique IDs, builds a second content-addressed index, checks that all old document IDs remain, verifies smoke tests and the new pointer, then restores the old pointer and reads the old content from the retained collection. This tests the update and rollback without downloading the MiniLM model or publishing an external corpus.

## S6-05: keep benchmark comparisons versioned

Run the simulation above before proposing a source-version change. Record its old and new index versions, unchanged document IDs, smoke results, restored pointer, and retained old content in the update PR. The simulation demonstrates the mechanics of a controlled change; it does not claim that a new ATT&CK or Sigma release has already been reviewed.

For an actual source-version change, capture the evaluation baseline **in step 1, before changing source manifests or generated files**: the evaluated commit, benchmark manifest and gold file hashes, alert hashes, annotation-review status, scoring protocol, source-manifest revisions and checksums, index version, embedding model, retrieval settings, prompt/model/runtime settings, and raw per-case outputs. Preserve the files and their hashes with the old run manifest; the current working tree may change during steps 2–4. After publication, run the same 20 case IDs with the new version and record a second manifest and raw outputs. Compare scores only under a documented common scoring policy; show each run's corpus and index version, errors, abstentions, denominators, and changed reference IDs. Do not overwrite the earlier run or label a version change as a model-quality improvement without accounting for changed sources and settings.

Before scoring, resolve any ATT&CK IDs in the benchmark that are revoked or absent from the new pinned corpus. In particular, BM-017–BM-019 use legacy `T1562` and/or `T1070.001` labels, while the pinned v20.0 corpus has active `T1685` and `T1685.005` candidates for review. Keep `gold-v1` unchanged, as decided in the [S5-01 freeze](../evaluation/s5-01-freeze.md), and apply case-specific comparison rules approved by SecOps and evaluation owners. Record `exact_inactive` and `successor_candidate` outcomes using the [claim annotation schema](../evaluation/claim-annotation-schema.md); neither outcome automatically establishes equivalence. If the scoring rule or frozen evaluation run is missing, mark benchmark comparability **pending** and stop before claiming comparable results.

The update PR should link both frozen evaluation manifests and the case-level comparison, the SecOps decision on changed IDs/rules, the index smoke output, and the rollback simulation. The synthetic test checks index and ID continuity only; it does not establish comparable benchmark scores. Until the frozen 20-case run and agreed scoring policy are available, report that part of S6-05 as pending. A Sigma search result remains a retrieved rule, not proof that its detection logic matched associated events.

Related design: [knowledge index](../architecture/knowledge-index.md), [source layout](../architecture/dataset-layout-migration.md), and [Sigma linker](../../src/knowledge_base/README.md#sigma-metadata-links).
