# Retrieval Baseline — Exact-ID, Lexical, Dense and Hybrid (S3-02)

| Item | Value |
| --- | --- |
| Project | SOC Assistant with RAG and MITRE ATT&CK |
| Ticket | S3-02 — Assess exact-match / hybrid retrieval |
| Dependency | S3-01 — dense retrieval (`src/retrieval/dense.py`), merged into `dev` via [PR #101](https://github.com/nine11-tech/soc-rag-assistant/pull/101) |
| Deliverable | `docs/evaluation/retrieval-baseline.md` |
| Experiment | `scripts/retrieval_baseline.py` |
| Index version | `idx-aad2587e22047acd` (built 2026-10-26) |
| Date | 2026-11-12 |
| Status | Provisional baseline: 15 judged smoke queries, 16 ID queries and 5 scenario alerts. Not an official measurement (no independent relevance judgments yet). |

## 1. Purpose and scope

This document compares four ways of finding ATT&CK techniques and Sigma rules for the
same corpus and the same information needs:

1. **exact** — the query contains an ATT&CK id (`T1059.001`) or a Sigma UUID; match it exactly;
2. **lexical** — Okapi BM25 over the indexed chunk text;
3. **dense** — the S3-01 MiniLM/ChromaDB retriever;
4. **hybrid** — reciprocal-rank fusion (RRF) of the lexical and dense rankings.

It answers three questions from the ticket: whether id lookups are reliable, how keyword
and dense search compare, and whether the scenarios justify combining them. It records the
corpus, queries, expected sources, actual results and reproduction commands. It does not
change the production retriever; the experimental code is confined to
`scripts/retrieval_baseline.py`.

## 2. Corpus and score convention

Both retrievers read the active S2-11 index, so no document is available to one method and
missing from another.

| Item | Value |
| --- | --- |
| Chunks | 2,035 (1,994 ATT&CK parts + 41 Sigma parts) |
| Documents | 706 active ATT&CK techniques/sub-techniques + 5 Sigma rules |
| Embedding | `all-MiniLM-L6-v2`, 384 dimensions, 256-token window |
| Store | ChromaDB 1.5.9, cosine distance, local |
| Chunk schema | v2 (`docs/architecture/knowledge-index.md`) |

S3-01 defines the dense score as `score = 1 - cosine_distance`, in `[-1, 1]`, higher is
better; zero or negative scores are not returned. Lexical BM25 scores have no absolute
scale and are only used for ranking. Hybrid fusion is rank-based, so it never compares
the two raw scales.

## 3. Query sets

Each arm compares methods on **identical query text**; the arms differ only in the query
form that an analyst or the API would produce.

| Arm | Queries | Judged | Purpose |
| --- | --- | --- | --- |
| Natural language | `data/indexing/smoke_queries.yml`: 15 judged + 1 negative | 15 | semantic, keyword and title-style questions |
| Exact-id form | each expected document id used as the query | 16 (11 distinct) | what happens when the analyst already has the id |
| Scenario alerts | S3-04 query built from the 5 Sysmon fixtures | 4 judged + SC-05 | the text the normalized-alert entry point really searches |

The 16 ID queries cover 11 distinct document ids. Each of the 5 Sigma rules is looked
up twice — once from its title query (`SM-S0x`) and once from its detection query
(`SM-S0x-D`) — so 5 ids repeat; `SM-T05` contributes two distinct ATT&CK ids. The
repetition is intentional: it keeps one ID lookup per original query, so the ID arm has
the same case coverage as the natural-language arm.

The natural-language queries are the S2-11 smoke queries (5 technique, 5 Sigma-title,
5 Sigma-detection). The negative control is `weather forecast for tomorrow in Paris`.
The scenario arm uses `tests/fixtures/sysmon/{powershell,lsass_access,scheduled_task,
remote_service,defense_impairment}.json` and the expected candidates from the S3-08
scenario tests: `T1059.001`, `T1003.001`, `T1053.005`, `T1021`, and no expected technique
for SC-05 (ambiguous alert).

Expected sources are document ids (`T####[.###]` or the Sigma UUID), not free text: a
retrieved chunk of the expected rule/technique counts once, and duplicate chunks of the
same document cannot inflate recall.

## 4. Methods

- **exact** — extract the first identifier in the query **by position**, whether it is an
  ATT&CK id (`T1059.001`) or a Sigma UUID; neither type has priority. Match the indexed
  `document_id` exactly (case-insensitive). No id in the query means no result. A
  regression test covers both orders (`tests/retrieval/test_retrieval_baseline.py`).
- **lexical** — Okapi BM25 (`k1=1.5`, `b=0.75`) with a small English stop-word list. The
  best-scoring chunk represents each document; the ranking is truncated to 10 documents.
- **dense** — `DenseRetriever.search()` from S3-01, top 10 documents after keeping the
  best chunk of each document; source filters `attack` + `sigma`.
- **hybrid** — weighted reciprocal-rank fusion, `score = 2/(60+rank_dense) +
  1/(60+rank_lexical)`. `hybrid_equal` reports the unweighted variant
  (`1/(60+rank)` for each) for comparison.

## 5. Metrics

For each judged query with expected set `E`:

- **top-1** — the first result is in `E`;
- **hit@5** — at least one expected document is in the top 5;
- **recall@5** — `|E ∩ top5| / |E|`;
- **MRR@10** — reciprocal rank of the first expected document (0 if absent).

`SM-T05` has two acceptable parent/child documents (`match_mode: any` in the smoke file);
both are included in `E`, so recall@5 is 0.5 when only one is retrieved. That is stricter
than the smoke runner, which passes on either.

## 6. Results

### 6.1 Natural-language queries (15 judged)

| Method | top-1 | hit@5 | recall@5 | MRR@10 |
| --- | --- | --- | --- | --- |
| exact | 0.00 | 0.00 | 0.00 | 0.00 |
| lexical | 0.80 | 1.00 | 0.97 | 0.89 |
| dense | 0.80 | 1.00 | 1.00 | 0.88 |
| **hybrid (dense ×2)** | **0.80** | **1.00** | **1.00** | **0.90** |
| hybrid (equal) | 0.67 | 1.00 | 1.00 | 0.83 |

Per-query results (top-1 / recall@5 / MRR@10):

| Query | Expected | exact | lexical | dense | hybrid | hybrid equal |
| --- | --- | --- | --- | --- | --- | --- |
| `SM-T01` | T1059.001 | F/0.00/0.00 | T/1.00/1.00 | F/1.00/0.25 | F/1.00/0.50 | F/1.00/0.50 |
| `SM-S01` | ca2092a1-… | F/0.00/0.00 | T/1.00/1.00 | T/1.00/1.00 | T/1.00/1.00 | T/1.00/1.00 |
| `SM-S01-D` | ca2092a1-… | F/0.00/0.00 | T/1.00/1.00 | T/1.00/1.00 | T/1.00/1.00 | T/1.00/1.00 |
| `SM-T02` | T1003.001 | F/0.00/0.00 | T/1.00/1.00 | T/1.00/1.00 | T/1.00/1.00 | T/1.00/1.00 |
| `SM-S02` | a18dd26b-… | F/0.00/0.00 | T/1.00/1.00 | T/1.00/1.00 | T/1.00/1.00 | T/1.00/1.00 |
| `SM-S02-D` | a18dd26b-… | F/0.00/0.00 | T/1.00/1.00 | T/1.00/1.00 | T/1.00/1.00 | T/1.00/1.00 |
| `SM-T03` | T1053.005 | F/0.00/0.00 | F/1.00/0.50 | F/1.00/0.50 | F/1.00/0.50 | F/1.00/0.50 |
| `SM-S03` | 92626ddd-… | F/0.00/0.00 | T/1.00/1.00 | T/1.00/1.00 | T/1.00/1.00 | T/1.00/1.00 |
| `SM-S03-D` | 92626ddd-… | F/0.00/0.00 | F/1.00/0.50 | T/1.00/1.00 | T/1.00/1.00 | F/1.00/0.50 |
| `SM-T04` | T1021.002 | F/0.00/0.00 | F/1.00/0.33 | T/1.00/1.00 | T/1.00/1.00 | F/1.00/0.50 |
| `SM-S04` | 586a8d6b-… | F/0.00/0.00 | T/1.00/1.00 | T/1.00/1.00 | T/1.00/1.00 | T/1.00/1.00 |
| `SM-S04-D` | 586a8d6b-… | F/0.00/0.00 | T/1.00/1.00 | T/1.00/1.00 | T/1.00/1.00 | T/1.00/1.00 |
| `SM-T05` | T1685.001, T1685.005 | F/0.00/0.00 | T/0.50/1.00 | T/1.00/1.00 | T/1.00/1.00 | T/1.00/1.00 |
| `SM-S05` | cc36992a-… | F/0.00/0.00 | T/1.00/1.00 | T/1.00/1.00 | T/1.00/1.00 | T/1.00/1.00 |
| `SM-S05-D` | cc36992a-… | F/0.00/0.00 | T/1.00/1.00 | F/1.00/0.50 | F/1.00/0.50 | F/1.00/0.50 |

`exact` is 0 here only because the smoke queries contain no id; that is expected, not a
failure of the method.

### 6.2 Exact-id queries (16 queries, 11 distinct ids)

| Method | top-1 | hit@5 | recall@5 | MRR@10 |
| --- | --- | --- | --- | --- |
| **exact** | **1.00** | **1.00** | **1.00** | **1.00** |
| lexical | 1.00 | 1.00 | 1.00 | 1.00 |
| dense | 0.25 | 0.38 | 0.38 | 0.31 |
| hybrid (dense ×2) | 0.38 | 0.38 | 0.38 | 0.38 |
| hybrid (equal) | 0.69 | 1.00 | 1.00 | 0.83 |

The 16 queries repeat 5 Sigma UUIDs because the title and detection forms of the same
rule are separate smoke queries. Exact and lexical lookups are deterministic on this arm.
Dense retrieval fails on most opaque ids: `T1059.001` and `T1003.001` are not in the dense
top 10 at all, and **at rank 1** UUIDs are found only when the rule text itself repeats
them (2 of 5 rules; 4 of the 10 UUID queries have a correct top-1). The dense-weighted
hybrid inherits that weakness; the
equal-weight hybrid is partly rescued by lexical but still below the exact lookup.

### 6.3 Scenario alerts (S3-04 query, 4 judged + SC-05)

| Method | top-1 | hit@5 | recall@5 | MRR@10 |
| --- | --- | --- | --- | --- |
| exact | 0.00 | 0.00 | 0.00 | 0.00 |
| lexical | 0.00 | 0.25 | 0.25 | 0.08 |
| dense | 0.00 | 0.50 | 0.50 | 0.15 |
| hybrid (dense ×2) | 0.00 | 0.25 | 0.25 | 0.10 |
| hybrid (equal) | 0.00 | 0.25 | 0.25 | 0.13 |

| Query | Expected | exact | lexical | dense | hybrid | hybrid equal |
| --- | --- | --- | --- | --- | --- | --- |
| `ALERT-SC-01` | T1059.001 | F/0.00/0.00 | F/0.00/0.00 | F/1.00/0.33 | F/0.00/0.14 | F/0.00/0.14 |
| `ALERT-SC-02` | T1003.001 | F/0.00/0.00 | F/1.00/0.20 | F/0.00/0.00 | F/0.00/0.00 | F/0.00/0.11 |
| `ALERT-SC-03` | T1053.005 | F/0.00/0.00 | F/0.00/0.11 | F/1.00/0.25 | F/1.00/0.25 | F/1.00/0.25 |
| `ALERT-SC-04` | T1021 | F/0.00/0.00 | F/0.00/0.00 | F/0.00/0.00 | F/0.00/0.00 | F/0.00/0.00 |

This arm uses the exact production query, for example:

```text
image="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe" |
parent_image="C:\\Windows\\explorer.exe" |
command_line="powershell.exe -NoProfile -EncodedCommand <synthetic>" |
event_id=1 | user="CORP\\j.doe" | host="WKS-1021"
```

All methods are weak on this representation. The expected technique is never ranked first,
and dense hit@5 is 0.50. For SC-01 the dense top result is the encoded-PowerShell Sigma
rule (`ca2092a1-…`), while `T1059.001` is third; for SC-02 the top two are Sigma rules and
`T1003.001` is outside the top 5; for SC-04 the top Sigma rule is topically related, but
the expected generic `T1021` is outside the top 5. The bottleneck is the query
representation (field names, escaped Windows paths and literal values), not the embedding
model alone: the same information expressed as the natural-language query `LSASS process
memory access for credential dumping` ranks `T1003.001` first with score 0.76.

SC-05 (`defense_impairment.json`) has no expected document: the scenario is ambiguous and
the assistant must abstain. It illustrates the problem for S3-06:

- lexical returns 10 results (the structured query shares tokens with many chunks);
- dense top-1 is `ca2092a1-…` (encoded PowerShell) with score **0.4736**, above the score
  of some supported scenario alerts.

### 6.4 Negative control

| Method | Result |
| --- | --- |
| lexical | 0 results |
| dense | top `T1602.002`, score **0.1308** |

Lexical search is naturally empty on an off-domain query. Dense always returns neighbours,
so it needs a score threshold or a controlled-response path; that is S3-06.

## 7. Observations

1. **Lexical and dense fail on different queries.** Lexical is exact on titles and ids but
   misses `SM-T03` (expected `T1053.005` is second, behind the Sigma rule), `SM-T04`
   (`T1021.002` is third) and `SM-S03-D` (Sigma rule second). Dense is semantic on `SM-T04`
   (rank 1) but misses `SM-T01` (`T1059.001` fourth), `SM-T03` (`T1053.005` second) and
   `SM-S05-D` (second). This complementarity is the reason to evaluate a hybrid.
2. **Dense is not an id lookup.** On opaque ATT&CK ids and Sigma UUIDs it reaches only
   0.25 top-1. An analyst or a UI that already has an id should use exact matching.
3. **Weighted fusion helps, equal fusion hurts.** With dense weighted twice, MRR@10 rises
   to 0.90 (dense 0.88, lexical 0.89) without losing top-1 or recall. Equal-weight RRF
   drops top-1 to 0.67 because it promotes lexical's Sigma-title winner above the expected
   technique in `SM-T01`, `SM-T04` and `SM-S03-D`. Fusion is justified in the
   natural-language form, but only with a dense-leaning rank.
4. **The production alert representation is the weak point.** The S3-04 query is
   explainable and auditable, but it is a poor embedding input: all four judged scenario
   alerts fail top-1, and only half have an expected document in the dense top 5. Adding a
   hybrid does not fix it because lexical sees the same noise.
5. **A score threshold alone cannot separate supported from ambiguous alerts.** On the
   scenario arm, SC-04 (where the expected parent is only a weak signal) has dense top
   score 0.56 for a related Sigma rule, ambiguous SC-05 has 0.47, and supported SC-01 has
   0.43. The score is useful to drop clear negatives (0.13) and to mark weak matches, but
   the controlled-response decision in S3-06 must also consider which documents are being
   cited and the alert's own evidence gaps.

## 8. Recommendation

1. **Route exact ids first.** If the query contains an ATT&CK id or a Sigma UUID, use the
   exact lookup. It is deterministic and 100% top-1 on the 16 id queries; dense is 25%.
2. **Use dense-weighted RRF for free-text questions.** It is the best measured natural-
   language method (top-1 0.80, recall@5 1.00, MRR@10 0.90) and it keeps dense's semantic
   strength while letting lexical rescue title/exact-term queries. Do not ship equal-weight
   RRF on this evidence.
3. **Do not treat the scenario-alert path as solved.** For normalized alerts, dense and
   hybrid remain candidate generators only. Before relying on them for citations, either
   (a) enrich the retrieval text with human-readable artifact labels or technique/title
   terms (S3-04 follow-up), or (b) keep the conservative controlled response of S3-06 for
   weak scores. The current baseline supports (b) as the safe default.
4. **Keep the negative control out of citations.** Lexical returns nothing; dense returns
   a neighbour at 0.13. A controlled-response gate must reject such results before any
   citation is shown.

The selected approach for the natural-language path is therefore **exact-id routing first,
then dense-weighted hybrid retrieval**; the scenario-alert path stays **dense/lexical
candidates plus an S3-06 evidence gate**.

## 9. Reproduction

Build the local index once (it is generated and not committed), then run the experiment:

```bash
python scripts/fetch_sources.py
python -m knowledge_base
python -m knowledge_base.sigma
python -m knowledge_base.indexing
python scripts/retrieval_baseline.py
```

The script prints this report's tables and can write the raw JSON:

```bash
python scripts/retrieval_baseline.py --json reports/retrieval-baseline.json
```

Environment used: Python 3.14.8, ChromaDB 1.5.9, tokenizers 0.23.3, NumPy 2.4.6, the
active index `idx-aad2587e22047acd`, and the smoke query file at its committed revision.
The script verifies the SHA-256 of both chunk files against the index manifest before
ranking, so a stale index stops the run.

### 9.1 Experiment evidence

The index is generated and not committed, so the published numbers are pinned to an
explicit fingerprint and a deterministic JSON hash. The full experiment output is posted
in the #102 PR discussion; the hash lets an independent rerun prove it reproduced the
same rankings.

| Item | Value |
| --- | --- |
| Index version | `idx-aad2587e22047acd` |
| Built | `2026-10-26T15:19:56+00:00` |
| Status | `active_full` |
| Chunks | 2,035 (1,994 ATT&CK + 41 Sigma) |
| Chunks digest | `db99edfd5925bf46e86576e529105a9d8f6a3125359c5d268845f86ca0e6f72f` |
| `attack_chunks.jsonl` SHA-256 | `4668db089ae4cce8ab761014a810012b15ee1359908af5a572a4eb71404748e5` |
| `sigma_chunks.jsonl` SHA-256 | `ad91277b797e1315a579e892f67d5addb45e47449b8d32f90d96a75ae538aeac` |
| Embedding | `all-MiniLM-L6-v2`, 384 dimensions, cosine |
| Vector store | `soc_knowledge_aad2587e22047acd`, 2,035 vectors, cosine |
| JSON output SHA-256 | `e3afdf131f3cb0c674566e3ee6f29e10cce6eccaa6f411691be1d7ea6136bf81` |

Command:

```bash
python scripts/retrieval_baseline.py --json /tmp/retrieval-baseline.json
# Wrote /tmp/retrieval-baseline.json (sha256 e3afdf13...)
```

Two consecutive runs on this index produced byte-identical JSON with that hash. A rerun
against the same index version and chunk hashes must reproduce it; a different index
version makes the results non-comparable by design (knowledge-index.md §8.4).

## 10. Limits and threats to validity

- **Small, provisional query set.** 15 judged natural-language queries and 4 judged
  scenario alerts. The expected ids come from the S2-11 smoke tests, not from an
  independent relevance judgment campaign. The preflight script still lists
  `document_relevance_judgments_missing`.
- **The hybrid weight was chosen on the same queries.** `dense ×2` was selected after
  observing the results; it must be confirmed on the 20-case benchmark once relevance
  judgments exist. Treat 0.90 MRR as an upper bound, not an official score.
- **One frozen index version.** Scores and rankings are tied to
  `idx-aad2587e22047acd`, ATT&CK v20.0 and Sigma commit `f083329…`. Another embedding
  model or chunk schema makes the results non-comparable (knowledge-index.md §8.4).
- **The scenario arm is tiny and partly weak ground truth.** SC-04 expects the generic
  parent `T1021`; the dense retriever returns a related Sigma rule that a human might
  accept as a useful reference. SC-05 has no expected document by design. The arm tests
  behaviour, not a large-scale metric.
- **Sigma ids are opaque UUIDs.** Dense retrieval of UUIDs is not expected to work; the id
  arm measures that limitation, not a defect to fix with the current MiniLM model.
- **Lexical stop words and BM25 parameters were fixed, not tuned**, to keep the comparison
  reproducible. No stemming was applied.

## 11. References

- [Knowledge index contract](../architecture/knowledge-index.md) — chunks, metadata and
  score independence.
- [ADR-002 — vector store and embedding](../decisions/ADR-002-vector-store.md)
- [S3-01 dense retriever](../../src/retrieval/dense.py)
- [Smoke queries](../../data/indexing/smoke_queries.yml)
- [Scenario catalogue](../scenarios/catalogue-scenarios.md)
- [Evaluation protocol — baseline v1](protocole-v1.md)
- [Benchmark — 20 representative alerts](../../data/benchmark/README.md)
