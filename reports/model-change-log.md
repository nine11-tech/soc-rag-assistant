# S5-08 — Retrieval and prompt change log

Status: reproducibility record; not an official benchmark result. All changes
below preserve the same evidence gate and post-generation validation.

## Controlled comparison

The retrieval comparison in `docs/evaluation/retrieval-baseline.md` evaluates
the same corpus, query sets and scoring rules for exact, lexical, dense and
hybrid retrieval. It records the baseline values and reproduction command; the
negative control demonstrates why dense neighbours alone must not create a
hypothesis.

| Change | Same-case result recorded | Decision | Limitation |
| --- | --- | --- | --- |
| Exact-ID routing before semantic search | Exact-ID arm is deterministic on the recorded 16 queries. | Experimental baseline recommendation: evaluate exact lookup first when an ID is present; this is not a claim about deployed routing. | The arm is not a 20-case quality score. |
| Dense + lexical hybrid | The documented baseline compares both arms on identical queries. | Experimental baseline recommendation only; no production path is changed, and the evidence gate remains authoritative. | Scenario-alert retrieval remains weak and needs independent relevance labels. |
| Prompt 0.3.x grounding rules | Saved evaluations document abstention, exact fact copying, citation and injection rules. | Keep strict schema and post-validation. | Historical prompt campaigns are not a single passing campaign. |
| Compact evidence selections | Merged generation changes reduce copied evidence and bound candidate support. | Use only with the existing validator. | Selection membership is not semantic entailment; wording review remains required. |

## Reproduction and next step

Run the documented baseline script against the pinned index and keep its JSON
digest. Do not tune thresholds or prompts on the test cases. The historical
retrieval arms above are not the paired before/after evaluation required by
#49. That acceptance criterion remains open: the next campaign must use the
frozen manifest from #42, identical cases and scoring rules, record
failed/abstained cases, and obtain independent relevance and claim annotations
before reporting a quality improvement.

