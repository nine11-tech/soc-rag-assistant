# S5-08 — Retrieval and prompt change log

Status: reproducibility record. The historical experiments preserve the
evidence gate and post-generation validation. The diagnostic below tests a
targeted change to reference relevance with the existing score cutoffs.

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

## Scheduled Task reference relevance diagnostic

For normalized and flat `/analyze` alerts, the evidence gate now recognizes
a recorded `schtasks /create` invocation in Sysmon Event ID 1 when the
observed image has a standard Windows system path and the image and command
line fit in the retrieval query. This lets a
retrieved T1053.005 document pass the relevance check. The command
records a requested operation. Task creation and execution require separate
evidence. The `/query` regression, command text quoted by another executable,
and omitted command line cases do not satisfy this rule.

In a retrieval-only comparison on the same 13 eligible normalized inputs
from `12fc502`, with the local `idx-17e1ba32b830ce09` index, effective queries
and raw hits matched the baseline. T1053.005 passed relevance for BM-010
(0.4292) and BM-012 (0.4628). Both scores remain below 0.50, so all 13 gate
decisions remained weak. Separately, an offline regression with a ranked
Sigma result at 0.55 and T1053.005 at 0.51 verifies that a supported creation
invocation yields the ATT&CK citation. Sigma remains unevaluated.

On the three LSASS queries (BM-006/007/008), the existing offline BM25
experiment retrieved T1003.001 in the first five for all three. Dense
retrieval and the default weighted fusion of the two top-five lists each
retrieved it for one. This measures candidate ranking only. The comparison
does not calibrate the gate for a different scoring method.

This diagnostic measures relevance and gate decisions. It produced no LLM
requests or claim labels. The remaining ranking and score calibration work
requires independent relevance judgments before a reviewed campaign.

## Reproduction and next step

Run the documented baseline script against the pinned index and keep its JSON
digest. Do not tune thresholds or prompts on the test cases. The historical
retrieval arms above are not the paired before/after evaluation required by
#49. That acceptance criterion remains open: the next campaign must use the
frozen manifest from #42, identical cases and scoring rules, record
failed/abstained cases, and obtain independent relevance and claim annotations
before reporting a quality improvement.

