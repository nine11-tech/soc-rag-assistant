# Preparing the S5-01 evaluation freeze

`reports/eval-manifest.yml` is a proposed snapshot, not approval or an evaluated
run. It uses JSON syntax, a subset of YAML. Its code commit is the source to be
evaluated, not the commit that adds this manifest. Repository file digests use
SHA-256 after CRLF-to-LF normalization; external artifact digests use raw bytes.
Local paths are location hints, not asset identities.

1. Run `python scripts/check_eval_manifest.py` offline in the source checkout.
   This checks proposal structure and repository file hashes, not external assets,
   model serving weights, human approvals or actual run reproducibility. Run
   `python scripts/check_eval_manifest.py --check-freeze-readiness` separately
   to report outstanding requirements. It exits nonzero and cannot certify
   human decisions or repeatability, even if someone edits statuses to verified.
2. Before approval, confirm independent benchmark review and the scoring policy
   with Aziz, Khalid and Anass. Decide how current ATT&CK successors compare to
   legacy labels in BM-017–019; alternatively migrate only with fresh human
   approval and new hashes. Preserve the historical reference and review trail.
   Agree scoring denominators, abstentions, exclusions and retrieval judgments.
3. Agree the generation strategy, effective parameters, multi-event submission
   semantics and retrieval capture. Prepare and verify the corpus and active index
   using `docs/runbooks/real-deployment.md`. Record actual asset digests, index
   manifest, embedding, prompt and dynamic schema hashes, runtime and hardware.
   Document the exact executable campaign command only when an approved real
   adapter exists. PR #130 currently supplies fixture mode only.
4. Record the approvals and all effective values in a reviewed manifest revision.
   No checker result alone constitutes human approval. Ensure the selected
   code commit and referenced files still match after any intervening changes.
5. Each future run must record the code commit, dirty state, manifest commit and
   SHA-256 of its exact bytes, assets and effective settings. Use a unique run
   directory with immutable per-case inputs, retrievals, raw results, failures,
   hashes, timestamps and independent annotations. An approval and a run receipt
   are distinct artifacts; neither is manufactured by this proposal.

Aziz can inspect the 20 case inputs and references, plan the claim-label schema,
and prepare independent review without treating those labels or any outputs as
official. No S5-01 evaluated campaign is claimed here.

## Policy and receipt proposals, not decisions

Khalid proposed preserving historical gold and reviewing active successors per
case; Anass provided supporting SecOps input. Aziz proposed retaining gold-v1
as history while preparing a separately reviewed gold-v2. Sources and reviewer
names are recorded in the manifest. Hamza's preparation of this document does
not select either option. The final team decision and independent review remain
pending. A `revoked-by` link is a comparison candidate, not proof of behavioral
equivalence, malicious intent or successful effect.

In the pinned ATT&CK Enterprise v20.0 corpus, Anass identifies
`T1070.001` -> `T1685.005` as a candidate comparison in his
[SecOps input](https://github.com/nine11-tech/soc-rag-assistant/pull/134#issuecomment-7661069980).
Case-level evidence and team review remain pending; this does not approve a
scoring policy or change gold-v1.

[Aziz's corpus check](https://github.com/nine11-tech/soc-rag-assistant/pull/134#issuecomment-7662824870)
reports SHA-256 `2339a3c36353d5ee2c07e98af3fafbf00761e0e3979ede06402657445b7b4278`
for the `mitre-attack/attack-stix-data` v20.0 bundle
`enterprise-attack/enterprise-attack-20.0.json` and these `revoked-by` links:

- `T1562` -> `T1685`: `relationship--87571e4c-85c4-4c7a-9c7b-ef9aface8728`.
- `T1070.001` -> `T1685.005`: `relationship--d0622b0a-96bd-4472-9c3c-c7992495dbe8`.

The SHA matches `data/sources/mitre_attack/v20.0/manifest.yml` and
`data/manifest.yml`. For this update the local bundle was absent, so its bytes
and relationship objects were not independently checked. These links remain
comparison candidates, not proof of case-level behavioral equivalence.

The case-level record should retain historical gold ID and reported ID, corpus
version and exact digest, active/revoked status and source, behavior evidence
pointers, reviewer rationales, identities, decisions and disagreements. The
candidate #136 receipt uses case-specific reports under
`reports/evaluation-runs/<run-id>/`, with exact-byte SHA-256 entries in
`SHA256SUMS`. Benchmark input hashes use CRLF-to-LF normalization; report and
manifest artifact hashes use exact bytes. The evaluated code commit, manifest
revision, exact manifest hash and run artifact hashes are separate identities.
Failed/missing cases require outcomes and evidence rather than fabricated claims.
The format is proposed until the team agrees it. A checker cannot establish
independent reviewer work or that every claim was extracted.

The candidate [#138 model card](https://github.com/nine11-tech/soc-rag-assistant/blob/df9cb8c6ef65cff48770547522720a673b51c182/docs/architecture/model-card.md)
records 1,200 output tokens for compact and a 2,048-token full-mode default.
The effective mode and output limit remain to be confirmed; neither is an
observation or approval.
Abdelhak and the operator must verify actual settings and assets; Chaoui and
the team must decide complete multi-event handling; Aziz, Anass and Khalid must
review scoring, benchmark and corpus decisions. Each outstanding requirement,
owner and expected evidence is listed in `freeze_requirements` in the manifest.
