# Preparing the S5-01 evaluation freeze

`reports/eval-manifest.yml` is a proposed snapshot, not approval or an evaluated
run. It uses JSON syntax, a subset of YAML. Its code commit is the source to be
evaluated, not the commit that adds this manifest. Repository file digests use
SHA-256 after CRLF-to-LF normalization; external artifact digests use raw bytes.
Local paths are location hints, not asset identities.

1. Run `python scripts/check_eval_manifest.py` offline in the source checkout.
   This checks the proposed snapshot and repository files, not external assets,
   model serving weights, human approvals or actual run reproducibility.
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
   Extend or replace the proposed-only verifier with an approved-freeze validator;
   its passing result alone must never imply human approval. Ensure the selected
   code commit and referenced files still match after any intervening changes.
5. Each future run must record the code commit, dirty state, manifest commit and
   SHA-256 of its exact bytes, assets and effective settings. Use a unique run
   directory with immutable per-case inputs, retrievals, raw results, failures,
   hashes, timestamps and independent annotations. An approval and a run receipt
   are distinct artifacts; neither is manufactured by this proposal.

Aziz can inspect the 20 case inputs and references, plan the claim-label schema,
and prepare independent review without treating those labels or any outputs as
official. No S5-01 evaluated campaign is claimed here.
