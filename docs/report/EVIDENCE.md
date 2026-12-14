# Registre des preuves

Lecture du 14 décembre 2026. Base source : `c717c8a2d90989ddd4faf1fdc36d637b8615c022` (origin/dev vérifié par fetch). Une observation de fichier établit ce qu'il contient ; elle ne reproduit pas l'exécution qu'il rapporte. Les chemins ci-dessous partent de la racine du dépôt.

| Affirmation / usage | Source versionnée ou provenance | Statut et limite |
| --- | --- | --- |
| Normalisation minimale, données absentes, absence d'interprétation | `src/ingestion/models.py`, `sysmon.py`, `query_builder.py` à c717c8a | Observé dans le code ; pas un test live exécuté pour le rapport |
| Corpus candidat ATT&CK Enterprise v20.0, Sigma f083329893e4f44869bf7d283c7aa001ad86a0cd | `data/manifest.yml`, `data/sigma/manifest.yml`, `data/sources/*/*/manifest.yml` | Observé dans les manifestes ; vérifier les licences et empreintes lors du gel |
| Configuration Qwen3-4B-Instruct-2507 Q4_K_M, llama.cpp, MiniLM dimension 384 | `docs/architecture/model-card.md` à c717c8a | Configuration candidate documentée ; pas une attestation du runtime final |
| 20 planifiés / 13 éligibles / 7 bloqués (3 multi-événements, 4 pertes essentielles) | `docs/evaluation/s5-09-evidence-inventory.md`, `s5-09-evidence-mapping.json` à c717c8a | Inventaire observé ; ne pas annoncer 20 exécutés |
| Manifeste non gelé | `reports/eval-manifest.yml`, `status: proposed` à c717c8a ; PR #134 fusionnée | Présence du manifeste ≠ gel accepté ; readiness à contrôler, échec attendu à documenter |
| s5-real-20261213 : 13/13 HTTP 200, abstentions, 7 bloqués | `docs/evaluation/s5-01-partial-preexecution.md`, `docs/reports/red-team-evaluation.md` à c717c8a | Résultat exploratoire rapporté, artefacts et identités d'origine non revérifiés ici ; aucun taux final |
| Retest 2674 passed, 12 skipped, 6 subtests passed | PR #170 fusionnée, `reports/retest-log.md` et `reports/retest-runs/20261214-1c429e2-run1/summary.md` | Résultat historique rapporté pour **1c429e2**, offline ; logs bruts hors dépôt ; pas un score LLM ni un test de c717c8a |
| Cinq scénarios finaux | `reports/e2e-check.md` à c717c8a, #64/#65 | Préparation et préflight ; acceptation live finale en attente. Aucun appel live dans cette tâche |
| BM-001 pour démo | `docs/demo/demo-alert-review.md`, `docs/demo/candidates/BM-001.json`, PR #148 | Candidat provisoire, distinct du benchmark normalisé ; pas une sélection finale ni une validation FR/EN réelle |
| Gold-v1 et double revue | `data/benchmark/README.md`, `gold-v1.jsonl` à c717c8a | Gold conservé ; seconde revue des pilotes non enregistrée ; pas d'équivalence automatique IDs legacy |
| Répétitions UI | `docs/demo/runbook.md` à c717c8a | Mode simulé ; les temps et verdicts ne prouvent pas la qualité réelle |
| Release/jury existants | PR #171, draft ouverte, head `1001d02953a362956fb0b20ec0f610caaa16b192` (vérifié sur GitHub le 14 décembre 2026) | Pin actualisé ; le contenu de cette nouvelle révision demande une relecture distincte, sans modification ici |
| Encadrant : Aimad Qazdar | Confirmation directe de Khalid dans ce chat le 14 décembre 2026 | Confirmé par le coordinateur ; ne pas inventer titre académique |
| Aucun modèle entraîné ; pas de notebook d'entraînement | Confirmation directe de Khalid ; aucun `.ipynb` dans c717c8a | Confirmé ; notebook RAG proposé, pas encore livré ; consigne pédagogique à clarifier |
| Sept noms | Plan S2-S6 fourni, bloc roadmap-data ; `docs/cadrage/parties-prenantes-et-roles.md` utilise des diminutifs | Répartition proposée ; Mohamed ABHRY reste à confirmer |
| Modèle et logos | `template-provenance.json`, `README.txt` d'origine | Empreintes originales conservées, attribution Euler Med ; licence explicite absente du ZIP, droits à vérifier |

## Règles de fermeture

Chaque auteur ajoute ses affirmations au registre avec commit complet ou empreinte, chemin/URL précis, statut observé/rapporté/en attente et relecteur. Une cible de qualité reste une cible jusqu'à mesure. Aucune promesse de correction de retrieval (#165) sans comparaison préservée ; aucun ID ATT&CK ajouté sans vérification du corpus. Les résultats finaux et la validation des auteurs ne sont pas encore disponibles.

Les références bibliographiques actuelles pointent vers des fichiers internes à révision fixe. Anass doit ajouter et vérifier les références primaires de l'état de l'art. Le rapport final exigera aussi les licences du dataset, du corpus, des modèles et des images.
