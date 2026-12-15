# Validation du rapport académique

L'état de référence est le contrôle final du 15 décembre ci-dessous. Les vérifications plus anciennes sont conservées explicitement comme historique et ne décrivent pas le PDF remis.

## Contrôle final du 15 décembre 2026

L'assemblage final inclut les sept contributions : sections SecOps et corpus, chapitre Data/ML, déploiement, captures FR/EN, évaluation et sécurité. Khalid a confirmé les noms et autorisé la finalisation sans attendre de nouvelles confirmations. Aucun code applicatif ou contrat n'est modifié.

La compilation `./docs/report/build.sh` donne **24 pages physiques sur 30**, au format A4 : couverture, cinq pages liminaires et dix-huit pages de corps/bibliographie. Aucun débordement ni référence ou citation non résolue n'est signalé. `sh -n docs/report/build.sh` et `git diff --check` passent.

Le PDF a été rendu avec Poppler et les 24 pages inspectées : couverture, sommaire, figures, tableaux, références et dégagement des pieds de page. Les deux pages de sécurité ont été contrôlées après conservation du paragraphe d'injection sur une même page. Les captures sont identifiées comme simulées. Vérification pypdf : 135 liens internes, 60 liens externes et 129 destinations nommées ; aucune destination interne manquante. Aucune disponibilité HTTP permanente des sources externes n'est garantie.

Relecture éditoriale : suppression de la liste de tickets dans le récit Data/ML et de la discussion administrative sur un notebook futur. L'introduction est intitulée « Introduction et fondements », car elle présente les bases techniques plutôt qu'une comparaison exhaustive du marché. Aucun entraînement, résultat de campagne annotée, taux d'hallucination final ou équivalence FR/EN mesurée n'est inventé.

La décision de remise concerne le document, pas le gel applicatif ni une autorisation de campagne. Le propriétaire du projet confirme que le rapport a été remis à l'enseignant. Le PDF généré et son reçu de remise ne sont pas versionnés. Les résultats CI de la révision précédente ne sont pas présentés comme un test de la dernière révision.

## Historique conservé

Contrôles réalisés le 14 décembre 2026 sur le commit du rapport `273cf4e6505e4b06f6d882250e273afc76f60222`, construit depuis la base applicative `c717c8a2d90989ddd4faf1fdc36d637b8615c022`. Ce sont des résultats historiques du squelette, pas une validation de la branche partagée après les contributions des auteurs.

Anass a ensuite rapporté un build de 18 pages au commit `bf4490cc94707157d3af03bf162e50ad87bbd70d` dans la PR #175. Ce build est distinct de la prévisualisation de 16 pages décrite ci-dessous et n'a pas été reproduit lors de la présente contribution. Les ajouts ultérieurs nécessitent un nouveau contrôle de compilation, de pagination et de rendu avant impression.

Mise à jour éditoriale après `299418d` : inclusion des parties Khalid et Abdelaziz, correction des limites de la préexécution, bibliographie et procédure de contribution commune. Le contrôle statique de cette ancienne révision suivait 21 fichiers TeX inclus et ne trouvait ni entrée, citation ou référence absente, ni clé ou label dupliqué ; `git diff --check` passait. Cette vérification ne couvre pas automatiquement les révisions suivantes.

Après `ae350a7`, la partie Abdelhak remplace les deux anciens chapitres génériques RAG et LLM dans l'assemblage ; elle conserve la provenance du corpus rédigée par Anass. Abdelhak a rapporté une prévisualisation compilable de 20 pages. Le contrôle final doit être refait sur le commit d'intégration exact, avec inspection de toutes les pages et vérification des références ; aucun nombre de pages final n'est revendiqué ici.

## Contrôles historiques d'une prévisualisation antérieure

```text
./docs/report/build.sh
Physical pages: 16 / 30
PASS: compilation, page ceiling and reference/layout log checks

sh -n docs/report/build.sh
(exit 0)

git diff --check
(exit 0)

ruff check src tests scripts
All checks passed!

ruff format --check
300 files already formatted

pytest -q tests/test_normalized_alert.py tests/test_sysmon_parser.py tests/test_query_builder.py tests/test_ci_workflow.py
56 passed in 0.44s

python scripts/run_benchmark.py --check-evidence-mapping
Evidence mapping c242751be660 matches the inputs: 20 planned, 13 eligible, 7 blocked
(essential_evidence_not_transmissible: 4, multi_event_unsupported_by_contract: 3)
```

Ruff 0.16.8 et pytest ont été exécutés avec l'environnement existant du checkout technique, depuis le **checkout rapport**. Python local 3.13.12 ; ce n'est pas le conteneur Python 3.12.16 de référence CI. Le code applicatif et les contrats ne sont pas modifiés. Les résultats CI de cette PR seront à vérifier séparément ; le retest historique de #170 ne se substitue pas à ces contrôles.

La première commande de tests désignait `tests/ingestion`, dossier inexistant : exit 4, aucun test exécuté. Une tentative suivante sur parseur/requêtes/runner/workflow a affiché 35 points puis est restée sans terminaison ; interrompue, exit 130, aucun bilan accepté. La sélection corrigée ci-dessus exclut le test runner et passe intégralement. Aucun résultat de suite complète n'est revendiqué.

## Contrôle de gel : échec conservé

```text
python scripts/check_eval_manifest.py --check-freeze-readiness
exit 1
```

Prérequis encore `pending` : actual_runtime_and_assets, benchmark_review, event_and_context_policy, execution_and_receipt, gold_policy, human_approval, repeatability, scoring_protocol. Le contrôle conclut aussi que les approbations humaines et preuves de reproductibilité exigent une vérification indépendante. Cela confirme la limite décrite dans le rapport ; aucune campagne ni inférence n'a été lancée ici.

## Rendu historique de la prévisualisation de 16 pages

- pdfTeX 1.40.29 (TeX Live 2026/Debian), latexmk 4.88 ; A4, 11pt, marges 2 cm, compilation sans shell escape.
- 16 pages physiques : garde 1, liminaires 5, corps/conclusion/bibliographie 10. La cible finale de 28 reste un budget, pas une longueur promise.
- Rendu Poppler : chaque page inspectée visuellement. Garde, en-têtes de chapitre, numéros, textes et tableaux lisibles ; pas de chevauchement ni de découpe constaté. Le modèle source de 8 pages a également été rendu et inspecté.
- Aucun débordement ni référence/citation non résolue dans le journal final. L'avertissement epstopdf sur shell escape désactivé est sans effet : aucun EPS n'est utilisé. Le shell escape reste désactivé.
- pypdf : 44 liens internes, 13 liens externes, 65 destinations nommées. Toutes les destinations internes existent ; les liens externes pointent vers les chemins vérifiés au commit c717c8a. Leur résolution HTTP individuelle n'a pas été testée.
- Liens Markdown relatifs vérifiés dans les fichiers de coordination.

## Statut de la version remise

Le PDF de 24 pages décrit dans le contrôle final ci-dessus est la version remise. Les affirmations de la prévisualisation de 16 pages et les blocages listés dans cette section appartiennent à une révision antérieure ; ils ne décrivent pas le document remis. Les limites de l'évaluation applicative restent celles indiquées dans le rapport et le [bilan de livraison](DELIVERY.md).
