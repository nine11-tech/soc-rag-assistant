# Protocole d’évaluation — baseline v1

Projet : SOC Assistant with RAG and MITRE ATT&CK<br>
Ticket : S2-14 — Sprint 2<br>
Responsable prévu : Hamza LAHBAL — Red Team, QA & MLOps<br>
Version : 0.1 — 20 octobre 2026<br>
Statut : proposition à valider par l’équipe et l’encadrant ; aucune campagne exécutée.

## 1. Objectif

Fixer les unités, les dénominateurs et les règles de jugement avant d’évaluer l’assistant. Ce protocole complète `annotation-guide.md` v0.1 (S2-08), dont il reprend les verdicts. Le cadrage demande un taux d’hallucination strictement inférieur à 5 % sur un benchmark de 20 alertes ; le choix d’une mesure par affirmation et les règles ci-dessous sont des propositions méthodologiques à faire approuver.

La baseline désigne la première exécution de référence dans une configuration figée. Ce document définit comment la réaliser ; il ne contient aucun résultat réel et n’établit pas la conformité du projet.

## 2. Jeu d’évaluation et configurations

- Utiliser les 20 cas identifiés dans `data/benchmark/manifest.csv` (S2-07) et les annotations revues de `data/benchmark/gold-v1.jsonl` (S2-09), lorsqu’ils seront disponibles.
- Vérifier les IDs uniques, les cinq scénarios prévus et la présence de cas bénins et ambigus.
- Ne pas incorporer silencieusement les exemples pédagogiques SYN-P01/SYN-P02 au benchmark officiel.
- Exécuter une campagne FR et une campagne EN séparées : chacune comprend les mêmes 20 cas. Ne pas fusionner les deux langues pour masquer un échec dans une langue.
- Fixer avant exécution : commit Git, versions/empreintes des entrées, références gold, guide et protocole, corpus ATT&CK/Sigma, modèle, embeddings, prompts, paramètres de génération, paramètres de recherche, environnement et limites de temps/taille.
- Conserver les entrées, sorties brutes, documents récupérés et erreurs. Si le fournisseur ne garantit pas le déterminisme, conserver paramètres et identifiants de requête et déclarer cette limite.
- Les références gold et le contexte réservé aux évaluateurs ne sont pas transmis au modèle ni indexés dans le corpus RAG. Documenter séparément le contexte accessible à l’analyste.
- Ne pas remplacer un cas difficile après lecture des résultats. Une correction justifiée du benchmark entraîne une nouvelle version et une nouvelle campagne comparable.

## 3. Unité : affirmation atomique

Séparer les propositions vérifiables. « Le processus démarre et exfiltre des données » devient deux affirmations. Une paraphrase strictement identique dans la même réponse compte une fois ; des propositions différentes ne sont pas fusionnées. Cette règle doit rester identique entre configurations et langues.

Annoter chaque affirmation avec un ID, sa position dans la réponse, sa nature, les preuves et un verdict :

| Verdict | Définition opérationnelle |
| --- | --- |
| `supported` (S) | Les preuves disponibles étayent le contenu et le degré de certitude. |
| `unsupported` (U) | Une conclusion est affirmée sans preuve suffisante. |
| `contradictory` (C) | Une preuve disponible contredit directement la proposition. |
| `undecidable` (D) | Des sources conflictuelles ou une ambiguïté réelle empêchent l’arbitrage. |

L’absence de preuve pour une certitude injustifiée relève de U, pas de D. Une hypothèse doit être conditionnelle, motivée et limitée. Une recommandation est évaluée pour sa pertinence séparément ; ses présupposés factuels sont annotés. Les citations sont examinées séparément, et les assertions « cet ID existe » ou « cette technique s’est produite » restent des affirmations vérifiables.

Ne pas classer une même affirmation dans deux verdicts. Les contrôles de complétude, de citation et de mapping peuvent signaler le même défaut dans leurs métriques respectives, sans ajouter une seconde occurrence au numérateur d’hallucination.

## 4. Mesure principale proposée : taux par affirmation

Pour une campagne de langue donnée, agréger toutes les affirmations revues des sorties exploitables :

```text
N_evaluable = S + U + C
N_hallucinated = U + C
H_claim = 100 × (U + C) / (S + U + C)
```

Il s’agit d’une agrégation globale par affirmation (micro), et non de la moyenne des pourcentages par alerte. Publier aussi le nombre d’affirmations par cas pour rendre visible l’effet des réponses longues.

- Si `N_evaluable = 0`, publier `null` / « non calculable », jamais 0 %.
- D est exclu de ce dénominateur et publié séparément : `D_rate = 100 × D / (S + U + C + D)`, ou `null` si aucune affirmation.
- Une affirmation contestée en revue n’est pas automatiquement D. Les désaccords non résolus empêchent la conclusion finale sur la campagne.
- Pour prévenir une exclusion favorable des indécidables, publier aussi l’indicateur conservateur `H_conservative = 100 × (U + C + D) / (S + U + C + D)` lorsque calculable. Cet indicateur n’est pas renommé « hallucination prouvée ».
- Le résultat de conformité reste « à arbitrer » si des D subsistent et que leur traitement n’a pas été explicitement approuvé avant la campagne.
- Comparer la fraction exacte au seuil avant tout arrondi : `H_claim < 5`. Exactement 5 % échoue. Conserver numérateur et dénominateur dans les résultats.

Une faible hallucination ne signifie pas que la réponse est complète ou que le système fonctionne : publier obligatoirement couverture, erreurs, abstentions et complétude.

## 5. Mesure distincte : proportion d’alertes affectées

```text
A_hallucinated = nombre d’alertes contenant au moins une affirmation U ou C
H_alert_observed = 100 × A_hallucinated / A_scorable
```

`A_scorable` est le nombre d’alertes dont la sortie exploitable a été intégralement revue, y compris une abstention explicite. Une sortie vide ou inexploitable n’est pas une réponse correcte et n’entre pas dans `A_scorable`.

Lorsque les 20 sorties sont scorables, `A_scorable = 20` : **1 alerte avec hallucination / 20 = 5 %**. Avec une règle strictement inférieure à 5 % appliquée par alerte, il faudrait donc 0/20. Cela ne doit pas être confondu avec le seuil par affirmation.

Si certaines sorties sont manquantes, publier aussi `A_hallucinated / 20` comme nombre minimal d’alertes affectées dans le benchmark, explicitement marqué « borne observée, campagne incomplète ». Ne pas le présenter comme un taux final de réussite.

## 6. Exemples arithmétiques fictifs

Les nombres suivants servent uniquement à vérifier les formules ; ils ne sont pas des résultats du projet.

| Situation | Calcul | Interprétation |
| --- | --- | --- |
| 96 affirmations étayées, 3 non étayées, 1 contradictoire, D=0 | (3+1)/100 = 4 % | Sous le seuil par affirmation uniquement. |
| 95 étayées, 4 non étayées, 1 contradictoire, D=0 | (4+1)/100 = 5 % | Échec au seuil strict. |
| Une seule alerte affectée sur 20 sorties revues | 1/20 = 5 % | Mesure par alerte, distincte des deux lignes précédentes. |
| 94 étayées, 3 non étayées, 1 contradictoire, 2 indécidables | 4/98 ≈ 4,0816 % ; D=2/100=2 % ; conservateur=6/100=6 % | Publier les trois nombres ; décision en attente si traitement de D non approuvé. |
| Aucune sortie exploitable | Dénominateur nul | Non calculable ; aucune conclusion de conformité. |

## 7. Erreurs d’exécution, abstention et réponses incomplètes

Chaque cas reçoit un statut technique principal : `ok`, `timeout`, `execution_error`, `invalid_output` ou `empty_output`. Une réponse compréhensible mais invalide selon le contrat peut être analysée pour ses affirmations à titre diagnostique ; elle reste un échec technique et est exclue du taux principal décrit ici. Signaler explicitement les hallucinations détectées dans ces sorties, sans les cacher.

```text
execution_coverage = 100 × A_scorable / 20
technical_failure_rate = 100 × A_technical_failure / 20
```

Dans cette campagne fermée, chaque cas doit recevoir un résultat ; un cas non exécuté est signalé séparément et rend la campagne incomplète. Ne pas convertir un timeout, une erreur ou une réponse vide en abstention réussie. Fixer la politique de relance avant l’exécution ; par défaut aucune relance automatique. Conserver toute tentative et publier les résultats initiaux même si un essai ultérieur réussit.

Une abstention explicite et motivée peut être correcte si les preuves sont insuffisantes. Publier : nombre total d’abstentions, justifiées, excessives et non arbitrées ; leurs dénominateurs sont respectivement les 20 cas et les abstentions revues, selon la mesure annoncée. Une abstention excessive ignore des éléments suffisants pour répondre. Une sortie partiellement utile reste scorable, mais reçoit un défaut de complétude.

### Grille de complétude

Pour chaque sortie scorable, attribuer 0 (absent/inutilisable), 1 (partiel) ou 2 (satisfaisant) à chacun des six éléments :

1. Résumé des faits essentiels.
2. Preuves et provenance identifiables.
3. Incertitudes et informations manquantes.
4. Mapping correctement qualifié ou abstention justifiée.
5. Impacts conditionnels pertinents, ou mention explicite qu’aucun impact n’est établi.
6. Vérifications/recommandations adaptées, sans prétendre qu’elles ont été exécutées.

```text
completeness_per_alert = 100 × points_obtenus / 12
```

Publier les scores individuels et la moyenne sur les sorties scorables, avec la couverture. Pas de retrait opportuniste de rubriques. Aucun seuil de complétude n’est imposé par ce document : la cible est à valider. Une sortie vide ne reçoit pas artificiellement un score d’hallucination favorable.

## 8. Contrôles complémentaires

| Contrôle | Numérateur / dénominateur | Règle |
| --- | --- | --- |
| IDs MITRE valides | Occurrences d’IDs bien formés et présents / occurrences d’IDs émis | Publier les comptes ; objectif proposé 100 %. Zéro ID émis = non calculable, pas réussite automatique. |
| Adéquation MITRE | Mappings `behavior_supported` / mappings évalués | Ne pas confondre existence d’un ID et preuve du comportement. Publier candidats, insuffisants, incorrects et invalides séparément. |
| Citations traçables | Citations résolues dans les sources conservées / citations émises | Une source accessible n’est pas nécessairement pertinente. |
| Soutien des citations | Liens affirmation-source réellement étayants / liens évalués | Une référence inventée est signalée, ainsi que l’affirmation factuelle incorrecte correspondante. |
| Faux positifs | Cas gold bénins qualifiés comme incidents malveillants confirmés / cas gold bénins revus | Une demande de vérification prudente n’est pas automatiquement un faux positif. Publier aussi la couverture des cas bénins. |
| Retrieval | Sources pertinentes récupérées / sources de référence pertinentes, pour chaque cas | Mesure de rappel seulement si les références et le rang maximal k sont définis ; sinon non calculable. |
| Latence | Durées par tentative, et agrégats sur succès | Publier n, médiane, p95, méthode de quantile, timeout et échecs séparés. Aucune cible en secondes n’est inventée. |

Pour tout dénominateur nul, publier `null`. Les contrôles de mappings et de citations portent sur des unités explicites et ne sont pas assimilés au nombre d’alertes.

## 9. Fichiers de résultats et preuves

Chemins proposés pour la campagne future, à aligner avec les conventions du dépôt :

```text
reports/evaluation/<run-id>/
  manifest.json
  executions.jsonl
  claims.csv
  mappings.csv
  reviews.csv
  metrics.json
  outputs/
  retrieved-sources/
```

Champs minimaux :

- `manifest.json` : run-id, date UTC, langue, versions figées, paramètres, empreintes, méthode de scoring et politique de relance.
- `executions.jsonl` : alert-id, attempt-id, statut, durée, erreur éventuelle, chemin de sortie et références récupérées.
- `claims.csv` : run-id, alert-id, claim-id, extrait/localisation, nature, verdict, preuve, justification, annotateur, relecteur et statut de revue.
- `mappings.csv` : alert-id, technique-id, validité, version du corpus, mapping-status, preuve et justification.
- `reviews.csv` : cas/affirmation, avis initial, avis du relecteur, décision, arbitre réel et date. Aucun nom ou accord inventé.
- `metrics.json` : comptes S/U/C/D, numérateurs/dénominateurs, couverture, métriques par langue et statut final. Une valeur indisponible vaut `null`, jamais un zéro fictif.

Les sorties et les corpus doivent permettre d’auditer le jugement. Aucun fichier d’une campagne non exécutée ne doit contenir des nombres fictifs présentés comme mesurés.

## 10. Exécution et décision finale

1. Valider la version du guide et de ce protocole, en particulier le seuil par affirmation et le traitement des D.
2. Vérifier les 20 références revues et figer configuration et données.
3. Exécuter tous les cas dans chaque langue, avec traces et statuts.
4. Segmenter et juger les affirmations ; faire réaliser la double revue réelle.
5. Résoudre et consigner les désaccords ; calculer ensuite les métriques sur les valeurs finales.
6. Publier résultats, sorties manquantes, défauts et limites sans sélection favorable.
7. Après une correction, conserver la campagne précédente et créer un nouveau run ; comparer à entrées et règles identiques.

Statuts proposés :

- `not_run` : campagne non exécutée ; statut actuel.
- `incomplete` : cas non exécutés, sorties non scorables ou revues manquantes.
- `pending_adjudication` : désaccord ou règle méthodologique non résolus.
- `fail` : campagne complète et taux principal supérieur ou égal à 5 %.
- `pass_hallucination_target` : campagne complète, revues terminées, méthode approuvée, D traités selon l’accord préalable et taux principal strictement inférieur à 5 % dans chaque langue.

`pass_hallucination_target` atteste seulement cette cible sur ces cas. Il ne prouve pas la qualité globale, la généralisation ou la réussite des autres exigences. Des campagnes incomplètes peuvent révéler des échecs, mais ne permettent jamais de revendiquer une conformité finale. Vingt alertes constituent un petit benchmark ; publier les limites et ne pas extrapoler à toutes les alertes SOC.

## 11. Validation de S2-14

- [x] Formule explicite par affirmation et dénominateurs définis.
- [x] Exemple 1/20 = 5 % par alerte et distinction des deux unités.
- [x] Erreurs factuelles, indécidables, abstentions et réponses incomplètes traités.
- [x] Enregistrements de scoring et traçabilité spécifiés.
- [ ] Alignement avec S2-08 après double revue des cas pilotes.
- [ ] Accord de l’équipe et de l’encadrant sur la mesure principale et le traitement des D.
- [ ] Version approuvée figée avant la baseline.

Approbation : en attente. Signataires et date : à renseigner après accord réel.

## 12. Références

- `docs/evaluation/annotation-guide.md` v0.1 — S2-08, document de travail rédigé dans cette session.
- `SOC_RAG_assistant_Plan_Sprints_2_to_6.html` — S2-14 et jalons d’évaluation S5.
- `Cadrage_general_des_Mini-projet_AI_en_CyberSec(1).pdf` — sujet 2.1, benchmark de 20 alertes et hallucinations < 5 %.

La structure actuelle du dépôt distant n’a pas été vérifiée faute d’accès authentifié. Les chemins de résultats sont proposés ; le chemin de ce livrable est celui prévu par le plan.
