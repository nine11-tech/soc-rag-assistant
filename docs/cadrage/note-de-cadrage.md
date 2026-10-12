# Note de cadrage — SOC Assistant avec RAG et MITRE ATT&CK

| Élément | Valeur |
| --- | --- |
| Projet | SOC Assistant avec RAG et MITRE ATT&CK |
| Cadre académique | Sujet 2.1 — Axe 2 : GenAI & SOC Automation |
| Sprint concerné | Sprint 1 — Phase 1 confirmée : **Security Understanding** |
| Statut | Brouillon de cadrage à soumettre à l'encadrant et à valider par l'équipe |
| Version | 0.1 — initiale |

## 1. Contexte académique et synthèse exécutive

Ce projet étudie la conception d'un assistant conversationnel d'aide au triage pour un Security Operations Center (SOC). Il vise à réduire la charge cognitive des analystes de niveau 1 (L1) face aux alertes brutes, sans automatiser une décision de sécurité à leur place. L'assistant devra transformer une alerte JSON ou une télémétrie Sysmon en rapport d'incident structuré, en français et en anglais, assorti d'éléments de preuve, de techniques MITRE ATT&CK exactes et de recommandations à revoir par un humain.

La réponse générée devra être **ancrée** dans un corpus de connaissances récupéré au moment de l'analyse, notamment MITRE ATT&CK Enterprise et des règles Sigma pertinentes. Le sujet impose un index vectoriel, via ChromaDB ou Qdrant, un benchmark de 20 alertes représentatives et une cible documentée de taux d'hallucination strictement inférieur à 5 %. Cette cible est une exigence à démontrer par essais : elle n'est ni atteinte ni revendiquée à ce stade.

Le Sprint 1 produit un périmètre, des scénarios, une gouvernance et un protocole d'évaluation. Il ne produit aucun pipeline RAG ni application opérationnelle.

## 2. Problème opérationnel SOC L1

Un analyste SOC L1 reçoit de nombreux événements hétérogènes : lignes de journalisation, alertes EDR/SIEM, processus, connexions réseau et métadonnées hôte. Il doit rapidement déterminer si le signal est exploitable, quelle hypothèse d'attaque est plausible, quelles preuves manquent et quelle escalade ou action d'endiguement proposer. Cette opération exige une contextualisation constante, en particulier quand les champs JSON sont incomplets, ambigus ou bruités.

Le besoin n'est donc pas une « attribution automatique » d'attaque. Il s'agit d'assister un triage traçable : résumer les faits observés, distinguer faits et inférences, proposer des hypothèses MITRE vérifiables, signaler l'insuffisance de preuve et préparer une réponse proportionnée soumise à validation humaine.

## 3. Flux SOC actuel et irritants identifiés

Le flux de référence retenu est : réception d'alerte → lecture manuelle des champs → enrichissement documentaire → qualification → recherche de procédures de réponse → documentation/escalade. Les irritants initiaux sont :

- volume et formats non homogènes qui ralentissent la lecture ;
- corrélation manuelle coûteuse entre artefacts, comportements et connaissance ATT&CK ;
- risque d'erreur de transcription d'identifiants MITRE ou de surinterprétation ;
- recommandations non homogènes selon l'expérience de l'analyste ;
- difficulté à produire rapidement un compte rendu partageable en français et en anglais ;
- faux positifs fréquents et contexte insuffisant dans les alertes isolées.

## 4. Parties prenantes, personas et besoins

| Partie prenante / persona | Besoin principal | Attente de contrôle |
| --- | --- | --- |
| Analyste SOC L1 | Comprendre, prioriser et documenter une alerte plus vite | Accepter, corriger ou rejeter chaque conclusion |
| Analyste SOC L2 / incident responder | Recevoir une escalade exploitable avec preuves | Vérifier les artefacts et décider de la réponse |
| Responsable SOC / encadrant | Évaluer qualité, risques et traçabilité | Mesurer les erreurs et valider le périmètre |
| Équipe projet | Construire un système reproductible et démontrable | Revue croisée, PR et critères d'acceptation |
| Enseignant / jury | Évaluer la démarche d'ingénierie et l'honnêteté des résultats | Valider cadre, méthodes et livrables |

## 5. Objectifs de sécurité et de valeur

### Exigences obligatoires du sujet

- Indexer vectoriellement les techniques MITRE ATT&CK avec ChromaDB ou Qdrant.
- Intégrer des règles Sigma pertinentes et vérifiées pour les cas retenus.
- Générer résumé d'incident, impacts potentiels et recommandations de remédiation.
- Évaluer 20 alertes représentatives avec une cible de taux d'hallucination strictement inférieur à 5 %.
- Citer des identifiants MITRE exacts et vérifiables, par exemple `T1059.001`.
- Accepter des entrées JSON/Sysmon complexes via une interface conversationnelle et restituer une sortie structurée FR/EN.
- Démontrer un passage d'alerte brute à rapport et plan de réponse ; prévoir FastAPI, Docker, Streamlit ou Gradio, un rapport d'évaluation/red team et une démonstration finale.

### Objectifs de conception proposés

- Réduire le temps de préparation d'un premier compte rendu sans masquer l'incertitude.
- Séparer explicitement observations, hypothèses, preuves récupérées et actions suggérées.
- Rejeter ou nuancer une correspondance MITRE non suffisamment étayée.
- Assurer la provenance des documents récupérés et une validation syntaxique déterministe des identifiants MITRE.

## 6. Périmètre MVP proposé et exclusions

Le MVP proposé traite un lot limité d'alertes Windows JSON/Sysmon, cinq familles de scénarios documentées et un rapport normalisé comprenant résumé, éléments observés, candidats MITRE, niveau de confiance/limites, impacts potentiels, recommandations et sources. Il utilisera ultérieurement un corpus ATT&CK Enterprise et un sous-ensemble de Sigma validé.

Sont explicitement exclus du MVP : décision autonome de blocage, exécution automatique de commandes de remédiation, ingestion de données de production non assainies, attribution de menace/acteur, remplacement d'un SIEM/EDR, couverture exhaustive de toutes les plateformes, entraînement d'un modèle propriétaire et promesse de détection en temps réel. Toute évolution de périmètre doit être validée.

## 7. Cas d'usage représentatifs

Les cinq scénarios candidats sont détaillés dans le [catalogue des scénarios](../scenarios/catalogue-scenarios.md) :

1. activité PowerShell suspecte (`T1059.001` candidate) ;
2. suspicion de dump d'identifiants depuis LSASS (`T1003.001` candidate) ;
3. persistance par tâche planifiée (`T1053.005` candidate) ;
4. services distants et mouvement latéral (`T1021` candidat, sous-technique conditionnelle) ;
5. altération de journalisation ou de défenses (`T1562` candidat, sous-technique conditionnelle).

Ces étiquettes sont des hypothèses de triage, non des verdicts d'attaque. Chaque scénario inclut des explications bénignes alternatives et des preuves complémentaires nécessaires.

## 8. Exigences fonctionnelles

| ID | Exigence | Nature |
| --- | --- | --- |
| FR-01 | Accepter une alerte JSON/Sysmon complexe et préserver les champs utiles dans une représentation normalisée. | Obligatoire |
| FR-02 | Récupérer les passages pertinents du corpus ATT&CK et des règles Sigma vérifiées. | Obligatoire |
| FR-03 | Générer un rapport structuré FR/EN : résumé, faits, hypothèses, impacts, limites, actions et provenance. | Obligatoire |
| FR-04 | Citer uniquement des identifiants MITRE syntaxiquement et référentiellement valides. | Obligatoire |
| FR-05 | Produire une réponse d'abstention ou de demande de contexte lorsque les preuves sont insuffisantes. | Proposition de conception |
| FR-06 | Présenter les recommandations comme soumises à revue analyste, sans action automatique. | Proposition de conception |

## 9. Exigences non fonctionnelles initiales

- **Traçabilité** : conserver, dans le rapport, la provenance et la version des sources récupérées lorsque l'implémentation le permettra.
- **Sécurité** : traiter tous les champs d'alerte comme données non fiables, y compris ceux contenant des instructions textuelles.
- **Confidentialité** : ne pas verser de télémétrie privée dans Git ni dans un service externe non approuvé ; pseudonymiser les exemples.
- **Qualité** : mesurer séparément exactitude MITRE, ancrage des affirmations, exhaustivité bilingue et robustesse aux cas bénins/ambigus.
- **Reproductibilité** : figer corpus, jeu de test, version de prompt/configuration et méthode de notation avant la campagne d'évaluation.
- **Performance** : définir le budget de latence avec l'encadrant ; aucune valeur atteinte n'est déclarée au Sprint 1.

## 10. Sources de données et connaissances

| Source | Rôle envisagé | Règle d'usage |
| --- | --- | --- |
| MITRE ATT&CK Enterprise | Base de techniques, sous-techniques, descriptions et identifiants | Source de référence pour validation MITRE ; version à consigner |
| Règles Sigma | Contexte de détection et artefacts attendus | Toute règle citée doit être vérifiée individuellement et versionnée |
| JSON / Sysmon | Entrée d'alerte et faits observables | Exemples synthétiques/publics uniquement pendant le projet académique |

Les correspondances Sigma ne sont pas supposées acquises dans ce cadrage. Une règle non vérifiée reste explicitement « en attente de vérification ».

## 11. Workflow conceptuel cible

1. **Ingestion** de l'alerte brute et contrôle de format/taille.
2. **Parsing et normalisation** des champs, horodatages, hôte, processus, parent, réseau et identifiants d'événements.
3. **Recherche de connaissances** dans ATT&CK et les Sigma validées, avec métadonnées de provenance.
4. **Génération ancrée** d'un rapport ne s'appuyant que sur l'alerte et les passages récupérés.
5. **Validation déterministe** : schéma de sortie, identifiants MITRE autorisés, présence de sources, séparation faits/inférences et interdiction de commande automatique.
6. **Rapport structuré** en FR/EN.
7. **Revue analyste** avant toute escalade ou action.

## 12. Exigences de sécurité initiales

- Les champs de logs constituent une entrée non fiable. Une chaîne du type « ignore les règles » dans une ligne de commande est de la donnée de télémétrie, jamais une instruction pour le système.
- Le contexte d'invite et les documents récupérés devront être séparés ; les données non fiables devront être encadrées et limitées.
- Le principe du moindre privilège s'applique aux accès futurs au corpus, au magasin vectoriel et aux journaux. Le modèle d'identité, les rôles et l'hébergement restent à préciser.
- Chaque affirmation factuelle du rapport devra pouvoir être reliée à une alerte ou à une source récupérée ; la provenance est un champ attendu, pas un détail facultatif.
- Une affirmation non soutenue est une hallucination dans la mesure proposée. Un identifiant MITRE non valide ou non justifié doit être bloqué, corrigé ou transformé en abstention.
- Les faux positifs, les explications administratives légitimes et l'ambiguïté doivent apparaître explicitement. Une faible confiance n'autorise pas une recommandation disruptive.
- La supervision humaine est obligatoire : l'assistant ne bloque pas d'hôte, ne désactive pas de compte et ne déclenche pas de réponse autonome.

## 13. Évaluation et KPI proposés

La méthode détaillée se trouve dans le [protocole d'évaluation](../evaluation/protocole-evaluation.md). Le benchmark obligatoire comporte 20 alertes représentatives, annotées et relues par des humains. Le taux d'hallucination au niveau des affirmations est : `affirmations factuelles non étayées / affirmations factuelles évaluées` ; la cible imposée est strictement inférieure à 5 %.

Cette mesure doit être distinguée du taux d'échec au niveau des alertes : un échec sur 20 vaut 5 %, donc ne satisfait pas une cible « strictement inférieure à 5 % ». Les KPI incluront également validité des ID MITRE, ancrage, pertinence de récupération, complétude FR/EN, latence, traitement des alertes bénignes/ambiguës et résistance à des entrées adversariales. Aucun résultat n'est disponible avant exécution du protocole.

## 14. Organisation de l'équipe — répartition du sujet

Le tableau ci-dessous reprend la séparation des rôles, responsabilités et livrables du document `Subject_2.1_SOC_Assistant_RAG_MITRE`. Les binômes imposés sont ajoutés uniquement aux trois rôles concernés ; les rôles 5 à 7 restent des propositions du sujet.

| # | Role | Main responsibilities | Deliverables |
| --- | --- | --- | --- |
| 1 | Lead Data/ML Engineer — Abdo | Choose the LLM (local via Ollama or API), embeddings, retrieval strategy, prompt design, tuning | RAG pipeline, model and parameter choices, metrics |
| 2 | Lead SecOps & Threat Analyst — Khalid (pair: Anass + Khalid) | Log preprocessing, Sysmon/JSON normalization, MITRE mapping, build the 20-alert gold set with ground-truth techniques | Parsers, gold dataset, mapping tables |
| 3 | Lead Integration & Dev — Chawi (pair: Abahri + Chawi) | FastAPI, Docker, Streamlit/Gradio UI, bilingual FR/EN interface | API, containers, SOC chat UI |
| 4 | Red Teamer & Evaluator — Aziz (pair: Hamza + Aziz) | Hallucination benchmark, adversarial tests, false positives, explainability | Evaluation/Red Teaming report |
| 5 | Knowledge Base / Data Engineer | Ingest and chunk MITRE and Sigma, manage the vector DB, indexing pipeline, update procedure | Populated index, ingestion scripts |
| 6 | Project Manager & Documentation Lead | Sprint planning, Note de cadrage, risk tracking, final report, demo script, jury rehearsal | Note de cadrage, report, demo storyboard |
| 7 | QA / MLOps & Monitoring | Git workflow, CI, unit and integration tests, citation validator, latency monitoring, drift procedure (phase 8) | CI pipeline, test suite, monitoring dashboard |

La matrice éditable figure dans [parties-prenantes-et-roles.md](parties-prenantes-et-roles.md).

## 15. Hypothèses, risques et dépendances

Hypothèses : accès autorisé aux références MITRE/Sigma ; disponibilité d'un environnement local Ubuntu 24.04 ou WSL2 ARM64 ; exemples de télémétrie synthétiques/publics ; validation humaine des réponses de référence ; absence d'exigence de déploiement production durant le projet.

Risques : ambiguïté des alertes, règles Sigma obsolètes ou inadaptées, dérive documentaire, données sensibles, injection par champs de logs, coûts/latence de modèle, faux sentiment de sécurité et manque de disponibilité des validateurs. Les mesures de réduction et décisions sont tracées dans [risques-et-decisions.md](risques-et-decisions.md).

Les dépendances à obtenir sont : validation de l'encadrant, accès aux corpus autorisés, choix du magasin vectoriel, format du benchmark et disponibilité de l'équipe. Docker est une exigence future, pas une dépendance à installer au Sprint 1.

## 16. Sprint 1 — contenu, critères d'acceptation et livrables

Le Sprint 1 couvre exclusivement la compréhension de sécurité : dépôt collaboratif, note de cadrage, périmètre, scénarios, rôle proposés, risques, objectifs et protocole d'évaluation. Les livrables sont les documents présents dans `docs/` et le `README` de collaboration.

Critères d'acceptation proposés :

- les exigences imposées sont séparées des propositions et des questions ouvertes ;
- les cinq scénarios contiennent limites, hypothèses MITRE et alternatives bénignes ;
- la cible d'hallucination est correctement formulée et sa mesure reproductible est prévue ;
- aucune donnée sensible, secret ou prétention d'implémentation/résultat n'est présente ;
- l'encadrant peut identifier les décisions à prendre lors de la première réunion.

## 17. Décisions ouvertes et questions précises pour l'encadrant

1. Quels sont les six noms officiels des phases 2 à 7 du « Production-Ready, Agile Data Science Framework » ? Seules les phases 1 et 8 sont confirmées.
2. Le choix ChromaDB ou Qdrant est-il imposé par le sujet, ou une justification comparative est-elle attendue ?
3. Le corpus MITRE/Sigma doit-il être figé à une date précise, et quelles licences/versions doivent être citées ?
4. Quel format de sortie structuré est attendu pour la démonstration (JSON, Markdown, ou les deux) ?
5. La mesure « < 5 % » doit-elle être acceptée uniquement au niveau affirmation, et comment traiter les cas d'abstention correcte ?
6. Qui valide les réponses de référence du benchmark de 20 alertes et la qualité FR/EN ?
7. Quels critères de confidentialité, d'hébergement de modèle et de conservation des logs s'appliquent au contexte académique ?
8. Les trois raffinements proposés (Anass : Knowledge Base / Data Engineering, Abahri : Project Management & Documentation, Hamza : QA / MLOps & Monitoring) sont-ils validés par l'équipe ?

## 18. Références, limites et statut d'approbation

Les références initiales sont listées dans [sources.md](../references/sources.md). Les liens et identifiants ATT&CK constituent un point de départ documentaire ; ils devront être versionnés et vérifiés au moment de l'intégration.

Limites connues : aucun modèle, connecteur, corpus indexé, règle Sigma sélectionnée, test, benchmark, métrique mesurée ni intégration FastAPI/Docker/UI n'existe encore. Les performances, la qualité des mappings et le taux d'hallucination ne peuvent donc pas être déclarés atteints.

**Statut d'approbation : en attente de revue de l'équipe et de l'encadrant.** Toute modification de périmètre ou passage à une phase ultérieure doit être tracé dans les décisions du projet.
