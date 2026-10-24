# SOC Assistant avec RAG et MITRE ATT&CK

Projet académique de cybersécurité — Sujet 2.1, Axe 2 : **GenAI & SOC Automation**.

## État du projet

**Sprint 2 — préparation des données / fondation de la base de connaissances.** Le dépôt conserve le cadrage de Sprint 1, ajoute le schéma Pydantic d'alerte normalisée et son parseur Sysmon (`S2-03`/`S2-04`), un normaliseur hors ligne du corpus ATT&CK Enterprise en JSONL (`S2-01`/`S2-02`/`S2-06`), le contrat de découpage et de métadonnées (`S2-10`), puis un index de connaissances ChromaDB avec embeddings MiniLM locaux et smoke tests de récupération (`S2-11`). Aucun service API, génération de rapport, interface, contrôle d'accès ou jeu de données privé n'est encore implémenté.

## Finalité

Le projet vise à concevoir un assistant pour analystes SOC de niveau 1. À partir d'alertes JSON/Sysmon, il devra à terme produire des rapports d'incident structurés en français et en anglais, fondés sur des sources vérifiables : MITRE ATT&CK Enterprise et règles Sigma pertinentes. Les recommandations restent soumises à la revue d'un analyste humain.

## Flux fonctionnel cible

`alerte brute → parsing/normalisation → recherche de connaissances → génération ancrée → validation déterministe → rapport structuré → revue analyste`

La réalisation du flux complet est planifiée ultérieurement. Le normaliseur ATT&CK actuel prépare des records traçables ; il ne réalise pas de recherche ni de génération.

## Documentation

- [Note de cadrage](docs/cadrage/note-de-cadrage.md) — document de référence pour la première réunion d'encadrement.
- [Objectifs et KPI](docs/cadrage/objectifs-et-kpi.md) — exigences, cibles et critères vérifiables.
- [Périmètre et hypothèses](docs/cadrage/perimetre-et-hypotheses.md).
- [Parties prenantes et rôles](docs/cadrage/parties-prenantes-et-roles.md).
- [Risques et décisions](docs/cadrage/risques-et-decisions.md).
- [Catalogue des scénarios](docs/scenarios/catalogue-scenarios.md).
- [Protocole d'évaluation](docs/evaluation/protocole-evaluation.md).
- [Guide d'annotation](docs/evaluation/annotation-guide.md) et [protocole de benchmark v1](docs/evaluation/protocole-v1.md).
- [Sources de référence](docs/references/sources.md).
- [ADR-001 — cadrage MVP](docs/decisions/ADR-001-cadrage.md) — décisions documentées, propositions et validations en attente.
- [ADR-002 — magasin vectoriel et embeddings](docs/decisions/ADR-002-vector-store.md) — ChromaDB local et MiniLM, validation encadrant en attente.
- [Contrat de chunks et métadonnées](docs/architecture/knowledge-index.md) — granularité, provenance et procédure de mise à jour.
- [Manifeste des sources](data/manifest.yml) — révisions, provenance, licences, formats et contraintes.
- [Ingestion ATT&CK et index de connaissances](src/knowledge_base/README.md) — téléchargement épinglé, export JSONL, build ChromaDB et smoke tests.
- [Requêtes de smoke test](data/indexing/smoke_queries.yml) — SC-01 à SC-05 et contrôle négatif.

## Équipe — répartition alignée sur le sujet

Le document `Subject_2.1_SOC_Assistant_RAG_MITRE` attribue les quatre rôles officiels suivants : Abdo (Lead Data / ML Engineer), Khalid (Lead SecOps & Threat Analyst), Chawi (Lead Integration & Dev) et Aziz (Red Teamer & Evaluator). Les rôles 5 à 7 restent des propositions à valider par l'équipe.

| Groupe / membre | Rôle et chantier |
| --- | --- |
| Anass + Khalid | Anass : Knowledge Base / Data Engineering proposé ; Khalid : Lead SecOps & Threat Analyst officiel. Chantier commun : normalisation et base de connaissances. |
| Abahri + Chawi | Abahri : Project Management & Documentation proposé ; Chawi : Lead Integration & Dev officiel. Chantier commun : contrat de rapport, intégration et livrables. |
| Hamza + Aziz | Hamza : QA / MLOps & Monitoring proposé ; Aziz : Red Teamer & Evaluator officiel. Chantier commun : qualité, évaluation et robustesse. |
| Abdo | Lead Data / ML Engineer officiel : choix modèle/embeddings, stratégie de retrieval, prompts et métriques. |

La matrice par personne est maintenue dans [parties-prenantes-et-roles.md](docs/cadrage/parties-prenantes-et-roles.md).

## Technologies

- Python et Pydantic pour le schéma normalisé ; pytest, Ruff et mypy pour les
  contrôles automatisés.
- FastAPI pour l'API ; Streamlit ou Gradio pour l'interface — choix futurs sous
  responsabilité de l'équipe Integration & Dev.
- ChromaDB persistant local pour l'index vectoriel, avec embeddings MiniLM via ONNX (`all-MiniLM-L6-v2`) — proposition S2-11 à valider dans [ADR-002](docs/decisions/ADR-002-vector-store.md). Qdrant reste l'alternative de mise à l'échelle.
- MITRE ATT&CK Enterprise et Sigma comme corpus de référence.
- Docker comme livrable futur obligatoire ; aucun `Dockerfile` n'est créé avant une fonctionnalité concrète.

## Conventions de développement futures

- Environnement cible : Ubuntu 24.04 ou WSL2 ARM64. Épingler les versions et documenter les commandes reproductibles avant toute installation.
- Travailler sur une branche `feature/<sujet>` ; ouvrir une Pull Request vers `main` ; demander une revue par un pair avant fusion.
- Préférer de petits commits cohérents et descriptifs ; ne jamais réécrire l'historique partagé sans accord explicite.
- Ne jamais versionner secrets, fichiers `.env`, jetons, identifiants, télémétrie sensible ou jeux de données privés.
- Les alertes d'exemple doivent être publiques, synthétiques et assainies.

## Actions immédiates après la réunion avec l'encadrant

1. Faire valider le périmètre MVP, les six noms de phases non confirmés et les responsabilités proposées.
2. Valider le choix ChromaDB + MiniLM proposé dans [ADR-002](docs/decisions/ADR-002-vector-store.md), le modèle d'accès aux données et les critères d'acceptation du benchmark.
3. Constituer et faire relire les 20 alertes représentatives avec leurs réponses de référence humaines.
4. Planifier le Sprint suivant sans commencer l'implémentation avant ces décisions.
