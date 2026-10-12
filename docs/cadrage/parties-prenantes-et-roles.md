# Parties prenantes et rôles

## Répartition officielle et propositions

Les binômes imposés sont préservés : Anass + Khalid, Abahri + Chawi, Hamza + Aziz. Le document de sujet désigne Abdo comme septième membre et attribue les quatre rôles officiels ci-dessous. Cette information est considérée comme la référence de la présente matrice.

| Rôle officiel | Membre désigné par le sujet | Responsabilités indiquées par le sujet |
| --- | --- | --- |
| Lead Data / ML Engineer | Abdo | Choix LLM/embeddings, stratégie de retrieval, prompts, réglages et métriques |
| Lead SecOps & Threat Analyst | Khalid | Prétraitement des logs, normalisation Sysmon/JSON, mappings MITRE, jeu de référence de 20 alertes |
| Lead Integration & Dev | Chawi | FastAPI, Docker, interface Streamlit/Gradio et sortie FR/EN |
| Red Teamer & Evaluator | Aziz | Benchmark d'hallucination, tests adversariaux, faux positifs et explicabilité |

Les rôles Knowledge Base / Data Engineering, Project Management & Documentation et QA / MLOps & Monitoring sont des raffinements proposés pour couvrir les trois membres restants ; ils doivent être validés par l'équipe.

| Workstream proposé | Membres | Responsabilités proposées | Statut |
| --- | --- | --- | --- |
| Normalisation et connaissance | Anass + Khalid | Anass : ingestion/chunking/indexation MITRE-Sigma ; Khalid : parsing Sysmon/JSON, mappings et jeu de référence | Anass : proposition ; Khalid : officiel |
| Pilotage et intégration | Abahri + Chawi | Abahri : cadrage, risques, note et livrables ; Chawi : contrat API, Docker, UI et FR/EN | Abahri : proposition ; Chawi : officiel |
| Qualité et évaluation | Hamza + Aziz | Hamza : Git/CI/tests, validateur de citations, monitoring ; Aziz : benchmark, red team et explicabilité | Hamza : proposition ; Aziz : officiel |
| Data / ML transverse | Abdo | Choix modèle, embeddings, retrieval, prompts et métriques ; dépend des données et de l'index des binômes | Officiel |

## Tableau éditable par personne

| Personne | Binôme / statut | Rôle officiel | Raffinement proposé | Responsabilités |
| --- | --- | --- | --- | --- |
| Anass | Anass + Khalid | — | Knowledge Base / Data Engineering (proposé) | Ingestion/chunking MITRE-Sigma, vector DB, métadonnées et procédure de mise à jour |
| Khalid | Anass + Khalid | Lead SecOps & Threat Analyst | — | Parsing Sysmon/JSON, mapping MITRE, jeu de 20 alertes et vérité terrain |
| Abahri | Abahri + Chawi | — | Project Management & Documentation (proposé) | Sprint planning, note de cadrage, risques, rapport final et scénario de démo |
| Chawi | Abahri + Chawi | Lead Integration & Dev | — | FastAPI, Docker, interface Streamlit/Gradio et FR/EN futurs |
| Hamza | Hamza + Aziz | — | QA / MLOps & Monitoring (proposé) | Git/CI, tests, validateur de citations, latence et procédure de dérive |
| Aziz | Hamza + Aziz | Red Teamer & Evaluator | — | Benchmark d'hallucination, tests adversariaux, faux positifs et explicabilité |
| Abdo | Septième membre | Lead Data / ML Engineer | — | LLM, embeddings, retrieval, prompts, réglages et métriques |

Les quatre rôles officiels et leurs membres sont repris du document de sujet. Les trois raffinements proposés restent un support de décision d'équipe.
