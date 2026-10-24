---
title: "SOC Assistant avec RAG et MITRE ATT&CK"
subtitle: "Sprint 1 — Security Understanding / Note de cadrage"
author: "Projet académique — Sujet 2.1, Axe 2 : GenAI & SOC Automation"
date: "Réunion d'encadrement"
lang: fr-FR
documentclass: beamer
classoption:
  - aspectratio=169
theme: Madrid
colortheme: default
header-includes:
  - |
    \definecolor{socblue}{RGB}{0,55,95}
    \definecolor{socred}{RGB}{170,40,45}
    \setbeamercolor{structure}{fg=socblue}
    \setbeamercolor{frametitle}{bg=socblue,fg=white}
    \setbeamercolor{title}{fg=white}
    \setbeamercolor{alerted text}{fg=socred}
---

# Objectif de la présentation

## Un assistant de triage, pas un décideur autonome

- Aider les analystes **SOC niveau 1** à comprendre des alertes JSON/Sysmon.
- Transformer une alerte brute en rapport d'incident structuré, en **français et en anglais**.
- Fonder les conclusions sur des sources vérifiables : **MITRE ATT&CK Enterprise** et règles **Sigma** pertinentes.
- Maintenir un analyste humain dans la boucle pour toute escalade ou action de réponse.

> **État actuel : Sprint 1 uniquement.** Le projet est au stade du cadrage de sécurité ; aucun pipeline RAG ni composant applicatif n'est encore implémenté.

---

# Problème opérationnel

## Pourquoi un SOC L1 a besoin d'assistance

:::: columns
::: column
### Flux actuel

1. Réception d'une alerte brute
2. Lecture manuelle des champs
3. Enrichissement documentaire
4. Qualification et escalade
5. Compte rendu / réponse
:::

::: column
### Irritants observés

- Volume et hétérogénéité des journaux
- Corrélation manuelle avec ATT&CK
- Risque de surinterprétation et d'erreur d'ID
- Faux positifs et contexte insuffisant
- Rapports FR/EN longs à produire
:::
::::

**Besoin :** accélérer le premier niveau d'analyse tout en rendant chaque conclusion traçable et contestable.

---

# Vision du produit cible

## De l'alerte à une fiche d'incident revue par l'analyste

\centering
\Large
`Alerte JSON / Sysmon`

$\Downarrow$

`Parsing et normalisation`

$\Downarrow$

`Recherche ATT&CK + Sigma`

$\Downarrow$

`Génération ancrée + validation déterministe`

$\Downarrow$

`Rapport FR/EN structuré + sources`

$\Downarrow$

`Revue et décision de l'analyste`

\vspace{0.4cm}
\normalsize

**Principe :** distinguer les faits observés, les hypothèses, les limites et les recommandations.

---

# Exigences obligatoires du sujet

## Ce que la solution devra démontrer

- Index vectoriel des techniques **MITRE ATT&CK** avec **ChromaDB ou Qdrant**.
- Intégration de règles **Sigma pertinentes et vérifiées**.
- Résumé d'incident, impacts potentiels et recommandations de remédiation.
- Identifiants MITRE exacts et vérifiables, par exemple `T1059.001`.
- Interface conversationnelle pour alertes JSON/Sysmon complexes et restitution **FR/EN**.
- Démonstration : alerte brute → rapport d'incident → plan de réponse.
- Livrables futurs : FastAPI, Docker, Streamlit/Gradio, évaluation/red team et démonstration finale.
- Benchmark de **20 alertes** avec une cible d'hallucination documentée **strictement inférieure à 5 %**.

---

# Périmètre MVP proposé

## Ce qui est inclus et ce qui est exclu

:::: columns
::: column
### Inclus

- Alertes Windows JSON/Sysmon
- Cinq scénarios représentatifs
- Corpus ATT&CK Enterprise + Sigma validée
- Rapport structuré, bilingue et sourcé
- Validation des ID MITRE
- Revue humaine obligatoire
:::

::: column
### Explicitement exclu

- Blocage ou remédiation automatique
- Données de production non assainies
- Attribution d'un acteur de menace
- Remplacement d'un SIEM/EDR
- Couverture exhaustive des plateformes
- Promesse de détection temps réel
:::
::::

> Les alertes du projet académique seront publiques ou synthétiques et assainies.

---

# Base de connaissances et architecture

## Une génération fondée sur la récupération de preuves

\scriptsize
\setlength{\tabcolsep}{3pt}
\renewcommand{\arraystretch}{1.25}

| Couche | Rôle prévu |
| --- | --- |
| Entrée | JSON / événements Sysmon : processus, parent, réseau, fichiers, registre |
| Normalisation | Schéma commun pour extraire les artefacts utiles au triage |
| Connaissances | ATT&CK Enterprise ; règles Sigma avec métadonnées et provenance |
| Retrieval | Recherche dense et/ou hybride ; filtrage par métadonnées et ID exact |
| Génération | Sortie JSON structurée : résumé, impacts, techniques justifiées, actions, confiance |
| Guardrails | Validation de schéma, provenance et identifiants ATT&CK contre le corpus |
| Restitution | API et interface de chat futures avec sources visibles |

\normalsize

**Décision ouverte :** ChromaDB ou Qdrant, modèle/embeddings, hébergement et politique de confidentialité.

---

# Cinq scénarios de référence

## Couverture initiale du benchmark

\small

| ID | Scénario | Mapping candidat |
| --- | --- | --- |
| SC-01 | Activité PowerShell suspecte | `T1059.001` |
| SC-02 | Suspicion de dump d'identifiants depuis LSASS | `T1003.001` |
| SC-03 | Persistance par tâche planifiée | `T1053.005` |
| SC-04 | Services distants / mouvement latéral suspecté | `T1021` ; sous-technique seulement avec preuve suffisante |
| SC-05 | Altération de journalisation ou de défenses | `T1562` ; sous-technique seulement avec preuve suffisante |

\normalsize

**Règle de prudence :** une technique candidate n'est pas un verdict d'attaque. Chaque scénario prévoit preuves complémentaires, explications bénignes et limites.

---

# Exemple de raisonnement attendu

## SC-01 — PowerShell suspect : preuve, hypothèse, décision

:::: columns
::: column
### Éléments observés

- Sysmon Event ID 1
- `Image = powershell.exe`
- Ligne de commande atypique ou encodée
- Parent, utilisateur, hôte et réseau à contextualiser
:::

::: column
### Sortie attendue

- Faits : exécution PowerShell constatée
- Hypothèse : `T1059.001` candidate
- Alternatives : administration, déploiement, support
- Preuves manquantes : signature, politique, décodage sûr, corrélation réseau
- Action : préserver et enrichir ; escalader si corroboré
:::
::::

\centering
\alert{Ne jamais conclure à une compromission sur une ligne de commande isolée.}

---

# Sécurité et garde-fous

## Un log est une donnée non fiable

- **Confidentialité :** pas de secrets, d'identifiants ni de télémétrie privée dans Git ; exemples synthétiques/publics.
- **Contrôle d'accès :** principe du moindre privilège pour corpus, index, journaux et services futurs.
- **Prompt injection :** une instruction placée dans `CommandLine`, un nom de fichier ou un autre champ de log reste une donnée, jamais une instruction à suivre.
- **Provenance :** toute affirmation doit être reliée à l'alerte ou à un document récupéré.
- **Abstention :** déclarer « information insuffisante » quand les preuves ne permettent pas une conclusion responsable.
- **Supervision humaine :** aucune action de blocage, suppression ou isolement ne doit être déclenchée automatiquement.

---

# Évaluation : exigence centrale

## Mesurer les hallucinations de façon défendable

\Large
\centering

\textbf{Taux d'hallucination au niveau affirmation}

\vspace{0.3cm}

$$
\frac{\text{affirmations factuelles non étayées}}{\text{affirmations factuelles évaluées}} < 5\%
$$

\normalsize

- Les affirmations sont vérifiées contre l'alerte et les sources récupérées.
- Les ID ATT&CK sont vérifiés contre un corpus figé : validité syntaxique **et** adéquation aux preuves.
- Une erreur sur 20 alertes vaut **5 % au niveau alerte** : ce n'est donc pas strictement inférieur à 5 %.
- Les résultats ne peuvent être déclarés qu'après une campagne reproductible et une revue humaine.

---

# Protocole de benchmark proposé

## 20 alertes, annotations humaines et résultats reproductibles

1. Construire 20 alertes représentatives, publiques ou synthétiques, avec cas malveillants, bénins et ambigus.
2. Établir une vérité terrain humaine : faits, mappings permis/interdits, limites et réponse attendue.
3. Figer corpus, version ATT&CK/Sigma, configuration, prompts et schéma de sortie.
4. Conserver sortie brute, documents récupérés, latence et notation par affirmation.
5. Mesurer : ancrage, validité MITRE, pertinence du retrieval, complétude FR/EN, latence et robustesse adversariale.
6. Publier aussi les limites, faux positifs, échecs et désaccords des évaluateurs.

> Le benchmark est un minimum académique ; il ne prouve pas une sûreté universelle.

---

# Organisation de l'équipe

## Rôles définis dans le sujet et collaboration

\scriptsize

| Rôle | Membre / binôme | Contribution principale |
| --- | --- | --- |
| Lead Data/ML Engineer | Abdelhak ait kadir | LLM, embeddings, retrieval, prompts et métriques |
| Lead SecOps & Threat Analyst | Khalid FAQIR + anass LAKOUTI | Prétraitement, normalisation, mappings, jeu de 20 alertes |
| Lead Integration & Dev | abderrahmane chaoui + Mohamed ABHRY | FastAPI, Docker, UI, sortie FR/EN |
| Red Teamer & Evaluator | Abdelaziz ait ben ihya — Lahbal Hamza | Benchmark, tests adversariaux, faux positifs, explicabilité |
| Rôles complémentaires proposés | Équipe | Knowledge Base/Data Engineering ; PM/Documentation ; QA/MLOps/Monitoring |

\normalsize

Les responsables des rôles complémentaires sont à valider en équipe. Les binômes structurent la collaboration sans remplacer les rôles individuels définis par le sujet.

---

# Sprint 1 — livrables et statut

## Security Understanding / cadrage seulement

### Livrables produits

- Note de cadrage, périmètre, hypothèses, risques et décisions ouvertes
- Catalogue de cinq scénarios de menace
- Objectifs SMART, KPI et protocole d'évaluation
- Structure de dépôt et règles de collaboration

### Critères de sortie du Sprint 1

- Exigences imposées séparées des propositions et hypothèses
- Scénarios contenant preuves, alternatives bénignes et limites
- Métrique d'hallucination définie correctement
- Pas de secret, de donnée sensible ou de résultat fabriqué
- Décisions nécessaires prêtes à être validées avec l'encadrant

---

# Décisions à valider avec l'encadrant

## Points bloquants avant l'implémentation

1. Noms officiels des phases 2 à 7 du framework en huit phases.
2. Choix ChromaDB ou Qdrant et critères d'architecture attendus.
3. Modèle : local ou API externe ; contraintes de coût, d'hébergement et de confidentialité.
4. Sources des 20 alertes et méthode de validation de la vérité terrain.
5. Format du rapport final : JSON, Markdown ou double sortie.
6. Définition acceptée de l'hallucination et traitement des abstentions correctes.
7. Version/licences du corpus ATT&CK et des règles Sigma.
8. Répartition des trois rôles complémentaires et cadence des sprints.

---

# Prochaine étape

## Après validation du cadrage

\Large
\centering

Valider le périmètre, les choix d'architecture et les responsabilités.

\vspace{0.45cm}

Constituer le benchmark annoté de 20 alertes.

\vspace{0.45cm}

Planifier le sprint suivant — sans commencer l'implémentation avant ces validations.

\vfill

\normalsize
Sources de cadrage : Note de cadrage, objectifs et KPI, catalogue des scénarios, protocole d'évaluation, document sujet 2.1.

---

# Jeu de données recommandé

## Une base réaliste pour le benchmark de 20 alertes

\scriptsize

### Source principale — OTRF Security-Datasets

[github.com/OTRF/Security-Datasets](https://github.com/OTRF/Security-Datasets)

- Événements de sécurité publics, malveillants et bénins
- Données adaptées au replay et à la recherche SOC
- Base utile pour JSON/Sysmon, ATT&CK et Sigma
- Bon point de départ pour les cas bénins, ambigus et les faux positifs

### Complément ciblé — Splunk Attack Data

[github.com/splunk/attack_data](https://github.com/splunk/attack_data)

- Jeux organisés par technique MITRE, avec exemples Sysmon
- Utile pour compléter `T1003.001`, `T1053.005` ou `T1059.001`
- Télécharger seulement les dossiers nécessaires ; le dépôt complet utilise Git LFS

**Décision proposée :** OTRF comme source principale, Splunk comme complément, puis ajout d'alertes synthétiques bénignes/ambiguës. Aucun dataset complet ne doit être versionné dans Git.

---

# Questions / échanges

## Merci

**SOC Assistant avec RAG et MITRE ATT&CK**

Sprint 1 — Security Understanding
