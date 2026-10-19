# SOC Assistant avec RAG et MITRE ATT&CK

Projet académique de cybersécurité — Sujet 2.1, Axe 2 : **GenAI & SOC Automation**.

## État du projet

**Sprint 1 — Phase 1 : Security Understanding / cadrage uniquement.** Ce dépôt contient la structure de collaboration et les documents de conception initiaux. Aucun pipeline RAG, modèle, index vectoriel ou jeu de données privé n'est implémenté à ce stade.

**Branche `feature/api-skeleton` :** un squelette FastAPI avec un pipeline **factice** (mock-first) est disponible dans `src/api/`. Il choisit un rapport modèle par des règles simples sur les champs de l'alerte (`Image`, `ParentImage`, `CommandLine`, `TargetImage`, `GrantedAccess`, `CallTrace`) : accès à la mémoire de lsass.exe par un processus non système (Sysmon Event ID 10) → `T1003.001` confiance élevée ; PowerShell lancé par Office ou encodé → `T1059.001` confiance moyenne ; script d'administration lancé par le Planificateur de tâches → confiance faible, activité probablement légitime ; autre alerte → abstention motivée. Ce n'est **pas** une analyse réelle (aucun LLM, aucune base de connaissances).

## Lancer l'API (How to run the API)

Prérequis : Python 3.11+ (testé avec 3.12). Commandes Windows PowerShell, à exécuter depuis la racine du dépôt :

```powershell
# 1. Créer et activer l'environnement virtuel
python -m venv .venv
.\.venv\Scripts\Activate.ps1
# (si l'activation est bloquée : Set-ExecutionPolicy -Scope CurrentUser RemoteSigned)

# 2. Installer les dépendances épinglées
pip install -r requirements.txt

# 3. Lancer l'API (pipeline factice par défaut : PIPELINE=fake)
$env:PIPELINE = "fake"
uvicorn src.api.main:app --reload
# Documentation interactive : http://127.0.0.1:8000/docs

# 4. Dans un autre terminal (venv activé) : envoyer une alerte d'exemple
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8000/analyze `
  -ContentType "application/json" `
  -InFile data\samples\sysmon_suspicious_powershell.json

# 5. Lancer les tests
pytest -v
```

Points d'accès : `GET /health`, `GET /version`, `POST /chat` (voir ci-dessous), `POST /analyze` (corps : `source` = `sysmon`|`json`, `language` = `fr`|`en`|`both`, `alert` = objet JSON). Il n'y a aucune autre route : l'API n'a aucun outil d'action SOC (pas d'isolement, pas de commande) et chaque recommandation exige la validation d'un analyste.

### Limites et erreurs (Input limits and errors)

Avant même la lecture du JSON, un middleware ASGI (`src/api/limits.py`) vérifie chaque `POST /analyze` et `POST /chat` : type de contenu `application/json` (avec ou sans `; charset=utf-8`), taille annoncée (`Content-Length`) **et** octets réellement reçus, puis profondeur d'imbrication. Toutes les limites sont dans `src/api/settings.py` et se règlent par variables d'environnement (valeurs par défaut ci-dessous) :

| Variable | Défaut | Rôle |
| --- | --- | --- |
| `MAX_ALERT_BYTES` | `65536` (64 Ko) | taille max du corps de `POST /analyze` |
| `MAX_CHAT_BYTES` | `262144` (256 Ko) | taille max du corps de `POST /chat` |
| `MAX_QUESTION_CHARS` | `1000` | longueur max d'une question de chat |
| `MAX_JSON_DEPTH` | `20` | niveaux d'imbrication max du corps (l'objet racine compte pour 1) |
| `ANALYZE_TIMEOUT_SECONDS` | `30` | durée max du pipeline / du chat, sinon `504` |

```powershell
# Exemple : limites plus strictes pour une démo (avant de lancer l'API ET l'interface)
$env:MAX_ALERT_BYTES = "32768"
$env:ANALYZE_TIMEOUT_SECONDS = "10"
```

Une valeur invalide (non numérique, nulle ou négative) empêche l'API de démarrer. L'interface lit les mêmes variables : elle mesure le corps complet de la requête avant l'envoi et attend `ANALYZE_TIMEOUT_SECONDS + 5` s, pour que l'erreur `504` claire de l'API arrive en premier.

Toutes les erreurs ont le même format, sans jamais renvoyer le contenu de la requête ni de trace Python (les détails d'une erreur interne vont seulement dans le journal du serveur) :

```json
{"error": {"code": "payload_too_large", "message": {"fr": "La requête est trop volumineuse.", "en": "The request is too large."}}}
```

| HTTP | `code` | Quand |
| --- | --- | --- |
| 400 | `invalid_json` | corps vide, JSON cassé ou UTF-8 invalide |
| 422 | `invalid_alert` | mauvaise structure, `source`/`language` inconnus, question > 1000 caractères, imbrication > 20 niveaux |
| 413 | `payload_too_large` | corps > 64 Ko (`/analyze`) ou > 256 Ko (`/chat`) |
| 415 | `unsupported_media_type` | type de contenu autre que JSON |
| 504 | `timeout` | pipeline ou chat plus long que `ANALYZE_TIMEOUT_SECONDS` |
| 500 | `internal_error` | erreur inattendue (détails dans le journal du serveur uniquement) |
| 404 / 405 | `not_found` / `method_not_allowed` | route inconnue / mauvaise méthode |

Tests : `tests/api/test_invalid_inputs.py`.

### Lancer l'interface de chat Streamlit (How to run the UI)

L'interface (`src/ui/app.py`) est un chat qui parle **uniquement** à l'API en HTTP : il faut donc démarrer l'API d'abord. Utiliser deux terminaux PowerShell, depuis la racine du dépôt :

```powershell
# Terminal 1 — l'API
.\.venv\Scripts\Activate.ps1
uvicorn src.api.main:app --reload

# Terminal 2 — l'interface
.\.venv\Scripts\Activate.ps1
streamlit run src/ui/app.py
# S'ouvre sur http://127.0.0.1:8501
# Autre adresse d'API (optionnel) : $env:API_URL = "http://127.0.0.1:8000"
```

Utilisation :

1. Choisir une alerte → `POST /analyze` → le rapport s'affiche dans la réponse de l'assistant :
   - dans la « File d'alertes » (écran d'accueil) : les alertes synthétiques de `data/samples/` avec leurs seuls faits neutres (ID, heure, hôte, utilisateur, événement, source, statut). Aucun verdict ni technique MITRE n'est affiché avant l'analyse ; après, le statut passe à « Traitée » avec la couleur du verdict ;
   - ou coller le JSON d'une alerte dans la barre de saisie ;
   - ou joindre / glisser un fichier `.json` sur la barre (JSON valide, et requête complète ≤ 64 Ko, vérifiés avant l'envoi ; Streamlit refuse déjà tout fichier > 1 Mo), avec ou sans question : avec une question, l'alerte est analysée puis la question reçoit une réponse sur ce nouveau rapport.
2. Poser ensuite des questions en texte libre (« Pourquoi T1059.001 ? », « Quelles preuves manquent ? », « Que faire ? ») → `POST /chat` sur le rapport courant.
3. Après chaque réponse, 3 à 4 questions suggérées (adaptées au rapport et à la conversation, jamais une question déjà posée) peuvent être cliquées ; la zone de saisie reste toujours disponible. « Afficher à nouveau le rapport » apparaît quand le rapport est remonté d'au moins 3 messages.
   Une seule requête à la fois : pendant le traitement, la saisie et les boutons sont désactivés, et chaque message de l'analyste reçoit toujours une réponse ou une erreur claire.
4. La barre latérale est l'historique de la session : « Nouveau triage » revient à la file d'alertes, et chaque alerte traitée peut être rouverte. Les paramètres (langue de l'interface, source, langue du rapport) sont dans « Paramètres ». Tout reste en mémoire (rien n'est écrit sur disque).
5. L'interface est affichée dans une seule langue à la fois (FR ou EN). La barre d'état en bas indique honnêtement ce qui est simulé : « Pipeline : simulé · Corpus ATT&CK : non chargé · Sigma : non chargé ».

`POST /chat` (corps : `conversation_id`, `report` complet, `question` ≤ 1000 caractères, `language`, `history` ≤ 10 tours de ≤ 2000 caractères) renvoie `{answer: {fr, en}, sources}`. Pour l'instant, `FakeChat` répond uniquement à partir des champs du rapport.

`.streamlit/config.toml` désactive l'envoi de statistiques d'usage à Streamlit, n'écoute que sur `127.0.0.1` (pas d'accès depuis le réseau) et limite les fichiers importés à 1 Mo.

### Évolutions du contrat de rapport (Report contract changes)

Le contrat `IncidentReport` est défini dans `src/api/schemas.py`. À l'attention de l'équipe data : tout producteur (futur pipeline RAG) et tout consommateur du rapport doit suivre la version courante.

| Version | Changement |
| --- | --- |
| v0.2 | `missing_evidence` et `benign_alternatives` deviennent bilingues, comme les autres champs texte : listes d'objets `{fr, en}` au lieu de listes de chaînes. Un rapport v0 (chaînes simples) ou un élément sans `fr`/`en` est refusé (HTTP 422). Les autres champs sont inchangés. |
| v0 | Version initiale. |

Format des erreurs (S4-10) : toute erreur de l'API est désormais `{"error": {"code", "message": {"fr", "en"}}}` (voir « Limites et erreurs ») ; l'ancien format FastAPI `{"detail": [...]}` n'est plus renvoyé. Une alerte trop grande donne `413` (et non plus `422`), et la profondeur maximale passe de 10 niveaux (alerte seule) à 20 niveaux (corps complet).

Exemple v0.2 :

```json
"missing_evidence": [
  {"fr": "Processus parent", "en": "Parent process"}
],
"benign_alternatives": [
  {"fr": "Script de supervision exécuté par l'équipe IT", "en": "Monitoring script run by the IT team"}
]
```

## Finalité

Le projet vise à concevoir un assistant pour analystes SOC de niveau 1. À partir d'alertes JSON/Sysmon, il devra à terme produire des rapports d'incident structurés en français et en anglais, fondés sur des sources vérifiables : MITRE ATT&CK Enterprise et règles Sigma pertinentes. Les recommandations restent soumises à la revue d'un analyste humain.

## Flux fonctionnel cible

`alerte brute → parsing/normalisation → recherche de connaissances → génération ancrée → validation déterministe → rapport structuré → revue analyste`

La réalisation de ce flux est planifiée ultérieurement ; le présent Sprint documente seulement son cadrage de sécurité.

## Documentation

- [Note de cadrage](docs/cadrage/note-de-cadrage.md) — document de référence pour la première réunion d'encadrement.
- [Objectifs et KPI](docs/cadrage/objectifs-et-kpi.md) — exigences, cibles et critères vérifiables.
- [Périmètre et hypothèses](docs/cadrage/perimetre-et-hypotheses.md).
- [Parties prenantes et rôles](docs/cadrage/parties-prenantes-et-roles.md).
- [Risques et décisions](docs/cadrage/risques-et-decisions.md).
- [Catalogue des scénarios](docs/scenarios/catalogue-scenarios.md).
- [Protocole d'évaluation](docs/evaluation/protocole-evaluation.md).
- [Sources de référence](docs/references/sources.md).

## Équipe — répartition alignée sur le sujet

Le document `Subject_2.1_SOC_Assistant_RAG_MITRE` attribue les quatre rôles officiels suivants : Abdo (Lead Data / ML Engineer), Khalid (Lead SecOps & Threat Analyst), Chawi (Lead Integration & Dev) et Aziz (Red Teamer & Evaluator). Les rôles 5 à 7 restent des propositions à valider par l'équipe.

| Groupe / membre | Rôle et chantier |
| --- | --- |
| Anass + Khalid | Anass : Knowledge Base / Data Engineering proposé ; Khalid : Lead SecOps & Threat Analyst officiel. Chantier commun : normalisation et base de connaissances. |
| Abahri + Chawi | Abahri : Project Management & Documentation proposé ; Chawi : Lead Integration & Dev officiel. Chantier commun : contrat de rapport, intégration et livrables. |
| Hamza + Aziz | Hamza : QA / MLOps & Monitoring proposé ; Aziz : Red Teamer & Evaluator officiel. Chantier commun : qualité, évaluation et robustesse. |
| Abdo | Lead Data / ML Engineer officiel : choix modèle/embeddings, stratégie de retrieval, prompts et métriques. |

La matrice par personne est maintenue dans [parties-prenantes-et-roles.md](docs/cadrage/parties-prenantes-et-roles.md).

## Technologies envisagées (non installées)

- Python pour les composants futurs ; FastAPI pour l'API ; Streamlit ou Gradio pour l'interface.
- ChromaDB ou Qdrant pour l'index vectoriel — décision à valider.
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
2. Valider le choix ChromaDB ou Qdrant, le modèle d'accès aux données et les critères d'acceptation du benchmark.
3. Constituer et faire relire les 20 alertes représentatives avec leurs réponses de référence humaines.
4. Planifier le Sprint suivant sans commencer l'implémentation avant ces décisions.
