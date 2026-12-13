# SOC Assistant avec RAG et MITRE ATT&CK

Projet académique de cybersécurité — Sujet 2.1, Axe 2 : **GenAI & SOC Automation**.

## État du projet

**Sprint 3 — retrieval and triage without an LLM are complete.** Local dense retrieval is available through `RETRIEVER=dense` after building an active index. Report generation and Docker Compose still use the fake engine by default. Recall and latency measurements on the 20 benchmark cases require reviewed document relevance judgments and a multi-event adapter; this campaign is tracked in S5-11 (#52). Older sections below describe earlier stages of the project.

**Sprint 4 — S4-01 provider.** A local llama.cpp adapter for Qwen3-4B-Instruct-2507 GGUF is available in `src/generation/provider.py`, disabled by default (`LLM_PROVIDER=disabled`). It validates structured output and reports explicit failures without a remote or fake fallback. API report/chat integration is separate work. See [provider setup, AMD64/ARM64 runtime pins and measured local smoke checks](docs/generation/provider.md).

**Sprint 2 — data foundation.** The repository contains the normalized alert schema and Sysmon parser (`S2-03`/`S2-04`), source manifest and ATT&CK normalizer (`S2-01`/`S2-02`/`S2-06`), chunking contract (`S2-10`), and local ChromaDB index with smoke tests (`S2-11`).

**Pipeline de données (dataset v2) :** les sources brutes sont téléchargées et vérifiées par `scripts/fetch_sources.py` sous `data/sources/`, normalisées en JSONL (`python -m knowledge_base`, `python -m knowledge_base.sigma`), découpées en chunks ATT&CK/Sigma (`data/chunks/`) puis indexées dans ChromaDB versionné (`data/index/`). Le pointeur `ACTIVE.json` est **généré localement** par le build et n'est jamais versionné : sur un clone neuf, exécuter `python scripts/fetch_sources.py`, `python -m knowledge_base`, `python -m knowledge_base.sigma` puis `python -m knowledge_base.indexing` avant qu'un index actif n'existe. Au 2026-10-26 : 706 records ATT&CK, 5 règles Sigma `full`, 2 035 chunks/vecteurs et 16/16 smoke tests. Voir [le plan de migration](docs/architecture/dataset-layout-migration.md) et [le rapport](docs/architecture/dataset-migration-report.md).

**API et interface (mock-first, équipe Integration & Dev) :** un squelette FastAPI avec des moteurs **factices** est disponible dans `src/api/`, et une interface Streamlit dans `src/ui/`. Le pipeline factice choisit un rapport modèle par des règles simples sur les champs de l'alerte (`Image`, `ParentImage`, `CommandLine`, `TargetImage`, `GrantedAccess`, `CallTrace`) : accès à lsass.exe par un processus non système (Sysmon Event ID 10) → `T1003.001` confiance faible, à investiguer (accès observé, dump non confirmé) ; PowerShell lancé par Office ou encodé → `T1059.001` confiance moyenne ; script d'administration lancé par le Planificateur de tâches → confiance faible, activité probablement légitime ; autre alerte → abstention motivée. Ce n'est **pas** une analyse réelle (aucun LLM, et la base de connaissances S2-11 n'est pas encore branchée au pipeline).

## Lancer l'API (How to run the API)

Prérequis : Python 3.11+ (testé avec 3.12). Commandes Windows PowerShell, à exécuter depuis la racine du dépôt :

```powershell
# 1. Créer et activer l'environnement virtuel
python -m venv .venv
.\.venv\Scripts\Activate.ps1
# (si l'activation est bloquée : Set-ExecutionPolicy -Scope CurrentUser RemoteSigned)

# 2. Installer les dépendances épinglées (requirements-dev.txt : outils de test des données)
pip install -r requirements.txt -r requirements-dev.txt
#    puis installer le projet une fois (src/ devient la racine des imports : api, ui, ingestion…)
pip install -e .

# 3. Lancer l'API (moteurs factices par défaut : PIPELINE=fake, RETRIEVER=fake)
$env:PIPELINE = "fake"
$env:RETRIEVER = "fake"
uvicorn api.main:app --reload
# Documentation interactive : http://127.0.0.1:8000/docs

# 4. Dans un autre terminal (venv activé) : envoyer une alerte d'exemple
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8000/analyze `
  -ContentType "application/json" `
  -InFile data\samples\sysmon_suspicious_powershell.json

# 5. Lancer les tests et les contrôles qualité (versions épinglées dans pyproject.toml)
pytest -v
ruff check src tests scripts
ruff format --check
mypy src tests
```

Endpoints: `GET /health`, `GET /version`, `POST /analyze` (alert to `{fr, en}` incident report), `POST /chat` (question about a report), and `POST /retrieve` (ATT&CK / Sigma search; `RETRIEVER=fake` by default, or `RETRIEVER=dense` with an active local index). The API has no SOC action tools, and every recommendation requires analyst approval.

**Le contrat complet** — champs, limites, codes d'erreur, règles FR/EN, règles de sécurité, exemples réels et `POST /retrieve` — est dans [`docs/contracts/triage-api.md`](docs/contracts/triage-api.md) (v0.2, brouillon en attente d'approbation SecOps / ML / Développement). Ses exemples sont générés par `python scripts/contract_examples.py --write` et vérifiés par `tests/contracts/test_triage_api_doc.py`.

Les limites (taille, profondeur, longueur de question, délai) se règlent par variables d'environnement, à définir avant de lancer l'API **et** l'interface ; liste et valeurs par défaut : section 5 du contrat, modèle dans `.env.example`.

```powershell
# Exemple : limites plus strictes pour une démo
$env:MAX_ALERT_BYTES = "32768"
$env:ANALYZE_TIMEOUT_SECONDS = "10"
```

### Lancer l'interface de chat Streamlit (How to run the UI)

L'interface (`src/ui/app.py`) est un chat qui parle **uniquement** à l'API en HTTP : il faut donc démarrer l'API d'abord. Utiliser deux terminaux, depuis la racine du dépôt (environnement virtuel créé et dépendances installées comme dans « Lancer l'API » ci-dessus). Sous Windows (PowerShell) :

```powershell
# Terminal 1 — l'API
.\.venv\Scripts\Activate.ps1
$env:PIPELINE = "fake"
$env:RETRIEVER = "fake"
uvicorn api.main:app --reload

# Terminal 2 — l'interface
.\.venv\Scripts\Activate.ps1
streamlit run src/ui/app.py
# S'ouvre sur http://127.0.0.1:8501
# Autre adresse d'API (optionnel) : $env:API_URL = "http://127.0.0.1:8000"
```

Sous Linux / macOS (bash), mêmes commandes :

```bash
# Une seule fois : créer l'environnement virtuel et installer
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt -r requirements-dev.txt
pip install -e .

# Terminal 1 — l'API
source .venv/bin/activate
export PIPELINE=fake
export RETRIEVER=fake
uvicorn api.main:app --reload

# Terminal 2 — l'interface
source .venv/bin/activate
streamlit run src/ui/app.py
# S'ouvre sur http://127.0.0.1:8501
# Autre adresse d'API (optionnel) : export API_URL=http://127.0.0.1:8000
```

Le chemin pris en charge sur toutes les plateformes est Docker Compose (section suivante) : les commandes `docker compose` sont identiques sous Windows, Linux et macOS.

Utilisation :

1. Choisir une alerte → `POST /analyze` → le rapport s'affiche dans la réponse de l'assistant :
   - dans la « File d'alertes » (écran d'accueil) : les alertes synthétiques de `data/samples/` avec leurs seuls faits neutres (ID, heure, hôte, utilisateur, événement, source, statut). Aucun verdict ni technique MITRE n'est affiché avant l'analyse ; après, le statut passe à « Traitée » avec la couleur du verdict ;
   - ou coller le JSON d'une alerte dans la barre de saisie ;
   - ou joindre / glisser un fichier `.json` sur la barre (JSON valide, et requête complète ≤ 64 Ko, vérifiés avant l'envoi ; Streamlit refuse déjà tout fichier > 1 Mo), avec ou sans question : avec une question, l'alerte est analysée puis la question reçoit une réponse sur ce nouveau rapport.
2. Poser ensuite des questions en texte libre (« Pourquoi T1059.001 ? », « Quelles preuves manquent ? », « Que faire ? ») → `POST /chat` sur le rapport courant.
3. Après chaque réponse, 3 à 4 questions suggérées (adaptées au rapport et à la conversation, jamais une question déjà posée) peuvent être cliquées ; la zone de saisie reste toujours disponible. « Afficher à nouveau le rapport » apparaît quand le rapport est remonté d'au moins 3 messages.
   Une seule requête à la fois : pendant le traitement, la saisie et les boutons sont désactivés, et chaque message de l'analyste reçoit toujours une réponse ou une erreur claire.
4. La barre latérale est l'historique de la session : « Nouveau triage » revient à la file d'alertes, et chaque alerte traitée apparaît dans « Historique » sous forme de carte (ID, événement, hôte, verdict) ; un clic sur l'ID de la carte rouvre la conversation. Les réglages (langue de l'interface, source, langue du rapport) sont dans « Préférences », en bas de la barre latérale, avec « Détails techniques ». Le thème clair / sombre se change avec le bouton soleil / lune en haut de la barre latérale, à côté du bouton qui la replie (quand la barre est repliée, le même bouton apparaît à côté de celui qui la déplie). Tout reste en mémoire (rien n'est écrit sur disque).
5. L'interface est affichée dans une seule langue à la fois (FR ou EN). La barre d'état en bas indique honnêtement ce qui est simulé : « Pipeline : simulé · Corpus ATT&CK : non chargé · Sigma : non chargé ».

`.streamlit/config.toml` désactive l'envoi de statistiques d'usage à Streamlit, n'écoute que sur `127.0.0.1` (pas d'accès depuis le réseau) et limite les fichiers importés à 1 Mo.

### Lancer avec Docker (fresh clone)

L'API et l'interface tournent dans une seule image (`Dockerfile`) lancée deux fois par `compose.yaml`. Prérequis : Docker avec **Docker Compose 2.24 ou plus récent** (nécessaire pour `env_file` avec `required: false`) ; vérifier avec `docker compose version`. Détails et choix : [`infra/README.md`](infra/README.md).

```powershell
# 1. Cloner le dépôt
git clone https://github.com/nine11-tech/soc-rag-assistant.git
cd soc-rag-assistant

# 2. Créer le fichier de configuration local (valeurs sûres, aucun secret)
Copy-Item .env.example .env          # Linux / macOS : cp .env.example .env

# 3. Construire et démarrer ; --wait attend que les deux contrôles de santé passent
docker compose up -d --build --wait
docker compose ps                    # api et ui doivent être "healthy"

# 4. Vérifier la santé
Invoke-RestMethod http://127.0.0.1:8000/health          # {"status": "ok"}
Invoke-RestMethod http://127.0.0.1:8501/_stcore/health  # ok
# Linux / macOS : curl -fsS http://127.0.0.1:8000/health ; curl -fsS http://127.0.0.1:8501/_stcore/health

# 5. Ouvrir l'interface http://127.0.0.1:8501 et la documentation de l'API http://127.0.0.1:8000/docs

# 6. Arrêter et tout supprimer (conteneurs, réseau, volumes)
docker compose down -v
```

In Compose, the UI calls the API at `API_URL=http://api:8000`; ports are published only on `127.0.0.1`. ChromaDB runs **inside** the Python process ([ADR-002](docs/decisions/ADR-002-vector-store.md)), without a separate service. Compose defaults to `RETRIEVER=fake` and does not mount `data/index`. Local `RETRIEVER=dense` requires an active index; using it in Compose needs additional configuration. GitHub Actions runs Compose and sends a sample alert to `POST /analyze` for a smoke test. Quality and secret checks run in `.github/workflows/checks.yml`; see [`infra/README.md`](infra/README.md) for the equivalent local commands.

**Windows sans virtualisation.** Si la virtualisation est désactivée dans le BIOS, ni Docker Desktop ni WSL2 ne peuvent fonctionner. Utiliser alors la méthode avec l'environnement virtuel ci-dessus (même code, mêmes ports) ; la preuve que l'image démarre est donnée par le workflow GitHub Actions. Les tests `tests/test_docker_files.py` vérifient les fichiers Docker sans Docker.

Pour le déploiement Docker local avec analyse réelle et llama.cpp, suivre le [guide de déploiement réel](docs/runbooks/real-deployment.md). Il utilise le projet Compose distinct `soc-rag-assistant-real`.

### Évolutions du contrat de rapport (Report contract changes)

Le contrat `IncidentReport` est défini dans `src/api/schemas.py` et décrit dans [`docs/contracts/triage-api.md`](docs/contracts/triage-api.md). À l'attention de l'équipe data : tout producteur (futur pipeline RAG) et tout consommateur du rapport doit suivre la version courante (**v0.2**). L'historique des versions est à la section 10 du contrat.

## Finalité

Le projet vise à concevoir un assistant pour analystes SOC de niveau 1. À partir d'alertes JSON/Sysmon, il devra à terme produire des rapports d'incident structurés en français et en anglais, fondés sur des sources vérifiables : MITRE ATT&CK Enterprise et règles Sigma pertinentes. Les recommandations restent soumises à la revue d'un analyste humain.

## Flux fonctionnel cible

`alerte brute → parsing/normalisation → recherche de connaissances → génération ancrée → validation déterministe → rapport structuré → revue analyste`

La réalisation du flux complet est planifiée ultérieurement. Le normaliseur ATT&CK actuel prépare des records traçables ; il ne réalise pas de recherche ni de génération.

## Documentation

- [Contrat de l'API de triage et du rapport d'incident](docs/contracts/triage-api.md) — v0.2, en attente d'approbation (S2-12).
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
- [Plan de migration dataset](docs/architecture/dataset-layout-migration.md) — arborescence, décisions et phases.
- [Rapport de migration](docs/architecture/dataset-migration-report.md) — versions, comptes, tests et limites.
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
- FastAPI pour l'API et Streamlit pour l'interface, en place avec des moteurs
  factices (équipe Integration & Dev).
- ChromaDB persistant local pour l'index vectoriel versionné, avec embeddings MiniLM via ONNX (`all-MiniLM-L6-v2`) — implémenté et documenté dans [ADR-002](docs/decisions/ADR-002-vector-store.md). Qdrant reste l'alternative de mise à l'échelle.
- MITRE ATT&CK Enterprise et Sigma comme corpus de référence.
- Docker et Docker Compose : une image partagée API + interface (`Dockerfile`, `compose.yaml`, S6-01/S6-02) ;
  voir « Lancer avec Docker » et [`infra/README.md`](infra/README.md).

## Conventions de développement futures

- Environnement cible : Ubuntu 24.04 ou WSL2 ARM64. Épingler les versions et documenter les commandes reproductibles avant toute installation.
- Travailler sur une branche créée depuis `dev` et nommée d'après le ticket (`feat/S2-13-ci`, `fix/…`, `test/…`, `docs/…`) ; ouvrir une Pull Request vers `dev` (jamais vers `main`, sauf la PR de livraison `dev` → `main`), avec tous les identifiants de ticket dans le titre et la liste de contrôle de [`.github/pull_request_template.md`](.github/pull_request_template.md) ; demander une revue par un pair avant fusion.
- Les contrôles `quality`, `secret-scan` et `compose-health` doivent être verts avant la fusion (détails : [`infra/README.md`](infra/README.md), section « Intégration continue »).
- « Closes #… » ne ferme une issue qu'à la fusion dans `main` (branche par défaut) : fermer les issues à la main après la fusion dans `dev`.
- Aucune ligne `Co-Authored-By` ni « Generated with » dans les commits, les PR ou les fichiers.
- Préférer de petits commits cohérents et descriptifs ; ne jamais réécrire l'historique partagé sans accord explicite.
- Ne jamais versionner secrets, fichiers `.env`, jetons, identifiants, télémétrie sensible ou jeux de données privés.
- Les alertes d'exemple doivent être publiques, synthétiques et assainies.

## Actions immédiates après la réunion avec l'encadrant

1. Faire valider le périmètre MVP, les six noms de phases non confirmés et les responsabilités proposées.
2. Valider le choix ChromaDB + MiniLM proposé dans [ADR-002](docs/decisions/ADR-002-vector-store.md), le modèle d'accès aux données et les critères d'acceptation du benchmark.
3. Constituer et faire relire les 20 alertes représentatives avec leurs réponses de référence humaines.
4. Planifier le Sprint suivant sans commencer l'implémentation avant ces décisions.
