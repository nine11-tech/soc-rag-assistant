# Infrastructure

Les fichiers Docker sont à la **racine du dépôt** (là où Docker et Docker Compose les cherchent par défaut) :

| Fichier | Rôle | Ticket |
| --- | --- | --- |
| `Dockerfile` | Une seule image partagée par l'API et l'interface (même dépendances, même racine d'import `src/`) | S6-01 (#56) |
| `constraints.txt` | Verrouille toutes les dépendances transitives de `requirements.txt` (reproductibilité) | S3-14 |
| `.dockerignore` | Exclut `.venv`, `.git`, `.env`, caches, tests, docs et données non nécessaires | S6-01 (#56) |
| `compose.yaml` | Services `api` (port 8000) et `ui` (port 8501), contrôles de santé, `ui` attend une API saine | S6-02 (#57) |
| `.env.example` | Valeurs sûres par défaut (`PIPELINE=fake`, `RETRIEVER=fake`, ports), aucun secret | S6-02 (#57) |
| `.github/workflows/docker-compose.yml` | Preuve sur GitHub Actions : `docker compose up --wait`, appel des URL de santé, `down -v` | S6-01 / S6-02 |

Démarrage depuis un clone neuf : voir la section « Lancer avec Docker » du [README](../README.md).

## Choix

- **Image** : `python:3.12.16-slim-trixie`, épinglée par le digest d'index multi-architecture
  (`docker buildx imagetools inspect python:3.12.16-slim-trixie`, vérifié sur Docker Hub le 2026-11-01).
  Le tag reste pour la lisibilité ; c'est le digest qui fixe réellement l'image. Pour changer de
  version : relancer la commande ci-dessus, prendre le **digest affiché en haut** (`Digest:`, celui
  de l'index), jamais un des digests par plateforme listés dessous, puis régénérer `constraints.txt`
  (section suivante).
- **Secrets** : `api` charge tout `.env` (`env_file`). `ui` n'a pas de `env_file` : `compose.yaml` ne
  lui passe que les 4 variables qu'il lit réellement (`API_URL`, `MAX_ALERT_BYTES`, `MAX_CHAT_BYTES`,
  `ANALYZE_TIMEOUT_SECONDS`, voir `src/ui/helpers.py`), une par une avec `environment:`. Un futur
  `LLM_API_KEY` dans `.env` n'atteindra donc jamais le conteneur `ui`. `tests/test_docker_files.py`
  vérifie qu'aucune variable à nom « secret » (`KEY`, `TOKEN`, `SECRET`, `PASSWORD`) n'apparaît dans
  l'`environment:` de `ui`.
- **Dépendances verrouillées** : `constraints.txt` fixe toutes les dépendances transitives de
  `requirements.txt` (pas seulement les paquets directs). Le Dockerfile l'utilise avec
  `pip install -r requirements.txt -c constraints.txt` ; `requirements-dev.txt` l'utilise aussi
  (ligne `-c constraints.txt`), donc les tests tournent avec exactement les mêmes versions que
  l'image. `setuptools` est déjà épinglé (`pyproject.toml`, `[build-system]`, utilisé par
  `pip install --no-deps -e .`, donc hors `constraints.txt`) ; `pip` lui-même n'a pas besoin d'être
  épinglé séparément, puisqu'il est figé indirectement par le digest de l'image de base (le
  Dockerfile ne fait jamais `pip install --upgrade pip`) ; `wheel` n'est pas invoqué directement, les
  paquets épinglés fournissent tous une wheel pour cp312/manylinux.

  **Régénérer `constraints.txt`** (dans un conteneur propre de l'image épinglée ci-dessus) :

  ```bash
  docker run --rm -v "$PWD/requirements.txt:/tmp/requirements.txt:ro" \
    python:3.12.16-slim-trixie@sha256:<digest-du-Dockerfile> \
    sh -c "pip install --no-cache-dir -r /tmp/requirements.txt >/dev/null && pip freeze" \
    | grep -E '^[A-Za-z0-9_.-]+==' > constraints.txt
  ```

  À relancer chaque fois que `requirements.txt` change (ajout, retrait ou changement de version d'un
  paquet) **et** chaque fois que le digest de l'image de base change. `tests/test_docker_files.py`
  vérifie que chaque paquet épinglé avec `==` dans `requirements.txt` est bien présent dans
  `constraints.txt` avec la même version (noms comparés sans tenir compte de la casse, `-`/`_`
  confondus) ; sinon le message d'erreur rappelle de régénérer le fichier.
- **Utilisateur** : tout est installé en root, puis les services tournent sous `app` (uid 10001).
- **Santé** : l'image slim n'a ni `curl` ni `wget`, donc le contrôle utilise Python (`urllib.request`) :
  API → `GET /health`, interface → `GET /_stcore/health` (route de Streamlit 1.66.0).
- **Réseau** : dans le conteneur, les serveurs écoutent sur `0.0.0.0` ; sur l'hôte, les ports sont publiés
  sur `127.0.0.1` uniquement. L'interface appelle l'API par `API_URL=http://api:8000`.
- **Base vectorielle** : ChromaDB embarqué (`PersistentClient`, [ADR-002](../docs/decisions/ADR-002-vector-store.md),
  validation encadrant en attente), donc aucun service ni port dans `compose.yaml`. L'image contient déjà
  `chromadb`/`onnxruntime` (+~324 Mo) ; l'index (`data/index/`) et le modèle MiniLM (~88 Mo) ne sont pas
  dans l'image et `.dockerignore` exclut `data/sources`, `data/normalized`, `data/chunks` et `data/index`.
  À traiter avec S3-08 (suite n° 4).

## Lancer les tests dans Linux (comme l'équipe)

L'image ne contient ni `tests/` ni `requirements-dev.txt` (suite n° 1). Pour lancer la suite dans un
conteneur Linux sans rien écrire dans le dépôt (montage en lecture seule, copie dans le conteneur
sans `.venv`, `.git` ni caches Windows), depuis la racine du dépôt :

```powershell
docker run --rm -v "${PWD}:/src:ro" python:3.12.16-slim-trixie bash -c "mkdir /work && tar -C /src --exclude=./.venv --exclude=./.git --exclude=__pycache__ --exclude=.pytest_cache --exclude=.mypy_cache --exclude=.ruff_cache -cf - . | tar -C /work -xf - && cd /work && pip install -q -r requirements.txt -r requirements-dev.txt && pip install -q --no-deps -e . && pytest -q"
```

Résultat attendu : tout passe, avec 1 test ignoré (`test_sigma_normalize` est sauté tant que les sources
Sigma n'ont pas été téléchargées par `scripts/fetch_sources.py`).

## Suites à donner (follow-ups)

1. **S5-13 — durcissement** : l'image installe `requirements.txt`, qui contient aussi `pytest`.
   Prévoir un fichier de dépendances d'exécution seul, puis `read_only: true` + `tmpfs` dans `compose.yaml`.
2. **Installation non éditable** : l'image utilise `pip install --no-deps -e .` car
   - `src/ui/i18n/*.json` n'est pas déclaré comme données du paquet (package data) dans `pyproject.toml` ;
   - `src/ui/helpers.py:56` retrouve `data/samples` par `Path(__file__).parents[2]`, qui ne marche que si le code reste dans `src/`.
   Corriger ces deux points permettra un simple `pip install .`.
3. **Dépendances du paquet** : `pyproject.toml` ne liste que `pydantic` et `PyYAML` ; FastAPI, uvicorn et
   Streamlit ne sont que dans `requirements.txt`, d'où son installation en premier dans l'image.
4. **S3-08 / S4-07 — vrai retriever (ChromaDB embarqué, ADR-002)** :
   - **Index** : le construire sur l'hôte (`scripts/fetch_sources.py`, `python -m knowledge_base`,
     `python -m knowledge_base.sigma`, `python -m knowledge_base.indexing`), puis le monter dans `api` :
     `./data/index:/app/data/index:ro`. Vérifier que Chroma (SQLite) s'ouvre en lecture seule ; sinon,
     montage en écriture. Créer `/app/data/index` dans le `Dockerfile`, propriétaire `app` (uid 10001).
   - **Modèle MiniLM** : le télécharger pendant le build, sous `USER app`, avec
     `ONNXMiniLM_L6_V2()(["warmup"])`, puis supprimer `onnx.tar.gz` (+88 Mo au lieu de +167 Mo).
     Le build a alors besoin d'Internet, l'exécution non. Optionnel : `ANONYMIZED_TELEMETRY=False`.
   - **Service `indexer` optionnel** (profil `index`) : seulement si l'index doit être construit dans Docker.
     Il faut alors copier `docs/schemas/`, `scripts/fetch_sources.py`, les manifestes de `data/` et
     `data/indexing/smoke_queries.yml`, et lui donner accès à Internet. Plus complexe : pas pour la démo.
   - **Santé** : augmenter `start_period` de `api` (chargement du modèle). Éventuellement, indiquer dans
     `/health` si l'index est chargé (changement de contrat, section 10 de `docs/contracts/triage-api.md`).
   - **Deux images** (avec S5-13) : l'API n'a pas besoin de streamlit/pyarrow/pandas (~300 Mo), l'interface
     n'a pas besoin de chromadb/onnxruntime (~324 Mo). Demande des fichiers de dépendances d'exécution séparés.
   - **Tests** : vérifier que `api` monte l'index en lecture seule ; si le service `indexer` est ajouté,
     le test `{"api", "ui"}` de `tests/test_docker_files.py` doit accepter les services à profil.
   - **Contrat** : la question Q2 de `docs/contracts/triage-api.md` (ChromaDB ou Qdrant) est à marquer
     « répondu » avec ce ticket.
