# Infrastructure

Les fichiers Docker sont à la **racine du dépôt** (là où Docker et Docker Compose les cherchent par défaut) :

| Fichier | Rôle | Ticket |
| --- | --- | --- |
| `Dockerfile` | Une seule image partagée par l'API et l'interface (même dépendances, même racine d'import `src/`) | S6-01 (#56) |
| `constraints.txt` | Verrouille toutes les dépendances transitives de `requirements.txt` (reproductibilité) | S3-14 |
| `.dockerignore` | Exclut `.venv`, `.git`, `.env`, caches, tests, docs et données non nécessaires | S6-01 (#56) |
| `compose.yaml` | Services `api` (port 8000) et `ui` (port 8501), contrôles de santé, `ui` attend une API saine | S6-02 (#57) |
| `.env.example` | Valeurs sûres par défaut (`PIPELINE=fake`, `RETRIEVER=fake`, ports), aucun secret | S6-02 (#57) |
| `.github/workflows/docker-compose.yml` | Preuve sur GitHub Actions : `docker compose up --wait`, appel des URL de santé, test de fumée `POST /analyze`, `down -v` | S6-01 / S6-02, S2-13 |
| `.github/workflows/checks.yml` | Contrôles de chaque PR : tests, lint, format, types (job `quality`) et recherche de secrets (job `secret-scan`) | S2-13 (#13) |
| `.github/pull_request_template.md` | Liste de contrôle de chaque PR (base `dev`, identifiants de ticket, contrôles verts, pas de secret) | S2-13 (#13) |

Démarrage depuis un clone neuf : voir la section « Lancer avec Docker » du [README](../README.md).

## Choix

- **Image** : `python:3.12.16-slim-trixie`, épinglée par le digest d'index multi-architecture
  (`docker buildx imagetools inspect python:3.12.16-slim-trixie`, vérifié sur Docker Hub le 2026-11-01).
  Le tag reste pour la lisibilité ; c'est le digest qui fixe réellement l'image. Pour changer de
  version : relancer la commande ci-dessus, prendre le **digest affiché en haut** (`Digest:`, celui
  de l'index), jamais un des digests par plateforme listés dessous, puis régénérer `constraints.txt`
  (section suivante). Le même digest est écrit dans `.github/workflows/checks.yml` (image du job
  `quality`, et ses 8 premiers caractères dans la clé du cache pip) et dans les commandes de ce
  fichier : tout changer ensemble, `tests/test_ci_workflow.py` le vérifie.
  Note (2026-11-04) : le tag `python:3.12.16-slim-trixie` a été reconstruit par Docker Hub et pointe
  maintenant vers `sha256:b18b261e…`. Le dépôt garde volontairement `sha256:8523d6ab…` (toujours
  téléchargeable) : un changement d'image se fait dans une PR à part. C'est pourquoi chaque
  commande ci-dessous donne le digest complet, jamais le tag seul.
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
    python:3.12.16-slim-trixie@sha256:8523d6abeb48ceae0b7240d30c5808fc26cb79c1a635bacdf19cf3baecfbec07 \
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

## Lancer les contrôles dans Linux (comme la CI)

L'image ne contient ni `tests/` ni `requirements-dev.txt` (suite n° 1). Pour lancer **exactement les
contrôles du job `quality`** de la CI, dans la même image (même digest), sans rien écrire dans le
dépôt (montage en lecture seule, copie dans le conteneur sans `.venv`, `.git` ni caches Windows),
depuis la racine du dépôt (PowerShell ou bash) :

```powershell
docker run --rm -v "${PWD}:/src:ro" python:3.12.16-slim-trixie@sha256:8523d6abeb48ceae0b7240d30c5808fc26cb79c1a635bacdf19cf3baecfbec07 bash -c "mkdir /work && tar -C /src --exclude=./.venv --exclude=./.git --exclude=__pycache__ --exclude=.pytest_cache --exclude=.mypy_cache --exclude=.ruff_cache -cf - . | tar -C /work -xf - && cd /work && pip install -r requirements.txt -r requirements-dev.txt && pip install --no-deps -e . && pip check && pytest -q && ruff check src tests scripts && ruff format --check && mypy src tests"
```

Résultat attendu : tout passe, avec 1 test ignoré (`test_sigma_normalize` est sauté tant que les sources
Sigma n'ont pas été téléchargées par `scripts/fetch_sources.py`). Aucun test n'a besoin d'Internet
(vérifié avec `--network none`, 2026-11-04) ; seul `pip install` télécharge les paquets.

## Intégration continue (S2-13, #13)

| Workflow | Job (= nom du contrôle requis) | Contenu | Durée mesurée / estimée |
| --- | --- | --- | --- |
| `checks.yml` | `quality` | La commande ci-dessus, étape par étape, dans l'image du `Dockerfile` (même digest) | ~1,5 à 2,5 min |
| `checks.yml` | `secret-scan` | gitleaks (conteneur épinglé) sur tout l'historique Git, valeurs masquées | < 1 min |
| `docker-compose.yml` | `compose-health` | Build, `up --wait`, URL de santé, test de fumée `POST /analyze` | 75 à 86 s (mesuré) |

- **Déclencheurs** : PR vers `dev` ou `main` et push sur `dev` (`checks.yml`) ; PR vers `dev` et push sur
  `dev` (`docker-compose.yml`). Pas de filtre de chemins : un workflow sauté laisserait un contrôle
  requis en attente.
- **Sécurité** : jeton en lecture seule (`permissions: contents: read`), `persist-credentials: false`,
  chaque action épinglée par le SHA complet du commit de son tag (version en commentaire), chaque
  image épinglée par digest. Une nouvelle poussée sur une PR annule l'exécution précédente de cette PR.
- **Test de fumée** : `compose-health` envoie `data/samples/sysmon_suspicious_powershell.json` à
  `POST /analyze` dans la pile démarrée et exige HTTP 200, au moins une recommandation, et
  `requires_analyst_approval = true` sur chacune.
- **Garde-fou** : `tests/test_ci_workflow.py` (lecture de fichiers seulement) vérifie les épinglages,
  les permissions, les délais, que `quality` lance exactement la commande ci-dessus et que les
  commandes de la documentation donnent les digests complets.

**Recherche de secrets en local** (même conteneur que la CI ; les valeurs trouvées sont masquées) :

```powershell
# Tout l'historique, toutes les branches (identique au job secret-scan)
docker run --rm --network none -v "${PWD}:/repo:ro" ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f git /repo --log-opts="--all --full-history -m" --redact --no-banner -v
# Avant un commit : seulement les changements ajoutés avec "git add"
docker run --rm --network none -v "${PWD}:/repo:ro" ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f git /repo --pre-commit --staged --redact --no-banner -v
```

**Vérifier les workflows en local** (actionlint, avec shellcheck intégré) :

```powershell
docker run --rm --network none -v "${PWD}:/repo:ro" -w /repo rhysd/actionlint:1.7.12@sha256:b1934ee5f1c509618f2508e6eb47ee0d3520686341fec936f3b79331f9315667 -color
```

**Mettre à jour un épinglage** : prendre le SHA du commit du tag (`gh api repos/<owner>/<repo>/git/ref/tags/<tag>` ;
si `object.type` vaut `tag`, suivre `gh api repos/<owner>/<repo>/git/tags/<sha>`), et pour une image le
digest d'index (`docker buildx imagetools inspect <image>:<tag>`, ligne `Digest:`).

**Protection de la branche `dev`** (réglage GitHub, pas un fichier ; propriétaire du dépôt seulement) :
le dépôt est privé et appartient à un compte personnel ; GitHub refuse aujourd'hui les règles
(« Upgrade to GitHub Pro or make this repository public to enable this feature »). Une fois GitHub Pro
activé (inclus dans le GitHub Student Developer Pack, éligibilité à vérifier) ou le dépôt rendu public : Settings → Branches →
Add classic branch protection rule, motif `dev`, cocher « Require a pull request before merging »
(1 approbation, « Dismiss stale approvals »), « Require status checks to pass » avec `quality`,
`secret-scan` et `compose-health` (un contrôle n'apparaît dans la recherche qu'après une exécution
dans les 7 derniers jours), « Require conversation resolution », « Do not allow bypassing » ; laisser
décochés « Allow force pushes » et « Allow deletions ». Ne pas exiger `compose-health` sur `main` :
il ne tourne pas sur les PR vers `main`.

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

## Local provider library (S4-01)

The optional llama.cpp adapter adds no native model runtime to the Python
image. [Provider setup](../docs/generation/provider.md) pins the Qwen GGUF
revision/hash and a CPU runtime image with AMD64 and ARM64 variants. The
application Dockerfile, Compose topology and fake defaults are unchanged.

Run the manual smoke script in native Python against a loopback runtime.
An API container cannot reach a host server through its own loopback;
container/API integration is separate work. AMD64 synthetic provider checks
passed on 2026-11-21; ARM64 inference and report-quality evaluation remain pending.
