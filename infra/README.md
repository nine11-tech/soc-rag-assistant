# Infrastructure

Les fichiers Docker sont à la **racine du dépôt** (là où Docker et Docker Compose les cherchent par défaut) :

| Fichier | Rôle | Ticket |
| --- | --- | --- |
| `Dockerfile` | Une seule image partagée par l'API et l'interface (même dépendances, même racine d'import `src/`) | S6-01 (#56) |
| `.dockerignore` | Exclut `.venv`, `.git`, `.env`, caches, tests, docs et données non nécessaires | S6-01 (#56) |
| `compose.yaml` | Services `api` (port 8000) et `ui` (port 8501), contrôles de santé, `ui` attend une API saine | S6-02 (#57) |
| `.env.example` | Valeurs sûres par défaut (`PIPELINE=fake`, `RETRIEVER=fake`, ports), aucun secret | S6-02 (#57) |
| `.github/workflows/docker-compose.yml` | Preuve sur GitHub Actions : `docker compose up --wait`, appel des URL de santé, `down -v` | S6-01 / S6-02 |

Démarrage depuis un clone neuf : voir la section « Lancer avec Docker » du [README](../README.md).

## Choix

- **Image** : `python:3.12.16-slim-trixie` (version exacte vérifiée sur Docker Hub le 2026-10-26).
- **Utilisateur** : tout est installé en root, puis les services tournent sous `app` (uid 10001).
- **Santé** : l'image slim n'a ni `curl` ni `wget`, donc le contrôle utilise Python (`urllib.request`) :
  API → `GET /health`, interface → `GET /_stcore/health` (route de Streamlit 1.66.0).
- **Réseau** : dans le conteneur, les serveurs écoutent sur `0.0.0.0` ; sur l'hôte, les ports sont publiés
  sur `127.0.0.1` uniquement. L'interface appelle l'API par `API_URL=http://api:8000`.
- **Base vectorielle** : pas encore choisie (ChromaDB ou Qdrant, question Q2 du contrat, S3-01).
  Un emplacement commenté `vectordb` est prévu dans `compose.yaml`.

## Suites à donner (follow-ups)

1. **S5-13 — durcissement** : l'image installe `requirements.txt`, qui contient aussi `pytest`.
   Prévoir un fichier de dépendances d'exécution seul, puis `read_only: true` + `tmpfs` dans `compose.yaml`.
2. **Installation non éditable** : l'image utilise `pip install --no-deps -e .` car
   - `src/ui/i18n/*.json` n'est pas déclaré comme données du paquet (package data) dans `pyproject.toml` ;
   - `src/ui/helpers.py:56` retrouve `data/samples` par `Path(__file__).parents[2]`, qui ne marche que si le code reste dans `src/`.
   Corriger ces deux points permettra un simple `pip install .`.
3. **Dépendances du paquet** : `pyproject.toml` ne liste que `pydantic` et `PyYAML` ; FastAPI, uvicorn et
   Streamlit ne sont que dans `requirements.txt`, d'où son installation en premier dans l'image.
