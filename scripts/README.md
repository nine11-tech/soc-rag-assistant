# Scripts

Uniquement des scripts reproductibles, documentés et revus, lancés depuis la racine du dépôt.

- `contract_examples.py` — génère les exemples JSON de [`docs/contracts/triage-api.md`](../docs/contracts/triage-api.md) en exécutant l'API réelle en mémoire sur `data/samples/` (aucun serveur, aucun réseau). `python scripts/contract_examples.py` affiche les exemples ; `--write` met le document à jour. À relancer après toute modification de l'API ou du rapport.
- `fetch_sources.py` — télécharge ou vérifie les artefacts épinglés de `data/sources/` à partir de leurs manifestes de version (SHA-256 obligatoire, écriture atomique, aucun contenu exécuté). `--check` vérifie hors ligne ; sans option, seuls les fichiers manquants sont téléchargés.
