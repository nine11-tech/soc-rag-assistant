# Scripts

Uniquement des scripts reproductibles, documentés et revus, lancés depuis la racine du dépôt.

- `contract_examples.py` — génère les exemples JSON de [`docs/contracts/triage-api.md`](../docs/contracts/triage-api.md) en exécutant l'API réelle en mémoire sur `data/samples/` (aucun serveur, aucun réseau). `python scripts/contract_examples.py` affiche les exemples ; `--write` met le document à jour. À relancer après toute modification de l'API ou du rapport.
- `fetch_sources.py` — télécharge ou vérifie les artefacts épinglés de `data/sources/` à partir de leurs manifestes de version (SHA-256 obligatoire, écriture atomique, aucun contenu exécuté). `--check` vérifie hors ligne ; sans option, seuls les fichiers manquants sont téléchargés.
- `generation_smoke.py` — contrôle manuel S4-01 contre un serveur llama.cpp local déjà démarré (`LLM_PROVIDER=llama_cpp python scripts/generation_smoke.py --runs 3` sous Bash). Entrée synthétique, sortie bilingue contrainte, durée et compteurs de tokens par tentative ; code de sortie 1 si une tentative échoue. Ne démarre aucun processus et ne télécharge rien. Voir [`docs/generation/provider.md`](../docs/generation/provider.md).
