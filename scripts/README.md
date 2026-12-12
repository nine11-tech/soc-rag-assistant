# Scripts

S4-13: `python -m scripts.latency_alpha --output NEW_DIRECTORY` records an
offline readiness snapshot and a five-scenario measurement plan. Exit code 2
means blocked; it makes no analysis or model calls. Existing destinations are
refused; the default is a timestamp/UUID directory under `artifacts/latency/`.
See [`reports/latency-alpha.md`](../reports/latency-alpha.md) for the reproducible
procedure and remaining batch, runtime and provenance prerequisites. The opt-in
`python -m scripts.latency_http` measures a supported single-event request to
an already running local endpoint; it refuses multi-event cases until the team
approves their handling. No service is started by either command.

Uniquement des scripts reproductibles, documentés et revus, lancés depuis la racine du dépôt.

- `contract_examples.py` — génère les exemples JSON de [`docs/contracts/triage-api.md`](../docs/contracts/triage-api.md) en exécutant l'API réelle en mémoire sur `data/samples/` (aucun serveur, aucun réseau). `python scripts/contract_examples.py` affiche les exemples ; `--write` met le document à jour. À relancer après toute modification de l'API ou du rapport.
- `fetch_sources.py` — télécharge ou vérifie les artefacts épinglés de `data/sources/` à partir de leurs manifestes de version (SHA-256 obligatoire, écriture atomique, aucun contenu exécuté). `--check` vérifie hors ligne ; sans option, seuls les fichiers manquants sont téléchargés.
- `generation_smoke.py` — contrôle manuel S4-01 contre un serveur llama.cpp local déjà démarré (`LLM_PROVIDER=llama_cpp python scripts/generation_smoke.py --runs 3` sous Bash). Entrée synthétique, sortie bilingue contrainte, durée et compteurs de tokens par tentative ; code de sortie 1 si une tentative échoue. Ne démarre aucun processus et ne télécharge rien. Voir [`docs/generation/provider.md`](../docs/generation/provider.md).
- `evaluate_report_prompt.py` — évaluation manuelle S4-02 des cinq cas de `tests/generation/evaluation_cases.json` contre le même serveur local déjà démarré. Une ligne JSON de progression par cas, nouveau fichier de résultats unique sous `artifacts/evaluation/` pour chaque campagne, réécrit après chaque cas terminé (une interruption conserve les cas terminés avec `in_progress`, sans reprendre le cas en cours), enregistre le prompt, la sortie validée et les contrôles. `--limit 1` pour chronométrer un cas (environ 4 minutes sur la machine de développement), `--timeout 600` pour dépasser le plafond de 300 s du fournisseur (S4-01) lors d'une évaluation manuelle, `--cooldown 300` pour qu'un dépassement de délai ne fasse pas échouer les cas suivants, `--output` pour choisir un nouveau fichier (une destination existante est refusée). Les résumés CLI exposent la portée et la fin de campagne : `cases_available`, `cases_selected`, `case_count`, `full_suite`, `complete`. Les preuves historiques suivies par Git restent inchangées. Ne démarre aucun processus, ne télécharge rien, ne réessaie jamais. Voir [`docs/evaluation/s4-02-prompt-evaluation.md`](../docs/evaluation/s4-02-prompt-evaluation.md).
