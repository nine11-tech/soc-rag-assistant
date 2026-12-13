# Scripts

Uniquement des scripts reproductibles, documentés et revus, lancés depuis la racine du dépôt.

- `build_gold_benchmark.py` — construit `data/benchmark/gold-v1.jsonl` à partir du benchmark S2-07 (S2-09).
- `check_claim_annotations.py` — valide le fichier d'annotations d'affirmations S5-02 (`reports/claim-annotations.csv`).
- `contract_examples.py` — génère les exemples JSON de [`docs/contracts/triage-api.md`](../docs/contracts/triage-api.md) en exécutant l'API réelle en mémoire sur `data/samples/` (aucun serveur, aucun réseau). `python scripts/contract_examples.py` affiche les exemples ; `--write` met le document à jour. À relancer après toute modification de l'API ou du rapport.
- `evaluate_report_prompt.py` — évaluation manuelle S4-02 des cinq cas de `tests/generation/evaluation_cases.json` contre le même serveur local déjà démarré. Une ligne JSON de progression par cas, nouveau fichier de résultats unique sous `artifacts/evaluation/` pour chaque campagne, réécrit après chaque cas terminé (une interruption conserve les cas terminés avec `in_progress`, sans reprendre le cas en cours), enregistre le prompt, la sortie validée et les contrôles. `--limit 1` pour chronométrer un cas (environ 4 minutes sur la machine de développement), `--timeout 600` pour dépasser le plafond de 300 s du fournisseur (S4-01) lors d'une évaluation manuelle, `--cooldown 300` pour qu'un dépassement de délai ne fasse pas échouer les cas suivants, `--output` pour choisir un nouveau fichier (une destination existante est refusée). Les résumés CLI exposent la portée et la fin de campagne : `cases_available`, `cases_selected`, `case_count`, `full_suite`, `complete`. Les preuves historiques suivies par Git restent inchangées. Ne démarre aucun processus, ne télécharge rien, ne réessaie jamais. Voir [`docs/evaluation/s4-02-prompt-evaluation.md`](../docs/evaluation/s4-02-prompt-evaluation.md).
- `fetch_sources.py` — télécharge ou vérifie les artefacts épinglés de `data/sources/` à partir de leurs manifestes de version (SHA-256 obligatoire, écriture atomique, aucun contenu exécuté). `--check` vérifie hors ligne ; sans option, seuls les fichiers manquants sont téléchargés.
- `generate_scenario_reports.py` — enregistre des rapports S4-03 réels pour la revue de formulation S4-05.
- `generation_smoke.py` — contrôle manuel S4-01 contre un serveur llama.cpp local déjà démarré (`LLM_PROVIDER=llama_cpp python scripts/generation_smoke.py --runs 3` sous Bash). Entrée synthétique, sortie bilingue contrainte, durée et compteurs de tokens par tentative ; code de sortie 1 si une tentative échoue. Ne démarre aucun processus et ne télécharge rien. Voir [`docs/generation/provider.md`](../docs/generation/provider.md).
- `probe_compact_generation.py` — sonde manuelle à requête unique ; jamais utilisée par l'API ni par les tests hors ligne.
- `real_api_entrypoint.py` — consomme le garde de démarrage persistant du déploiement avant de lancer l'API.
- `real_ingress.py` — relaie les deux ports TCP publiés vers des services fixes du bridge backend.
- `real_prepare.py` — vérifie les ressources locales du déploiement et prépare des volumes neufs sans accès réseau.
- `real_runtime.sh` — cycle de vie (`start`, `status`, `shutdown`, `recover`) de l'unique projet réel sur le démon Docker local en mode rootful. Voir [`docs/runbooks/real-deployment.md`](../docs/runbooks/real-deployment.md).
- `retrieval_baseline.py` — baseline S3-02 : recherche par identifiant exact, lexicale, dense et hybride.
- `retrieval_preflight.py` — enregistre les bloquants S3-11 et les empreintes des entrées figées sans lancer de fausse campagne.
- `run_benchmark.py` — valide les entrées du benchmark S5-09 et enregistre des exécutions de développement hors ligne.
- `scenario_integrity.py` — vérification des sources en lecture seule et instantanés d'entrées JSON lus une seule fois.
