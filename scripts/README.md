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

- `build_gold_benchmark.py` — construit `data/benchmark/gold-v1.jsonl` à partir du benchmark S2-07 (S2-09).
- `check_claim_annotations.py` — valide le fichier d'annotations d'affirmations S5-02 (`reports/claim-annotations.csv`).
- `contract_examples.py` — génère les exemples JSON de [`docs/contracts/triage-api.md`](../docs/contracts/triage-api.md) en exécutant l'API réelle en mémoire sur `data/samples/` (aucun serveur, aucun réseau). `python scripts/contract_examples.py` affiche les exemples ; `--write` met le document à jour. À relancer après toute modification de l'API ou du rapport.
- `copy_minilm_cache.sh` — copie le cache MiniLM extrait (`onnx`) du cache ChromaDB par défaut vers le cache du déploiement réel, refuse une destination existante, ne supprime rien, puis vérifie la copie (`diff -r`, `sha256sum -c` des six fichiers). Code non nul et ligne `Stop:` en cas d'échec. Premier maillon de la chaîne `&&` de [`docs/runbooks/real-deployment.md`](../docs/runbooks/real-deployment.md#provision-build-and-start).
- `evaluate_report_prompt.py` — évaluation manuelle S4-02 des cinq cas de `tests/generation/evaluation_cases.json` contre le même serveur local déjà démarré. Une ligne JSON de progression par cas, nouveau fichier de résultats unique sous `artifacts/evaluation/` pour chaque campagne, réécrit après chaque cas terminé (une interruption conserve les cas terminés avec `in_progress`, sans reprendre le cas en cours), enregistre le prompt, la sortie validée et les contrôles. `--limit 1` pour chronométrer un cas (environ 4 minutes sur la machine de développement), `--timeout 600` pour dépasser le plafond de 300 s du fournisseur (S4-01) lors d'une évaluation manuelle, `--cooldown 300` pour qu'un dépassement de délai ne fasse pas échouer les cas suivants, `--output` pour choisir un nouveau fichier (une destination existante est refusée). Les résumés CLI exposent la portée et la fin de campagne : `cases_available`, `cases_selected`, `case_count`, `full_suite`, `complete`. Les preuves historiques suivies par Git restent inchangées. Ne démarre aucun processus, ne télécharge rien, ne réessaie jamais. Voir [`docs/evaluation/s4-02-prompt-evaluation.md`](../docs/evaluation/s4-02-prompt-evaluation.md).
- `fetch_sources.py` — télécharge ou vérifie les artefacts épinglés de `data/sources/` à partir de leurs manifestes de version (SHA-256 obligatoire, écriture atomique, aucun contenu exécuté). `--check` vérifie hors ligne ; sans option, seuls les fichiers manquants sont téléchargés.
- `generate_scenario_reports.py` — enregistre des rapports S4-03 réels pour la revue de formulation S4-05.
- `generation_smoke.py` — contrôle manuel S4-01 contre un serveur llama.cpp local déjà démarré (`LLM_PROVIDER=llama_cpp python scripts/generation_smoke.py --runs 3` sous Bash). Entrée synthétique, sortie bilingue contrainte, durée et compteurs de tokens par tentative ; code de sortie 1 si une tentative échoue. Ne démarre aucun processus et ne télécharge rien. Voir [`docs/generation/provider.md`](../docs/generation/provider.md).
- `probe_compact_generation.py` — sonde manuelle à requête unique ; jamais utilisée par l'API ni par les tests hors ligne.
- `real_api_entrypoint.py` — consomme le garde de démarrage persistant du déploiement avant de lancer l'API.
- `real_ingress.py` — relaie les deux ports TCP publiés vers des services fixes du bridge backend.
- `real_prepare.py` — vérifie les ressources locales du déploiement et prépare des volumes neufs sans accès réseau.
- `real_runtime.sh` — cycle de vie (`start`, `status`, `shutdown`, `recover`) de l'unique projet réel sur le démon Docker local en mode rootful. Voir [`docs/runbooks/real-deployment.md`](../docs/runbooks/real-deployment.md).
- `retest.sh` — retest S5-13 (#54) hors ligne : groupes A à F (pytest) dans l'image du projet, groupe G (`pip check`, `ruff`, `mypy`) dans l'image outils, toujours avec `--network none`. Images obligatoires (`--image`, `--tools-image`, résolues en ID), `--out` hors du dépôt, arbre vierge, y compris fichiers ignorés ; dépôt monté en lecture seule. Continue après un échec et sort en non nul. Voir [`reports/retest-log.md`](../reports/retest-log.md).
- `retrieval_baseline.py` — baseline S3-02 : recherche par identifiant exact, lexicale, dense et hybride.
- `retrieval_preflight.py` — enregistre les bloquants S3-11 et les empreintes des entrées figées sans lancer de fausse campagne.
- `run_benchmark.py` — exécution S5-09 des 20 cas de `data/benchmark/` (runs de développement). `--validate-only` vérifie les entrées contre le commit Git épinglé ; `--check-evidence-mapping` vérifie, hors ligne, la table de correspondance des preuves et affiche les nombres prévus, éligibles et bloqués ; `--fixture FICHIER` rejoue des réponses hors ligne ; `--endpoint http://127.0.0.1:8000` envoie chaque cas éligible à `POST /analyze` d'une API locale (adresse IP de bouclage uniquement, httpx sans proxy ni redirection, une seule tentative). `--timeout` est une échéance sur toute l'opération (connexion, en-têtes et attente de chaque fragment du corps), à régler au-dessus de `ANALYZE_TIMEOUT_SECONDS`. Les modes `--fixture` et `--endpoint` exigent `--inputs-are-synthetic`, et `--endpoint` exige aussi `--confirm-live-endpoint`. Requête conforme au contrat (§2.3), inchangé : un seul objet `alert`, l'événement Sysmon du cas converti par `ingestion.sysmon` et envoyé en `source: "normalized"` ; ni contexte analyste, ni référence, ni étiquette gold. Cette conversion ne garde que les champs normalisés : [`docs/evaluation/s5-09-evidence-mapping.json`](../docs/evaluation/s5-09-evidence-mapping.json) décrit, pour chaque cas, les champs envoyés et les champs omis ; chaque entrée est liée au fichier de référence du cas (chemin et SHA-256) et à sa valeur `min_evidence` de `manifest.csv`, et la table au commit de base épinglé. Le runner refuse une table périmée (changement de conversion, de référence, de `min_evidence` ou de commit de base). Le classement des preuves essentielles a été revu par des personnes ; le code vérifie seulement sa cohérence et sa fraîcheur, pas qu'il est complet ni sémantiquement juste. Un cas est bloqué avant tout envoi, enregistré avec zéro requête et jamais compté comme tenté : plusieurs événements (`multi_event_unsupported_by_contract`, décision d'équipe) ou preuve essentielle omise (`essential_evidence_not_transmissible`). La répartition actuelle est dans [`docs/evaluation/s5-09-evidence-inventory.md`](../docs/evaluation/s5-09-evidence-inventory.md) ; un run la recalcule depuis la table. `manifest.json` liste la décision et les champs omis de chaque cas ; `metrics.json` donne les compteurs (prévus, bloqués par motif, éligibles, `client_request_started`, `response_headers_received`, `no_response_headers`, `connect_failed`, résultats enregistrés, succès, interruption). Ce sont des signaux du client httpx (event hooks) : le client a démarré la requête, des en-têtes de réponse HTTP sont arrivés, aucun en-tête n'est arrivé, ou aucune connexion n'a été ouverte. Aucun ne prouve que `/analyze` a traité la requête ni qu'un modèle a été appelé (un 413, 415 ou 422 des contrôles d'entrée a aussi des en-têtes), et les octets de requête construits ne prouvent jamais un envoi. Un cas interrompu ne compte comme tenté que si l'adaptateur a été appelé pour lui. Sorties sous `artifacts/evaluation/<run_id>/` (ignoré par Git) : `manifest.json`, `executions.jsonl`, `metrics.json`, un dossier par cas en mode endpoint (`request.json`, `response-body.bin`, `response-meta.json`, `report.json` si le rapport est valide ; les corps non-200 et partiels sont gardés tels quels, `response_complete` n'est vrai qu'après une lecture complète) et `SHA256SUMS` (octets exacts). `--export-run DOSSIER` vérifie `SHA256SUMS` puis copie le run dans `reports/evaluation-runs/<run_id>/`, là où lit `check_claim_annotations.py` (#43) ; rien n'est ajouté à Git ni commité : publier ou non les résultats reste une décision d'équipe. Ce n'est pas encore un run évalué : celui-ci attend le gel S5-01 (#134) et les approbations #64 ; le contrôle complet d'identité et des empreintes du runtime reste à faire. Tests hors ligne : `tests/test_run_benchmark.py` et `tests/test_run_benchmark_endpoint.py` (httpx.MockTransport et API factice en mémoire via httpx.ASGITransport).
- `scenario_integrity.py` — vérification des sources en lecture seule et instantanés d'entrées JSON lus une seule fois.

### Per-case benchmark retrieval capture

Add `--capture-retrieval` to an authorized loopback endpoint run to collect the
API's one-shot retrieval traces. Capture mode is supported on Linux only; on
other platforms the runner refuses it rather than skip its checks. The offline
tests drive capture through a fake and patch only that platform guard.

Capture uses the local Docker socket and the existing `soc-rag-assistant-real`
API and ingress containers. The endpoint must match the ingress HTTP port
publication, and the API image must declare its deployed Git commit in
`org.opencontainers.image.revision`. Enable the existing real API capture hook
before the authorized run. The runner arms a fresh key in the API container's
private `/tmp/soc-e2e-<key>` directory for each eligible case and sends it with
`X-SOC-E2E-Capture`. It reads the completed trace from that same directory once,
removes the directory, and never retries the analysis request. The operator
should stop the authorized stack when finished.

Attribution is by exclusive access, not by a cryptographic request binding: the
server trace carries no request identity. A capture run needs exclusive use of
the loopback endpoint and of the container's capture area: one runner, one
request at a time, no other client. The runner enforces what it can. It holds an
atomic lock (`/tmp/soc-benchmark-capture.lock` in the API container, holding the
run ID and process ID) for the whole run and refuses to start while it exists;
the lock is removed on normal exit and on interruption. It refuses to arm a case
while any other `soc-e2e-*` directory is present (`stale_capture_present`), and
after the request it accepts a trace only if its own directory is the only one
(`unexpected_trace_count` otherwise). Each record says
`attribution: "exclusive_access"`.

Each case that reaches arming gets `<run_dir>/retrieval/<case_id>/retrieval.json`
with `case_id`, `run_id`, `deployed_commit`, `runner_commit`, `attribution`,
`capture_status` (`captured`, `missing`, `invalid`, `error` or `arming_failed`)
and `reason`. A captured record includes `gate` (`sufficient` and the bilingual
`reason` when present), ranked `references` (`rank`, `id`, `score`, `type`), and
`selected_reference_ids`. Insufficient-evidence decisions count as captured.
When the capture is unavailable, `gate`, `references` and
`selected_reference_ids` are `null`; `[]` means a captured trace with no entries.
A repeated read, a wrong case marker or an inconsistent claim state is invalid.

The capture files are inside the run directory, so `SHA256SUMS` covers their
exact bytes and `--export-run` copies them. `metrics.json` also lists each one
(`retrieval_capture_files`: relative path and SHA-256), and verification and
export fail if a capture file is missing, extra or changed.

An arming failure is recorded with status `arming_failed`: the HTTP adapter is
never entered and the case is not counted in `attempted_cases`. `metrics.json`
separates `case_states` (`blocked`, `arming_failed`, `adapter_attempted`,
`not_reached_interrupted`; they add up to the planned cases), client-observed
`http_states` for attempted cases (`http_response`, `http_timeout`,
`http_connection_error`, `http_no_response`, `http_not_started`,
`http_interrupted`), and `not_attempted_case_ids` by reason. After an
interruption every eligible case not reached is listed as
`not_reached_interrupted`. Without the flag, eligible outcomes have
`retrieval_capture: "not_enabled"` and retain the existing retrieval fields.
Capture is available for development runs and does not score retrieval recall.
