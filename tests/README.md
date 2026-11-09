# Tests

Les tests unitaires accompagnent chaque fonctionnalité. Les fixtures sous
`tests/fixtures/` doivent rester publiques ou synthétiques et assainies.
Pour tout lancer depuis la racine du dépôt :
`pip install -r requirements.txt -r requirements-dev.txt` puis `pytest -v`.

Aucun test ne peut bloquer indéfiniment (revue #76) : si un test dure plus de 60 s, pytest affiche la pile de chaque thread (`faulthandler_timeout` dans `pyproject.toml`) ; après 300 s, `tests/conftest.py` affiche de nouveau les piles et arrête la série (code 1), y compris si des threads restent actifs à la fin. Limite réglable avec `TEST_HARD_STOP_SECONDS`. Vérifié par `test_hang_guard.py`.

API et interface : `test_api.py` vérifie le squelette FastAPI avec le pipeline factice (santé, contrat de rapport, rejet des identifiants MITRE invalides et des alertes trop grandes ou trop imbriquées, approbation analyste obligatoire). `api/test_invalid_inputs.py` vérifie les contrôles d'entrée (S4-10) : JSON invalide, tailles, profondeur, type de contenu, délai, format unique des erreurs sans écho de la requête, et absence de toute action automatique. `api/test_retrieve.py` vérifie `POST /retrieve` (S3-07) : résultats classés et déterministes, erreurs 4xx explicites, règles du corpus factice (vrais identifiants ATT&CK, règles Sigma visiblement factices, liens officiels) et cohérence avec les sources des rapports. `api/test_normalized_alerts.py` vérifie le format `source: "normalized"` (S2-03) avec les fixtures de Khalid (valide, incomplète, invalide), sans modifier son modèle, et qu'aucun fichier de `src/api/` n'importe `src.ingestion`. `contracts/test_triage_api_doc.py` vérifie que chaque exemple JSON du contrat (`docs/contracts/triage-api.md`) passe les modèles Pydantic et correspond encore au code (S2-12).

Les tests du normaliseur ATT&CK utilisent un fixture STIX explicitement
synthétique : `python -m unittest discover -s tests -p 'test_knowledge_base_ingest.py' -v`.

Le ticket S2-03 fournit trois fixtures d'alerte normalisée : valide, incomplète
et invalide. Elles vérifient la distinction entre données absentes et données
malformées.

Le parseur Sysmon utilise des fixtures synthétiques et se teste avec
`python -m unittest discover -s tests -p 'test_sysmon_parser.py' -v`.

Le pipeline de données possède ses propres tests hors ligne :
`test_sources.py` (manifestes de version, URLs, SHA-256, fetch atomique),
`test_sigma_normalize.py` (normalisation des cinq règles, champs et provenance,
erreurs de condition/champ/hash), `test_knowledge_chunks.py` (schéma v2,
découpage Sigma, footer et détection), `test_knowledge_index.py` (index versionné,
pointeur actif, rollback, smoke tests avec embedder déterministe) et
`test_paths.py` (chemins et règles Git). Les fixtures Sigma synthétiques sont
dans `tests/sigma_fixtures.py` ; aucun test ne télécharge de modèle ni de données.

Mêmes contrôles que la CI (job `quality` de `.github/workflows/checks.yml`) ;
la commande Docker équivalente, avec l'image épinglée, est dans `infra/README.md` :

```bash
pip check
pytest -q
ruff check src tests scripts
ruff format --check
mypy src tests
```

CI et processus de PR (S2-13) : `test_ci_workflow.py` lit les workflows sans
rien lancer et vérifie que chaque action est épinglée par SHA de commit (version
en commentaire), que le jeton est en lecture seule, que chaque job a un délai,
que le job `quality` utilise l'image du `Dockerfile` et lance exactement la
commande locale de `infra/README.md`, que les commandes documentées donnent les
digests complets, et que `compose-health` fait le test de fumée `POST /analyze`.

Le benchmark de 20 alertes et son protocole sont décrits dans
`docs/evaluation/` ; aucune exécution ni résultat officiel n'est encore
disponible.
