# Tests

`test_api.py` vérifie le squelette FastAPI avec le pipeline factice (santé, contrat de rapport, rejet des identifiants MITRE invalides et des alertes trop grandes ou trop imbriquées, approbation analyste obligatoire). Lancer `pytest -v` depuis la racine du dépôt.

Le benchmark de 20 alertes et son protocole sont décrits dans `docs/evaluation/` ; aucune exécution ni résultat n'est encore disponible.
