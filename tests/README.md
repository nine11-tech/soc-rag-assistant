# Tests

`test_api.py` vérifie le squelette FastAPI avec le pipeline factice (santé, contrat de rapport, rejet des identifiants MITRE invalides et des alertes trop grandes ou trop imbriquées, approbation analyste obligatoire). `api/test_invalid_inputs.py` vérifie les contrôles d'entrée (S4-10) : JSON invalide, tailles, profondeur, type de contenu, délai, format unique des erreurs sans écho de la requête, et absence de toute action automatique. Lancer `pytest -v` depuis la racine du dépôt.

Le benchmark de 20 alertes et son protocole sont décrits dans `docs/evaluation/` ; aucune exécution ni résultat n'est encore disponible.
