# Code source

Cette arborescence réserve les frontières prévues pour l'application. Seul `api/` contient du code exécutable pour l'instant : un squelette FastAPI avec un pipeline factice.

- `ingestion/` : réception et lecture des alertes.
- `knowledge_base/` : préparation des connaissances MITRE/Sigma.
- `retrieval/` : recherche documentaire future.
- `generation/` : génération contrôlée de rapports.
- `guardrails/` : validation, sécurité et garde-fous.
- `api/` : API FastAPI (`main.py`), contrat de rapport v0 (`schemas.py`) et interface de pipeline avec `FakePipeline` (`pipeline.py`).
- `ui/` : intégration future.
