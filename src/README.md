# Code source

Cette arborescence sépare les frontières fonctionnelles de l'application. Le
premier module validé est le schéma d'alerte normalisée du ticket S2-03.

- `ingestion/` : modèles de normalisation, puis réception et lecture des alertes.
- `knowledge_base/` : préparation des connaissances MITRE/Sigma.
- `retrieval/` : recherche documentaire future.
- `generation/` : génération contrôlée de rapports.
- `guardrails/` : validation, sécurité et garde-fous.
- `api/` et `ui/` : intégration future.
