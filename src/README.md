# Code source

Cette arborescence sépare les frontières fonctionnelles de l'application. Le
Sprint 2 ajoute le schéma Pydantic d'alerte normalisée et son parseur Sysmon,
le normaliseur local MITRE ATT&CK Enterprise, puis l'index de connaissances
S2-11 (chunks, embeddings MiniLM, ChromaDB et smoke tests). Aucun service API,
génération de rapport ou interface n'est encore implémenté.

- `ingestion/` : modèles de normalisation et lecture des alertes Sysmon.
- `knowledge_base/` : parsing STIX, provenance, export ATT&CK, chunks, embeddings et index ChromaDB ; les règles Sigma restent `metadata_only` tant que leur YAML n'est pas épinglé.
- `retrieval/` : recherche documentaire future ; les primitives de requête et la provenance sont déjà dans `knowledge_base/indexing/`.
- `generation/` : génération contrôlée de rapports.
- `guardrails/` : validation, sécurité et garde-fous.
- `api/` et `ui/` : intégration future.
