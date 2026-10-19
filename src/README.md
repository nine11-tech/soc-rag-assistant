# Code source

Le Sprint 2 contient le normaliseur local MITRE ATT&CK Enterprise dans [`knowledge_base/`](knowledge_base/README.md). Il exporte des techniques et sous-techniques validées en JSONL ; il ne calcule pas d'embeddings et n'implémente ni recherche ni application RAG.

- `ingestion/` : réception et lecture des alertes.
- `knowledge_base/` : parsing STIX, provenance et export ATT&CK ; intégration Sigma à venir après sélection de règles.
- `retrieval/` : recherche documentaire future.
- `generation/` : génération contrôlée de rapports.
- `guardrails/` : validation, sécurité et garde-fous.
- `api/` et `ui/` : intégration future.
