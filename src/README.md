# Code source

Cette arborescence sépare les frontières fonctionnelles de l'application. Le
Sprint 2 ajoute le schéma Pydantic d'alerte normalisée et son parseur Sysmon,
ainsi que le normaliseur local MITRE ATT&CK Enterprise. Ce dernier exporte des
techniques et sous-techniques validées en JSONL ; il ne calcule pas
d'embeddings et n'implémente ni recherche ni application RAG.

- `ingestion/` : modèles de normalisation et lecture des alertes Sysmon.
- `knowledge_base/` : parsing STIX, provenance et export ATT&CK ; intégration Sigma à venir après sélection de règles.
- `retrieval/` : recherche documentaire future.
- `generation/` : génération contrôlée de rapports.
- `guardrails/` : validation, sécurité et garde-fous.
- `api/` et `ui/` : intégration future.
