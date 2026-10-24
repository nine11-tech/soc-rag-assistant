# Architecture — état Sprint 2

Le flux complet reste conceptuel : ingestion d'alerte, normalisation, recherche dans les sources approuvées, génération ancrée, validation déterministe, rapport structuré et revue humaine. Le Sprint 2 ajoute un composant isolé de préparation du corpus : lecture locale de MITRE ATT&CK Enterprise STIX 2.1, normalisation déterministe des techniques et export JSONL traçable.

Le composant de connaissances n'embarque ni embeddings ni recherche vectorielle. La granularité de découpage et le schéma de métadonnées des futurs chunks sont définis dans [knowledge-index.md](knowledge-index.md). Les choix détaillés (modèle, magasin vectoriel, schémas d'échange et contrôle d'accès) restent soumis à validation ; voir [ADR-001](../decisions/ADR-001-cadrage.md) et le [manifeste](../../data/manifest.yml).
