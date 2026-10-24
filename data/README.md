# Données

`samples/` ne doit contenir que des exemples publics, synthétiques et assainis. Les données brutes, privées, contenant de la télémétrie sensible ou des identifiants restent hors Git et sont exclues par `.gitignore`.

Les sources de référence, révisions, licences, formats et chemins prévus sont suivis dans [`manifest.yml`](manifest.yml). Les téléchargements externes vont sous `data/external/`, explicitement ignoré par Git ; les exports normalisés, les chunks, le manifeste d'index et la base ChromaDB vont sous `data/processed/` et restent générés. Les requêtes de smoke test versionnées sont dans [`data/indexing/smoke_queries.yml`](indexing/smoke_queries.yml). L'ingestion MITRE et l'indexation sont documentées dans [`src/knowledge_base/README.md`](../src/knowledge_base/README.md).
