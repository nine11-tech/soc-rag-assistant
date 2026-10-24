# Données

`samples/` ne doit contenir que des exemples publics, synthétiques et assainis. Les données brutes, privées, contenant de la télémétrie sensible ou des identifiants restent hors Git et sont exclues par `.gitignore`.

Les sources de référence, révisions, licences, formats et chemins prévus sont suivis dans [`manifest.yml`](manifest.yml). Les téléchargements externes vont sous `data/external/`, explicitement ignoré par Git ; les exports normalisés vont sous `data/processed/` et restent générés. L'ingestion MITRE est documentée dans [`src/knowledge_base/README.md`](../src/knowledge_base/README.md).
