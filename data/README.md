# Données

`samples/` ne doit contenir que des exemples publics, synthétiques et assainis. Les données brutes, privées, contenant de la télémétrie sensible ou des identifiants restent hors Git et sont exclues par `.gitignore`.

## Arborescence

- [`manifest.yml`](manifest.yml) — catalogue des sources : versions actives, manifestes de version et chemins du pipeline.
- `sources/<source>/<version>/` — artefacts bruts épinglés et leur `manifest.yml`. Les fichiers bruts sont ignorés ; seuls les manifestes, la licence DRL-1.1 et les petits fichiers de provenance sont versionnés.
- `normalized/` — exports JSONL normalisés, générés et ignorés.
- `chunks/` — chunks canoniques ATT&CK et Sigma, générés et ignorés.
- `index/<index-version>/` — index ChromaDB et manifeste générés, ignorés ; [`index/ACTIVE.json`](index/ACTIVE.json) pointe la version active.
- [`indexing/smoke_queries.yml`](indexing/smoke_queries.yml) — requêtes de smoke test versionnées.
- `external/` et `processed/` — anciens emplacements conservés pendant la migration (ignorés) pour le rollback.

## Acquisition des sources

```bash
# Télécharge les fichiers manquants, vérifie chaque SHA-256 puis publie atomiquement
python scripts/fetch_sources.py

# Vérifie les fichiers déjà présents, sans réseau
python scripts/fetch_sources.py --check
```

Le script lit les manifestes de version, ne fait aucun `git clone` et n'exécute jamais le contenu téléchargé (YAML Sigma traité comme des données). Une erreur de checksum supprime le fichier temporaire et ne remplace pas la destination.

## Migration en cours

Le pipeline lit encore `data/external/` et `data/processed/` par défaut. Les copies vérifiées sous `data/sources/` sont prêtes pour les phases suivantes ; ne supprimez pas les anciens fichiers avant la validation du nouvel index. Le plan complet est dans [`docs/architecture/dataset-layout-migration.md`](../docs/architecture/dataset-layout-migration.md).
