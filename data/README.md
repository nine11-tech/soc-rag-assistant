# Données

`samples/` ne doit contenir que des exemples publics, synthétiques et assainis. Les données brutes, privées, contenant de la télémétrie sensible ou des identifiants restent hors Git et sont exclues par `.gitignore`.

## Arborescence

- [`manifest.yml`](manifest.yml) — catalogue des sources : versions actives, manifestes de version et chemins du pipeline.
- `sources/<source>/<version>/` — artefacts bruts épinglés et leur `manifest.yml`. Les fichiers bruts sont ignorés ; seuls les manifestes, la licence DRL-1.1 et les petits fichiers de provenance sont versionnés.
- `normalized/` — exports JSONL normalisés, générés et ignorés.
- `chunks/` — chunks canoniques ATT&CK et Sigma, générés et ignorés.
- `index/<index-version>/` — index ChromaDB et manifeste générés, ignorés ; `index/ACTIVE.json` (généré localement, ignoré) pointe la version active.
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

## Construire l'index local (clone neuf)

Sur un clone neuf, `data/index/ACTIVE.json` n'existe pas encore et aucun index actif n'est disponible. Exécuter, dans cet ordre :

```bash
python scripts/fetch_sources.py          # sources épinglées + vérification SHA-256
python -m knowledge_base                 # normalisation ATT&CK
python -m knowledge_base.sigma           # normalisation Sigma
python -m knowledge_base.indexing        # chunks + embeddings + index + smoke tests
```

Le build crée `data/index/<index-version>/` et `data/index/ACTIVE.json`. Ces artefacts restent hors Git ; seuls le code, les manifestes et les requêtes de smoke test sont versionnés.

## État de la migration (2026-10-26)

Le pipeline lit désormais `data/sources/`, `data/normalized/`, `data/chunks/` et `data/index/`. L'index actif est pointé par `index/ACTIVE.json`, généré localement et ignoré par Git ; les versions précédentes restent sous `data/index/` pour le rollback. Les anciens emplacements `data/external/` et `data/processed/` sont conservés jusqu'à validation par l'équipe : ne les supprimez pas encore. Le plan complet et le rapport sont dans [`docs/architecture/dataset-layout-migration.md`](../docs/architecture/dataset-layout-migration.md) et [`dataset-migration-report.md`](../docs/architecture/dataset-migration-report.md).
