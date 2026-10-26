# ADR-002 — Magasin vectoriel et modèle d'embedding de l'index de connaissances

| Élément | Valeur |
| --- | --- |
| Statut | **Implémenté localement** (index v2, Sigma `full`) ; validation de l'encadrant en attente |
| Date | 2026-10-26 |
| Auteur | Abdelhak Ait Kadir (Data / ML) |
| Tickets | S2-10 (contrat de chunks), S2-11 (indexation et récupération) |
| Dépendances | S2-05 (règles Sigma vérifiées), S2-06 (corpus ATT&CK normalisé) |
| Remplace | La décision laissée ouverte dans [ADR-001](ADR-001-cadrage.md) §1 et dans le [README](../../README.md) |

## 1. Contexte

S2-10 a fixé la granularité, les métadonnées et l'interdiction de troncature, mais a laissé ouverts le magasin vectoriel, le modèle d'embedding et le tokenizer. S2-11 doit indexer un sous-ensemble contrôlé du corpus et démontrer que les techniques cibles sont récupérables avec leur provenance.

Contraintes observées dans l'environnement de développement :

- WSL2 x86_64, Python 3.14, sans Docker ni Ollama ;
- corpus ATT&CK Enterprise v20.0 : 706 records actifs, dont 479 sous-techniques ;
- cinq règles Sigma vérifiées, YAML épinglés et vérifiés par SHA-256 au commit `f0833298…` ;
- aucune clé d'API d'embedding et aucune télémétrie privée autorisée dans l'index.

## 2. Décision

### 2.1 Magasin vectoriel : ChromaDB persistant local

- **ChromaDB 1.5.9**, `PersistentClient`, sans serveur ni conteneur.
- Une **collection par `index_version`**, configurée en distance **cosine**.
- Embeddings **précalculés** et fournis à Chroma ; Chroma ne calcule pas les vecteurs.
- Les métadonnées scalaires restent filtrables ; les listes et objets (tactiques, logsource, champs, limitations) sont sérialisés en JSON dans les métadonnées pour ne perdre aucune provenance.
- Chaque build écrit `data/index/<index-version>/manifest.json` et `data/index/<index-version>/chroma/`.
- `data/index/ACTIVE.json` est le **pointeur actif**, généré localement par le build et ignoré par Git : il nomme la version, le répertoire, la collection et le statut.
- L'`index_version` est **adressé par contenu** (hash des chunks, sources, schéma et configuration d'embedding), pas par horodatage.
- Un build écrit dans `data/index/.tmp-*`, exécute les smoke tests, puis renomme le répertoire et remplace `ACTIVE.json` atomiquement. Les versions précédentes restent en lecture pour rollback.

### 2.2 Modèle d'embedding : MiniLM ONNX local

- **`all-MiniLM-L6-v2`**, 384 dimensions, fenêtre de **256 tokens**, embeddings normalisés.
- Fourni par **ChromaDB** (`chromadb.utils.embedding_functions.ONNXMiniLM_L6_V2`), exécuté localement par ONNX Runtime.
- Le tokenizer du modèle est utilisé pour **mesurer et découper** le contenu ; aucune troncature silencieuse.
- Le modèle est téléchargé une fois (~80 Mo) dans le cache Chroma de l'utilisateur ; aucun identifiant n'est requis.

### 2.3 Découpage token-aware

- Un chunk est découpé aux frontières de paragraphes, de phrases, puis de propositions (point-virgule, deux-points, tiret cadratin, virgule) si une phrase seule dépasse la fenêtre.
- Chaque partie répète l'ID, le titre et la source ; `chunk_part` et `chunk_count` sont renseignés.
- Les chunks Sigma sont en mode `full` : la logique de détection est découpée aux frontières de sélections/filtres de premier niveau, puis, si nécessaire, aux frontières d'éléments de liste, en répétant la clé de sélection et la condition. Aucune logique n'est tronquée ni résumée.
- Si aucun découpage valide n'existe, le build échoue.

## 3. Alternatives examinées

| Alternative | Avantages | Raisons du rejet pour S2-11 |
| --- | --- | --- |
| Qdrant | Bonne mise à l'échelle, filtrage riche, adapté à un service multi-utilisateur | Aucun Docker installé ; le mode local télécharge un binaire ; un serveur relève d'un ticket d'infrastructure. L'interface `VectorIndex` permet d'ajouter un adaptateur sans réécrire le chunking. |
| `sentence-transformers` + PyTorch | Écosystème large, modèles variés | Dépendance très lourde (PyTorch ~900 Mo) sans gain mesurable pour 2 035 chunks et une démonstration locale. |
| API d'embedding distante | Modèles récents, pas de calcul local | Aucune clé disponible, coût et confidentialité à documenter ; le corpus et les tests doivent rester reproductibles hors ligne. |
| Embedding déterministe par hachage | Aucune dépendance, tests rapides | Non sémantique : l'acceptation « techniques retrouvées par requête » ne serait pas réellement satisfaite. Il reste réservé aux tests unitaires. |

## 4. Justification

- **Simplicité d'exploitation** : un seul processus Python, pas de serveur, de port ni de conteneur ; adapté à un poste de développement WSL2.
- **Périmètre** : 2 035 chunks est un volume faible ; les performances de ChromaDB local sont suffisantes.
- **Reproductibilité** : versions épinglées (`chromadb==1.5.9`, `tokenizers==0.23.3`), modèle local, checksums des sources dans le manifeste.
- **Provenance** : ChromaDB conserve les métadonnées par chunk ; les smoke tests vérifient `source_id`, `source_version`, `source_url`, `source_sha256` et `content_sha256` pour chaque correspondance attendue.
- **Absence de troncature** : le tokenizer MiniLM est réutilisé pour le comptage, ce qui rend la fenêtre de 256 tokens explicite et testable.

## 5. Conséquences

- Le build du 2026-10-26 produit **2 035 chunks** : 1 994 parties ATT&CK et 41 parties Sigma (SC-01 4, SC-02 14, SC-03 5, SC-04 3, SC-05 15). Les comptes exacts et les statistiques de tokens sont dans le manifeste, pas figés dans l'ADR.
- Le premier build télécharge le modèle (~80 Mo) ; le build complet a pris environ 3 minutes de CPU dans l'environnement de développement.
- Les artefacts (`data/sources/`, `data/normalized/`, `data/chunks/`, `data/index/<version>/`) et le pointeur `ACTIVE.json` restent **hors Git** ; seuls le code, les schémas, les manifestes, les requêtes de smoke test et la documentation sont versionnés.
- Sur un clone neuf, aucun index actif n'existe : exécuter `scripts/fetch_sources.py`, les deux normalisations puis `python -m knowledge_base.indexing` pour créer l'index et `ACTIVE.json`.
- Un changement de modèle, de tokenizer, de schéma de chunk ou de version de source impose un nouvel `index_version` et une ré-embedding complète. Les résultats de benchmark ne sont comparables qu'à versions identiques, conformément à [knowledge-index.md](../architecture/knowledge-index.md) §8.4.
- Aucun contrôle d'accès, service API ou interface n'est fourni. L'index est local et mono-utilisateur ; le moindre privilège reste à concevoir pour les tickets suivants.
- Les cinq règles Sigma sont indexées en `full`, avec leur logique de détection, leurs faux positifs et leurs références.

## 6. Validation S2-11

Le build réel et les smoke tests sont consignés dans `data/index/idx-aad2587e22047acd/manifest.json` (généré, non versionné) et pointés par `data/index/ACTIVE.json` (généré localement). Au 2026-10-26 :

- 16/16 requêtes passent : 5 techniques ATT&CK, 5 règles Sigma, 5 requêtes de logique de détection Sigma et 1 contrôle négatif ;
- chaque correspondance attendue expose une provenance complète, `content_completeness: full` et `rule_content_sha256` ;
- `pytest` : 547 tests réussis, 4 sous-tests, aucun skip ; `ruff`, `ruff format` et `mypy` sans erreur.

Les requêtes sont versionnées dans [`data/indexing/smoke_queries.yml`](../../data/indexing/smoke_queries.yml).

## 7. Réévaluation

Réexaminer cet ADR si :

- l'index doit servir plusieurs utilisateurs ou un service HTTP (Qdrant ou serveur Chroma) ;
- le benchmark montre que MiniLM ne retrievait pas assez précisément les techniques cibles ;
- le volume dépasse largement quelques dizaines de milliers de chunks ;
- le volume de logique Sigma augmente au point qu'un modèle à fenêtre plus large devient nécessaire ;
- une validation de l'encadrant impose un autre magasin ou modèle.

## 8. Références

- [Contrat de chunks et métadonnées](../architecture/knowledge-index.md)
- [Schéma JSON du chunk](../schemas/knowledge-chunk.schema.json)
- [Procédure d'indexation](../../src/knowledge_base/README.md)
- [Requêtes de smoke test](../../data/indexing/smoke_queries.yml)
- [ADR-001 — cadrage](ADR-001-cadrage.md)
