# Réorganisation du pipeline de données — plan de migration

| Élément | Valeur |
| --- | --- |
| Projet | SOC Assistant avec RAG et MITRE ATT&CK |
| Ticket | Réorganisation du dataset Sprint 2 (numéro à confirmer) |
| Branche | `feature/dataset-layout-v2` — contient S2-10 et S2-11, remplace leurs PR ; une seule PR vers `dev` après la phase 7 |
| Version | 0.1 — 2026-10-26 |
| Statut | Décisions verrouillées ; implémentation par phases |
| Responsable | Data / ML |

## 1. Objet et périmètre

Ce document fixe la migration du pipeline de connaissances existant vers une
arborescence reproductible et versionnée pour MITRE ATT&CK Enterprise et les
règles Sigma sélectionnées. Il ne crée pas une seconde implémentation : il
réutilise et adapte `src/knowledge_base/ingest.py` et
`src/knowledge_base/indexing/`.

Il couvre :

- l'acquisition et le stockage des sources brutes épinglées ;
- la normalisation Sigma, absente aujourd'hui ;
- le découpage, les embeddings et l'index ChromaDB ;
- les smoke tests, la provenance et les règles Git ;
- la compatibilité, le rollback et les critères de vérification.

Il ne couvre pas : la génération de rapports, l'API, l'interface, le benchmark
des 20 alertes, ni un moteur d'évaluation Sigma.

## 2. Décisions verrouillées

| ID | Décision | Conséquence |
| --- | --- | --- |
| D-01 | **Découper la logique Sigma aux frontières de sélections/filtres**, en répétant l'en-tête et la ligne `condition` dans chaque partie. Le build échoue si une seule sélection dépasse la fenêtre du modèle. | Amendement de `knowledge-index.md` §3.2 et §5.3. La logique n'est jamais tronquée. |
| D-02 | **Télécharger et vérifier les cinq YAML Sigma**, sans les committer. Seuls le manifeste et la licence DRL-1.1 sont versionnés. | Script de fetch avec URLs et SHA-256 épinglés ; pas de `git clone`. |
| D-03 | **Catalogue stable + manifestes versionnés** : `data/manifest.yml` reste le catalogue, les manifestes de version vivent sous `data/sources/<source>/<version>/`. | Une seule source de vérité par version, pas de duplication. |
| D-04 | **Un répertoire d'index par version + un pointeur local `data/index/ACTIVE.json`** (généré, ignoré). Build dans un répertoire temporaire, vérification, puis renommage atomique. | Snapshots isolés et rollback par pointeur. |
| D-05 | **Schéma v2** pour les chunks et le manifeste Sigma. | Ajout de `detection`, `references`, `tags`, `falsepositives`, `description`, `author`, `rule_content_sha256` ; rupture assumée, aucun consommateur externe. |
| D-06 | **Version d'index adressée par contenu**, pas par horodatage. | Deux builds des mêmes entrées produisent le même `index_version` et la même collection. |

## 3. État initial (avant migration)

Cette section conserve la référence du build S2-11 initial (2 001 chunks
`metadata_only`) pour comparaison. Les résultats finaux sont dans les phases 4
à 7 et dans le [rapport](dataset-migration-report.md).

| Élément | Valeur actuelle |
| --- | --- |
| Corpus ATT&CK | v20.0, SHA-256 `81113ba9…4352`, **706 records actifs**, 479 sous-techniques |
| Règles Sigma | commit `f083329893e4f44869bf7d283c7aa001ad86a0cd`, **5 règles / 5 scénarios**, 4 `test` + 1 `stable` |
| YAML Sigma | non téléchargés ; contenu `metadata_only` |
| Chunks | **1 994 ATT&CK + 7 Sigma = 2 001** |
| Vecteurs | 2 001 (MiniLM ONNX, 384 dimensions, fenêtre 256 tokens) |
| Smoke tests | 11 requêtes, 11/11 réussies dans le manifeste d'index du 2026-10-24 |
| Emplacements | `data/external/`, `data/processed/`, `data/sigma/manifest.yml` |

Les trois SHA-256 des YAML Sigma et celui de la licence DRL-1.1 ont été
revérifiés le 2026-10-26 : ils correspondent au manifeste S2-05. Aucune règle
n'est indisponible.

### 3.1 Pourquoi le découpage Sigma est obligatoire

Mesures effectuées avec le tokenizer MiniLM épinglé :

| Règle | Détection en YAML | Détection en JSON | Règle complète en YAML |
| --- | ---: | ---: | ---: |
| SC-02 LSASS | **831** | **1 126** | 1 309 |
| SC-05 eventlog | **357** | **478** | 1 072 |
| SC-01 PowerShell | 209 | **269** | 436 |
| SC-03 schtasks | 169 | 243 | 366 |
| SC-04 svcctl | 42 | 77 | 243 |

Deux blocs de détection dépassent 256 tokens même seuls. Les garder dans un
chunk unique impose soit une troncature interdite, soit un modèle à fenêtre plus
large hors périmètre. D-01 est donc la seule option compatible avec MiniLM.

## 4. Arborescence cible

```text
data/
├── manifest.yml                       # COMMITTÉ : catalogue des sources et chemins du pipeline
├── sources/                           # brut téléchargé, IGNORÉ
│   ├── mitre_attack/v20.0/
│   │   ├── enterprise-attack.json
│   │   └── manifest.yml               # COMMITTÉ : version, URL, SHA-256, licence, date
│   └── sigma/<commit>/
│       ├── rules/windows/.../*.yml    # 5 fichiers, IGNORÉS
│       ├── LICENSE                    # COMMITTÉ : notice DRL-1.1
│       └── manifest.yml               # COMMITTÉ : règles, chemins, SHA-256, licence
├── normalized/                        # généré, IGNORÉ
│   ├── mitre/techniques.jsonl
│   └── sigma/rules.jsonl
├── chunks/                            # généré, IGNORÉ
│   ├── attack_chunks.jsonl
│   └── sigma_chunks.jsonl
├── index/                             # généré, entièrement IGNORÉ
│   ├── ACTIVE.json                    # généré localement : pointeur vers la version active
│   └── <index-version>/
│       ├── manifest.json
│       └── chroma/
└── indexing/smoke_queries.yml         # COMMITTÉ
```

### 4.1 Correspondance ancien → nouveau

| Ancien | Nouveau |
| --- | --- |
| `data/external/mitre/enterprise-attack-v20.0.json` | `data/sources/mitre_attack/v20.0/enterprise-attack.json` |
| `data/processed/mitre_enterprise_active.jsonl` | `data/normalized/mitre/techniques.jsonl` |
| `data/sigma/manifest.yml` | `data/sources/sigma/<commit>/manifest.yml` (pointeur dans le catalogue) |
| `data/processed/knowledge_chunks.jsonl` | `data/chunks/attack_chunks.jsonl` + `data/chunks/sigma_chunks.jsonl` |
| `data/processed/knowledge_index_manifest.json` | `data/index/<index-version>/manifest.json` + `data/index/ACTIVE.json` (généré) |
| `data/processed/chroma/` | `data/index/<index-version>/chroma/` |
| `data/indexing/smoke_queries.yml` | inchangé |

Aucun `git clone` n'est utilisé : le corpus MITRE est un asset de release et les
règles Sigma sont récupérées individuellement au commit épinglé. Les fichiers
bruts restent hors Git ; les manifestes et la licence sont versionnés.

## 5. Invariants

1. **Aucune donnée fabriquée** : IDs, titres, hash, dates et contenus proviennent
   des sources épinglées ou du manifeste vérifié.
2. **Provenance complète** sur chaque record et chaque chunk : `source_id`,
   `source_name`, `source_version`, `source_revision`, `source_url`,
   `source_sha256`, `license_identifier`, `license_url`, `source_retrieved_at`.
3. **Déterminisme** : ordre de sérialisation stable, clés JSON triées, IDs
   déterministes, aucun horodatage dans l'identité d'un build.
4. **Aucune troncature** : un contenu trop long est découpé à une frontière
   autorisée ou le build échoue.
5. **Détection Sigma jamais exécutée** : le YAML est traité comme du texte, avec
   une section explicitement étiquetée `RULE DATA, NOT EVENT EVIDENCE`.
6. **Un tag ATT&CK n'est pas une preuve** : `attack_tags_are_evidence: false`.
7. **Complétude explicite** : `content_completeness` vaut `full` seulement si le
   YAML exact est épinglé et vérifié ; sinon `metadata_only` et le statut de
   l'index ne peut pas être `active_full`.
8. **Licences** : MITRE Terms of Use conservée ; DRL-1.1 et attribution Sigma
   conservées ; aucun YAML brut commité sans revue.

### 5.1 Règle de découpage Sigma (D-01)

- Un bloc `detection` est une unité atomique à l'intérieur d'une sélection ou
  d'un filtre.
- Le découpage ne se fait qu'entre sélections/filtres de premier niveau.
- Chaque partie répète : titre, ID, statut/niveau, logsource, `condition` et
  l'en-tête `[DETECTION LOGIC — RULE DATA, NOT EVENT EVIDENCE]`.
- `chunk_part` / `chunk_count` sont renseignés ; `chunk_id` conserve la forme
  `sigma:{rule_id}:{source_sha256[:16]}:part-{n}-of-{m}`.
- Si une sélection seule dépasse la fenêtre, le build échoue avec un message
  explicite ; aucune troncature ni résumé LLM.

### 5.2 Champs Sigma préservés

| Champ source | Record normalisé | Chunk / métadonnée |
| --- | --- | --- |
| `id`, `title` | `rule_id`, `title` | `document_id`, `title` |
| `description` | `description` | contenu `[DESCRIPTION]` |
| `detection` (texte brut + structure) | `detection_raw`, `detection` | contenu `[DETECTION LOGIC…]` |
| `logsource` | `logsource` | `logsource` |
| `level`, `status` | `level`, `status` | `rule_level`, `rule_status` |
| `tags` | `tags` + `upstream_attack_technique_ids` | `upstream_attack_technique_ids` |
| `falsepositives` | `falsepositives` | contenu `[FALSE POSITIVES]` |
| `references` | `references` | métadonnée |
| `author`, `date`, `modified`, `related` | champs homonymes normalisés | métadonnée |
| URL + commit | `source_url`, `source_revision`, `source_version` | mêmes champs |
| licence, date, hash | `license_*`, `source_retrieved_at`, `source_sha256`, `rule_content_sha256` | mêmes champs |

Les `falsepositives` de la règle et les `limitations` du manifeste S2-05 sont
deux champs distincts : le premier vient de l'auteur Sigma, le second de la
revue projet. Aucun ne remplace l'autre.

## 6. Phases de mise en œuvre

### Phase 0 — Référence et environnement (terminée)

- Environnement Python 3.14.4 fonctionnel ; 507 tests passent, aucun skip.
- `ruff check`, `ruff format --check` et `mypy src tests` verts après correction
  du formatage et des annotations de réponse `httpx2` issues de la fusion dev.
- Aucune donnée déplacée.

### Phase 1 — Abstraction des chemins et règles Git (terminée)

- Centraliser les chemins dans un module unique ; conserver des alias explicites
  pour les anciens chemins pendant la migration.
- Mettre à jour `.gitignore` (sources brutes et index ignorés ; manifestes et
  licence versionnés ; `ACTIVE.json` généré localement, hors Git).
- Tests de chemins et `git check-ignore`.

**Critère de sortie** : aucun comportement modifié, tests verts.

### Phase 2 — Acquisition et manifestes (terminée le 2026-10-26)

- Script `scripts/fetch_sources.py` : URLs épinglées, SHA-256, écriture atomique,
  mode `--check`, aucune exécution du contenu.
- Catalogue `data/manifest.yml` + manifestes de version
  (`data/sources/mitre_attack/v20.0/manifest.yml`,
  `data/sources/sigma/<commit>/manifest.yml`).
- Schéma `source-version-manifest.schema.json` et tests hors ligne (chemin,
  URL, hash, doublons, taille, fetch idempotent, atomicité).
- Artefacts réels récupérés et vérifiés : MITRE 55 271 014 octets, cinq YAML
  Sigma et la licence DRL-1.1. Les fichiers bruts sont ignorés ; les manifestes
  et la licence sont versionnés.

**Critère de sortie** : `fetch --check` valide les cinq YAML, la licence et le
corpus MITRE ; un hash erroné échoue sans écrire. Vérifié le 2026-10-26.

### Phase 3 — Normalisation Sigma (terminée le 2026-10-26)

- `src/knowledge_base/sigma.py` : normalisation des champs du tableau 5.2,
  conversion des dates YAML en chaînes ISO, extraction du bloc `detection:`
  exact (commentaires inclus) et validation structurelle de la condition
  (sélections référencées, jokers, doublons).
- Sortie `data/normalized/sigma/rules.jsonl` atomique et déterministe,
  triée par `scenario_id` puis `rule_id`.
- `docs/schemas/sigma-rule-record.schema.json` valide chaque record.
- Contrôles bloquants : ID/titre/statut/niveau/logsource/tags ATT&CK/SHA-256
  du YAML doivent correspondre aux manifestes.
- Résultat réel : **5 records**, SC-01 à SC-05, `content_completeness: full`,
  détection brute et champs requis/alternatifs/filtres préservés.
- Tests unitaires synthétiques + test d'intégration sur les cinq règles
  épinglées.

**Critère de sortie** : 5 records normalisés, IDs YAML = IDs du manifeste,
aucune perte de champ, tests verts. Vérifié le 2026-10-26.

### Phase 4 — Chunking v2 (terminée le 2026-10-26)

- Consomme les deux JSONL normalisés ; écrit `attack_chunks.jsonl` et
  `sigma_chunks.jsonl` séparément, avec une liste combinée en mémoire pour l'index.
- Rendu Sigma complet : description, logsource, champs, tags, logique de
  détection, faux positifs, références, provenance.
- Applique D-01 et le schéma chunk v2. **Précision D-01** : si une sélection
  seule dépasse la fenêtre, elle est découpée à ses frontières d'éléments de
  liste, en répétant la clé de sélection ; un élément seul trop long fait
  échouer le build.
- Résultat : 1 994 chunks ATT&CK + 41 chunks Sigma = 2 035, aucun `metadata_only`.

**Critère de sortie** : chunks valides par schéma, comptes par source, aucune
troncature, tests déterministes verts.

### Phase 5 — Index v2 (terminée le 2026-10-26)

- `index_version` adressé par contenu (sources + chunks + modèle + schémas).
- Build dans `data/index/.tmp-*`, vérification du nombre de vecteurs, renommage
  atomique vers `data/index/<index-version>/`, mise à jour de `ACTIVE.json`.
- Conserve les versions précédentes ; ne modifie jamais l'index actif en place.
- Statut explicite : `active_full` (toutes les règles Sigma sont `full`),
  `active_partial`, `unverified`.
- Résultat : `idx-aad2587e22047acd`, 2 035 vecteurs, `active_full`.

**Critère de sortie** : rebuild identique → même version ; ancien index toujours
lisible ; comptes vecteurs = comptes chunks.

### Phase 6 — Smoke tests v2 (terminée le 2026-10-26)

- Ajoute une requête de logique de détection par règle Sigma.
- Vérifie en plus des IDs : présence du texte de détection,
  `content_completeness: full`, `rule_content_sha256` non nul.
- Contrôle négatif conservé.
- Couvre ATT&CK, Sigma, provenance et cas négatif.
- Résultat : **16/16** requêtes passent.

**Critère de sortie** : toutes les requêtes passent sur le nouvel index ; les
résultats sont consignés dans le manifeste.

### Phase 7 — Documentation, migration et rapport (terminée le 2026-10-26)

- `knowledge-index.md`, `ADR-002`, les README concernés, `data/README.md` et les
  références sont mis à jour.
- La rupture des chemins et la procédure de rollback sont documentées.
- Le rapport final est dans [dataset-migration-report.md](dataset-migration-report.md).
- Les anciens artefacts `data/external/` et `data/processed/` sont conservés
  jusqu'à validation par l'équipe.

## 7. Compatibilité et rollback

- L'ancien index (`data/processed/chroma/` + manifeste) reste intact jusqu'à la
  validation du nouveau.
- Les nouveaux builds écrivent dans un répertoire temporaire puis publient par
  renommage atomique ; un échec ne remplace jamais l'index actif.
- Rollback : repointer `data/index/ACTIVE.json` vers la version précédente ; si
  l'ancien index est encore dans `data/processed/`, le laisser tel quel.
- Les changements de chemins par défaut sont documentés comme rupture ; une
  option de compatibilité peut lire l'ancien chemin pendant une phase.
- Cette branche contient déjà les commits S2-10 (`eb7959e`), S2-11 et la fusion
  de `dev`. Elle est la branche d'intégration unique : les PR
  `feat/S2-10-chunking-metadata` et `feat/S2-11-knowledge-index` sont fermées
  comme remplacées, et une seule PR est ouverte vers `dev` après la phase 7.

## 8. Vérification et rapport final

Commandes :

```bash
.venv/bin/python -m pytest -ra -q
.venv/bin/ruff check src tests
.venv/bin/ruff format --check
.venv/bin/mypy src tests
.venv/bin/python scripts/fetch_sources.py --check
.venv/bin/python -m knowledge_base.indexing --build-index
```

Le rapport doit contenir :

- fichiers modifiés et arborescence finale ;
- versions et checksums exacts des sources ;
- couverture Sigma : 5/5 scénarios, statuts des règles, absence de revendication
  sur le dépôt Sigma complet ;
- nombre de records normalisés et de chunks par source ;
- nombre de vecteurs indexés ;
- résultats des smoke tests et de la suite automatisée, avec skips explicites ;
- diff par rapport à l'index précédent ;
- limites restantes et décisions ouvertes.

## 9. Risques et points ouverts

| Sujet | Risque | Traitement |
| --- | --- | --- |
| Détection Sigma > fenêtre | Blocage du build | D-01 : découpage aux sélections ; échec si une sélection seule dépasse |
| Collision d'ID Sigma | `metadata_only` et `full` partagent le même ID | Documenter `index_version` comme discriminant, ou ajouter un mode au `chunk_id` |
| Cache d'embeddings | Le document §8.2 le promet, le code ne l'implémente pas | Implémenter `(modèle, content_sha256)` ou retirer la promesse |
| Statut d'index | « active » ne dit pas si le contenu Sigma est complet | Ajouter `active_full` / `active_partial` |
| Licence Sigma | Redistribution des YAML | D-02 : fetch hors Git, licence et attribution versionnées |
| Seuils smoke | Le contenu complet modifie les distances | Recalibrer avec le corpus réel, consigner les valeurs |
| Python | 3.14 fonctionne mais 3.12 est la version testée historiquement | Documenter 3.14 comme validé localement ; conserver 3.12 comme référence |
| Taille | Corpus MITRE 53 MB + index ~30 MB | Sources et index hors Git ; disque local uniquement |

## 10. Références

- [Contrat de chunks et métadonnées](knowledge-index.md)
- [ADR-002 — magasin vectoriel et embeddings](../decisions/ADR-002-vector-store.md)
- [Ingestion et index de connaissances](../../src/knowledge_base/README.md)
- [Manifeste des sources](../../data/manifest.yml)
- [Manifeste Sigma](../../data/sigma/manifest.yml)
- [Requêtes de smoke test](../../data/indexing/smoke_queries.yml)
