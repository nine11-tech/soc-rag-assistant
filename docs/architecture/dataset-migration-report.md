# Rapport de migration — pipeline de données SOC

| Élément | Valeur |
| --- | --- |
| Date | 2026-10-26 |
| Branche | `feature/dataset-layout-v2` (contient S2-10 et S2-11, remplace leurs PR) |
| Statut | Implémentée et vérifiée ; branche poussée ; PR #83 ouverte vers `dev` ; `ACTIVE.json` généré localement (hors Git) |
| Index actif | `idx-aad2587e22047acd` (pointeur local `data/index/ACTIVE.json`, généré) |

## 1. Résultat

Le pipeline lit désormais les sources épinglées sous `data/sources/`, normalise
ATT&CK et Sigma sous `data/normalized/`, produit deux fichiers de chunks et
publie un index ChromaDB versionné sous `data/index/<index-version>/`. L'ancien
index `data/processed/` reste intact pour le rollback.

## 2. Arborescence finale

```text
data/
├── manifest.yml
├── sources/
│   ├── mitre_attack/v20.0/
│   │   ├── enterprise-attack.json        (55 271 014 octets, ignoré)
│   │   └── manifest.yml
│   └── sigma/f083329893e4f44869bf7d283c7aa001ad86a0cd/
│       ├── LICENSE
│       ├── manifest.yml
│       └── rules/windows/.../*.yml       (5 fichiers, ignorés)
├── normalized/
│   ├── mitre/techniques.jsonl            (706 records, ignoré)
│   └── sigma/rules.jsonl                 (5 records, ignoré)
├── chunks/
│   ├── attack_chunks.jsonl               (1 994 lignes, ignoré)
│   └── sigma_chunks.jsonl                (41 lignes, ignoré)
├── index/
│   ├── ACTIVE.json                       (généré localement, ignoré)
│   └── idx-aad2587e22047acd/
│       ├── manifest.json                 (ignoré)
│       └── chroma/                       (2 035 vecteurs, ignoré)
└── indexing/smoke_queries.yml            (16 requêtes)
```

## 3. Sources et couverture

| Source | Version | Vérification | Couverture |
| --- | --- | --- | --- |
| MITRE ATT&CK Enterprise | v20.0, commit `3a9dc779…` | SHA-256 `81113ba9…4352` | 867 attack-patterns, 706 records actifs, 479 sous-techniques |
| SigmaHQ | commit `f083329893e4f44869bf7d283c7aa001ad86a0cd` | 5 YAML + LICENSE, SHA-256 conformes | 5 règles / 5 scénarios : 4 `test`, 1 `stable` |

Les cinq règles Sigma couvrent SC-01 à SC-05. **Le dépôt Sigma complet n'est
pas indexé** : il s'agit d'un sous-ensemble sélectionné et vérifié.

## 4. Comptes

- Records normalisés : **706 ATT&CK + 5 Sigma = 711**.
- Chunks : **1 994 ATT&CK + 41 Sigma = 2 035**.
- Vecteurs indexés : **2 035** (MiniLM ONNX, 384 dimensions, fenêtre 256).
- Parties Sigma par règle : SC-01 4, SC-02 14, SC-03 5, SC-04 3, SC-05 15.
- Statut de contenu Sigma : **5/5 `full`** ; aucun chunk `metadata_only`.

## 5. Vérifications

| Vérification | Résultat |
| --- | --- |
| `python -m knowledge_base` | 706 records, 479 sous-techniques |
| `python -m knowledge_base.sigma` | 5 records, SC-01 à SC-05, `full` |
| `python scripts/fetch_sources.py --check` | 7 artefacts OK (MITRE + 5 YAML + LICENSE) |
| `python -m knowledge_base.indexing` | 2 035 vecteurs, `active_full` |
| Smoke tests | **16/16** : 5 ATT&CK, 5 Sigma, 5 logique de détection, 1 négatif |
| `pytest -ra -q` | **547 tests réussis**, 4 sous-tests, **0 skip** |
| `ruff check src tests scripts` | OK |
| `ruff format --check src tests scripts` | OK |
| `mypy src tests` | OK (55 fichiers) |

Les requêtes de détection Sigma vérifient en plus la présence du texte de
sélection, `content_completeness: full` et `rule_content_sha256` non nul.

## 6. Limites restantes

- Seules cinq règles Sigma sont sélectionnées ; aucune revendication sur le
  dépôt complet.
- Le cache d'embeddings incrémental n'est pas implémenté : chaque build
  ré-embedde les 2 035 chunks.
- Le pied de contenu Sigma utilise un préfixe de commit (`f083329893e4`) ; la
  révision complète et l'URL restent dans les métadonnées du chunk.
- Les plateformes ATT&CK ne sont pas exportées par S2-06 ; aucun filtre par
  plateforme.
- Les artefacts bruts, les chunks, les index et `ACTIVE.json` restent hors Git ;
  un clone neuf doit télécharger les sources et construire l'index localement
  avant qu'un index actif n'existe.
- Python 3.14 a été utilisé localement ; la référence projet reste 3.12.
- La branche `feature/dataset-layout-v2` a été poussée sur `origin` le
  2026-10-26. La PR #83 vers `dev` est ouverte ; les PR #77 (S2-10) et #78
  (S2-11) sont fermées comme remplacées.

## 7. Rollback

1. `data/index/ACTIVE.json` (généré localement) pointe la version active.
2. Les versions précédentes de `data/index/` restent en lecture.
3. L'ancien index `data/processed/chroma/` et les sources `data/external/` sont
   conservés.
4. Pour revenir à l'ancien index, repointer le manifeste/consommateur vers
   `data/processed/chroma/` ; aucune ré-ingestion n'est nécessaire.

## 8. Commandes de reproduction

```bash
python scripts/fetch_sources.py --check
python -m knowledge_base
python -m knowledge_base.sigma
python -m knowledge_base.indexing --dry-run
python -m knowledge_base.indexing
python -m pytest -ra -q
ruff check src tests scripts
ruff format --check src tests scripts
mypy src tests
```
