# Index de connaissances — granularité de découpage et métadonnées

| Élément | Valeur |
| --- | --- |
| Projet | SOC Assistant avec RAG et MITRE ATT&CK |
| Ticket | S2-10 — Définir le chunking et les métadonnées |
| Sprint | S2 — Data, Benchmark & Knowledge Base |
| Équipe | Data / ML |
| Responsable | Abdelhak Ait Kadir |
| Dépendance | S2-06 — corpus MITRE ATT&CK Enterprise normalisé |
| Livrable | `docs/architecture/knowledge-index.md` |
| Version | 0.3 — 2026-10-26 (schéma v2, contenu Sigma complet, arborescence dataset et index versionné) |
| Statut | Contrat de découpage ; l'index vectoriel et la recherche sont implémentés (voir [ADR-002](../decisions/ADR-002-vector-store.md) et [le plan de migration](dataset-layout-migration.md)) |

## 1. Objet et périmètre

Ce document fixe le contrat de découpage et de métadonnées des unités de connaissance (« chunks ») qui seront indexées dans le ticket S2-11. Il décrit ce qui entre dans un chunk, comment il est identifié, quelle provenance il conserve et comment la base est mise à jour sans casser la traçabilité ni les évaluations.

Il couvre deux sources :

- **MITRE ATT&CK Enterprise**, à partir des records actifs produits par S2-06 (`data/normalized/mitre/techniques.jsonl`, version épinglée 20.0).
- **Règles Sigma sélectionnées et vérifiées** par S2-05 (`data/sigma/manifest.yml`), au nombre de cinq candidates, normalisées dans `data/normalized/sigma/rules.jsonl` depuis les YAML épinglés sous `data/sources/sigma/<commit>/`.

Il ne couvre pas :

- le choix du modèle d'embedding, du tokenizer ou du magasin vectoriel (consigné dans [ADR-002](../decisions/ADR-002-vector-store.md)) ;
- l'implémentation du build, des embeddings, des smoke tests de récupération et de l'API (le build est réalisé en S2-11 ; l'API et la génération restent hors périmètre) ;
- l'inférence d'un mapping ATT&CK depuis une alerte ;
- la traduction du corpus : le contenu indexé reste dans la langue de la source, la sortie FR/EN relève de la génération ;
- les logs d'alerte, qui ne sont jamais versés dans l'index de connaissances.

## 2. Principes de conception

| ID | Principe | Conséquence |
| --- | --- | --- |
| P-01 | Un document source = une unité de connaissance | Une technique, une sous-technique ou une règle Sigma produit un chunk autonome. |
| P-02 | Ne jamais fusionner une sous-technique avec sa technique parente | Le lien parent/enfant est porté par les métadonnées ; l'ID cité reste exact. |
| P-03 | Contenu source verbatim, sans résumé LLM à l'indexation | Évite la dérive sémantique et permet de vérifier une citation contre la source. |
| P-04 | Provenance et version obligatoires sur chaque chunk | Toute réponse future peut être reliée à une version figée de la source. |
| P-05 | Identifiants déterministes et build reproductible | Deux builds des mêmes sources produisent les mêmes IDs et le même contenu. |
| P-06 | Aucune troncature silencieuse | Un contenu trop long est découpé de façon déterministe ou le build échoue. |
| P-07 | Une règle Sigma ou un tag ATT&CK n'est jamais une preuve | Ces éléments sont de la connaissance de référence, pas l'observation d'un événement. |
| P-08 | Le corpus est une donnée de référence, distincte de l'alerte non fiable | Les instructions éventuelles contenues dans une source ne sont jamais exécutées ni suivies comme consignes. |

## 3. Granularité de découpage

### 3.1 MITRE ATT&CK

| Aspect | Décision |
| --- | --- |
| Unité | Un record normalisé actif = une technique **ou** une sous-technique. |
| Découpage | **Un chunk par record.** Les sous-techniques sont des chunks séparés ; la technique parente n'est pas fusionnée dans le contenu. |
| Parenté | `parent_technique_id` et `parent_title` sont résolus depuis le même corpus ; un parent manquant fait échouer le build. |
| Exclusions | Les records `revoked` ou `deprecated` sont exclus de l'index actif par défaut, conformément à S2-06. |
| Non découpés | Les tactiques, références externes, URL et relations sont des métadonnées, pas des chunks autonomes. |

Volume de référence à la version 20.0 : **706 records actifs**, dont **479 sous-techniques**, d'après la vérification consignée dans `data/manifest.yml`.

**Pourquoi ne pas fusionner parent et sous-technique ?** La description d'une technique parente est plus générale et peut contaminer la récupération d'une preuve précise. Une alerte qui soutient `T1059.001` ne doit pas faire remonter, comme source principale, la description de `T1059`. Le lien parent reste disponible pour le contexte et l'affichage.

### 3.2 Règles Sigma

| Aspect | Décision |
| --- | --- |
| Unité | Une règle Sigma sélectionnée et vérifiée. |
| Découpage | **Un chunk par `rule_id` et par partie de contenu.** La logique de détection est découpée aux frontières de sélections/filtres de premier niveau ; si une sélection seule dépasse la fenêtre, elle est découpée à ses frontières d'éléments de liste, en répétant la clé de sélection et la condition. Aucune troncature. |
| Contenu minimal | Titre, ID, statut, niveau, log source, champs requis/alternatifs/filtrés, scénario, tags ATT&CK amont, adéquation au scénario, limites. |
| Contenu complet | Le YAML exact est épinglé et vérifié : description, logique de détection (bloc source et forme analysée), faux positifs, références, auteur, dates et règles liées sont indexés. |
| Contenu indisponible | Une règle dont le YAML n'est pas épinglé ne peut pas être marquée `content_completeness: full` ; aucune logique n'est inventée. |

Les cinq règles sélectionnées ont été récupérées au commit `f0833298…`, vérifiées par SHA-256 et indexées en mode `full` le 2026-10-26. Les fichiers YAML restent hors Git ; les manifestes de version et la licence DRL-1.1 sont versionnés.

### 3.3 Volume attendu et politique de taille

Volume minimal avant tout découpage supplémentaire : **706 chunks ATT&CK + 5 chunks Sigma = 711 chunks**.

Avec MiniLM (fenêtre de 256 tokens), le build du 2026-10-26 produit **1 994 parties ATT&CK + 41 parties Sigma = 2 035 chunks** pour 706 records ATT&CK et 5 règles Sigma. Les parties Sigma se répartissent ainsi : SC-01 4, SC-02 14, SC-03 5, SC-04 3, SC-05 15. Les comptes exacts et les statistiques de tokens sont consignés dans le manifeste d'index, pas figés dans ce document.

Le modèle d'embedding retenu est MiniLM ; la règle suivante s'applique :

1. Mesurer `content_token_count` avec le tokenizer du modèle retenu (MiniLM, fenêtre de 256 tokens en S2-11).
2. Si le contenu dépasse la fenêtre d'entrée du modèle, découper de façon déterministe aux frontières de paragraphes, puis de phrases. Si une phrase isolée dépasse encore la fenêtre, découper aux frontières de propositions : point-virgule, deux-points, tiret cadratin, puis virgule suivie d'une espace. Ne jamais couper un mot, un identifiant, une URL ou un extrait de code.
3. Chaque partie conserve toutes les métadonnées du document, reçoit `chunk_part` et `chunk_count`, et répète l'en-tête d'identification (ID, titre, source) dans son contenu.
4. Aucune troncature : si aucun découpage valide n'est possible, le build échoue.

**Amendement S2-11.** Le corpus 20.0 contient une phrase réelle de `T1016.002` qui dépasse 256 tokens même seule. Le découpage aux frontières de propositions a donc été ajouté pour que le build reste complet sans troncature. Les statistiques de tokens mesurées sont consignées dans le manifeste d'index (`chunks.token_stats`).

## 4. Schéma de métadonnées

### 4.1 Champs communs obligatoires

| Champ | Type | Contrainte |
| --- | --- | --- |
| `chunk_id` | string | Unique, déterministe, versionné (voir § 6). |
| `chunk_schema_version` | string | `"2"` pour ce contrat. |
| `chunk_type` | enum | `mitre_technique` ou `sigma_rule`. |
| `document_id` | string | `T[0-9]{4}(\.[0-9]{3})?` ou UUID Sigma. |
| `source_id` | string | Doit correspondre au `source_id` du manifeste (`mitre_attack_enterprise`, `sigmahq_sigma`). |
| `source_name` | string | Nom lisible de la source. |
| `source_version` | string | Version ou révision épinglée ; jamais `latest`. |
| `source_revision` | string | Tag, commit ou révision exacte. |
| `source_url` | URI | URL de la ressource précise (technique ou règle). |
| `source_sha256` | string (64 hex) | Empreinte du dataset ATT&CK ou du fichier de règle Sigma. |
| `license_identifier` | string | Identifiant de licence applicable à la source. |
| `license_url` | URI | URL de la licence ou de la notice. |
| `title` | string | Titre source, non vide. |
| `content` | string | Contenu textuel indexé (voir § 5). |
| `content_sha256` | string (64 hex) | SHA-256 de `content` encodé en UTF-8. |
| `content_completeness` | enum | `full` pour les chunks actifs de ce contrat ; `metadata_only` réservé aux anciens builds. |
| `source_retrieved_at` | date ISO 8601 ou null | Date d'épinglage/consultation de la source. |
| `active` | boolean | `true` dans l'index actif. |
| `chunk_part` | integer ≥ 1 | `1` si le document n'est pas découpé. |
| `chunk_count` | integer ≥ 1 | Nombre total de parties ; `1` si non découpé. |

### 4.2 Champs spécifiques ATT&CK

| Champ | Type | Contrainte |
| --- | --- | --- |
| `parent_technique_id` | string ou null | `null` pour une technique de premier niveau ; obligatoire pour une sous-technique. |
| `parent_title` | string ou null | Résolu depuis le corpus ; `null` si pas de parent. |
| `tactics` | array | Objets `{short_name, name, attack_id}` issus du record S2-06 ; `attack_id` peut être `null`. |
| `is_subtechnique` | boolean | Cohérent avec la présence d'un parent et la forme de l'ID. |
| `detection_guidance` | string ou null | Texte source, étiqueté comme guidance de détection et non comme preuve. |
| `attack_url` | URI | URL de la technique. |
| `revoked` | boolean | `false` dans l'index actif. |
| `deprecated` | boolean | `false` dans l'index actif. |

Le schéma S2-06 n'exporte pas les plateformes (`x_mitre_platforms`) : aucun filtre par plateforme n'est possible à ce stade. Cette limite est consignée en § 11.

### 4.3 Champs spécifiques Sigma

| Champ | Type | Contrainte |
| --- | --- | --- |
| `scenario_id` | string | `SC-01` à `SC-05`. |
| `scenario` | string | Identifiant de scénario du manifeste Sigma. |
| `rule_status` | string | Statut Sigma (`stable`, `test`, …). |
| `rule_level` | string | Niveau Sigma (`low`, `medium`, `high`, `critical`). |
| `logsource` | object | `product`, `category`, `service`, `definition` selon la règle. |
| `required_fields` | array de strings | Champs nécessaires à l'évaluation de la règle. |
| `alternative_fields` | array d'arrays | Groupes de champs alternatifs. |
| `filter_only_fields` | array de strings | Champs utilisés uniquement dans les filtres. |
| `upstream_attack_technique_ids` | array de strings | Tags ATT&CK amont ; chacun doit exister dans le corpus ATT&CK figé. |
| `attack_tags_are_evidence` | boolean | Toujours `false`. |
| `scenario_fit` | string | Explication de l'adéquation au scénario. |
| `limitations` | array de strings | Faux positifs et limites connues. |
| `verification_status` | string | État de vérification de la règle. |
| `rule_content_sha256` | string (64 hex) | Empreinte du bloc `detection:` exact indexé ; non nul en mode `full`. |
| `description` | string ou null | Description source. |
| `author` | string ou null | Auteur(s) source. |
| `rule_created` / `rule_modified` | date ou null | Dates source. |
| `references` | array de strings | Références source. |
| `tags` | array de strings | Tags Sigma d'origine, y compris non-ATT&CK. |
| `falsepositives` | array de strings | Faux positifs documentés par l'auteur. |
| `related` | array d'objets | Règles liées `{id, type}` si présentes. |
| `condition` | string | Condition Sigma exacte. |
| `detected_fields` | array de strings | Champs dérivés de la détection. |
| `source_path` | string | Chemin YAML épinglé. |
| `source_download_url` | URI | URL brute épinglée du YAML. |

### 4.4 Règles de validation du build

Le build d'index échoue, sans produire d'index partiel, si :

- `chunk_id` est dupliqué, ou `document_id` est dupliqué pour un même `(chunk_type, source_version)` sans parties distinctes ;
- un ID ATT&CK ne respecte pas le format ou un parent déclaré est absent ;
- une sous-technique n'a pas de parent résolvable ;
- un `upstream_attack_technique_ids` Sigma n'existe pas dans le corpus ATT&CK figé ;
- `content` est vide, `content_sha256` ne correspond pas, ou `source_version` vaut `latest` ;
- `license_identifier` ou `license_url` est absent ;
- un champ obligatoire est `null`.

### 4.5 Le champ `index_version` n'est pas porté par le chunk

La version de l'index (`index_version`) identifie un build complet et est **adressée par contenu** : digest des chunks, versions/checksums des sources, modèle d'embedding, tokenizer et schéma. `built_at_utc` reste une métadonnée, pas un composant de l'identité. La version est stockée dans `data/index/<index-version>/manifest.json`, `data/index/ACTIVE.json` et les métadonnées de la collection, pas répétée dans chaque chunk. Un chunk reste identifiable par `chunk_id`, qui contient déjà la version de sa source.

## 5. Contenu textuel indexé

### 5.1 Règles générales

- Le contenu est construit à partir des champs source, sans reformulation.
- Les espaces sont normalisés (espaces multiples réduits, lignes vides supprimées), pas le sens.
- L'ID et le titre figurent toujours dans le contenu : ils améliorent la récupération par identifiant et permettent de vérifier une citation.
- Les sections dont la valeur source est nulle ou vide sont omises.
- Les références externes restent des métadonnées ; elles ne sont pas recopiées dans le contenu.
- Le contenu est en anglais, langue des sources. La traduction FR/EN intervient à la génération, pas à l'indexation.

### 5.2 Gabarit ATT&CK

```text
[MITRE ATT&CK] T1059.001 — PowerShell
[PARENT TECHNIQUE] T1059 — Command and Scripting Interpreter
[TACTICS] Execution (TA0002)
[DESCRIPTION]
<texte source verbatim>
[DETECTION GUIDANCE — SOURCE TEXT, NOT ALERT EVIDENCE]
<texte source verbatim>
[SOURCE] MITRE ATT&CK Enterprise v20.0 — https://attack.mitre.org/techniques/T1059/001/
```

Le libellé `NOT ALERT EVIDENCE` empêche qu'une guidance générique de détection soit lue comme l'observation d'un événement. Pour une technique de premier niveau, la ligne `[PARENT TECHNIQUE]` est omise.

### 5.3 Gabarit Sigma

Chaque partie répète l'en-tête d'identification, la condition et la ligne `[SOURCE]` :

```text
[SIGMA RULE] Suspicious Encoded PowerShell Command Line
[RULE ID] ca2092a1-c273-4878-9b4b-0d60115bf5ea
[STATUS / LEVEL] test / high
[LOG SOURCE] product=windows; category=process_creation
[DETECTION LOGIC — RULE DATA, NOT EVENT EVIDENCE]
condition: selection_img and (all of selection_cli_* or selection_standalone) and not 1 of filter_optional_*

[DETECTION SECTION] selection_img
    selection_img:
        - Image|endswith:
              - '\powershell.exe'
              - '\pwsh.exe'
        - OriginalFileName:
              - 'PowerShell.EXE'
              - 'pwsh.dll'

[SCENARIO] SC-01 — suspicious_powershell
[ATT&CK TAGS — UPSTREAM METADATA, NOT EVENT EVIDENCE] T1059.001
[REQUIRED FIELDS] CommandLine
[ALTERNATIVE FIELDS] Image | OriginalFileName
[FILTER-ONLY FIELDS] None
[DESCRIPTION]
<texte source>
[FALSE POSITIVES] - <faux positif source>
[REFERENCES] - <référence source>
[SCENARIO FIT]
<texte source>
[LIMITATIONS] - <limite projet>
[RULE METADATA]
author=<auteur>; created=<date>; modified=<date>
[SOURCE] SigmaHQ commit f083329893e4
```

L'URL exacte et la révision complète restent dans les métadonnées `source_url`, `source_download_url` et `source_revision` ; le pied de contenu est abrégé pour préserver la fenêtre du modèle.

Le bloc `detection:` est conservé verbatim dans le record normalisé. Pour l'index, il est découpé aux frontières de sélections/filtres de premier niveau. Si une sélection seule dépasse la fenêtre, elle est découpée à ses frontières d'éléments de liste (par exemple la liste `GrantedAccess`), en répétant la clé de sélection ; si un élément seul dépasse encore, le build échoue. Aucune logique n'est tronquée ni résumée. La logique YAML est traitée comme du texte, jamais exécutée. Un match Sigma ne prouve pas qu'un événement s'est produit.

### 5.4 Exemple de chunk Sigma (abrégé)

```json
{
  "chunk_id": "sigma:ca2092a1-c273-4878-9b4b-0d60115bf5ea:aaa77a412c21e6e9",
  "chunk_schema_version": "2",
  "chunk_type": "sigma_rule",
  "document_id": "ca2092a1-c273-4878-9b4b-0d60115bf5ea",
  "source_id": "sigmahq_sigma",
  "source_name": "SigmaHQ main rule repository",
  "source_version": "commit:f083329893e4f44869bf7d283c7aa001ad86a0cd",
  "source_revision": "f083329893e4f44869bf7d283c7aa001ad86a0cd",
  "source_url": "https://github.com/SigmaHQ/sigma/blob/f083329893e4f44869bf7d283c7aa001ad86a0cd/rules/windows/process_creation/proc_creation_win_powershell_base64_encoded_cmd.yml",
  "source_sha256": "aaa77a412c21e6e98226e130b58f552c9e1a758bb0ae16822225b2fbc284b10c",
  "license_identifier": "DRL-1.1",
  "license_url": "https://github.com/SigmaHQ/sigma/blob/f083329893e4f44869bf7d283c7aa001ad86a0cd/LICENSE",
  "title": "Suspicious Encoded PowerShell Command Line",
  "content": "<contenu rendu avec l'en-tête, la condition, une ou plusieurs sections [DETECTION SECTION], les métadonnées et [SOURCE]>",
  "content_sha256": "<sha256 du contenu rendu>",
  "content_completeness": "full",
  "source_retrieved_at": "2026-10-26",
  "active": true,
  "chunk_part": 1,
  "chunk_count": 1,
  "scenario_id": "SC-01",
  "scenario": "suspicious_powershell",
  "rule_status": "test",
  "rule_level": "high",
  "logsource": {"product": "windows", "category": "process_creation"},
  "required_fields": ["CommandLine"],
  "alternative_fields": [["Image", "OriginalFileName"]],
  "filter_only_fields": [],
  "upstream_attack_technique_ids": ["T1059.001"],
  "attack_tags_are_evidence": false,
  "scenario_fit": "Relevant when a PowerShell process and the rule's encoded-command indicators are both present. Merely running PowerShell is insufficient.",
  "limitations": [
    "Status is test, not stable.",
    "Encoded administration commands can be legitimate.",
    "The current parser fixture contains no encoded command and must not be called a match."
  ],
  "verification_status": "verified_candidate_not_executed",
  "description": "Detects suspicious powershell process starts with base64 encoded commands (e.g. Emotet)",
  "author": "Florian Roth (Nextron Systems), Markus Neis, ...",
  "rule_created": "2018-09-03",
  "rule_modified": "2023-04-06",
  "references": ["https://research.nccgroup.com/...", "https://app.any.run/..."],
  "tags": ["attack.execution", "attack.t1059.001"],
  "falsepositives": [],
  "related": [],
  "condition": "selection_img and (all of selection_cli_* or selection_standalone) and not 1 of filter_optional_*",
  "detected_fields": ["CommandLine", "Image", "OriginalFileName"],
  "source_path": "rules/windows/process_creation/proc_creation_win_powershell_base64_encoded_cmd.yml",
  "source_download_url": "https://raw.githubusercontent.com/SigmaHQ/sigma/f083329893e4f44869bf7d283c7aa001ad86a0cd/rules/windows/process_creation/proc_creation_win_powershell_base64_encoded_cmd.yml",
  "rule_content_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
}
```

L'exemple est abrégé : `content_sha256` doit être recalculé sur le contenu réellement produit.

## 6. Identifiants des chunks

| Type | Formule | Exemple |
| --- | --- | --- |
| ATT&CK, non découpé | `attack:{source_version}:{document_id}` | `attack:20.0:T1059.001` |
| ATT&CK, découpé | `attack:{source_version}:{document_id}:part-{n}-of-{m}` | `attack:20.0:T1059.001:part-2-of-3` |
| Sigma, non découpé | `sigma:{document_id}:{source_sha256[:16]}` | `sigma:ca2092a1-c273-4878-9b4b-0d60115bf5ea:aaa77a412c21e6e9` |
| Sigma, découpé (`full`) | `sigma:{document_id}:{source_sha256[:16]}:part-{n}-of-{m}` | `sigma:ca2092a1-…:aaa77a412c21e6e9:part-1-of-4` |

Règles :

- `document_id` est stable entre versions : ID ATT&CK ou UUID Sigma.
- `chunk_id` est **versionné par la source** : un changement de version ATT&CK ou d'empreinte de règle produit de nouveaux IDs.
- L'ancien chunk n'est jamais réécrit en place : il est retiré du service actif après bascule et conservé dans le snapshot précédent (voir § 8).
- Un `chunk_id` ne contient ni date de build ni version de schéma ; ces informations relèvent de `index_version` et `chunk_schema_version`.

## 7. Artefacts et ordre déterministe

| Artefact | Chemin | Versionné ? | Rôle |
| --- | --- | --- | --- |
| Sources brutes épinglées | `data/sources/<source>/<version>/` | Non (téléchargé) | Corpus MITRE et YAML Sigma + manifeste de version. |
| Corpus ATT&CK normalisé | `data/normalized/mitre/techniques.jsonl` | Non (généré) | Entrée de S2-06. |
| Règles Sigma normalisées | `data/normalized/sigma/rules.jsonl` | Non (généré) | Entrée du chunking Sigma. |
| Chunks ATT&CK | `data/chunks/attack_chunks.jsonl` | Non (généré) | Un objet JSON par ligne. |
| Chunks Sigma | `data/chunks/sigma_chunks.jsonl` | Non (généré) | Logique de détection incluse. |
| Manifeste d'index | `data/index/<index-version>/manifest.json` | Non (généré) | `index_version`, sources, modèle, comptes, smoke tests, pointeur précédent. |
| Index vectoriel | `data/index/<index-version>/chroma/` | Non | ChromaDB de la version. |
| Pointeur actif | `data/index/ACTIVE.json` | Non (généré localement) | Version active pour le rollback et la reproductibilité ; créé par le build, absent avant le premier build. |

Ordre de sérialisation : `chunk_type`, puis `document_id` (ordre lexical pour ATT&CK, `scenario_id` puis `document_id` pour Sigma), puis `chunk_part`. Les clés JSON sont triées, l'encodage est UTF-8 et les fins de ligne sont `\n`. Le build est atomique : l'index est construit dans un répertoire temporaire puis renommé ; `ACTIVE.json` n'est mis à jour qu'après les smoke tests.

Sur un clone neuf, `ACTIVE.json` n'existe pas encore et aucun index actif n'est disponible : télécharger les sources puis construire l'index local (voir [`data/README.md`](../../data/README.md)).

Le schéma JSON formel est [`docs/schemas/knowledge-chunk.schema.json`](../schemas/knowledge-chunk.schema.json), version 2.

## 8. Scénario de mise à jour

### 8.1 Déclencheurs

- nouvelle version d'ATT&CK Enterprise ;
- nouveau commit Sigma, règle modifiée ou règle nouvellement sélectionnée ;
- changement de statut, de licence ou de contenu d'une règle ;
- changement du schéma de chunk, du modèle d'embedding ou du tokenizer ;
- correction d'une erreur de contenu ou de provenance.

### 8.2 Procédure

1. **Mettre à jour le manifeste** concerné (`data/manifest.yml` ou `data/sigma/manifest.yml`) : version, révision, checksum, licence, date de consultation, statut de vérification. Vérifier le checksum de l'artefact épinglé.
2. **Régénérer le corpus** ATT&CK avec S2-06 ; vérifier l'unicité des IDs et la résolution des parents.
3. **Construire les chunks** avec la nouvelle `source_version` et un nouvel `index_version` ; appliquer toutes les validations du § 4.4.
4. **Comparer** avec le build précédent : chunks ajoutés, supprimés et modifiés (`document_id` + `content_sha256`). Toute suppression ou modification inattendue bloque la bascule.
5. **Recalculer les embeddings** pour les chunks du nouveau build. Le cache incrémental `(embedding_model, content_sha256)` n'est pas encore implémenté ; le build ré-embedde l'ensemble et le documente.
6. **Construire dans un répertoire temporaire** `data/index/.tmp-*` sans modifier l'index actif.
7. **Exécuter les smoke tests de récupération** : les cinq scénarios SC-01 à SC-05, les requêtes de logique Sigma et le contrôle négatif. Vérifier les IDs exacts, la provenance, la complétude `full` et l'empreinte de détection. Si le contenu a changé de façon matérielle, relancer le benchmark de 20 alertes ou documenter pourquoi il reste comparable.
8. **Consigner les preuves** dans `data/index/<index-version>/manifest.json` : sources, modèle, comptes, résultats des tests et pointeur précédent.
9. **Basculer atomiquement** en renommant le répertoire temporaire puis en remplaçant `data/index/ACTIVE.json`.
10. **Conserver les versions précédentes** sous `data/index/` pour le rollback ; ne jamais modifier un index actif en place.

### 8.3 Rollback

En cas d'échec après bascule, rebasculer l'alias vers le snapshot précédent. Aucune ré-ingestion n'est nécessaire. Un rollback est consigné dans le manifeste d'index avec sa cause.

### 8.4 Gel des évaluations

Un résultat de benchmark est lié à un `index_version` et aux versions de sources associées. Deux résultats ne sont comparables que si ces versions sont identiques. Toute mise à jour du corpus ou du contenu des chunks impose de re-exécuter le benchmark, ou de déclarer explicitement la non-comparabilité.

### 8.5 Exemple : passage d'ATT&CK 20.0 à 21.0

1. `T1059.001` conserve son ID mais sa description change.
2. Le nouveau chunk est `attack:21.0:T1059.001` ; l'ancien `attack:20.0:T1059.001` reste dans le snapshot 20.0 et n'est plus servi.
3. `parent_technique_id` est revalidé ; les tags Sigma `T1059.001` sont revérifiés contre le corpus 21.0.
4. Un tag Sigma devenu inexistant fait échouer le build : la règle et le manifeste doivent être revus avant bascule.
5. Le smoke test « PowerShell encoded command » doit retourner `T1059.001` avec `source_version: "21.0"`.
6. Le build ré-embedde tous les chunks ; le cache incrémental n'est pas encore implémenté.

### 8.6 Exemple : disponibilité du YAML d'une règle Sigma

Le YAML exact est épinglé et relu :

1. `rule_content_sha256`, `content_completeness: full` et le statut de vérification sont renseignés ;
2. le record Sigma normalisé conserve le bloc `detection:` verbatim et la provenance ;
3. le chunk Sigma contient la logique de détection, les faux positifs et les références, sans exécuter le YAML ;
4. les chunks sont reconstruits et les smoke tests de détection vérifient la présence de la logique.

## 9. Sécurité, licences et provenance

- **Séparation connaissance / preuve** : un chunk Sigma ou un tag ATT&CK ne prouve jamais qu'une alerte correspond à un événement. Le rapport futur doit distinguer la source récupérée de l'observation.
- **Données non fiables** : les champs d'alerte et, par prudence, tout texte de règle sont traités comme des données délimitées. Aucune instruction trouvée dans une source n'est exécutée ni suivie.
- **Licences** : l'attribution et la notice ATT&CK sont conservées dans les métadonnées. Les règles Sigma relèvent de la DRL-1.1 et, le cas échéant, d'une licence par règle ; le contenu brut n'est pas commité. Toute redistribution d'un index dérivé contenant du texte de règle doit être revue au regard de ces licences.
- **Confidentialité** : l'index ne contient que des sources publiques ; aucune télémétrie, aucun secret, aucun identifiant privé.
- **Moindre privilège** : l'accès futur à l'index et au corpus devra être limité aux composants de récupération et aux personnes autorisées.

## 10. Critères d'acceptation du ticket

| Critère | Où il est satisfait |
| --- | --- |
| Granularité spécifiée pour les techniques et sous-techniques | § 3.1 et § 5.2 |
| Granularité spécifiée pour chaque règle Sigma | § 3.2 et § 5.3 |
| Les chunks incluent ID, source, version, type et contenu | § 4.1 (`document_id`/`chunk_id`, `source_id`, `source_version`, `chunk_type`, `content`) |
| Scénario de mise à jour documenté | § 8 |
| Arborescence dataset et index versionné | § 7 et [plan de migration](dataset-layout-migration.md) |
| Sigma `full` avec logique de détection et smoke tests dédiés | § 3.2, § 5.3 et `data/indexing/smoke_queries.yml` |

## 11. Limites et décisions ouvertes

| Sujet | État | Impact |
| --- | --- | --- |
| Modèle d'embedding et tokenizer | **MiniLM `all-MiniLM-L6-v2` (ONNX, ChromaDB), 384 dimensions, fenêtre 256 tokens** — S2-11 | Le tokenizer du modèle est utilisé pour découper et compter ; aucune troncature. |
| Magasin vectoriel (ChromaDB/Qdrant) | **ChromaDB persistant local** — [ADR-002](../decisions/ADR-002-vector-store.md) | Chaque build écrit `data/index/<index-version>/` ; `ACTIVE.json` pointe la version active. |
| Contenu des règles Sigma | **Cinq YAML épinglés et vérifiés** au commit `f0833298…` ; `content_completeness: full` | La logique de détection, les faux positifs et les références sont indexés ; les YAML restent hors Git. |
| Plateformes ATT&CK | Non exportées par le schéma S2-06 | Pas de filtre par plateforme sans extension du schéma. |
| Nombre de chunks | **2 035** au 2026-10-26 : 1 994 ATT&CK + 41 Sigma | Évolue avec chaque release ATT&CK et chaque règle Sigma ajoutée. |
| Langue du corpus | Anglais (langue source) | La sortie bilingue relève de la génération ; le corpus n'est pas dupliqué par langue. |
| Tokenizer et comptage | Tokenizer MiniLM, fenêtre 256 tokens | Les comptes sont mesurés à l'indexation et résumés dans `chunks.token_stats` du manifeste d'index. |
| Schéma JSON formel | **Version 2** | [knowledge-chunk.schema.json](../schemas/knowledge-chunk.schema.json) valide chaque chunk au build. |
| Cache d'embeddings | Non implémenté | Chaque build ré-embedde tous les chunks ; ce point est documenté comme limite. |
| Rollback | `data/index/ACTIVE.json` + versions conservées ; ancien index `data/processed/` conservé | Le rollback ne nécessite aucune ré-ingestion. |

## 12. Références

- [Architecture — état Sprint 2](README.md)
- [ADR-002 — magasin vectoriel et embeddings](../decisions/ADR-002-vector-store.md)
- [Ingestion MITRE ATT&CK et index de connaissances](../../src/knowledge_base/README.md)
- [Manifeste des sources](../../data/manifest.yml)
- [Manifeste Sigma](../../data/sigma/manifest.yml)
- [Manifeste MITRE versionné](../../data/sources/mitre_attack/v20.0/manifest.yml)
- [Manifeste Sigma versionné](../../data/sources/sigma/f083329893e4f44869bf7d283c7aa001ad86a0cd/manifest.yml)
- [Schéma du record ATT&CK normalisé](../schemas/mitre-technique-record.schema.json)
- [Schéma du record Sigma normalisé](../schemas/sigma-rule-record.schema.json)
- [Plan de migration dataset](dataset-layout-migration.md)
- [ADR-001 — cadrage](../decisions/ADR-001-cadrage.md)
- [Scénarios](../scenarios/catalogue-scenarios.md)
- [Protocole d'évaluation](../evaluation/protocole-evaluation.md)
