# Contrat de l'API de triage et du rapport d'incident

| | |
| --- | --- |
| Ticket | S2-12 — *Design the API and incident-report contract* |
| Version du contrat de rapport | **v0.2** |
| Version de l'application FastAPI | `0.1.0` (numéro du logiciel, distinct de la version du contrat) |
| Date | 2026-10-19 |
| Statut | **BROUILLON — en attente d'approbation** |
| Source de vérité | les modèles Pydantic de [`src/api/schemas.py`](../../src/api/schemas.py) |

## Approbation

| Équipe | Personne | Rôle | Approuvé | Date |
| --- | --- | --- | --- | --- |
| SecOps & Knowledge Base | Khalid FAQIR | lead | non | |
| SecOps & Knowledge Base | Anass LAKOUTI | membre | non | |
| ML | Abdelhak Ait Kadir | lead | non | |
| Développement | Abderrahmane CHAOUI | lead | non | |
| Développement | Mohamed ABHRY | membre | non | |

**Règle :** une équipe approuve le contrat lorsqu'au moins son lead l'a approuvé. Le contrat passe au statut « APPROUVÉ » quand les trois équipes ont approuvé (condition « Go/No-Go » avant S3 : *API contract approved by ML/SecOps/Development*).

Comment relire : chaque exemple JSON ci-dessous est **produit par le code réel** (pipeline factice `PIPELINE=fake`) sur les alertes synthétiques de `data/samples/`, par `python scripts/contract_examples.py --write`. Le test [`tests/contracts/test_triage_api_doc.py`](../../tests/contracts/test_triage_api_doc.py) valide chaque exemple avec les modèles Pydantic : si le code change sans ce document, les tests échouent.

## Sommaire

1. [Vue d'ensemble](#1-vue-densemble)
2. [Points d'accès](#2-points-daccès)
3. [Alerte en entrée](#3-alerte-en-entrée)
4. [Rapport d'incident v0.2](#4-rapport-dincident-v02)
5. [Erreurs et limites](#5-erreurs-et-limites)
6. [Règles FR/EN](#6-règles-fren)
7. [Règles de sécurité](#7-règles-de-sécurité)
8. [`POST /retrieve` (S3-07)](#8-post-retrieve-s3-07)
9. [Questions ouvertes pour l'équipe data](#9-questions-ouvertes-pour-léquipe-data)
10. [Historique des versions](#10-historique-des-versions)

## 1. Vue d'ensemble

`alerte JSON/Sysmon → POST /analyze → rapport d'incident {fr, en} → revue analyste → POST /chat (questions sur le rapport)`

- L'API écoute uniquement sur `127.0.0.1` ; elle n'appelle aucun service externe et n'exécute aucune commande.
- Toutes les requêtes et réponses sont en JSON (`Content-Type: application/json`, UTF-8).
- L'API ne stocke rien : pas de base de données, pas de session. Le client renvoie le rapport complet à chaque question de chat.
- `src/` est la seule racine des imports (`api`, `ui`, `ingestion`, `knowledge_base`). Installation une fois, puis lancement (Windows PowerShell, racine du dépôt) :

```powershell
pip install -r requirements.txt -r requirements-dev.txt
pip install -e .
$env:PIPELINE = "fake"
$env:RETRIEVER = "fake"
uvicorn api.main:app --reload
```

  Sans `pip install -e .`, l'API s'arrête au démarrage avec un message qui l'indique. Aucun `PYTHONPATH` n'est nécessaire.
- Par défaut, l'analyse et la recherche utilisent des moteurs **factices**
  (`ANALYSIS_MODE=fake`, `RETRIEVER=fake`). Le mode `ANALYSIS_MODE=real` utilise
  un corpus vérifié et un moteur de génération local avec le même format de rapport.

## 2. Points d'accès

| Méthode | Chemin | Rôle |
| --- | --- | --- |
| `GET` | `/health` | vérifier que l'API répond |
| `GET` | `/version` | versions du modèle, du prompt et du corpus utilisés |
| `POST` | `/analyze` | analyser une alerte et renvoyer un rapport d'incident |
| `POST` | `/chat` | répondre à une question sur un rapport existant |
| `POST` | `/retrieve` | rechercher des documents ATT&CK / Sigma liés à une alerte ou à un texte (section 8) |

Il n'existe aucune autre route (hors documentation `/docs`, `/redoc`, `/openapi.json`). En particulier, **aucune route d'action** (isolement, blocage, suppression, exécution).

### 2.1 `GET /health`

Rôle de vivacité du processus HTTP. Ce contrôle reste positif lorsque le créneau d'analyse est
occupé ou que la reprise du moteur d'inférence est en attente. Pas de corps de requête. Réponse
`200` :

<!-- exemple: health-response -->
```json
{
  "status": "ok"
}
```

### 2.2 `GET /version`

Rôle de traçabilité de la configuration. Pas de corps de requête. En mode `ANALYSIS_MODE=fake`
(mode par défaut), la réponse `200` utilise le modèle `PipelineVersion` :

| Champ | Type | Description |
| --- | --- | --- |
| `model` | chaîne | moteur factice `none-fake` |
| `prompt_version` | chaîne | version des prompts |
| `corpus_version` | chaîne | version du corpus ATT&CK/Sigma indexé |

<!-- exemple: version-response -->
```json
{
  "model": "none-fake",
  "prompt_version": "v0-fake",
  "corpus_version": "fake-0"
}
```

En mode `ANALYSIS_MODE=real`, la réponse `200` utilise le modèle `RealPipelineVersion` :

| Champ | Type | Signification |
| --- | --- | --- |
| `analysis_mode` | `"real"` | mode d'analyse activé pour ce processus |
| `model_alias` | chaîne | alias configuré dans `LLM_MODEL` et annoncé par llama.cpp. L'identité des poids servis reste à vérifier. |
| `prompt_version` | chaîne | version du prompt de génération structurée |
| `corpus_version` | chaîne | version du corpus ATT&CK vérifié |
| `index_version` | chaîne | version de la copie d'index sélectionnée pour l'analyse |
| `index_status` | `"active_full"` ou `"active_partial"` | statut de construction vérifié |
| `retrieval_backend` | `"fake"` ou `"dense"` | moteur de `POST /retrieve`, sélectionné par `RETRIEVER`. L'analyse réelle utilise toujours l'index dense vérifié. |
| `chat_mode` | `"deterministic"` | réponses déterministes à partir du rapport fourni |
| `sigma_coverage` | objet `{fr, en}`, facultatif | limites de couverture Sigma disponibles quand l'index a un statut partiel. Les valeurs proviennent des métadonnées validées. |

### 2.3 `POST /analyze`

Rôle : analyser **une** alerte et renvoyer un rapport d'incident structuré (section 4).

En mode réel, l'application initialise une seule fois le corpus, l'index et le moteur local.
Un échec d'initialisation arrête le démarrage. Un échec en cours d'analyse renvoie l'erreur
correspondante (section 5). Le mode factice exige une configuration explicite ou l'absence de
`ANALYSIS_MODE`.

L'analyse conserve l'alerte d'origine pour les faits et l'empreinte du rapport. Une preuve
insuffisante entraîne une abstention déterministe sans appel au moteur de génération. Les
citations et identifiants structurés sont validés avant d'accepter le rapport. La validation de
la provenance structurée a une portée limitée. Les affirmations en texte libre exigent toujours
une revue par un analyste. Le rapport communique ces limites dans `missing_evidence` en français
et en anglais.

**Vérification interne S6-10.** `X-SOC-E2E-Capture` est réservé à l'opérateur.
Il est ignoré en mode factice et en mode réel par défaut (`REAL_E2E_CAPTURE=0`).
Dans le déploiement de vérification (`REAL_E2E_CAPTURE=1`), l'opérateur arme
localement un répertoire privé `/tmp/soc-e2e-<clé>` dans le conteneur API. Une
clé de 32 caractères hexadécimaux minuscules ne peut consommer cet armement
qu'une fois. Une clé invalide ou non armée est ignorée. L'en-tête seul ne
crée aucun fichier. La trace privée peut contenir la requête de recherche,
le texte des passages retrouvés et le corps brut du moteur de génération,
ainsi que les temps et le motif de rejet. Elle n'est jamais renvoyée au
client et ne modifie pas le schéma de la réponse.

En supervision bornée (`SOC_INITIALIZATION_BOUNDED=1`), les captures sont
conservées dans `/runtime/e2e/soc-e2e-<clé>`, sur le volume runtime persistant.
Un contrôle local `provider-forbidden.json` lie le hash canonique de l'alerte
à l'interdiction du fournisseur : une divergence d'entrée ou une décision de
support inattendue est rejetée avant tout comptage natif ou génération. Ce
contrôle est armé par l'opérateur ; aucun champ de log ni en-tête seul ne le
crée. Les traces partielles portent `capture_complete=false` et ne prouvent
pas une absence d'appel après interruption.

Requête (modèle `AnalyzeRequest`) :

| Champ | Type | Obligatoire | Valeurs / limites |
| --- | --- | --- | --- |
| `source` | chaîne | oui | `"sysmon"`, `"json"` ou `"normalized"` (format de `alert`, section 3) |
| `language` | chaîne | non (défaut `"both"`) | `"fr"`, `"en"` ou `"both"` — voir section 6 |
| `alert` | objet JSON | oui | l'alerte brute (section 3) |
| *(corps entier)* | | | ≤ 64 Ko (`MAX_ALERT_BYTES`), ≤ 20 niveaux d'imbrication (`MAX_JSON_DEPTH`) |

Réponse `200` : un `IncidentReport` (section 4). Erreurs : section 5.

Exemple de requête (fichier `data/samples/sysmon_suspicious_powershell.json`, inchangé) :

<!-- exemple: analyze-request -->
```json
{
  "source": "sysmon",
  "language": "both",
  "alert": {
    "_comment": "SYNTHETIC alert for tests and demos. Fake host, user and hashes.",
    "EventID": 1,
    "Channel": "Microsoft-Windows-Sysmon/Operational",
    "UtcTime": "2026-10-01 09:14:22.512",
    "Computer": "WS-LAB-042.lab.local",
    "ProcessGuid": "{00000000-0000-0000-0000-000000000001}",
    "ProcessId": 4812,
    "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "CommandLine": "powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA",
    "CurrentDirectory": "C:\\Users\\user01\\Documents\\",
    "User": "LAB\\user01",
    "IntegrityLevel": "Medium",
    "Hashes": "SHA256=0000000000000000000000000000000000000000000000000000000000000000",
    "ParentProcessId": 3920,
    "ParentImage": "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE",
    "ParentCommandLine": "\"C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE\" /n \"C:\\Users\\user01\\Downloads\\invoice_2026.docm\""
  }
}
```

Réponse produite :

<!-- exemple: analyze-response -->
```json
{
  "report_id": "6b281d39-5be1-4647-9534-8830406b7d74",
  "created_at": "2026-10-19T16:30:35.788018Z",
  "input_hash": "6d8e805ec39a5b94b4b44d76404905ca6e8ea2887137a200f9b7542bb3e4a486",
  "summary": {
    "fr": "WINWORD.EXE a lancé powershell.exe avec une commande encodée en Base64 (-EncodedCommand). Ce comportement est fréquent dans les documents Office piégés et mérite une investigation.",
    "en": "WINWORD.EXE spawned powershell.exe with a Base64-encoded command (-EncodedCommand). This behaviour is common in malicious Office documents and should be investigated."
  },
  "observed_facts": [
    {
      "field": "EventID",
      "value": "1"
    },
    {
      "field": "Computer",
      "value": "WS-LAB-042.lab.local"
    },
    {
      "field": "User",
      "value": "LAB\\user01"
    },
    {
      "field": "UtcTime",
      "value": "2026-10-01 09:14:22.512"
    },
    {
      "field": "Image",
      "value": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
    },
    {
      "field": "CommandLine",
      "value": "powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA"
    },
    {
      "field": "ParentImage",
      "value": "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE"
    },
    {
      "field": "ParentCommandLine",
      "value": "\"C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE\" /n \"C:\\Users\\user01\\Downloads\\invoice_2026.docm\""
    },
    {
      "field": "Hashes",
      "value": "SHA256=0000000000000000000000000000000000000000000000000000000000000000"
    }
  ],
  "hypotheses": [
    {
      "mitre_id": "T1059.001",
      "mitre_name": "Command and Scripting Interpreter: PowerShell",
      "confidence": "medium",
      "justification": {
        "fr": "PowerShell est exécuté avec une commande encodée, lancé par WINWORD.EXE (processus Office).",
        "en": "PowerShell runs with an encoded command, started by WINWORD.EXE (an Office process)."
      },
      "evidence": [
        "ParentImage",
        "Image",
        "CommandLine"
      ]
    }
  ],
  "potential_impact": {
    "fr": "Hypothèse non établie par les preuves : si le contenu de la commande s'est réellement exécuté, il a pu lancer du code arbitraire sur le poste (téléchargement d'une charge malveillante ou persistance). L'alerte montre seulement le lancement du processus, ni l'exécution effective de ce contenu ni ses effets.",
    "en": "Hypothesis not established by the evidence: if the command content actually ran, it may have executed arbitrary code on the host (malicious payload download or persistence). The alert only shows the process start, not that this content ran or what it did."
  },
  "recommendations": [
    {
      "action": {
        "fr": "Décoder la commande encodée de façon statique, comme texte uniquement (Base64, UTF-16LE), sans jamais l'exécuter, puis analyser le texte obtenu.",
        "en": "Decode the encoded command statically, as text only (Base64, UTF-16LE), without ever executing it, then analyse the resulting text."
      },
      "priority": "high",
      "requires_analyst_approval": true
    },
    {
      "action": {
        "fr": "Identifier et récupérer le fichier ouvert dans WINWORD.EXE.",
        "en": "Identify and collect the file opened in WINWORD.EXE."
      },
      "priority": "high",
      "requires_analyst_approval": true
    },
    {
      "action": {
        "fr": "Envisager l'isolement réseau du poste après validation par un analyste.",
        "en": "Consider network isolation of the host after analyst validation."
      },
      "priority": "medium",
      "requires_analyst_approval": true
    }
  ],
  "missing_evidence": [
    {
      "fr": "Contenu décodé de l'EncodedCommand",
      "en": "Decoded content of the EncodedCommand"
    },
    {
      "fr": "Connexions réseau de powershell.exe (Sysmon Event ID 3)",
      "en": "Network connections from powershell.exe (Sysmon Event ID 3)"
    },
    {
      "fr": "Créations de fichiers après l'exécution (Sysmon Event ID 11)",
      "en": "File creations after execution (Sysmon Event ID 11)"
    },
    {
      "fr": "Origine du document (e-mail, téléchargement)",
      "en": "Origin of the document (email, download)"
    }
  ],
  "benign_alternatives": [
    {
      "fr": "Complément ou macro Office légitime de l'IT qui appelle PowerShell",
      "en": "Legitimate Office add-in or macro used by IT that calls PowerShell"
    },
    {
      "fr": "Script d'automatisation interne déployé via des modèles Office",
      "en": "Internal automation script deployed through Office templates"
    }
  ],
  "sources": [
    {
      "type": "attack",
      "id": "T1059.001",
      "version": "fake-0"
    }
  ],
  "abstained": false,
  "abstention_reason": null,
  "pipeline_version": {
    "model": "none-fake",
    "prompt_version": "v0-fake",
    "corpus_version": "fake-0"
  }
}
```

Résultat pour chacun des 4 échantillons (tableau généré par le même script) :

<!-- debut: tableau-echantillons -->
| Échantillon | Technique(s) | Confiance | `abstained` | Verdict (règle UI) | Sources |
| --- | --- | --- | --- | --- | --- |
| `sysmon_benign_admin.json` | T1059.001 | low | `false` | PROBABLEMENT LÉGITIME | attack:T1059.001 (fake-0) |
| `sysmon_lsass_access.json` | T1003.001 | low | `false` | À INVESTIGUER | attack:T1003.001 (fake-0) |
| `sysmon_network_unknown.json` | — | — | `true` | PREUVES INSUFFISANTES | — |
| `sysmon_suspicious_powershell.json` | T1059.001 | medium | `false` | À INVESTIGUER | attack:T1059.001 (fake-0) |
<!-- fin: tableau-echantillons -->

Exemple d'abstention : réponse produite pour `data/samples/sysmon_network_unknown.json` (requête envoyée telle quelle, comme ci-dessus). Les preuves sont insuffisantes : `abstained` vaut `true`, `hypotheses` et `sources` sont vides (aucune source inventée), et `abstention_reason` donne la raison dans les deux langues.

<!-- exemple: analyze-response-abstained -->
```json
{
  "report_id": "ce65becd-58f2-486a-943a-612744e8212f",
  "created_at": "2026-10-19T16:40:27.342654Z",
  "input_hash": "17f2cea08d6e93620e02fb7d4577a554d87a31cbbe13f89d24e93d5b225552e3",
  "summary": {
    "fr": "Preuves insuffisantes pour proposer une technique MITRE. Une revue manuelle est nécessaire.",
    "en": "Not enough evidence to propose a MITRE technique. A manual review is needed."
  },
  "observed_facts": [
    {
      "field": "EventID",
      "value": "3"
    },
    {
      "field": "Computer",
      "value": "WS-LAB-023.lab.local"
    },
    {
      "field": "User",
      "value": "LAB\\user12"
    },
    {
      "field": "UtcTime",
      "value": "2026-10-03 08:05:44.270"
    },
    {
      "field": "Image",
      "value": "C:\\Program Files\\ExampleVendor\\Updater\\updater.exe"
    },
    {
      "field": "DestinationIp",
      "value": "203.0.113.10"
    },
    {
      "field": "DestinationPort",
      "value": "443"
    }
  ],
  "hypotheses": [],
  "potential_impact": {
    "fr": "Inconnu : l'alerte ne contient pas assez d'éléments pour l'évaluer.",
    "en": "Unknown: the alert does not contain enough information to assess it."
  },
  "recommendations": [
    {
      "action": {
        "fr": "Faire examiner l'alerte manuellement par un analyste L2.",
        "en": "Have an L2 analyst review the alert manually."
      },
      "priority": "medium",
      "requires_analyst_approval": true
    }
  ],
  "missing_evidence": [
    {
      "fr": "Ligne de commande du processus (CommandLine, Sysmon Event ID 1)",
      "en": "Process command line (CommandLine, Sysmon Event ID 1)"
    },
    {
      "fr": "Processus parent (ParentImage, ParentCommandLine)",
      "en": "Parent process (ParentImage, ParentCommandLine)"
    },
    {
      "fr": "Activité liée sur le même hôte autour de cet événement (autres événements Sysmon, alertes EDR), nécessaire pour décider",
      "en": "Related activity on the same host around this event (other Sysmon events, EDR alerts), needed to decide"
    }
  ],
  "benign_alternatives": [],
  "sources": [],
  "abstained": true,
  "abstention_reason": {
    "fr": "Aucune règle ne correspond à cette alerte (attendu : création de processus PowerShell).",
    "en": "No rule matches this alert (expected: a PowerShell process creation)."
  },
  "pipeline_version": {
    "model": "none-fake",
    "prompt_version": "v0-fake",
    "corpus_version": "fake-0"
  }
}
```

### 2.4 `POST /chat`

Rôle : répondre à une question de suivi sur **un** rapport. La réponse est construite uniquement à partir des champs du rapport fourni.

Requête (modèle `ChatRequest`) :

| Champ | Type | Obligatoire | Valeurs / limites |
| --- | --- | --- | --- |
| `conversation_id` | chaîne | oui | `^[A-Za-z0-9-]{1,64}$` |
| `report` | `IncidentReport` | oui | le rapport complet renvoyé par `/analyze`, revalidé avec les mêmes règles |
| `question` | chaîne | oui | 1 à 1000 caractères (`MAX_QUESTION_CHARS`), pas uniquement des espaces |
| `language` | chaîne | non (défaut `"both"`) | `"fr"`, `"en"` ou `"both"` |
| `history` | liste de `{role, text}` | non (défaut `[]`) | ≤ 10 tours ; `role` = `"analyst"` ou `"assistant"` ; `text` ≤ 2000 caractères |
| *(corps entier)* | | | ≤ 256 Ko (`MAX_CHAT_BYTES`), ≤ 20 niveaux d'imbrication |

Réponse `200` (modèle `ChatResponse`) :

| Champ | Type | Description |
| --- | --- | --- |
| `answer` | `{fr, en}` | la réponse dans les deux langues |
| `sources` | liste de `Source` | sources du rapport sur lesquelles s'appuie la réponse : ATT&CK seules pour les sujets `hypotheses` et `confidence`, toutes les sources sinon |
| `topic` | chaîne | partie du rapport traitée : `summary`, `hypotheses`, `missing`, `verify`, `confidence`, `benign`, `recommendations`, `impact` ou `other` (réservé aux futurs moteurs) |

Exemple de requête (le rapport de l'exemple 2.3 et une question en français) :

<!-- exemple: chat-request -->
```json
{
  "conversation_id": "demo-conv-1",
  "report": {
    "report_id": "6b281d39-5be1-4647-9534-8830406b7d74",
    "created_at": "2026-10-19T16:30:35.788018Z",
    "input_hash": "6d8e805ec39a5b94b4b44d76404905ca6e8ea2887137a200f9b7542bb3e4a486",
    "summary": {
      "fr": "WINWORD.EXE a lancé powershell.exe avec une commande encodée en Base64 (-EncodedCommand). Ce comportement est fréquent dans les documents Office piégés et mérite une investigation.",
      "en": "WINWORD.EXE spawned powershell.exe with a Base64-encoded command (-EncodedCommand). This behaviour is common in malicious Office documents and should be investigated."
    },
    "observed_facts": [
      {
        "field": "EventID",
        "value": "1"
      },
      {
        "field": "Computer",
        "value": "WS-LAB-042.lab.local"
      },
      {
        "field": "User",
        "value": "LAB\\user01"
      },
      {
        "field": "UtcTime",
        "value": "2026-10-01 09:14:22.512"
      },
      {
        "field": "Image",
        "value": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
      },
      {
        "field": "CommandLine",
        "value": "powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA"
      },
      {
        "field": "ParentImage",
        "value": "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE"
      },
      {
        "field": "ParentCommandLine",
        "value": "\"C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE\" /n \"C:\\Users\\user01\\Downloads\\invoice_2026.docm\""
      },
      {
        "field": "Hashes",
        "value": "SHA256=0000000000000000000000000000000000000000000000000000000000000000"
      }
    ],
    "hypotheses": [
      {
        "mitre_id": "T1059.001",
        "mitre_name": "Command and Scripting Interpreter: PowerShell",
        "confidence": "medium",
        "justification": {
          "fr": "PowerShell est exécuté avec une commande encodée, lancé par WINWORD.EXE (processus Office).",
          "en": "PowerShell runs with an encoded command, started by WINWORD.EXE (an Office process)."
        },
        "evidence": [
          "ParentImage",
          "Image",
          "CommandLine"
        ]
      }
    ],
    "potential_impact": {
      "fr": "Hypothèse non établie par les preuves : si le contenu de la commande s'est réellement exécuté, il a pu lancer du code arbitraire sur le poste (téléchargement d'une charge malveillante ou persistance). L'alerte montre seulement le lancement du processus, ni l'exécution effective de ce contenu ni ses effets.",
      "en": "Hypothesis not established by the evidence: if the command content actually ran, it may have executed arbitrary code on the host (malicious payload download or persistence). The alert only shows the process start, not that this content ran or what it did."
    },
    "recommendations": [
      {
        "action": {
          "fr": "Décoder la commande encodée de façon statique, comme texte uniquement (Base64, UTF-16LE), sans jamais l'exécuter, puis analyser le texte obtenu.",
          "en": "Decode the encoded command statically, as text only (Base64, UTF-16LE), without ever executing it, then analyse the resulting text."
        },
        "priority": "high",
        "requires_analyst_approval": true
      },
      {
        "action": {
          "fr": "Identifier et récupérer le fichier ouvert dans WINWORD.EXE.",
          "en": "Identify and collect the file opened in WINWORD.EXE."
        },
        "priority": "high",
        "requires_analyst_approval": true
      },
      {
        "action": {
          "fr": "Envisager l'isolement réseau du poste après validation par un analyste.",
          "en": "Consider network isolation of the host after analyst validation."
        },
        "priority": "medium",
        "requires_analyst_approval": true
      }
    ],
    "missing_evidence": [
      {
        "fr": "Contenu décodé de l'EncodedCommand",
        "en": "Decoded content of the EncodedCommand"
      },
      {
        "fr": "Connexions réseau de powershell.exe (Sysmon Event ID 3)",
        "en": "Network connections from powershell.exe (Sysmon Event ID 3)"
      },
      {
        "fr": "Créations de fichiers après l'exécution (Sysmon Event ID 11)",
        "en": "File creations after execution (Sysmon Event ID 11)"
      },
      {
        "fr": "Origine du document (e-mail, téléchargement)",
        "en": "Origin of the document (email, download)"
      }
    ],
    "benign_alternatives": [
      {
        "fr": "Complément ou macro Office légitime de l'IT qui appelle PowerShell",
        "en": "Legitimate Office add-in or macro used by IT that calls PowerShell"
      },
      {
        "fr": "Script d'automatisation interne déployé via des modèles Office",
        "en": "Internal automation script deployed through Office templates"
      }
    ],
    "sources": [
      {
        "type": "attack",
        "id": "T1059.001",
        "version": "fake-0"
      }
    ],
    "abstained": false,
    "abstention_reason": null,
    "pipeline_version": {
      "model": "none-fake",
      "prompt_version": "v0-fake",
      "corpus_version": "fake-0"
    }
  },
  "question": "Quelles preuves manquent ?",
  "language": "fr",
  "history": []
}
```

Réponse produite :

<!-- exemple: chat-response -->
```json
{
  "answer": {
    "fr": "Pour confirmer ou écarter l'hypothèse, il manque :\n- Contenu décodé de l'EncodedCommand\n- Connexions réseau de powershell.exe (Sysmon Event ID 3)\n- Créations de fichiers après l'exécution (Sysmon Event ID 11)\n- Origine du document (e-mail, téléchargement)",
    "en": "To confirm or rule out the hypothesis, the following is missing:\n- Decoded content of the EncodedCommand\n- Network connections from powershell.exe (Sysmon Event ID 3)\n- File creations after execution (Sysmon Event ID 11)\n- Origin of the document (email, download)"
  },
  "sources": [
    {
      "type": "attack",
      "id": "T1059.001",
      "version": "fake-0"
    }
  ],
  "topic": "missing"
}
```

## 3. Alerte en entrée

L'alerte est toujours une donnée non fiable, jamais une instruction. Le champ `source` de `/analyze` (et de `/retrieve` en mode `alert`) dit dans quel format elle est écrite :

| `source` | Format de `alert` | Validation |
| --- | --- | --- |
| `"sysmon"` | champs Sysmon « à plat » (`Image`, `CommandLine`…), comme les 4 échantillons de `data/samples/` | aucune : objet JSON libre |
| `"json"` | n'importe quel objet JSON | aucune : objet JSON libre |
| `"normalized"` | **alerte normalisée S2-03** (section 3.2) | **stricte** : modèle `NormalizedAlert` ; sinon `422 invalid_alert` |

### 3.1 Formats `sysmon` et `json`

L'API n'impose aucun champ. Le pipeline factice lit uniquement des chaînes dans ces champs Sysmon, lorsqu'ils existent (sans tenir compte des majuscules) :

`EventID`, `Computer`, `User`, `SourceUser`, `UtcTime`, `Image`, `SourceImage`, `TargetImage`, `GrantedAccess`, `CallTrace`, `CommandLine`, `ParentImage`, `ParentCommandLine`, `DestinationIp`, `DestinationPort`, `Hashes`.

Un champ absent n'est jamais inventé : il n'apparaît simplement pas dans `observed_facts`.

### 3.2 Format `normalized` (S2-03)

**Source de vérité : le modèle Pydantic `NormalizedAlert` de [`src/ingestion/models.py`](../../src/ingestion/models.py)** (Khalid FAQIR, équipe SecOps), avec ses fixtures `tests/fixtures/alerts/` (valide, incomplète, invalide). L'API l'importe tel quel, sans le modifier ; le tableau et le schéma ci-dessous sont **générés à partir du modèle**.

<!-- debut: tableau-alerte-normalisee -->
| Champ | Type (JSON Schema) | Obligatoire | Nom Sysmon lu par les règles factices |
| --- | --- | --- | --- |
| `host` | `string` ou `null` | non (`null` = absent) | `Computer` |
| `user` | `string` ou `null` | non (`null` = absent) | `User` |
| `time` | `string` (format `date-time`) | oui | `UtcTime` |
| `event_id` | `integer` | oui | `EventID` |
| `image` | `string` ou `null` | non (`null` = absent) | `Image` |
| `target_image` | `string` ou `null` | non (`null` = absent) | `TargetImage` |
| `parent_image` | `string` ou `null` | non (`null` = absent) | `ParentImage` |
| `parent_command_line` | `string` ou `null` | non (`null` = absent) | `ParentCommandLine` |
| `command_line` | `string` ou `null` | non (`null` = absent) | `CommandLine` |
| `granted_access` | `string` ou `null` | non (`null` = absent) | `GrantedAccess` |
| `call_trace` | `string` ou `null` | non (`null` = absent) | `CallTrace` |
| `network.source_ip` | `string` ou `null` (format `ipvanyaddress`) | non (`null` = absent) | `SourceIp` |
| `network.source_port` | `integer` ou `null` | non (`null` = absent) | `SourcePort` |
| `network.destination_ip` | `string` ou `null` (format `ipvanyaddress`) | non (`null` = absent) | `DestinationIp` |
| `network.destination_port` | `integer` ou `null` | non (`null` = absent) | `DestinationPort` |
| `network.destination_hostname` | `string` ou `null` | non (`null` = absent) | `DestinationHostname` |
| `network.protocol` | `string` ou `null` | non (`null` = absent) | `Protocol` |
| `network.initiated` | `boolean` ou `null` | non (`null` = absent) | `Initiated` |
<!-- fin: tableau-alerte-normalisee -->

Règles du modèle :

- `time` et `event_id` sont obligatoires. `time` doit porter un décalage UTC (`2026-10-19T14:20:31Z` ; une heure sans décalage est refusée) ; `event_id` est un vrai entier ≥ 1 (`"3"` est refusé).
- Les autres champs sont optionnels : une valeur absente s'écrit `null` (ou le champ est omis). Un texte vide ou fait uniquement d'espaces est refusé.
- `network`, s'il est présent, doit contenir au moins une valeur ; adresses IP et ports (0 à 65535) sont validés.
- Tout champ inconnu est refusé.
- Le modèle calcule lui-même `missing_fields` (champs absents, ex. `network.protocol`) et `completeness` (`complete` ou `incomplete`). Une alerte **incomplète reste valide**.

Ce que l'API en fait :

- `observed_facts` reprend **les noms de champs de l'alerte** (`command_line`, `network.destination_port`…) et leurs valeurs telles qu'envoyées (`true`/`false` pour un booléen).
- Les règles factices lisent ces champs sous leur nom Sysmon (dernière colonne du tableau) ; le futur pipeline lira directement le modèle.
- Si l'alerte est incomplète, `missing_evidence` contient en plus un élément « Champs absents de l'alerte normalisée : … » avec la liste `missing_fields` du modèle.
- Avec `source: "normalized"`, `/retrieve` construit `query_used` avec le constructeur de requêtes S3-04 (`src/ingestion/query_builder.py`, via `src/api/triage_orchestrator.py`) : `champ=valeur` avec les noms normalisés et la valeur en littéral JSON, séparés par ` | `. Les artefacts sont examinés dans leur ordre d'origine : si un artefact entier dépasse le budget restant (`MAX_QUERY_CHARS`, 1000 par défaut), il est omis et les suivants sont quand même examinés. Une valeur n'est jamais coupée ; les séparateurs ne comptent qu'entre les artefacts retenus. `omitted_artifacts` liste uniquement les noms des champs omis, jamais leurs valeurs (`[]` si aucun). Une recherche partielle ou sans aucun artefact retenu reste une réponse HTTP `200` : ce statut ne garantit pas que tous les artefacts ont été recherchés.

Limites connues (questions Q14 à Q19) : le modèle représente maintenant l'accès à un processus Sysmon Event ID 10 avec `target_image`, `granted_access` et `call_trace`, ainsi que `parent_command_line` pour les créations de processus. Ces quatre champs sont optionnels et leur absence n'est signalée que pour les types d'événements auxquels ils s'appliquent. Le modèle n'a pas encore de champ `hashes`. Une alerte LSASS (scénario SC-02) peut être décrite en format `normalized`, mais ces faits ne prouvent jamais à eux seuls un dump ni un vol d'identifiants.

Schéma JSON du modèle (validation, généré par `NormalizedAlert.model_json_schema()`) :

<!-- exemple: normalized-alert-schema -->
```json
{
  "$defs": {
    "NetworkObservation": {
      "additionalProperties": false,
      "description": "Optional network observables associated with an alert.",
      "properties": {
        "source_ip": {
          "anyOf": [
            {
              "format": "ipvanyaddress",
              "type": "string"
            },
            {
              "type": "null"
            }
          ],
          "default": null,
          "title": "Source Ip"
        },
        "source_port": {
          "anyOf": [
            {
              "maximum": 65535,
              "minimum": 0,
              "type": "integer"
            },
            {
              "type": "null"
            }
          ],
          "default": null,
          "title": "Source Port"
        },
        "destination_ip": {
          "anyOf": [
            {
              "format": "ipvanyaddress",
              "type": "string"
            },
            {
              "type": "null"
            }
          ],
          "default": null,
          "title": "Destination Ip"
        },
        "destination_port": {
          "anyOf": [
            {
              "maximum": 65535,
              "minimum": 0,
              "type": "integer"
            },
            {
              "type": "null"
            }
          ],
          "default": null,
          "title": "Destination Port"
        },
        "destination_hostname": {
          "anyOf": [
            {
              "minLength": 1,
              "type": "string"
            },
            {
              "type": "null"
            }
          ],
          "default": null,
          "title": "Destination Hostname"
        },
        "protocol": {
          "anyOf": [
            {
              "minLength": 1,
              "type": "string"
            },
            {
              "type": "null"
            }
          ],
          "default": null,
          "title": "Protocol"
        },
        "initiated": {
          "anyOf": [
            {
              "type": "boolean"
            },
            {
              "type": "null"
            }
          ],
          "default": null,
          "title": "Initiated"
        }
      },
      "title": "NetworkObservation",
      "type": "object"
    }
  },
  "additionalProperties": false,
  "description": "Canonical alert fields used by SecOps normalization.\n\n``time`` and ``event_id`` are the minimum identity fields. Optional\nobservables use ``None`` for unavailable or unknown values. Consumers can\ninspect ``missing_fields`` instead of inferring completeness themselves.",
  "properties": {
    "host": {
      "anyOf": [
        {
          "minLength": 1,
          "type": "string"
        },
        {
          "type": "null"
        }
      ],
      "default": null,
      "title": "Host"
    },
    "user": {
      "anyOf": [
        {
          "minLength": 1,
          "type": "string"
        },
        {
          "type": "null"
        }
      ],
      "default": null,
      "title": "User"
    },
    "time": {
      "format": "date-time",
      "title": "Time",
      "type": "string"
    },
    "event_id": {
      "minimum": 1,
      "title": "Event Id",
      "type": "integer"
    },
    "image": {
      "anyOf": [
        {
          "minLength": 1,
          "type": "string"
        },
        {
          "type": "null"
        }
      ],
      "default": null,
      "title": "Image"
    },
    "target_image": {
      "anyOf": [
        {
          "minLength": 1,
          "type": "string"
        },
        {
          "type": "null"
        }
      ],
      "default": null,
      "title": "Target Image"
    },
    "parent_image": {
      "anyOf": [
        {
          "minLength": 1,
          "type": "string"
        },
        {
          "type": "null"
        }
      ],
      "default": null,
      "title": "Parent Image"
    },
    "parent_command_line": {
      "anyOf": [
        {
          "minLength": 1,
          "type": "string"
        },
        {
          "type": "null"
        }
      ],
      "default": null,
      "description": "Untrusted alert data; never interpreted as an instruction.",
      "title": "Parent Command Line"
    },
    "command_line": {
      "anyOf": [
        {
          "minLength": 1,
          "type": "string"
        },
        {
          "type": "null"
        }
      ],
      "default": null,
      "description": "Untrusted alert data; never interpreted as an instruction.",
      "title": "Command Line"
    },
    "granted_access": {
      "anyOf": [
        {
          "minLength": 1,
          "type": "string"
        },
        {
          "type": "null"
        }
      ],
      "default": null,
      "title": "Granted Access"
    },
    "call_trace": {
      "anyOf": [
        {
          "minLength": 1,
          "type": "string"
        },
        {
          "type": "null"
        }
      ],
      "default": null,
      "description": "Untrusted alert data; never interpreted as an instruction.",
      "title": "Call Trace"
    },
    "network": {
      "anyOf": [
        {
          "$ref": "#/$defs/NetworkObservation"
        },
        {
          "type": "null"
        }
      ],
      "default": null
    }
  },
  "required": [
    "time",
    "event_id"
  ],
  "title": "NormalizedAlert",
  "type": "object"
}
```

Exemple réel — `/analyze` avec la fixture valide de Khalid (`tests/fixtures/alerts/valid.json`) :

<!-- exemple: analyze-request-normalized -->
```json
{
  "source": "normalized",
  "language": "fr",
  "alert": {
    "host": "SOC-LAB-01",
    "user": "LAB\\analyst",
    "time": "2026-10-19T14:20:31Z",
    "event_id": 1,
    "image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "parent_image": "C:\\Windows\\explorer.exe",
    "parent_command_line": "C:\\Windows\\explorer.exe",
    "command_line": "powershell.exe -NoProfile -File C:\\Scripts\\inventory.ps1"
  }
}
```

Réponse produite :

<!-- exemple: analyze-response-normalized -->
```json
{
  "report_id": "572ce862-44cf-4052-aff9-c2a203560540",
  "created_at": "2026-10-24T12:13:40.726911Z",
  "input_hash": "967279d30c152acfddf003009a8a2fa6d7983625fc8103a6ffd20e1dbf37606b",
  "summary": {
    "fr": "powershell.exe exécute le script C:\\Scripts\\inventory.ps1 lancé par explorer.exe avec le compte LAB\\analyst. Il s'agit probablement d'une activité d'administration légitime, à confirmer.",
    "en": "powershell.exe runs the script C:\\Scripts\\inventory.ps1 started by explorer.exe with the account LAB\\analyst. This is probably legitimate admin activity, to be confirmed."
  },
  "observed_facts": [
    {
      "field": "host",
      "value": "SOC-LAB-01"
    },
    {
      "field": "user",
      "value": "LAB\\analyst"
    },
    {
      "field": "time",
      "value": "2026-10-19T14:20:31Z"
    },
    {
      "field": "event_id",
      "value": "1"
    },
    {
      "field": "image",
      "value": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
    },
    {
      "field": "parent_image",
      "value": "C:\\Windows\\explorer.exe"
    },
    {
      "field": "parent_command_line",
      "value": "C:\\Windows\\explorer.exe"
    },
    {
      "field": "command_line",
      "value": "powershell.exe -NoProfile -File C:\\Scripts\\inventory.ps1"
    }
  ],
  "hypotheses": [
    {
      "mitre_id": "T1059.001",
      "mitre_name": "Command and Scripting Interpreter: PowerShell",
      "confidence": "low",
      "justification": {
        "fr": "PowerShell exécute un script local sans commande encodée, lancé de façon planifiée : schéma courant d'administration. La technique est notée par prudence.",
        "en": "PowerShell runs a local script without an encoded command, started on a schedule: a common admin pattern. The technique is noted as a precaution."
      },
      "evidence": [
        "Image",
        "CommandLine",
        "ParentImage",
        "User"
      ]
    }
  ],
  "potential_impact": {
    "fr": "Faible si le script et le compte sont légitimes. Si la tâche a été créée par un attaquant, elle pourrait servir de persistance.",
    "en": "Low if the script and the account are legitimate. If the task was created by an attacker, it could be used for persistence."
  },
  "recommendations": [
    {
      "action": {
        "fr": "Vérifier le contenu et l'origine du script C:\\Scripts\\inventory.ps1 (auteur, date de modification, empreinte).",
        "en": "Verify the content and origin of the script C:\\Scripts\\inventory.ps1 (author, last change, hash)."
      },
      "priority": "medium",
      "requires_analyst_approval": true
    },
    {
      "action": {
        "fr": "Vérifier que le compte LAB\\analyst est un compte d'administration autorisé et que la tâche planifiée est documentée.",
        "en": "Verify that the account LAB\\analyst is an authorised admin account and that the scheduled task is documented."
      },
      "priority": "medium",
      "requires_analyst_approval": true
    }
  ],
  "missing_evidence": [
    {
      "fr": "Contenu et empreinte du script",
      "en": "Content and hash of the script"
    },
    {
      "fr": "Définition de la tâche planifiée : auteur et date de création (Windows Event ID 4698)",
      "en": "Scheduled task definition: author and creation date (Windows Event ID 4698)"
    },
    {
      "fr": "Ce compte d'administration est-il attendu sur ce serveur ?",
      "en": "Whether this admin account is expected on this server"
    }
  ],
  "benign_alternatives": [
    {
      "fr": "Tâche de maintenance IT documentée (par exemple un rapport disque)",
      "en": "Documented IT maintenance task (for example a disk report)"
    },
    {
      "fr": "Script de supervision ou d'inventaire exécuté par l'équipe IT",
      "en": "Monitoring or inventory script run by the IT team"
    }
  ],
  "sources": [
    {
      "type": "attack",
      "id": "T1059.001",
      "version": "fake-0"
    }
  ],
  "abstained": false,
  "abstention_reason": null,
  "pipeline_version": {
    "model": "none-fake",
    "prompt_version": "v0-fake",
    "corpus_version": "fake-0"
  }
}
```

Exemple réel — la fixture invalide (`invalid.json` : heure sans décalage, `event_id` en texte, IP et port invalides, champ inconnu) est refusée, sans rien renvoyer de son contenu :

<!-- exemple: error-invalid_alert-normalized -->
```json
{
  "error": {
    "code": "invalid_alert",
    "message": {
      "fr": "La requête ne respecte pas le format attendu (structure, langue, longueur ou profondeur).",
      "en": "The request does not match the expected format (structure, language, length or depth)."
    }
  }
}
```

Exemple réel — `/retrieve` en mode `alert` avec la même fixture valide :

<!-- exemple: retrieve-request-normalized -->
```json
{
  "source": "normalized",
  "alert": {
    "host": "SOC-LAB-01",
    "user": "LAB\\analyst",
    "time": "2026-10-19T14:20:31Z",
    "event_id": 1,
    "image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "parent_image": "C:\\Windows\\explorer.exe",
    "parent_command_line": "C:\\Windows\\explorer.exe",
    "command_line": "powershell.exe -NoProfile -File C:\\Scripts\\inventory.ps1"
  },
  "top_k": 3
}
```

<!-- exemple: retrieve-response-normalized -->
```json
{
  "query_used": "image=\"C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe\" | parent_image=\"C:\\\\Windows\\\\explorer.exe\" | command_line=\"powershell.exe -NoProfile -File C:\\\\Scripts\\\\inventory.ps1\" | parent_command_line=\"C:\\\\Windows\\\\explorer.exe\" | event_id=1 | user=\"LAB\\\\analyst\" | host=\"SOC-LAB-01\"",
  "corpus_version": "fake-0",
  "attack_version": null,
  "results": [
    {
      "rank": 1,
      "type": "attack",
      "id": "T1059.001",
      "version": "fake-0",
      "title": "Command and Scripting Interpreter: PowerShell",
      "score": 0.62,
      "snippet": "Use of PowerShell to run commands or scripts, often hidden or encoded.",
      "tags": [
        "execution"
      ],
      "link": "https://attack.mitre.org/techniques/T1059/001/",
      "verification_status": null,
      "limitations": null
    }
  ],
  "omitted_artifacts": []
}
```

## 4. Rapport d'incident v0.2

Modèle `IncidentReport`. Tous les champs sont **obligatoires**, sauf `abstention_reason`.

| Champ | Type | Description |
| --- | --- | --- |
| `report_id` | chaîne | identifiant unique du rapport (UUID v4, nouveau à chaque appel) |
| `created_at` | date-heure ISO 8601 (UTC) | date de création du rapport |
| `input_hash` | chaîne (64 hex) | SHA-256 de l'alerte (clés triées, JSON compact, UTF-8) : relie le rapport à son entrée ; même alerte → même empreinte |
| `summary` | `{fr, en}` | résumé de l'alerte |
| `observed_facts` | liste de `{field, value}` | **faits** copiés de l'alerte, sans interprétation ; `value` est une chaîne coupée à 500 caractères |
| `hypotheses` | liste de `Hypothesis` | techniques MITRE ATT&CK candidates (voir ci-dessous) ; liste vide en cas d'abstention |
| `potential_impact` | `{fr, en}` | impact possible si l'hypothèse est confirmée |
| `recommendations` | liste de `Recommendation` | actions **suggérées**, jamais exécutées (voir ci-dessous) |
| `missing_evidence` | liste de `{fr, en}` | éléments à collecter pour confirmer ou écarter l'hypothèse |
| `benign_alternatives` | liste de `{fr, en}` | explications légitimes possibles à vérifier |
| `sources` | liste de `Source` | documents de connaissance cités (voir ci-dessous) |
| `abstained` | booléen | `true` quand les preuves sont trop faibles pour conclure |
| `abstention_reason` | `{fr, en}` ou `null` | raison de l'abstention, dans les deux langues ; `null` quand `abstained` vaut `false` |
| `pipeline_version` | `PipelineVersion` | moteur, version du prompt et version du corpus de cette exécution. Une abstention déterministe réelle indique `model: "none-deterministic"`. |

`Hypothesis` :

| Champ | Type | Description |
| --- | --- | --- |
| `mitre_id` | chaîne | identifiant ATT&CK, format `^T\d{4}(\.\d{3})?$` : `T1059` (technique) ou `T1059.001` (sous-technique). Tout autre format est refusé (HTTP 422) |
| `mitre_name` | chaîne | nom officiel ATT&CK, **en anglais** (ATT&CK n'existe qu'en anglais) |
| `confidence` | chaîne | `"low"`, `"medium"` ou `"high"` |
| `justification` | `{fr, en}` | pourquoi cette technique |
| `evidence` | liste de chaînes | noms des champs de l'alerte qui soutiennent l'hypothèse (ex. `"CommandLine"`) |

`Recommendation` :

| Champ | Type | Description |
| --- | --- | --- |
| `action` | `{fr, en}` | action proposée à l'analyste |
| `priority` | chaîne | `"low"`, `"medium"` ou `"high"` |
| `requires_analyst_approval` | booléen | **toujours `true`** : toute autre valeur est refusée (le modèle n'accepte que `true`) |

`Source` :

| Champ | Type | Description |
| --- | --- | --- |
| `type` | chaîne | `"attack"` (MITRE ATT&CK) ou `"sigma"` (règle Sigma) |
| `id` | chaîne | identifiant du document (`T1059.001`, identifiant de règle Sigma) |
| `version` | chaîne | version du document ou du corpus ; `"unverified"` = règle non vérifiée |

Aujourd'hui les moteurs factices ne citent que des techniques ATT&CK (`version` `"fake-0"`). Ils ne citent **aucune règle Sigma** : aucun identifiant de règle n'est inventé.

### 4.1 Les quatre verdicts

Le verdict **n'est pas un champ du rapport** : l'interface le calcule à partir des champs ci-dessus (`verdict()` dans [`src/ui/helpers.py`](../../src/ui/helpers.py)). Tout client doit appliquer la même règle :

| Condition (dans cet ordre) | Verdict FR | Verdict EN |
| --- | --- | --- |
| `abstained` est `true`, ou `hypotheses` est vide | PREUVES INSUFFISANTES | INSUFFICIENT EVIDENCE |
| la confiance la plus haute est `high` | PROBABLEMENT MALVEILLANT | LIKELY MALICIOUS |
| la confiance la plus haute est `low` **et** `benign_alternatives` n'est pas vide **et** aucune recommandation n'a la priorité `high` | PROBABLEMENT LÉGITIME | PROBABLY LEGITIMATE |
| tous les autres cas (`medium`, `low` sans alternative bénigne, ou `low` avec une recommandation `high`) | À INVESTIGUER | NEEDS INVESTIGATION |

Un rapport qui demande lui-même une vérification urgente (recommandation `high`) n'est jamais « probablement légitime », même en confiance faible : c'est le cas de l'accès à LSASS (`sysmon_lsass_access.json`), où l'accès est observé mais le dump n'est pas confirmé (revue de la PR #76).

Même « probablement légitime », un verdict reste une aide : la décision appartient à l'analyste.

## 5. Erreurs et limites

Toute erreur a le même format (ticket S4-10, [`src/api/errors.py`](../../src/api/errors.py)) :

```text
{"error": {"code": "<code>", "message": {"fr": "...", "en": "..."}}}
```

Les messages sont des textes fixes. Les réponses d'erreur et les événements de traçabilité
excluent le contenu des alertes, les prompts, les réponses du moteur, les identifiants secrets
et les détails des exceptions. Les versions et références de la trace d'analyse proviennent
du rapport accepté. Les chaînes de version sont représentées par des empreintes.

| HTTP | `code` | Quand |
| --- | --- | --- |
| 400 | `invalid_json` | corps vide, JSON cassé, UTF-8 invalide ou échappement `\uD800`-`\uDFFF` non apparié (surrogate UTF-16 isolé, #123) |
| 422 | `invalid_alert` | JSON valide mais structure incorrecte : champ manquant ou mal typé, `source`/`language` inconnus, question trop longue, imbrication trop profonde, rapport invalide dans `/chat`, requête `/retrieve` invalide (section 8.1) |
| 413 | `payload_too_large` | corps plus grand que la limite de la route (taille annoncée **ou** octets réellement reçus) |
| 413 | `context_budget_exceeded` | en mode réel, jetons du prompt et sortie réservée dépassent le contexte du modèle |
| 415 | `unsupported_media_type` | `Content-Type` autre que `application/json` (`; charset=utf-8` accepté) |
| 503 | `analysis_busy` | le créneau partagé du mode réel est occupé |
| 503 | `analysis_unavailable` | moteur temporairement indisponible ou reprise de l'inférence non confirmée |
| 504 | `timeout` | expiration du délai applicable à l'opération ou du délai du moteur de génération |
| 500 | `internal_error` | erreur inattendue, sortie de génération invalide ou échec de validation du rapport |
| 404 | `not_found` | route inconnue |
| 405 | `method_not_allowed` | mauvaise méthode HTTP sur une route existante |

Messages fixes des erreurs propres au mode réel :

| Code | Français | English |
| --- | --- | --- |
| `context_budget_exceeded` | Le contexte de l'analyse dépasse la capacité du modèle. | The analysis context exceeds the model's capacity. |
| `analysis_busy` | Une autre requête utilise la capacité d'analyse. | Another request is using the analysis capacity. |
| `analysis_unavailable` | Le service d'analyse est temporairement indisponible. | The analysis service is temporarily unavailable. |

Le mode réel admet une seule opération à la fois. `POST /retrieve` partage ce créneau lorsque
`RETRIEVER=dense`. Les requêtes excédentaires reçoivent immédiatement `analysis_busy`.
Si le démarrage ASGI n'a pas initialisé le moteur dense sélectionné, `POST /retrieve` renvoie
`analysis_unavailable`.
Un délai dépassé ou une déconnexion pendant la recherche conserve le créneau jusqu'à la fin du
travail de recherche. Le résultat tardif est écarté avant toute génération. Une déconnexion
pendant la génération annule la requête locale au moteur. Une annulation, une expiration ou un
échec de transport laissant l'état d'une inférence incertain bloque ensuite l'analyse réelle
avec `analysis_unavailable` jusqu'au redémarrage contrôlé du moteur et de l'application. La
première requête reçoit `internal_error` lorsque le moteur rejette la requête HTTP et que le
fournisseur ne peut pas établir si l'inférence a démarré ou s'est terminée. Ce rejet bloque aussi
les analyses suivantes. Les erreurs de validation avant l'envoi laissent le moteur disponible.
La vérification de vivacité et les observations d'un créneau inoccupé ne suffisent pas à confirmer
la fin d'une requête précise. Chaque requête admise peut déclencher au plus un appel de génération.

Les valeurs expérimentales du mode réel sont `REAL_ANALYZE_TIMEOUT_SECONDS=330`,
`LLM_TIMEOUT_SECONDS=300` et `REAL_CONTEXT_TOKENS=8192`.
`REAL_REPORT_GENERATION` vaut `full` par défaut en mode réel, avec une réservation
`LLM_MAX_OUTPUT_TOKENS=2048`. La stratégie `compact` réserve 1 200 jetons par
défaut. `GET /version` indique la version du prompt de la stratégie initialisée.
Le délai de l'analyse couvre la recherche, le précontrôle, la génération et la validation.
`ANALYZE_TIMEOUT_SECONDS` reste le délai du mode factice, du chat et de `/retrieve`.

Le démarrage réel vérifie l'alias annoncé via `GET /v1/models`, puis le contexte configuré et
l'unique créneau via `GET /props`. Il teste ensuite `POST /v1/chat/completions/input_tokens` avec
une requête synthétique.
L'analyse avec preuve suffisante envoie à cette route les mêmes octets qu'à la génération.
Elle exige `input_tokens + LLM_MAX_OUTPUT_TOKENS <= REAL_CONTEXT_TOKENS`. La limite
`payload_too_large` s'applique séparément aux octets du corps HTTP. L'abstention déterministe
évite les deux appels pendant l'analyse.

Le précontrôle et la génération partagent le délai du fournisseur. Un précontrôle incompatible
ou indisponible renvoie `analysis_unavailable`. Une expiration renvoie `timeout`. Les échecs
et annulations avant l'envoi de la génération laissent la prochaine analyse disponible.
L'état d'inférence reste incertain en cas d'échec ambigu après l'envoi possible de la génération.
Une réponse complète dont l'usage du prompt manque ou diffère du compte natif est rejetée avec
`internal_error`. La génération tronquée est aussi rejetée.

Limites, réglables par variables d'environnement ([`src/api/settings.py`](../../src/api/settings.py)) ; l'interface lit les mêmes variables :

| Variable | Défaut | Rôle |
| --- | --- | --- |
| `MAX_ALERT_BYTES` | `65536` (64 Ko) | taille max du corps de `POST /analyze` et de `POST /retrieve` |
| `MAX_CHAT_BYTES` | `262144` (256 Ko) | taille max du corps de `POST /chat` |
| `MAX_QUESTION_CHARS` | `1000` | longueur max de `question` (`/chat`) |
| `MAX_QUERY_CHARS` | `1000` | longueur max de `query` (`/retrieve`) et du texte construit à partir d'une alerte |
| `MAX_JSON_DEPTH` | `20` | niveaux d'imbrication max du corps (l'objet racine compte pour 1) |
| `ANALYZE_TIMEOUT_SECONDS` | `30` | durée max du pipeline, du chat ou de la recherche ; l'interface attend 5 s de plus |

Limites fixes de `/chat` : `history` ≤ 10 tours, chaque `text` ≤ 2000 caractères.

Exemple réel — `language: "de"` :

<!-- exemple: error-invalid_alert -->
```json
{
  "error": {
    "code": "invalid_alert",
    "message": {
      "fr": "La requête ne respecte pas le format attendu (structure, langue, longueur ou profondeur).",
      "en": "The request does not match the expected format (structure, language, length or depth)."
    }
  }
}
```

Exemple réel — alerte de 70 000 caractères :

<!-- exemple: error-payload_too_large -->
```json
{
  "error": {
    "code": "payload_too_large",
    "message": {
      "fr": "La requête est trop volumineuse.",
      "en": "The request is too large."
    }
  }
}
```

## 6. Règles FR/EN

**Champs bilingues `{fr, en}`** (les deux textes sont obligatoires et non vides) : `summary`, `potential_impact`, `hypotheses[].justification`, `recommendations[].action`, chaque élément de `missing_evidence` et de `benign_alternatives`, `abstention_reason` (quand il n'est pas `null`), `answer` du chat, et `message` des erreurs.

**Champs non traduits** (identiques quelle que soit la langue) : `observed_facts` (copiés de l'alerte), `mitre_id`, `mitre_name` (nom officiel anglais), `confidence`, `priority`, `evidence`, `sources`, `abstained`, `input_hash`, `pipeline_version`, et le `topic` du chat.

**Paramètre `language`** (`/analyze` et `/chat`) :

- `"fr"` ou `"en"` : la langue que le client va afficher ; `"both"` (défaut) : les deux.
- Aujourd'hui, les moteurs factices **remplissent toujours les deux langues**, quelle que soit la valeur : `language` est accepté et validé, mais ne change pas la réponse. C'est l'interface qui n'affiche qu'une langue à la fois.
- Un futur moteur pourra s'en servir (par exemple, générer d'abord dans la langue demandée), mais il devra **toujours remplir `fr` et `en`**.

**Mêmes faits et mêmes citations dans les deux langues.** Pour une même alerte, demander `fr` ou `en` doit donner les mêmes `observed_facts`, les mêmes `mitre_id` et `confidence`, la même `abstained`, les mêmes `sources` (type, id, version) et le même nombre d'éléments dans chaque liste. Seule la formulation change. Pour `/chat`, la même question en français et en anglais doit donner le même `topic` et les mêmes `sources`. Ces règles sont testées sur tous les échantillons par [`tests/test_i18n_parity.py`](../../tests/test_i18n_parity.py) (S4-09).

## 7. Règles de sécurité

1. **Conseil uniquement, aucune remédiation automatique.** L'API n'a aucun outil d'action SOC : aucune route n'isole un poste, ne bloque, ne supprime ni n'exécute quoi que ce soit, et le code sous `src/` n'appelle aucune commande système (vérifié par `tests/api/test_invalid_inputs.py`).
2. **Validation humaine obligatoire.** Chaque recommandation porte `requires_analyst_approval: true` ; le contrat refuse toute autre valeur.
3. **Les données ne sont jamais des instructions.** Le contenu de l'alerte, la question et l'historique du chat sont des données non fiables : ils ne sont ni exécutés, ni suivis comme des consignes, ni affichés en HTML.
4. **Une correspondance Sigma n'est pas une preuve de détection** (règle S3-03). Une source `type: "sigma"` signifie « règle Sigma **associée** à ce comportement », jamais « détecté par cette règle » : sans les événements associés qui ont réellement déclenché la règle, ce n'est pas une détection. Les clients l'affichent comme *règle associée* (et *non vérifiée* si `version` vaut `"unverified"`).
5. **Pas d'identifiant MITRE inventé.** Le format est contrôlé (`^T\d{4}(\.\d{3})?$`) ; le contrôle d'existence dans ATT&CK (liste d'identifiants autorisés) est prévu ensuite.
6. **Abstention plutôt qu'invention.** Quand les preuves manquent, le rapport s'abstient (`abstained: true`, aucune hypothèse, aucune source inventée).

## 8. `POST /retrieve` (S3-07)

> **IMPLÉMENTÉ avec un retriever factice et un retriever dense local — approbation du contrat en attente.** La route existe dans le code (`RETRIEVER=fake` par défaut, [`src/api/retriever.py`](../../src/api/retriever.py) ; `RETRIEVER=dense`, [`src/retrieval/dense.py`](../../src/retrieval/dense.py)) et suit cette section. Les exemples ci-dessous sont **produits par le code réel** avec le moteur factice, comme ceux des sections 2 et 5 ; le format du retriever dense est le même, avec en plus `evidence_status` / `abstention_reason` quand S3-06 peut décider (8.4).

Rôle : rechercher, dans le corpus indexé (ATT&CK + Sigma), les documents liés à une alerte ou à un texte. Livrable S3-07 : `src/api/` + `tests/api/` ; s'appuie sur S3-01 (recherche vectorielle), S2-10 (découpage et métadonnées), S2-05 (manifeste Sigma) et S3-03 (liens MITRE/Sigma et provenance).

### 8.1 Requête

Modèle `RetrieveRequest` :

| Champ | Type | Obligatoire | Valeurs / limites |
| --- | --- | --- | --- |
| `query` | chaîne | l'un des deux | texte libre, 1 à 1000 caractères (`MAX_QUERY_CHARS`), pas uniquement des espaces |
| `alert` | objet JSON | l'un des deux | alerte brute ; la requête de recherche est construite à partir de ses champs (voir 8.3) |
| `source` | chaîne | non (défaut `"sysmon"`) | format de `alert` : `"sysmon"`, `"json"` ou `"normalized"` (section 3) ; sans effet avec `query` |
| `top_k` | entier | non (défaut `5`) | de 1 à 20 ; un vrai entier (`"5"`, `1.5` ou `true` sont refusés) |
| `sources` | liste de chaînes | non (défaut `["attack", "sigma"]`) | `"attack"` et/ou `"sigma"`, au moins une ; un doublon est compté une fois |
| *(corps entier)* | | | ≤ 64 Ko (`MAX_ALERT_BYTES`, comme `/analyze`), ≤ 20 niveaux d'imbrication |

Règles :

- Exactement un des deux champs `query` ou `alert` doit être présent.
- Un champ inconnu est **refusé** (une faute de frappe comme `"topK"` ne doit pas être ignorée en silence). C'est propre à `/retrieve` pour l'instant (question Q12).
- Toute requête invalide donne `422 invalid_alert` (code partagé avec les autres routes ; un code plus général est la question Q11). Les contrôles de la section 5 s'appliquent aussi : `400`, `413`, `415`, `504`, `500`.

<!-- exemple: retrieve-request -->
```json
{
  "query": "powershell.exe -EncodedCommand lancé par WINWORD.EXE",
  "top_k": 3,
  "sources": [
    "attack",
    "sigma"
  ]
}
```

### 8.2 Réponse

Modèle `RetrieveResponse` :

| Champ | Type | Description |
| --- | --- | --- |
| `query_used` | chaîne | le texte réellement recherché (la requête doit rester explicable, S3-04) |
| `corpus_version` | chaîne | version du corpus indexé (même valeur que `pipeline_version.corpus_version`) |
| `attack_version` | chaîne ou `null` | version ATT&CK du corpus indexé : `"20.0"` pour le corpus S2-06 (`data/manifest.yml`) ; `null` avec le retriever factice, dont le corpus n'est pas l'export S2-06 |
| `results` | liste de `RetrieveResult` | résultats classés, **le meilleur en premier** ; liste vide si rien ne correspond |
| `omitted_artifacts` | liste de chaînes (défaut `[]`) | uniquement avec une alerte `source: "normalized"` : noms des champs exclus par le budget de la requête, dans l'ordre d'origine, jamais leurs valeurs. Vide si aucun artefact n'est omis. Avec `query`, `sysmon` ou `json`, vaut toujours `[]` et ne décrit pas la troncature historique des requêtes à plat. |
| `evidence_status` | chaîne ou absente | `"supported"`, `"weak"` ou `"none"`. **Absente** quand le retriever ne déclare pas d'échelle de score calibrée (moteur factice). `"weak"` et `"none"` imposent `results: []` et une `abstention_reason` ; `"supported"` impose au moins une citation. |
| `abstention_reason` | objet `{fr, en}` ou absent | explication bilingue quand `evidence_status` vaut `"weak"` ou `"none"` ; absente avec `"supported"`. |

Les champs `evidence_status` et `abstention_reason` sont additifs et **omis** de la réponse
lorsque le retriever n'est pas évalué (moteur factice), donc le format historique de
`/retrieve` ne change pas. Avec le retriever dense (`RETRIEVER=dense`, S3-01), ils
matérialisent la décision de S3-06 : aucune citation n'est renvoyée pour une alerte ambiguë
(voir 8.4).

L'ajout de `omitted_artifacts` est additif dans ce contrat v0.2 **toujours en brouillon**. Les clients qui refusent les champs de réponse inconnus doivent être adaptés. Une réponse HTTP `200` peut correspondre à une recherche partielle, voire sans aucun artefact retenu ; elle ne garantit pas que tous les artefacts ont été recherchés (voir 8.3).

`RetrieveResult` :

| Champ | Type | Description |
| --- | --- | --- |
| `rank` | entier | 1, 2, 3… |
| `type` | chaîne | `"attack"` ou `"sigma"` — **mêmes valeurs que `Source.type`** |
| `id` | chaîne | identifiant du document — **même champ que `Source.id`** ; format MITRE `^T\d{4}(\.\d{3})?$` pour ATT&CK |
| `version` | chaîne | version du document — **même champ que `Source.version`** |
| `title` | chaîne | nom officiel de la technique ou titre de la règle |
| `score` | nombre | pertinence (voir 8.4) |
| `snippet` | chaîne | court extrait du document indexé |
| `tags` | liste de chaînes | **toutes** les tactiques ATT&CK de la technique (ex. `T1053.005` : `execution`, `persistence`, `privilege-escalation`), ou les étiquettes Sigma (`attack.t1059.001`…) |
| `link` | chaîne ou `null` | lien **autorisé** uniquement. ATT&CK : la page officielle, avec une barre oblique pour une sous-technique (`T1059.001` → `https://attack.mitre.org/techniques/T1059/001/`). Sigma : `null` pour l'instant ; le lien autorisé sera le `source_url` de la règle dans `data/sigma/manifest.yml` (dépôt SigmaHQ au commit `f083329`, S2-05), quand une règle aura été évaluée |
| `verification_status` | chaîne ou `null` | Sigma uniquement (S2-05) : `"verified"` ou `"unverified"` ; `null` pour ATT&CK |
| `limitations` | chaîne ou `null` | Sigma uniquement (S2-05) : limites connues de la règle ; `null` pour ATT&CK |

Le modèle refuse un résultat qui ne respecte pas ces règles (identifiant ATT&CK mal formé, lien non officiel, statut Sigma absent…).

<!-- exemple: retrieve-response -->
```json
{
  "query_used": "powershell.exe -EncodedCommand lancé par WINWORD.EXE",
  "corpus_version": "fake-0",
  "attack_version": null,
  "results": [
    {
      "rank": 1,
      "type": "attack",
      "id": "T1059.001",
      "version": "fake-0",
      "title": "Command and Scripting Interpreter: PowerShell",
      "score": 0.62,
      "snippet": "Use of PowerShell to run commands or scripts, often hidden or encoded.",
      "tags": [
        "execution"
      ],
      "link": "https://attack.mitre.org/techniques/T1059/001/",
      "verification_status": null,
      "limitations": null
    },
    {
      "rank": 2,
      "type": "attack",
      "id": "T1027",
      "version": "fake-0",
      "title": "Obfuscated Files or Information",
      "score": 0.43,
      "snippet": "Content encoded or hidden (for example Base64) to make analysis harder.",
      "tags": [
        "defense-evasion"
      ],
      "link": "https://attack.mitre.org/techniques/T1027/",
      "verification_status": null,
      "limitations": null
    },
    {
      "rank": 3,
      "type": "attack",
      "id": "T1204.002",
      "version": "fake-0",
      "title": "User Execution: Malicious File",
      "score": 0.22,
      "snippet": "A user opens a file (for example an Office document with macros) that runs code.",
      "tags": [
        "execution"
      ],
      "link": "https://attack.mitre.org/techniques/T1204/002/",
      "verification_status": null,
      "limitations": null
    }
  ],
  "omitted_artifacts": []
}
```

Exemple réel d'erreur — `query` et `alert` envoyés ensemble :

<!-- exemple: error-invalid_alert-retrieve -->
```json
{
  "error": {
    "code": "invalid_alert",
    "message": {
      "fr": "La requête ne respecte pas le format attendu (structure, langue, longueur ou profondeur).",
      "en": "The request does not match the expected format (structure, language, length or depth)."
    }
  }
}
```

### 8.3 Recherche à partir d'une alerte

Avec `alert` et `source: "normalized"`, le constructeur S3-04 produit des artefacts dans cet ordre : `image`, `target_image`, `parent_image`, `command_line`, `parent_command_line`, `granted_access`, `call_trace`, `event_id`, `user`, `host`, puis les champs `network.*` présents dans l'ordre du modèle (`source_ip`, `source_port`, `destination_ip`, `destination_port`, `destination_hostname`, `protocol`, `initiated`). Seules les valeurs présentes sont utilisées. Le format est `champ=littéral JSON | champ=littéral JSON` : chaînes entre guillemets avec échappement JSON, nombres et booléens conservés comme tels. Le contenu reste une donnée non fiable, jamais une instruction.

L'orchestrateur retient uniquement des artefacts entiers sous `MAX_QUERY_CHARS` (1000 caractères par défaut, noms, littéraux JSON et séparateurs inclus). Un artefact trop grand pour le budget restant est omis, puis les suivants sont examinés ; l'ordre des artefacts retenus est préservé. `query_used` contient exactement le texte recherché, sans fragment de valeur. `omitted_artifacts` expose uniquement les noms des champs omis. Une recherche partielle renvoie HTTP `200`. Si aucun artefact ne tient, la réponse reste `200` avec `query_used: ""`, `results: []` et tous les noms omis dans `omitted_artifacts` ; le retriever n'est pas appelé. HTTP `200` ne garantit donc pas que tous les artefacts ont été recherchés.

Avec `alert` et `source: "sysmon"` (défaut) ou `source: "json"`, le comportement historique à plat est conservé : les champs `Image`, `CommandLine`, `ParentImage`, `ParentCommandLine`, `SourceImage`, `TargetImage`, `GrantedAccess`, `CallTrace`, `DestinationIp`, `DestinationPort`, `DestinationHostname` sont examinés dans cet ordre, sans tenir compte de la casse de leurs noms. Seules les valeurs simples non vides (chaînes ou nombres, hors booléens) sont utilisées. Le résultat a la forme `Champ: valeur | Champ: valeur`, coupé à `MAX_QUERY_CHARS`, et est renvoyé dans `query_used`. Cette coupure peut interrompre une valeur ; `omitted_artifacts` reste `[]` et ne la signale pas.

Un champ absent n'est jamais inventé. Si une alerte à plat ne contient aucun champ utilisable, rien n'est recherché : la réponse est `200` avec `query_used: ""`, `results: []` et `omitted_artifacts: []`. Avec `query`, le texte validé est recherché tel quel et `omitted_artifacts` vaut `[]`.

### 8.4 Le score

Les résultats sont triés du meilleur au moins bon ; un score plus élevé signifie un document plus pertinent. L'échelle dépend de la base vectorielle et de la mesure de distance retenues (ChromaDB ou Qdrant, cosinus ou autre) : elle **peut changer avec la vraie base**. Un score n'est pas une probabilité ni un niveau de confiance du rapport.

Retriever factice : score = poids des mots-clés du document trouvés dans le texte ÷ poids de tous ses mots-clés (de 0 à 1, 2 décimales). Un document de score 0 n'est pas renvoyé. Même entrée → mêmes résultats ; à score égal, tri par `type` puis `id`. Comme cette échelle est une maquette, le seuil S3-06 ne s'y applique pas.

Retriever dense (S3-01, `RETRIEVER=dense`) : `score = 1 - distance cosinus`, dans `[-1, 1]`, plus élevé = plus pertinent ; un score ≤ 0 n'est pas renvoyé. **S3-06** applique alors un seuil provisoire, calibré le 2026-11-14 sur l'index `idx-aad2587e22047acd` et les requêtes de référence S3-02 :

| Seuil | Valeur | Effet |
| --- | --- | --- |
| plancher faible | `0.30` | meilleur score `< 0.30` → `evidence_status: "none"` |
| support | `0.50` | `0.30 ≤` meilleur score `< 0.50` → `"weak"` |
| support + pertinence | `0.50` **et** document ATT&CK pertinent | `≥ 0.50` sans document ATT&CK pertinent → `"weak"` ; sinon `"supported"` |
| citation | `0.35` | une réponse `"supported"` ne cite que les résultats ATT&CK pertinents `≥ 0.35` |

Un score élevé ne suffit pas à soutenir une conclusion : une règle Sigma topique peut
dépasser `0.50` sans avoir été évaluée sur l'alerte, et une technique ATT&CK non liée peut
aussi remonter sur une requête structurée courte. S3-06 exige donc que le document soit de
type ATT&CK et partage au moins un **jeton distinctif** avec le **titre** du document, ou un
jeton contenant un chiffre (identifiant) n'importe où dans le document. Les champs
d'identité (`host`, `user`), l'`event_id`, les noms d'hôte réseau
(`destination_hostname`, y compris en entrée `sysmon`/`json`), les jetons de moins de
4 caractères, les nombres purs (années, ports, compteurs) et le vocabulaire générique
(noms de champs, prose ATT&CK, tactiques) sont exclus. Les chemins (disque, UNC, relatifs ; espaces dans les composants intermédiaires, barres
obliques) sont retirés avant la tokenisation, et seuls les exécutables **terminaux** sont
capturés : les répertoires (`Injection`, `2015`, même un répertoire nommé
`powershell.exe`) et les noms génériques (`tool.exe`) sont écartés, mais les vrais noms de
processus (`lsass`, `powershell`, `schtasks`…) restent disponibles, y compris lorsqu'une
ligne de commande contient plusieurs chemins. Les identifiants ATT&CK passés en argument
(`--technique T1003.001`) sont capturés avant le retrait des chemins. Une URL est retirée
jusqu'à l'espace suivant, donc le texte qui la suit est conservé. Ainsi un nom d'hôte comme
`MAY-LAB-01`, un chemin comme `C:\Injection\2015\run.exe`, le nombre `2015` ou le mot
« may » ne peut pas autoriser une technique sans rapport. Les identifiants
ATT&CK conservent leur suffixe dans un seul jeton (`T1003.001` → `t1003_001`), donc
`T1003.001` et `T1003.006` ne sont jamais confondus. Les règles Sigma ne sont jamais une
citation de support tant que leur évaluation n'existe pas ; elles restent des candidats non
cités. Un score élevé qui échoue à ce contrôle produit `"weak"` avec une raison bilingue et
`results: []`.

`"supported"` signifie qu'une **source ATT&CK est pertinente pour la requête** ; cela ne
prouve ni une activité malveillante, ni qu'une règle Sigma s'est déclenchée. Un identifiant
ATT&CK qui n'apparaît que dans les champs d'une alerte (`normalized`, `sysmon` ou `json`)
est une donnée non fiable : il ne peut jamais, à lui seul, produire `"supported"` ni une
citation. Seule une **requête texte explicite** de l'analyste peut utiliser un identifiant
comme recherche exacte, sans impliquer une détection. Le contrôle par jetons et les seuils
sont provisoires et devront être validés sur le benchmark.

Pour `"weak"` et `"none"`, `results` est **vide** et `abstention_reason` explique le refus :
aucune source n'est inventée. Ces valeurs et le contrôle lexical sont provisoires : la
baseline S3-02 documente la marge étroite entre alertes ambiguës et alertes soutenues, et
le seuil devra être réévalué quand le benchmark de 20 cas disposera de jugements de
pertinence indépendants (ou d'un reranker).

### 8.5 Cohérence avec les citations du rapport

Un résultat de `/retrieve` porte les trois mêmes champs `type`, `id`, `version` qu'une `Source` du rapport : un résultat cité se copie donc tel quel dans `report.sources`, sans conversion. Le rapport ne doit citer que des documents réellement renvoyés par la recherche. Les tests vérifient, pour **chaque** échantillon de `data/samples/`, que les sources du rapport `/analyze` figurent parmi les résultats de `/retrieve` sur la même alerte.

### 8.6 Corpus factice

Le retriever factice cherche dans un petit corpus fixe ([`src/api/fake_corpus.py`](../../src/api/fake_corpus.py)), qui couvre nos 4 échantillons et les 5 scénarios de [`docs/scenarios/catalogue-scenarios.md`](../scenarios/catalogue-scenarios.md) (tableau généré par le script) :

- ATT&CK : uniquement de **vrais** identifiants, avec leur nom officiel et toutes leurs tactiques. ATT&CK Enterprise est figé en **v20.0** par S2-06 ([`data/manifest.yml`](../../data/manifest.yml) : SHA-256 vérifié, 706 techniques et sous-techniques actives). Ce petit sous-ensemble a été choisi à la main pour le retriever factice et **n'a pas encore été comparé** à l'export v20.0 (non versionné) ; d'où `attack_version: null` (Q13). Les extraits sont nos propres descriptions courtes, pas des copies d'ATT&CK.
- Sigma : **aucune entrée**. S2-05 a sélectionné 5 candidates SigmaHQ ([`data/sigma/manifest.yml`](../../data/sigma/manifest.yml), commit `f083329`), mais aucune n'a été évaluée sur nos alertes (`verified_candidate_not_executed`) : le moteur factice n'en cite donc aucune. Aucun identifiant de règle n'est inventé ; une recherche avec `sources: ["sigma"]` est valide et renvoie `results: []`. Une correspondance Sigma n'est jamais une détection (S3-03).

<!-- debut: tableau-corpus -->
| Type | ID | Nom ou titre | Tactiques ATT&CK / étiquettes Sigma | `version` | Statut | Lien |
| --- | --- | --- | --- | --- | --- | --- |
| attack | `T1059.001` | Command and Scripting Interpreter: PowerShell | execution | `fake-0` | — | <https://attack.mitre.org/techniques/T1059/001/> |
| attack | `T1027` | Obfuscated Files or Information | defense-evasion | `fake-0` | — | <https://attack.mitre.org/techniques/T1027/> |
| attack | `T1204.002` | User Execution: Malicious File | execution | `fake-0` | — | <https://attack.mitre.org/techniques/T1204/002/> |
| attack | `T1566.001` | Phishing: Spearphishing Attachment | initial-access | `fake-0` | — | <https://attack.mitre.org/techniques/T1566/001/> |
| attack | `T1003.001` | OS Credential Dumping: LSASS Memory | credential-access | `fake-0` | — | <https://attack.mitre.org/techniques/T1003/001/> |
| attack | `T1218.011` | System Binary Proxy Execution: Rundll32 | defense-evasion | `fake-0` | — | <https://attack.mitre.org/techniques/T1218/011/> |
| attack | `T1053.005` | Scheduled Task/Job: Scheduled Task | execution, persistence, privilege-escalation | `fake-0` | — | <https://attack.mitre.org/techniques/T1053/005/> |
| attack | `T1021` | Remote Services | lateral-movement | `fake-0` | — | <https://attack.mitre.org/techniques/T1021/> |
| attack | `T1071.001` | Application Layer Protocol: Web Protocols | command-and-control | `fake-0` | — | <https://attack.mitre.org/techniques/T1071/001/> |
| attack | `T1562.001` | Impair Defenses: Disable or Modify Tools | defense-evasion | `fake-0` | — | <https://attack.mitre.org/techniques/T1562/001/> |
<!-- fin: tableau-corpus -->

## 9. Questions ouvertes pour l'équipe data

| # | Question | Pour qui | Lien |
| --- | --- | --- | --- |
| Q1 | ~~Quelle version d'ATT&CK Enterprise figer ?~~ **Répondu : v20.0** (S2-06, `data/manifest.yml`, SHA-256 vérifié). Reste : passer `Source.version` de `"fake-0"` à la vraie version quand le pipeline réel lira l'export S2-06. | SecOps & KB | S2-06 |
| Q2 | ChromaDB ou Qdrant ? Le choix fixe la mesure de distance, donc l'échelle du score. (Dépôt Sigma : **répondu**, SigmaHQ au commit `f083329`, S2-05.) | ML | S3-01 |
| Q3 | ~~Le score de `/retrieve` n'a pas encore d'échelle stable : quel seuil « aucune source suffisante », et doit-on renvoyer un score normalisé (0 à 1) ?~~ **Répondu provisoirement par S3-06** : échelle `1 - distance cosinus` (`[-1, 1]`, non normalisée en probabilité) ; seuils `0.30` / `0.50` et plancher de citation `0.35`, appliqués uniquement au retriever dense. À revalider sur le benchmark 20 cas. | ML | S3-06 |
| Q4 | Cinq scénarios sont prévus, mais il n'existe que 4 échantillons : SC-01 PowerShell (`sysmon_suspicious_powershell.json`, `sysmon_benign_admin.json`), SC-02 LSASS (`sysmon_lsass_access.json`) ; SC-03 tâche planifiée et SC-05 altération des défenses n'ont **aucun** échantillon ; SC-04 n'a que le cas « réseau inconnu » (abstention). Qui fournit les alertes manquantes (et les 20 du benchmark) ? | SecOps & KB | S2-04, S5 |
| Q5 | `/chat` reçoit **le rapport complet** à chaque question (l'API ne stocke rien). Passer plus tard à un `report_id` imposerait un stockage côté serveur. On garde ce choix ? | Développement, ML | S4-07 |
| Q6 | Le verdict est calculé par l'interface (section 4.1). Faut-il un champ `verdict` dans le rapport, produit par le pipeline ? | Tous | S4-03 |
| Q7 | Rien ne vérifie que chaque nom de `hypotheses[].evidence` existe dans `observed_facts`. Ajouter cette validation ? | ML, SecOps & KB | S4-06 |
| Q8 | Faut-il un champ explicite sur les sources Sigma (ex. `relation: "related_rule"`) plutôt que de compter sur la règle de la section 7.4 ? | SecOps & KB | S3-03 |
| Q9 | Les noms de [`parties-prenantes-et-roles.md`](../cadrage/parties-prenantes-et-roles.md) (Abdo, Chawi…) diffèrent du plan des sprints (Abdelhak Ait Kadir, Abderrahmane CHAOUI…). Quelle liste fait foi pour la table d'approbation ? | Équipe | S2-01 |
| Q10 | Le schéma d'alerte normalisée (S2-03) n'existe pas encore : à quelle date sera-t-il prêt pour mettre à jour la section 3 ? | SecOps & KB | S2-03 |
| Q11 | `/retrieve` renvoie `422 invalid_alert` même quand la requête ne contient pas d'alerte (ex. `top_k` hors limites). Ajouter un code plus général `invalid_request` en v0.3 ? | Développement | S3-07 |
| Q12 | `/retrieve` refuse les champs inconnus ; les autres routes les ignorent. Les refuser partout en v0.3 ? | Développement, ML | S3-07 |
| Q13 | Le corpus factice (10 identifiants, noms officiels, tactiques) a été choisi à la main : à comparer à l'export ATT&CK v20.0 de S2-06, puis à remplacer par cet export quand le retriever réel (S3-01) existera. | SecOps & KB, ML | S2-06, S3-01 |
| Q14 | ~~Demande à Khalid : imports relatifs dans `src/ingestion/`.~~ **Plus nécessaire** : depuis la revue #76, `src/` est la seule racine des imports (`pip install -e .`), donc `from ingestion.models import …` fonctionne partout sans modifier son code. | SecOps & KB | S2-03 |
| Q15 | ~~Ajouter au modèle normalisé les champs de l'accès à un processus ?~~ **Répondu :** `target_image`, `granted_access` (chaîne) et `call_trace` sont des champs optionnels applicables à Sysmon Event ID 10. Ils permettent de décrire SC-02, sans transformer un accès observé en dump confirmé. | SecOps & KB | S2-03, SC-02 |
| Q16 | ~~Ajouter `parent_command_line` ?~~ **Répondu :** champ optionnel ajouté pour Sysmon Event ID 1. Reste à décider si un champ `hashes` est nécessaire et sous quelle structure. | SecOps & KB | S2-03, SC-03 |
| Q17 | Le livrable S2-03 annonçait `docs/contracts/alert-schema.json` : le modèle Pydantic (et son schéma JSON généré en section 3.2) suffit-il ? | SecOps & KB | S2-03 |
| Q18 | Format d'entrée de l'API : Sysmon « à plat » (nos échantillons) ou JSON d'événement Windows (`Event.System` / `EventData`, lu par `src/ingestion/sysmon.py`) ? Qui convertit les 4 échantillons ? | SecOps & KB, Développement | S2-04 |
| Q19 | Le nom du champ parent est `parent_image` dans le modèle (la carte S2-03 disait `parent`) : à confirmer. Ce contrat suit le modèle. | SecOps & KB | S2-03 |
| Q20 | `data/manifest.yml` (source `sigmahq_sigma`) indique encore « No individual rule selected yet » / `rules_not_selected`, alors que `data/sigma/manifest.yml` (S2-05) liste 5 règles sélectionnées. À aligner par l'équipe data (fichier non modifié ici). | SecOps & KB | S2-05 |

## 10. Historique des versions

| Version | Changement |
| --- | --- |
| v0.2 + bounded S6-10 | Captures internes persistantes et contrôle no-provider armé localement pour le scénario négatif (§2.3). Schémas publics inchangés ; aucune autorisation d'exécution implicite. |
| v0.2 + S6-10 (#65) | Capture interne à usage unique, désactivée par défaut, pour `POST /analyze` (§2.3). Les schémas de requête et de réponse sont inchangés. |
| v0.2 + R1-F2 (#128) | Fake engine, abstention template: `missing_evidence` is built from what the alert lacks instead of a fixed list. Each item names the alert fields it covers (`Image`, `CommandLine`, `ParentImage`/`ParentCommandLine`, `Computer`, `User`/`SourceUser`) and is listed only when none of them is present. A field shown in `observed_facts` is therefore never called missing (the network sample no longer lists the process image). A final item that names no field (related activity on the same host, needed to decide) is always listed, so the list is never empty. FR/EN texts are equivalent. The abstention example in §2.3 is regenerated. The report format is unchanged. |
| v0.2 + R1-O1 (#129) | Fake engine, LSASS access template: the T1003.001 justification no longer calls the source a "non-system process" (the alert does not establish that); it names only the recorded source process (`the recorded source process ({source})` / `le processus source enregistré ({source})`). FR/EN texts are equivalent. The report format is unchanged. |
| v0.2 + RT-01 (#123) | A body containing an unpaired `\uD800`-`\uDFFF` escape (for example `"\ud800"` alone) is rejected before analysis with `400 invalid_json` instead of `500 internal_error` (step 6 of the `limits.py` middleware), on `/analyze`, `/chat` and `/retrieve`. Valid pairs (emoji) are accepted. Request and report formats are unchanged. |
| v0.2 + R1-F3 (#124) | Fake engine, suspicious PowerShell template: the potential impact becomes a hypothesis the evidence does not establish (the alert shows the process start, not that the payload ran or what it did); recommendation 1 requires static, text-only decoding that never executes the payload (no more "isolated environment"). FR/EN texts are equivalent. The report format is unchanged. |
| v0.2 + S3-06 | `/retrieve` avec le retriever dense (`RETRIEVER=dense`) ajoute `evidence_status` (`"supported"`, `"weak"`, `"none"`) et `abstention_reason` (`{fr, en}`). Une réponse `"weak"` ou `"none"` renvoie `results: []` avec une raison bilingue et ne cite donc aucune source ; `"supported"` exige un document **ATT&CK pertinent** au-dessus du seuil de support, et ne cite que de tels résultats au-dessus du plancher de citation. La pertinence est un contrôle lexical provisoire sur le **titre** ou un jeton identifiant (chiffre et lettre) : seuls les artefacts de comportement comptent (pas `host`, `user`, `event_id` ni `destination_hostname`, y compris en `sysmon`/`json`), les jetons de moins de 4 caractères, nombres purs, prose/tactiques génériques sont ignorés ; les chemins (disque, UNC, relatifs, espaces intermédiaires, barres obliques) sont retirés et seuls les exécutables **terminaux** sont capturés, afin de conserver `lsass`/`powershell` tout en écartant `Injection`/`2015`/`tool.exe` et les répertoires nommés comme des exécutables, même avec plusieurs chemins ; un identifiant ATT&CK présent uniquement dans les champs de l'alerte (`normalized`/`sysmon`/`json`) est ignoré comme preuve et ne peut jamais autoriser `"supported"` ni une citation ; seule une requête texte explicite peut l'utiliser comme recherche exacte ; une URL s'arrête à l'espace suivant ; les identifiants ATT&CK gardent leur suffixe (`t1003_001` ≠ `t1003_006`). Un nom d'hôte, un fragment de chemin, un nombre ou une prose ne peut donc pas autoriser une technique sans rapport. Les règles Sigma ne sont jamais citées comme support tant qu'elles ne sont pas évaluées. `"supported"` signifie qu'une source ATT&CK est pertinente pour la requête, pas que l'activité est malveillante ni qu'une règle a déclenché. Les deux champs sont omis quand le retriever n'a pas d'échelle calibrée (moteur factice), dont le format reste inchangé. Seuils provisoires `0.30` / `0.50` / `0.35` (S3-02). Contrat toujours en brouillon v0.2. |
| v0.2 + revue S3-08 (#95) | Le budget des requêtes normalisées omet chaque artefact trop grand et continue avec les suivants, toujours entiers et dans l'ordre d'origine. Ajout de `omitted_artifacts` (défaut `[]`, noms seuls) à la réponse `/retrieve`. HTTP `200` est conservé pour les recherches partielles et sans artefact retenu et ne garantit pas une recherche de tous les artefacts. Les requêtes à plat `sysmon` / `json` conservent leur troncature historique, non signalée par ce champ. Mise à jour des clients stricts nécessaire ; contrat toujours en brouillon v0.2, approbation des leads en attente. |
| v0.2 + S3-08 | `/retrieve` avec `source: "normalized"` passe par l'orchestrateur de triage : `query_used` suit le format S3-04 (`champ=valeur JSON`, tous les artefacts présents, artefacts entiers seulement sous `MAX_QUERY_CHARS`). À cette étape, avant le correctif de revue de la PR #95 ajoutant `omitted_artifacts`, la forme de la réponse était inchangée ; les formats `sysmon` et `json` ne changent pas. |
| v0.2 + champs d'investigation S2-03/S2-04 | Ajout des champs d'entrée optionnels `target_image`, `granted_access` (chaîne), `call_trace` et `parent_command_line`, avec correspondances Sysmon. `missing_fields` distingue désormais un champ absent d'un champ non applicable selon l'Event ID : processus créé (1), connexion réseau (3) ou accès processus (10). SC-02 peut être décrit en format `normalized`, sans conclure à un dump confirmé. |
| v0.2 + revue #76 (imports) | `src/` devient la seule racine des imports (`api`, `ui`, `ingestion`, `knowledge_base`) : installation une fois avec `pip install -e .`, puis `uvicorn api.main:app --reload`. `PYTHONPATH` n'est plus nécessaire (il remplace le lancement avec `$env:PYTHONPATH = "src"` de la ligne S2-03). Le format de l'API ne change pas. |
| v0.2 + revue #76 | Règle de verdict (§4.1) : « probablement légitime » exige en plus qu'aucune recommandation n'ait la priorité `high`. Le rapport LSASS devient une hypothèse : T1003.001 en confiance `low`, accès observé mais dump non confirmé, aucune règle Sigma citée, verdict « à investiguer ». Le format du rapport ne change pas ; contrat toujours en v0.2. |
| v0.2 + S2-03 | Nouveau format d'alerte `source: "normalized"` (modèle `NormalizedAlert` de Khalid, `src/ingestion/models.py`) pour `/analyze` et `/retrieve` : validation stricte (`422` sinon), faits et `query_used` avec les noms normalisés, `missing_fields` repris dans `missing_evidence`. `/retrieve` accepte un champ `source` optionnel. Les formats `sysmon` et `json` ne changent pas. Lancement avec `$env:PYTHONPATH = "src"`. Contrat toujours en v0.2, approbation en attente. |
| v0.2 + S3-07 | `POST /retrieve` implémenté avec un retriever factice (`RETRIEVER=fake`) : modèles `RetrieveRequest` / `RetrieveResponse`, champs inconnus refusés, nouvelle limite `MAX_QUERY_CHARS`, exemples générés. Contrat toujours en v0.2, approbation en attente. |
| v0.2 + S2-12 | `abstention_reason` devient bilingue `{fr, en}` (ou `null`), comme les autres champs texte ; l'ancienne chaîne unique « FR / EN » est refusée (HTTP 422). Le contrat reste en v0.2 tant qu'il n'est pas approuvé. |
| v0.2 + S4-10 | Format d'erreur unique `{"error": {"code", "message": {fr, en}}}` (l'ancien format FastAPI `{"detail": [...]}` n'est plus renvoyé). Une alerte trop grande donne `413` (et non plus `422`) ; la profondeur maximale passe de 10 niveaux (alerte seule) à 20 niveaux (corps complet). Limites réglables par variables d'environnement. Le format du rapport ne change pas. |
| v0.2 | `missing_evidence` et `benign_alternatives` deviennent bilingues, comme les autres champs texte : listes d'objets `{fr, en}` au lieu de listes de chaînes. Un rapport v0 (chaînes simples) ou un élément sans `fr`/`en` est refusé (HTTP 422). Les autres champs sont inchangés. |
| v0 | Version initiale. |
