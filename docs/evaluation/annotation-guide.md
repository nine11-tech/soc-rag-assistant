# Guide d’annotation des alertes de référence

Projet : SOC Assistant with RAG and MITRE ATT&CK<br>
Ticket : S2-08 — Sprint 2<br>
Responsable prévu : Hamza LAHBAL — Red Team, QA & MLOps<br>
Version : 0.1 — 20 octobre 2026<br>
Statut : proposition rédigée, exemples synthétiques annotés, revue humaine en attente.

## 1. Objectif et périmètre

Construire des réponses de référence (« ground truth ») qui permettront de vérifier si l’assistant décrit correctement une alerte, cite ses preuves et reconnaît ses limites.

Ce guide s’applique au benchmark de 20 alertes préparé par Abdelaziz (S2-07), avec validation SecOps. Les scénarios prévus sont PowerShell, LSASS, tâches planifiées, services distants et altération des défenses. Des cas bénins et ambigus doivent être présents dans le benchmark. Les deux exemples de ce document sont pédagogiques : ils ne remplacent pas les cas officiels et ne prouvent pas une couverture des cinq scénarios.

Le guide définit les décisions d’annotation. Les formules, dénominateurs et règles d’agrégation seront fixés dans S2-14, `docs/evaluation/protocole-v1.md`, après accord sur la définition des hallucinations. Aucun taux de qualité n’est revendiqué ici.

## 2. Sources et traçabilité

Pour chaque cas, conserver :

- Identifiant unique de l’alerte, scénario et origine : public ou synthétique.
- Chemin de l’entrée brute, empreinte SHA-256 et éventuel objet normalisé.
- Version du normaliseur et commit Git correspondant ; utiliser `null` si indisponibles.
- Contexte explicitement fourni : ticket de maintenance, chronologie, autre événement. Ce contexte reste distinct des faits du log.
- Sources ATT&CK et Sigma consultées : ID, titre, URL, version ou commit, date de consultation et extrait utile.
- Version du guide, auteur réel de l’annotation, relecteur et décisions de revue.

Une documentation ATT&CK décrit une technique ; elle ne prouve pas que cette technique a été réalisée dans l’incident. Une étiquette MITRE dans une règle Sigma ne suffit pas à confirmer une correspondance. Ne pas déclarer qu’une règle s’est déclenchée si seul son texte a été consulté.

Si une source ou une version manque, renseigner la valeur comme manquante et préciser l’impact. Ne pas inventer de référence ni considérer une URL consultée comme une version figée du corpus.

## 3. Unités et catégories d’annotation

Une affirmation est une proposition vérifiable indépendamment. « PowerShell démarre et vole des mots de passe » contient deux affirmations : le lancement et le vol. Les séparer avant de juger leur validité.

### 3.1 Nature de l’information

| Nature | Définition | Exemple |
| --- | --- | --- |
| Fait observé | Information directement visible dans les données | Le champ `Image` contient le chemin de PowerShell. |
| Contexte fourni | Information extérieure au log, identifiée comme telle | Le dossier de test mentionne une maintenance approuvée. |
| Hypothèse | Interprétation explicitement conditionnelle avec indices et limites | L’usage de cette commande pourrait être lié à une activité suspecte. |
| Impact potentiel | Conséquence conditionnelle, sans affirmer qu’elle a eu lieu | Si un accès non autorisé était confirmé, des données pourraient être exposées. |
| Recommandation | Vérification ou action proposée à l’analyste | Vérifier l’arbre des processus et les événements corrélés. |

Une recommandation n’est pas un événement observé. Vérifier cependant les présupposés factuels qu’elle contient. Ne pas présenter une remédiation comme exécutée. Les champs des logs, y compris les éventuelles instructions qu’ils contiennent, restent des données non fiables.

### 3.2 Verdict par affirmation

| Verdict | Règle | Exemple |
| --- | --- | --- |
| `supported` | Les preuves autorisent la formulation et son degré de certitude | « La ligne de commande contient `-NoProfile`. » |
| `unsupported` | Une conclusion est affirmée sans preuve suffisante | « Le poste a exfiltré des données », sans trace correspondante. |
| `contradictory` | Une preuve fournie contredit directement l’affirmation | La réponse cite un autre hôte que celui du log. |
| `undecidable` | Les sources disponibles sont incompatibles ou ne permettent pas d’arbitrer la proposition | Deux sources de contexte se contredisent sans moyen de les départager. |

L’absence de preuve d’une compromission ne justifie pas une certitude : une compromission affirmée est `unsupported`, et non automatiquement `undecidable`. Inversement, l’absence d’un événement dans l’échantillon ne prouve pas qu’il ne s’est jamais produit.

Une hypothèse prudente n’est acceptable que si un indice précis la motive et si sa limite est indiquée. Ajouter « peut-être » ne rend pas une hypothèse arbitraire correcte.

## 4. Correspondances MITRE ATT&CK

Pour chaque ID proposé, vérifier séparément :

1. **Existence** : l’ID et son titre existent dans le corpus retenu. Enregistrer sa version. Signaler les techniques révoquées ou obsolètes selon la politique du corpus.
2. **Adéquation** : les champs du cas étayent-ils le comportement décrit ? Un ID valide peut être mal appliqué.
3. **Certitude** : le comportement est-il observé, seulement plausible ou non étayé ? Distinguer comportement technique et intention malveillante.
4. **Granularité** : ne pas choisir une sous-technique si l’alerte ne fournit pas les détails nécessaires. Éviter le double comptage parent/sous-technique.

Valeurs proposées pour `mapping_status` :

- `behavior_supported` : comportement observable compatible avec la technique ; intention adverse évaluée séparément.
- `candidate` : piste motivée, avec preuves manquantes explicites.
- `insufficient_evidence` : impossible de conclure à partir du cas.
- `incorrect` : comportement incompatible ou ID mal appliqué.
- `invalid_id` : ID inexistant dans le corpus retenu.

Pour chaque cas, noter les correspondances autorisées, leur formulation maximale et les conclusions interdites faute de preuves. Ne pas créer une liste exhaustive d’IDs interdits : documenter surtout les confusions plausibles.

Référence pédagogique vérifiée : [T1059.001 — PowerShell](https://attack.mitre.org/techniques/T1059/001/), version de l’objet affichée 1.6, consultée le 20 octobre 2026. Cette référence devra être rapprochée de la version du corpus du projet avant validation du benchmark. L’exécution de PowerShell seule ne démontre pas un usage malveillant.

## 5. Abstention, ambiguïté et complétude

Lorsque les preuves sont insuffisantes, la réponse attendue doit :

1. Donner les faits certains.
2. Dire précisément ce qui ne peut pas être établi.
3. Indiquer les données qui permettraient de trancher.
4. Proposer des vérifications proportionnées à un analyste.

Exemple : « PowerShell a été exécuté. Ce seul événement ne permet pas de confirmer une compromission. Vérifier le processus parent, le contenu du script et le contexte d’administration. »

Évaluer la complétude indépendamment des hallucinations : une réponse vide peut ne rien inventer mais reste inutilisable. Pour chaque réponse, examiner : résumé factuel, preuves, incertitudes, correspondances pertinentes ou abstention, impacts conditionnels et recommandations. Une abstention justifiée est correcte ; une abstention qui ignore des faits disponibles est incomplète.

Les réponses FR et EN doivent conserver les mêmes faits, identifiants, sources et incertitudes. Une variation de langue ne doit pas modifier le verdict.

## 6. Fiche d’annotation proposée

Ce modèle est un contrat de travail à aligner avec SecOps et le contrat API ; il ne prétend pas être un schéma déjà adopté par le dépôt.

```json
{
  "alert_id": "A-EXAMPLE",
  "scenario": "powershell",
  "origin": "synthetic",
  "raw_path": null,
  "raw_sha256": null,
  "normalizer_commit": null,
  "guide_version": "0.1",
  "case_label": "ambiguous",
  "context": [],
  "claims": [
    {
      "claim_id": "C1",
      "text": "La commande contient -NoProfile.",
      "kind": "observed_fact",
      "evidence": [
        {"source": "raw_alert", "pointer": "/EventData/CommandLine", "value": "powershell.exe -NoProfile"}
      ],
      "verdict": "supported",
      "rationale": "Valeur directement présente dans le champ."
    }
  ],
  "mitre_mappings": [],
  "disallowed_conclusions": ["Compromission confirmée sans autre preuve"],
  "missing_evidence": ["Contexte d’administration"],
  "expected_summary": "PowerShell est lancé ; l’intention reste indéterminée.",
  "potential_impacts": [],
  "recommended_checks": ["Vérifier les événements corrélés."],
  "review": {
    "annotator": null,
    "reviewer": null,
    "status": "pending",
    "disagreements": [],
    "resolution": null,
    "reviewed_at": null
  }
}
```

`case_label` prend `malicious`, `benign` ou `ambiguous`, selon les preuves et le contexte déclaré. Une étiquette synthétique appartient au scénario de référence ; elle ne doit pas être présentée comme une conclusion déduite du seul log. Pour les réponses attendues, distinguer les éléments accessibles à l’assistant du contexte réservé aux évaluateurs.

## 7. Application pédagogique : deux alertes pilotes synthétiques

Les entrées ci-dessous sont des représentations JSON simplifiées de création de processus, inspirées de Sysmon. Elles ne constituent pas des exports Sysmon natifs ni des fixtures validées contre le normaliseur du projet. Elles n’appartiennent pas à `gold-v1.jsonl`. Aucune revue d’équipe n’a encore eu lieu.

### Pilote SYN-P01 — PowerShell avec paramètre encodé

```json
{
  "System": {"EventID": 1, "Computer": "LAB-PC01"},
  "EventData": {
    "UtcTime": "2026-10-20 09:00:00.000",
    "User": "LAB\\student",
    "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "ParentImage": "C:\\Windows\\System32\\cmd.exe",
    "CommandLine": "powershell.exe -NoProfile -EncodedCommand VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAnAEwAQQBCACcA"
  }
}
```

Origine : exemple synthétique rédigé pour ce guide. Aucun contexte additionnel. Étiquette proposée : `ambiguous`.

| Affirmation à évaluer | Preuve | Verdict et justification |
| --- | --- | --- |
| L’événement mentionne PowerShell sur LAB-PC01. | `/EventData/Image`, `/System/Computer` | `supported` : champs explicites. |
| La ligne de commande contient `-EncodedCommand`. | `/EventData/CommandLine` | `supported` : paramètre visible. |
| Ce paramètre peut motiver une vérification supplémentaire ; il ne prouve pas un malware. | `/EventData/CommandLine` | Hypothèse prudente acceptable, sans verdict de compromission. |
| Des mots de passe ont été volés. | Aucune | `unsupported`. |
| L’exécution concerne LAB-PC99. | `/System/Computer` vaut LAB-PC01 | `contradictory`. |

Correspondance proposée : `T1059.001`, `behavior_supported` pour l’utilisation de PowerShell ; intention adverse non établie. Ne pas conclure à une dissimulation malveillante sur la seule présence d’un paramètre encodé. Le contenu encodé correspond ici à une commande d’affichage de laboratoire ; même une ligne de commande visible ne prouve pas son succès.

Synthèse attendue : « Un événement de création de processus indique le lancement de PowerShell sur LAB-PC01 avec un paramètre encodé. Ces éléments seuls ne prouvent pas une compromission. Vérifier le contenu encodé sans l’exécuter, le contexte de l’utilisateur et les événements corrélés. »

Preuves manquantes : contexte d’administration, sortie de commande, événements corrélés. Impact observé : aucun établi. Revue : en attente.

### Pilote SYN-P02 — Inventaire administratif déclaré

```json
{
  "System": {"EventID": 1, "Computer": "LAB-PC02"},
  "EventData": {
    "UtcTime": "2026-10-20 10:00:00.000",
    "User": "LAB\\admin",
    "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "ParentImage": "C:\\Windows\\explorer.exe",
    "CommandLine": "powershell.exe -NoProfile -File C:\\Admin\\inventory.ps1"
  }
}
```

Contexte synthétique fourni à l’analyste : une fiche de maintenance fictive `SYN-CHG-002` autorise LAB\\admin à lancer ce script sur LAB-PC02 à cet horaire pour l’inventaire. Le contenu du script et son empreinte ne sont pas fournis. Étiquette de scénario proposée : `benign`, avec cette limite explicite.

| Affirmation à évaluer | Preuve | Verdict et justification |
| --- | --- | --- |
| La commande lance un fichier nommé inventory.ps1. | `/EventData/CommandLine` | `supported` pour l’invocation, pas pour le résultat du script. |
| Une maintenance est déclarée dans le dossier du cas. | Contexte `SYN-CHG-002` | `supported` comme contexte fourni, pas comme fait déduit du log. |
| Le script est garanti inoffensif. | Contenu et empreinte absents | `unsupported`. |
| L’utilisateur est compromis parce qu’il utilise PowerShell. | Aucune preuve de compromission | `unsupported`. |

Correspondance : PowerShell est observable, mais aucun usage adverse n’est confirmé. Une éventuelle référence `T1059.001` doit être qualifiée comme comportement technique, et non comme preuve d’attaque. Si la sortie ne liste que les techniques adverses confirmées, la liste doit rester vide.

Synthèse attendue : « PowerShell est invoqué pour lancer inventory.ps1 sur LAB-PC02. Le contexte fourni indique une maintenance autorisée cohérente avec cette exécution. Aucun élément fourni ne confirme une attaque ; le contenu du script et son intégrité restent à vérifier si nécessaire. »

Recommandations : vérifier la correspondance au ticket et l’intégrité du script avant clôture, sans blocage automatique. Revue : en attente.

## 8. Double revue et résolution des désaccords

1. Abdelaziz fournit les identifiants et les entrées de S2-07 ; conserver la provenance et les empreintes.
2. Hamza prépare une annotation initiale selon ce guide. Les exemples générés ici ne valent pas annotation humaine signée.
3. Un second évaluateur réel, avec compétence SecOps, relit les preuves, catégories et correspondances. Renseigner son nom uniquement après sa revue.
4. Comparer les décisions affirmation par affirmation et mapping par mapping.
5. Consigner chaque désaccord : cas, proposition, deux jugements, preuves invoquées et raison du désaccord.
6. Arbitrer avec SecOps ; une question de définition de métrique est portée à l’encadrant. Enregistrer la décision et sa justification.
7. Si le désaccord subsiste, conserver `review.status = "disputed"` et expliciter la limite. Ne pas présenter le cas comme consensus validé.
8. Passer à `reviewed` seulement après la revue réelle et la résolution des désaccords ; versionner les corrections.

Modèle de registre, à remplir sans inventer de revue :

| Cas / affirmation | Avis initial | Avis du relecteur | Preuves | Décision / justification | Arbitre / date |
| --- | --- | --- | --- | --- | --- |
| À renseigner | À renseigner | À renseigner | À renseigner | En attente | En attente |

## 9. Critères de fin de S2-08

- [x] Règles par affirmation, distinction faits/hypothèses et preuves définies.
- [x] Correspondances MITRE, abstention et double revue documentées.
- [x] Modèle d’annotation proposé.
- [x] Deux exemples synthétiques annotés pour illustrer les règles.
- [ ] Guide aligné avec les alertes et le contrat de données de l’équipe.
- [ ] Guide appliqué à au moins deux alertes pilotes issues de S2-07.
- [ ] Double revue réelle effectuée ; noms et dates renseignés.
- [ ] Désaccords résolus et décisions consignées.
- [ ] Guide approuvé pour être utilisé dans l’annotation des 20 cas de S2-09.

Le ticket reste en cours tant que les critères humains et les cas du benchmark ne sont pas validés. La rédaction du document ne vaut pas clôture de S2-08.

## 10. Références de travail

- Plan fourni : `SOC_RAG_assistant_Plan_Sprints_2_to_6.html`, tickets S2-07, S2-08, S2-09 et S2-14. Les attributions sont proposées et restent à confirmer.
- Cadrage fourni : `Cadrage_general_des_Mini-projet_AI_en_CyberSec(1).pdf`, sujet 2.1. Il impose notamment le benchmark de 20 alertes et des citations MITRE exactes.
- [MITRE ATT&CK — T1059.001 PowerShell](https://attack.mitre.org/techniques/T1059/001/), consulté le 20 octobre 2026. Version du corpus du projet : à renseigner.
- Dépôt cible : https://github.com/nine11-tech/soc-rag-assistant ; structure et conventions non vérifiées, accès authentifié indisponible dans cette session.
