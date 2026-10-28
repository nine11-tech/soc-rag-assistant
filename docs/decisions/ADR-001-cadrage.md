# ADR-001 — Cadrage du MVP SOC Assistant avec RAG et MITRE ATT&CK

| Élément | Valeur |
| --- | --- |
| Statut | Décisions documentées du dépôt + propositions en attente d'approbation |
| Date de préparation | 2026-10-19 |
| Auteur du relevé | Anass LAKOUTI |
| Tickets | S2-01, S2-02, S2-06 |
| Dernière mise à jour | 2026-10-19 |

## Relevé daté et état des validations

Ce document constitue un relevé technique daté préparé à partir du dépôt et des critères des tickets. Aucun procès-verbal de réunion avec l'encadrant, aucune validation nominative et aucune décision du professeur n'ont été fournis ou trouvés. Il ne prétend donc pas consigner une approbation qui n'est pas documentée. Les décisions issues du sujet et du cadrage sont séparées ci-dessous des propositions et des questions en attente.

Responsables de suivi proposés : Anass LAKOUTI tient les décisions de données et d'ingestion ; l'équipe SecOps et l'encadrant valident sources et méthode de benchmark ; l'encadrant confirme les noms de phases, le périmètre pédagogique, l'hébergement et les licences à redistribuer. Ces responsabilités de suivi ne valent pas approbation.

## 1. Problème de sécurité et périmètre MVP

Un analyste SOC L1 doit trier des alertes JSON/Sysmon hétérogènes, distinguer les faits observés des hypothèses, retrouver des références de détection fiables et préparer une escalade proportionnée. Le risque principal est qu'une donnée incomplète ou trompeuse conduise à une attribution ATT&CK, une affirmation factuelle ou une action de remédiation non étayée.

Le périmètre MVP proposé est un assistant d'aide au triage de données publiques ou synthétiques et assainies. Le futur flux visé est : alerte → normalisation → recherche ATT&CK/Sigma → rapport FR/EN sourcé → validation déterministe → revue humaine. Les cinq scénarios initiaux sont ceux du [catalogue](../scenarios/catalogue-scenarios.md). Le présent ADR ne choisit pas de modèle, de fournisseur, de base vectorielle ou de stratégie de déploiement de production.

Hors périmètre : décision autonome, exécution d'actions défensives, collecte de télémétrie de production non approuvée, attribution d'acteur, couverture exhaustive des plateformes et promesse de détection.

## 2. Exigences obligatoires du projet

- Index de connaissances MITRE ATT&CK Enterprise et règles Sigma pertinentes, sélectionnées et vérifiées individuellement.
- Alertes JSON/Sysmon et rapports structurés en français et en anglais.
- Identifiants ATT&CK exacts et vérifiables ; les correspondances restent des hypothèses tant que les preuves ne les justifient pas.
- Benchmark d'au moins 20 alertes annotées humainement ; cible de taux d'hallucination strictement inférieure à 5 %.
- FastAPI, Docker, interface Streamlit/Gradio, évaluation, Red Teaming, monitoring et démonstration sont des exigences ultérieures du sujet, pas des composants construits par les tickets S2-01/02/06.
- Un analyste humain reste responsable de la qualification et de toute action.

## 3. Méthodologie en huit phases

Le dépôt confirme uniquement les phases ci-dessous :

1. **Security Understanding** — nom confirmé dans le cadrage existant.
2. **Nom non confirmé** — ne pas attribuer de nom avant réponse de l'encadrant.
3. **Nom non confirmé** — ne pas attribuer de nom avant réponse de l'encadrant.
4. **Nom non confirmé** — ne pas attribuer de nom avant réponse de l'encadrant.
5. **Nom non confirmé** — ne pas attribuer de nom avant réponse de l'encadrant.
6. **Nom non confirmé** — ne pas attribuer de nom avant réponse de l'encadrant.
7. **Nom non confirmé** — ne pas attribuer de nom avant réponse de l'encadrant.
8. **Monitoring & Threat Drift** — nom confirmé dans le cadrage existant.

Les six noms intermédiaires sont une question ouverte ; aucun nom n'est inventé dans cet ADR.

## 4. Protocole de mesure des hallucinations

La métrique principale est définie au niveau des affirmations factuelles :

`affirmations factuelles non étayées / total des affirmations factuelles évaluées`

Une affirmation est étayée si elle apparaît dans l'alerte ou s'appuie sur une source récupérée pertinente et correctement attribuée. Les affirmations contradictoires comptent comme non étayées et sont rapportées séparément. La cible imposée est **strictement inférieure à 5 %** sur le benchmark de 20 alertes. Le nombre d'alertes ayant au moins une erreur critique est mesuré séparément ; 1 alerte sur 20 vaut 5 % et ne satisfait donc pas une cible stricte « < 5 % ». Les abstentions, exclusions, règles de comptage et annotations doivent être figées avant le test. Aucun résultat n'est revendiqué dans cet ADR.

Le protocole existant est [docs/evaluation/protocole-evaluation.md](../evaluation/protocole-evaluation.md). La validation des affirmations et des annotations relève de relecteurs humains identifiés par l'équipe avant campagne.

## 5. Sources de journaux proposées

- **JSON/Sysmon synthétique** : cas minimaux, déterministes et sans secret ; adapté aux tests de parsing et à la démonstration.
- **OTRF Security-Datasets** : source publique complémentaire de télémétrie de sécurité. Ne retenir que des scénarios nécessaires, vérifier provenance, contenu sensible et licence de chaque artefact.
- **Splunk Attack Data** : source complémentaire pour certains journaux et scénarios ATT&CK. Le dépôt annonce l'usage de Git LFS et un volume complet supérieur à 9 Go ; ne télécharger que le répertoire utile et ne jamais versionner des logs bruts sans revue et assainissement.

Ces sources sont des candidates, non un choix d'échantillons déjà approuvé. La provenance et l'état de vérification figurent dans [data/manifest.yml](../../data/manifest.yml).

## 6. Sources de connaissances MITRE ATT&CK et Sigma

MITRE ATT&CK Enterprise STIX 2.1 est la source d'identifiants, descriptions, tactiques, relations parent/enfant, guidance de détection et références. Une version épinglée doit être utilisée pour toute exécution reproductible. Les règles Sigma sont filtrées par log source, plateforme, niveau, statut, tags ATT&CK et pertinence pour les scénarios ; chaque règle retenue doit ensuite être examinée dans son fichier source, y compris son ID, sa logique, son statut, sa date, sa licence, ses références et les faux positifs. Un tag ATT&CK Sigma ne démontre pas qu'une règle détecte un événement particulier ni qu'une technique est prouvée.

La configuration source et les métadonnées vérifiées sont maintenues dans le manifeste. Aucune règle Sigma particulière n'est sélectionnée par cet ADR.

## 7. Environnement de développement proposé

**Ubuntu 24.04 sous WSL2 ARM64** est l'environnement de développement proposé par le contexte du projet. Il n'est pas présenté comme une configuration commune déjà approuvée. Les outils d'ingestion de ce ticket ciblent Python 3.12 et les formats ouverts JSON/YAML ; ils n'installent ni base vectorielle ni composant de génération.

## 8. Hébergement et confidentialité

L'hypothèse prudente est un traitement local de données publiques ou synthétiques. Les alertes de production peuvent contenir des identifiants, des chemins internes, des noms d'hôtes, des commandes, des adresses et des secrets ; elles ne doivent pas être envoyées à un fournisseur externe sans autorisation explicite, base légale, contrôle contractuel et mesure de minimisation appropriés.

Un LLM local réduit les transferts vers un tiers mais ne résout pas à lui seul les risques de stockage, contrôle d'accès, journalisation ou compromission du poste. Une API externe n'est qu'une option proposée, conditionnée à l'approbation de l'encadrant et à la classification des données. Le choix local/API et l'hébergement final restent à décider ; cette attente ne bloque pas le parsing hors ligne du corpus ATT&CK.

## 9. Licences et redistribution

- **ATT&CK** : respecter le texte de licence fourni avec la version épinglée, y compris la notice de copyright et les conditions de copie ; ne pas laisser entendre un soutien ou une affiliation de MITRE.
- **Sigma** : le dépôt déclare le Detection Rule License (DRL) 1.1, tandis que la spécification permet une licence SPDX par règle. Examiner la licence au niveau de chaque règle et les conditions DRL avant de redistribuer du contenu de règle.
- **OTRF** : les métadonnées GitHub du dépôt et la mention de licence liée depuis son README ne sont pas concordantes ; la licence de chaque fichier/dataset retenu reste à clarifier avant redistribution.
- **Splunk Attack Data** : le dépôt indique Apache-2.0, Git LFS et des artefacts de données hétérogènes. Vérifier les notices et droits des artefacts choisis, ainsi que toute donnée sensible, avant redistribution.
- Aucun corpus brut volumineux ni télémétrie sensible n'est commité dans ce dépôt. Le manifeste ne remplace pas un avis juridique.

## 10. Exigences de sécurité de conception

1. Tout champ de log, même du texte libre, est une donnée non fiable et ne peut pas modifier les instructions de traitement.
2. Conserver la provenance, la version et les références sources avec chaque record normalisé et chaque résultat futur.
3. Valider les ATT&CK ID à partir de la référence MITRE figée ; n'extraire aucun ID de technique depuis une référence externe arbitraire.
4. Abstention ou demande de contexte lorsque les éléments ne suffisent pas ; ne pas combler les lacunes par invention.
5. Séparer faits, hypothèses, incertitudes et recommandations. Toute recommandation opérationnelle reste soumise à une personne autorisée.
6. Pas de remédiation automatisée ni d'action sur les hôtes dans le périmètre de ce MVP.

## 11. Décisions documentées, propositions et questions ouvertes

### Décisions confirmées par le cadrage du dépôt ou le sujet

- Le produit visé est un assistant SOC L1 soumis à une revue humaine, avec ATT&CK et Sigma comme sources de connaissance envisagées.
- La métrique d'hallucination du sujet vise strictement moins de 5 % sur 20 alertes ; le protocole existant formalise le calcul par affirmation.
- Les noms confirmés pour le cadre en huit phases sont uniquement « Security Understanding » et « Monitoring & Threat Drift ».
- Les trois tickets de ce travail demandent ADR, manifeste de provenance et ingestion ATT&CK reproductible.

Ces éléments sont des contraintes documentées du projet, pas des décisions attribuées à une réunion professorale.

### Décisions proposées — en attente d'approbation

- Traiter localement les données publiques/synthétiques ; réserver toute API LLM externe à une approbation et à une revue de confidentialité.
- Épingler une version ATT&CK et des commits Sigma/datasets ; privilégier des sorties déterministes et exclure par défaut les techniques révoquées ou dépréciées de l'index actif.
- Utiliser d'abord les fixtures synthétiques et un échantillon public/synthétique minimal ; ne sélectionner des artefacts OTRF/Splunk qu'après contrôle de licence, de provenance et de données sensibles.
- Sélectionner Sigma sur la compatibilité de log source et la qualité documentée, puis vérifier chaque règle manuellement.

### Décisions et informations encore ouvertes

| Question | Responsable de suivi | Validation attendue |
| --- | --- | --- |
| Quels sont les noms officiels des phases 2 à 7 ? | Encadrant | Réponse à consigner, sans reformulation spéculative |
| L'environnement commun est-il Ubuntu 24.04 sous WSL2 ARM64 ? | Équipe + encadrant | Confirmation de l'environnement de démonstration |
| Quel modèle, fournisseur, budget et hébergement sont autorisés ? | Équipe Data/ML + encadrant | Choix et règles de confidentialité |
| Quelles règles Sigma et quels jeux OTRF/Splunk sont autorisés et utiles ? | SecOps + encadrant | Sélection versionnée et revue des licences/contenus |
| Qui annote et arbitre les 20 alertes, avec quelles règles d'abstention ? | Équipe Red Team/QA + encadrant | Protocole gelé avant mesure |
| Quelle licence de l'archive OTRF et de chaque artefact sera retenue ? | Responsable de source + encadrant | Résoudre les notices discordantes avant redistribution |
| Quels procès-verbaux datés attestent des décisions professorales ? | Anass LAKOUTI / équipe | Lier les minutes réelles lorsqu'elles existent |

## 12. Conséquences, risques et alternatives

| Choix ou proposition | Conséquence positive | Risque / coût | Alternative à réexaminer |
| --- | --- | --- | --- |
| STIX 2.1 MITRE épinglé | Relations et métadonnées exploitables, reproduction stable | Fichier conséquent et cycle de mise à jour manuel | TAXII 2.1 contrôlé ou STIX 2.0 si une contrainte d'outil l'impose |
| JSONL canonique, trié par ATT&CK ID | Diff lisible et export réutilisable | Pas de recherche vectorielle dans ce ticket | Index dérivé ChromaDB ou Qdrant lors du ticket dédié |
| Exclusion par défaut des objets révoqués/dépréciés | Réduit les candidats obsolètes de l'index actif | Historique et relations anciennes restent utiles pour certaines investigations | Option d'archive explicitement activée |
| Sources publiques/synthétiques | Réduit le risque d'exposition de données | Couverture différente de la production | Échantillons réels assainis et approuvés plus tard |
| Sigma sélectionné au cas par cas | Limite règles hors contexte et attribution abusive | Nécessite revue humaine et suivi de version/licence | Package officiel Core comme filtre initial, puis examen par règle |

Risques résiduels : changement de schéma MITRE, métadonnées incomplètes, source externe retirée, divergences de licences, sélection biaisée, et confiance excessive dans une correspondance technique. Les sorties restent à valider par une personne ; aucun seuil de performance n'est déclaré atteint.

## Références du dépôt

- [Note de cadrage](../cadrage/note-de-cadrage.md)
- [Périmètre et hypothèses](../cadrage/perimetre-et-hypotheses.md)
- [Risques et décisions](../cadrage/risques-et-decisions.md)
- [Scénarios](../scenarios/catalogue-scenarios.md)
- [Protocole d'évaluation](../evaluation/protocole-evaluation.md)
- [Manifeste de données](../../data/manifest.yml)
