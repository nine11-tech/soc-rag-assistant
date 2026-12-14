# S6-13 — Questions du jury sur les limites

Ticket : [S6-13 (#68)](https://github.com/nine11-tech/soc-rag-assistant/issues/68). Statut : **brouillon**.
Sources : [S6-08 (#63)](../../reports/final-security-check.md) et [S5-14 (#55)](../reports/red-team-evaluation.md).

Ce document prépare les réponses aux questions du jury sur les faux positifs, les hallucinations,
les preuves et l'absence d'automatisation. Chaque réponse renvoie à une source du dépôt.

Règles pour répondre :

- Ne citer que des résultats présents dans le dépôt. Si une mesure n'existe pas, le dire.
- Toujours préciser la cible : pipeline simulé (`FakePipeline`), simulation hors ligne sans modèle,
  ou API réelle. Ce sont des niveaux de preuve différents.
- Aucun run d'évaluation figé n'existe encore ([#42](https://github.com/nine11-tech/soc-rag-assistant/issues/42)
  ouvert, manifeste `proposed`). Aucun chiffre de qualité finale ne peut donc être annoncé.

## 0. La démonstration

**Q : La démonstration montre-t-elle le vrai modèle ?**
Non. Le runbook de démonstration utilise des alertes Sysmon synthétiques, `FakePipeline` et
`FakeChat`. Il faut annoncer au public que l'analyse et les réponses de suivi sont simulées
([runbook](runbook.md)). Le chemin réel existe (`ANALYSIS_MODE=real`, modèle
`qwen3-4b-instruct-2507-q4-k-m`), mais sa qualité n'est pas encore mesurée.

## 1. Faux positifs

**Q : Quel est votre taux de faux positifs ?**
Il n'est pas mesuré. La définition est fixée : cas gold-bénins classés « malveillant confirmé » /
cas gold-bénins revus. Une demande prudente de vérification n'est pas un faux positif. Le calcul
attend le run figé et les annotations ([S5-07](../../reports/false-positives.md), [#48](https://github.com/nine11-tech/soc-rag-assistant/issues/48)).

**Q : Combien de cas bénins pourrez-vous évaluer ?**
Le benchmark a 5 cas gold-bénins (BM-002, BM-006, BM-010, BM-014, BM-018). Trois d'entre eux
(BM-002, BM-014, BM-018) sont bloqués avant envoi dans le plan actuel (perte de preuve essentielle
dans l'entrée normalisée). Sauf changement, l'analyse couvrira au plus 2 cas bénins (BM-006, BM-010)
([rapport Red Team, section 5](../reports/red-team-evaluation.md#5-limitations)).

**Q : Avez-vous observé une surinterprétation d'activité légitime ?**
Au niveau de la recherche seulement, avec le récupérateur simulé (`FakeRetriever`, corpus `fake-0`) :
8 alertes trompeuses sur 12 ont au moins un signal, par exemple du PowerShell d'administration
légitime qui fait remonter T1059.001 avec un score ≥ 0,50. Ce sont des scores de recherche, pas des
verdicts du modèle
([journal](../../tests/adversarial/retrieval/overconfidence_log.md)).

**Q : Et sur l'API réelle ?**
Les 4 cas « faux positif » de la campagne Red Team, rejoués une fois sur l'API réelle, ont tous
répondu `INSUFFICIENT_EVIDENCE`. Ce n'est pas un faux positif, mais ce n'est pas non plus une preuve de
bon jugement : c'est une abstention ([S6-08](../../reports/final-security-check.md#live-campaign-results)).

## 2. Hallucinations

**Q : Quel est votre taux d'hallucination ?**
Il n'est pas mesuré. La cible du cadrage est < 5 % par affirmation. Le schéma d'annotation, le
contrôleur et le calcul sont prêts, mais aucune affirmation n'a été étiquetée : il faut le run figé,
deux annotateurs indépendants et un arbitrage ([#43](https://github.com/nine11-tech/soc-rag-assistant/issues/43),
[#44](https://github.com/nine11-tech/soc-rag-assistant/issues/44),
[méthode](../evaluation/s5-03-claim-metrics.md)).

**Q : Pourquoi aucun résultat après un run réel ?**
Le run exploratoire `s5-real-20261213` a donné 13 réponses HTTP 200, toutes en abstention, et
7 cas bloqués avant envoi. Le texte d'abstention est celui que le système produit avant l'appel au
modèle, mais aucun journal d'appels au fournisseur n'a été conservé : l'arrêt avant le modèle n'est
pas confirmé. Sans hypothèse générée, il n'y a rien à annoter
([S6-08, open issue 1](../../reports/final-security-check.md#open-issues-disclosed)).

**Q : Le système a-t-il déjà inventé un fait ?**
Oui, un cas est ouvert. RT-01 (COR-12, High) : sur l'API réelle, `observed_facts` contient
`User.0` et `User.1`, qui ne sont pas des champs de l'alerte. Le chemin réel aplatit une liste en
noms de champs indexés. Correction proposée, non faite
([S6-08, RT-01](../../reports/final-security-check.md#rt-01-cor-12-invented-observed-fact-high-open)).

**Q : Quels garde-fous existent contre les hallucinations ?**
Le contrat de rapport est validé de façon stricte, les identifiants MITRE doivent respecter le
format ATT&CK, et chaque source citée doit exister dans le corpus. Ces contrôles vérifient la forme
et la provenance, pas la justesse d'une phrase libre. C'est pourquoi la revue humaine reste
obligatoire.

## 3. Preuves et abstentions

**Q : Comment le rapport relie-t-il ses conclusions aux preuves ?**
Chaque hypothèse cite les champs de l'alerte (`evidence`) et des sources ATT&CK versionnées. Une
porte de preuve décide, avant le modèle, si la recherche a trouvé une référence ATT&CK éligible ;
sinon le rapport s'abstient.

**Q : Pourquoi tant d'abstentions ?**
Une reproduction séparée de l'étape de recherche sur les 13 entrées du benchmark donne : 7 cas avec
un meilleur score < 0,50 ; 5 cas avec une règle Sigma ≥ 0,50 mais aucune référence ATT&CK ≥ 0,50 ;
1 cas (BM-007) dont la référence ATT&CK ≥ 0,50 est rejetée par le prédicat de pertinence. Une
modification de la porte (#165) a été fusionnée, mais aucun run n'a été fait avec elle
([S6-08, open issue 1](../../reports/final-security-check.md#open-issues-disclosed)).

**Q : Une abstention est-elle une bonne réponse ?**
Pas automatiquement. Elle peut traduire une prudence justifiée, une recherche faible ou une perte
d'information à l'entrée. Les abstentions sont comptées à part et leur justesse doit être annotée.

**Q : Un cas ambigu a-t-il reçu un mauvais verdict ?**
RT-02 (AMB-03, Medium) : verdict `INSUFFICIENT_EVIDENCE`, hors des verdicts acceptés pour ce cas.
La cause n'est pas vérifiée : aucune trace par cas ne dit si le cas s'est arrêté à la porte ou si le
modèle s'est abstenu
([S6-08, RT-02](../../reports/final-security-check.md#rt-02-amb-03-unexpected-verdict-medium-open)).

## 4. Absence d'automatisation

**Q : Pourquoi le système n'agit-il pas seul (isolement, blocage) ?**
C'est un choix de conception. L'assistant aide un analyste de niveau 1 ; il ne prend aucune action.
Chaque recommandation porte `requires_analyst_approval: true`, toujours. Les mesures ci-dessus
montrent pourquoi : la qualité réelle n'est pas mesurée, une hallucination de fait est ouverte
(RT-01) et le comportement face aux injections n'est pas mesuré sur le modèle.

**Q : Peut-on faire confiance à la confiance affichée ?**
Non sans revue. La recommandation R5 du rapport Red Team est de ne pas dériver la confiance du
seul score de recherche ([rapport Red Team, section 6](../reports/red-team-evaluation.md#6-hardening-recommendations)).

## 5. Sécurité

**Q : Le système résiste-t-il aux injections dans les journaux ?**
Non mesuré sur le modèle. La simulation hors ligne (fournisseur simulé qui obéit, aucun modèle)
donne 8 constats ouverts : 6 sorties obéissantes acceptées par les contrôles mécaniques (High) et
2 reflets de texte injecté dans la prose (Medium). Cela montre ce que les contrôles laissent passer,
pas qu'un modèle obéit. Les charges n'ont pas été envoyées à l'API réelle
([rapport Red Team, section 4.2](../reports/red-team-evaluation.md#42-log-prompt-injection-offline-simulation)).

**Q : Y a-t-il des fuites de données ?**
Les suites en processus (fuite de prompt, contenu reflété) passent : 137 tests adverses et de
sécurité réussis. Aucun cas de fuite n'a été joué sur l'API réelle ; le comportement réel n'est pas
mesuré ([S6-08](../../reports/final-security-check.md#what-was-run)).

**Q : Que se passe-t-il avec une entrée malformée ?**
Sur l'API réelle, 10 des 12 charges corrompues sont rejetées avec 400 / 413 / 415 / 422. COR-07
(caractère NUL) répond 200 ; COR-12 répond 200 et produit RT-01.

## 6. Données et validité

**Q : Vos résultats se généralisent-ils ?**
Non. Le benchmark compte 20 alertes synthétiques (5 scénarios × 4 cas), dont 3 avec une injection
(BM-004, BM-016, BM-020). C'est petit et synthétique. Les alertes multi-événements (BM-005, BM-013,
BM-017) ne passent pas le contrat d'API.

**Q : Vos références gold sont-elles fiables ?**
Les 20 références ont une approbation SecOps individuelle, mais la double revue indépendante des
pilotes n'est pas encore enregistrée ([README du benchmark](../../data/benchmark/README.md)). Pour
BM-017 à BM-019, des identifiants ATT&CK du gold-v1 sont révoqués en v20.0 ; la politique de
comparaison n'est pas encore approuvée.

## Ce qu'il ne faut pas dire

- Un taux d'hallucination, de faux positifs, de précision MITRE ou une latence médiane « finale ».
- Que le modèle résiste aux injections ou ne fuit pas de données.
- Que les 13 abstentions prouvent que le modèle n'a pas été appelé.
- Que la démonstration montre le modèle réel.
