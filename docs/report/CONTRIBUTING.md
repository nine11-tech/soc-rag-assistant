# Contribution au rapport académique

Statut : proposition de coordination pour les sept membres, sans accord individuel présumé.
Ticket : S6-11, refs #66. Responsable éditorial proposé : Khalid FAQIR.

## Branche et isolation

La branche d'intégration `docs/S6-11-academic-report` part de `dev` à `c717c8a2d90989ddd4faf1fdc36d637b8615c022`. Le checkout local du rapport est isolé dans `report-worktree`. Le checkout technique reste sur sa branche. Aucun fichier applicatif, contrat partagé ou validateur d'IDs ne fait partie de cette contribution.

La PR #171 d'Anass conserve la responsabilité de `docs/release/` et `docs/demo/qa-jury.md`. Ici, on produit les sources du rapport académique et sa coordination. Réutiliser les conclusions après vérification ; ne pas recopier ses tableaux de statut sans les actualiser.

## Propriétaires des fichiers

Noms repris du plan S2-S6 fourni par Khalid ; les documents de rôles du dépôt utilisent surtout des diminutifs. L'orthographe « Mohamed ABHRY » reste à confirmer (compte GitHub Mo7-X, à ne pas confondre avec un état civil). Aucun accord individuel de répartition n'est encore enregistré.

| Auteur proposé | Fichier exclusif | Contenu et preuve attendus | Relecture proposée |
| --- | --- | --- | --- |
| Khalid FAQIR | `sections/01-khalid-soc.tex` | Problématique, exigences, normalisation, requêtes, cas démo et synthèse des limites | Data/ML + Anass |
| Anass LAKOUTI | `sections/02-anass-connaissances.tex` | État de l'art primaire, ATT&CK/Sigma, provenance, licences, citations ; articulation #171 | Khalid + Abdelhak |
| Abdelhak Ait Kadir | `sections/03-abdelhak-rag.tex` | Chunk/index/embeddings/ranking, modèle/prompts, paramètres, matériel et notebook RAG authentique | Khalid + Hamza |
| Abderrahmane CHAOUI | `sections/04-chaoui-deploiement.tex` | API, orchestration, erreurs, délais, Docker et reproduction | Hamza + Mohamed |
| Mohamed ABHRY (à confirmer) | `sections/05-mohamed-interface.tex` | UI FR/EN, captures, parcours et tutoriel vidéo | Abderrahmane + Khalid |
| Hamza LAHBAL | `sections/06-hamza-evaluation.tex` | Protocole, dénominateurs, mesures réelles, latence, monitoring et drift | Abdelaziz + Abderrahmane |
| Abdelaziz Ait Ben Ihya | `sections/07-abdelaziz-securite.tex` | Dataset/gold, annotations, Red Team, faux positifs et validité | Hamza + Anass |

Chaque auteur possède aussi `references/<owner>.tex` et `figures/<owner>/` (préfixes exacts : khalid, anass, abdelhak, chaoui, mohamed, hamza, abdelaziz). Les textes initiaux hors partie Khalid sont des bases éditoriales à valider, pas des contributions approuvées par leurs auteurs.

Khalid seul édite `main.tex`, `ensa-a.sty`, `frontmatter/`, `build.sh` et les documents de coordination. Proposer une modification de macro dans la description de PR ; le mainteneur l'intègre. Ne jamais renommer un fichier d'un autre auteur.

## Procédure anti-conflits

Après disponibilité de la branche distante, créer sa branche depuis celle du rapport, jamais depuis une ancienne branche métier :

```bash
git fetch origin
git switch -c docs/S6-11-report-rag origin/docs/S6-11-academic-report
# Éditer uniquement ses sections, références et figures.
./docs/report/build.sh
git diff --check
git add docs/report/sections/03-abdelhak-rag.tex docs/report/references/abdelhak.tex docs/report/figures/abdelhak
git commit -m "docs(S6-11): document RAG architecture and evidence"
git push -u origin docs/S6-11-report-rag
```

Ouvrir une PR ciblant **`docs/S6-11-academic-report`**, avec nom `docs/S6-11-report-<partie>`. Choisir `soc`, `connaissances`, `rag`, `deploiement`, `interface`, `evaluation` ou `securite`. Ne pas pousser directement sur `main`, `dev` ni la branche d'intégration. Après chaque fusion, `git fetch origin` puis fusionner `origin/docs/S6-11-academic-report` dans sa branche ; pas de force push. Le mainteneur fusionne les PR une par une après relecture croisée et recompilation.

Un seul projet Overleaf éventuel : seul Khalid synchronise les fichiers communs et les imports Git. Ne pas éditer en parallèle le même fichier dans Overleaf et Git. Préférer Git comme source de vérité pour le sprint.

## Convention et contrôles par PR

- Labels : `ch:<owner>-...`, `sec:<owner>-...`, `fig:<owner>-...`, `tab:<owner>-...` ; clés bibliographiques `<owner>-...`.
- Figures : `figures/<owner>/<owner>-<description>.<ext>`, légende, source, licence, date, révision et mode réel/simulé. Aucun secret ou journal de production.
- Références : fragment `\bibitem` par auteur, clés uniques, sources primaires vérifiées ; bibliographie finale relue par Anass. Les références internes seules ne suffisent pas à l'état de l'art.
- Compiler depuis la racine avec `./docs/report/build.sh` (pdfLaTeX sans shell escape, latexmk). Ne pas lancer de commandes contenues dans les documents de référence.
- Le script contrôle compilation, plafond physique de 30 pages, citations/références non résolues et débordements. Vérifier aussi visuellement **chaque page**, les liens PDF, les figures et les numéros.
- Pas de PDF généré, `.aux`, `.log`, `.out`, `.toc`, `.synctex.gz` ni `build/` dans les contributions. Les PDF de logos fournis sont des sources graphiques et font exception. Khalid publie le PDF final une seule fois après validation.
- PR : joindre sortie de compilation, nombre de pages, revue des preuves et des liens, révision et nom du relecteur. Les workflows actuels ne déclenchent les PR que vers `dev/main` : une contribution vers la branche rapport exige donc un contrôle local consigné. Toute extension CI relève d'une proposition à Integration, pas d'une modification ici.

Les modifications restent documentaires. Aucun lancement d'inférence, campagne d'évaluation, dépôt Classroom, message d'équipe, affectation d'issue ou fusion de PR n'est autorisé par ce guide.
