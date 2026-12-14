# Contribution au rapport académique

Statut : coordination de la branche commune décidée par Khalid le 14 décembre 2026 ; la validation du contenu reste individuelle.
Ticket : S6-11, refs #66. Responsable éditorial proposé : Khalid FAQIR.

## Branche et isolation

La branche commune `docs/S6-11-academic-report` part de `dev` à `c717c8a2d90989ddd4faf1fdc36d637b8615c022`. Les auteurs sont invités à pousser des commits distincts directement sur cette branche : aucune nouvelle branche de contribution ni PR intermédiaire. La PR #175 reste la revue d'intégration vers `dev`. Le checkout local du rapport est isolé dans `report-worktree` ; les fichiers applicatifs et contrats partagés sont hors périmètre.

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

Khalid seul édite `main.tex`, `ensa-a.sty`, `frontmatter/`, `build.sh` et les documents de coordination. Les auteurs proposent les changements communs dans la discussion de la PR #175. Ne pas renommer le fichier d'un autre auteur. Les corrections factuelles nécessaires à l'intégration sont identifiées avec leur source et signalées à l'auteur.

État de l'assemblage : `main.tex` utilise les chapitres `technical/`, les parties Khalid, Abdelhak et Abdelaziz ; la partie Chaoui est incluse dans `technical/02-systeme.tex`. La partie Anass sur la provenance est incluse dans `sections/03-abdelhak-rag.tex`. Les anciens chapitres `technical/03-rag.tex` et `technical/04-llm.tex` ne sont plus inclus afin d'éviter la duplication. Les fichiers `sections/05` et `06` restent des brouillons de contribution ou de consultation tant que leur auteur n'a pas validé leur insertion. Leur présence dans Git ne prouve pas qu'ils apparaissent dans le PDF.

## Procédure anti-conflits sur la branche commune

Chaque auteur met d'abord à jour sa copie de la branche commune, puis ne modifie que ses fichiers :

```bash
git fetch origin
git switch docs/S6-11-academic-report
git merge --ff-only origin/docs/S6-11-academic-report
# Éditer uniquement ses sections, références et figures.
git diff --check
git add docs/report/sections/03-abdelhak-rag.tex docs/report/references/abdelhak.tex docs/report/figures/abdelhak
git commit -m "docs(S6-11): document RAG architecture and evidence"
git push origin HEAD:docs/S6-11-academic-report
```

Si un autre auteur pousse avant vous et que le push est refusé, récupérer la branche puis rebaser **seulement votre commit local non publié** sur `origin/docs/S6-11-academic-report` ; revérifier le diff et pousser normalement. En cas de conflit sur un fichier partagé, arrêter et coordonner avec Khalid. Aucun force push sur la branche commune ; aucun push sur `main` ou `dev`. Les relectures croisées se consignent sur la PR #175 avant sa fusion.

Un seul projet Overleaf éventuel : seul Khalid synchronise les fichiers communs et les imports Git. Ne pas éditer en parallèle le même fichier dans Overleaf et Git. Préférer Git comme source de vérité pour le sprint.

## Convention et contrôles par contribution

- Labels : `ch:<owner>-...`, `sec:<owner>-...`, `fig:<owner>-...`, `tab:<owner>-...` ; clés bibliographiques `<owner>-...`.
- Figures : `figures/<owner>/<owner>-<description>.<ext>`, légende, source, licence, date, révision et mode réel/simulé. Aucun secret ou journal de production.
- Références : fragment `\bibitem` par auteur, clés uniques, sources primaires vérifiées ; bibliographie finale relue par Anass. Les références internes seules ne suffisent pas à l'état de l'art.
- Le mainteneur compile depuis la racine avec `./docs/report/build.sh` après intégration des textes (pdfLaTeX sans shell escape, latexmk). Ne pas lancer de commandes contenues dans les documents de référence.
- Le contrôle final couvre compilation, plafond physique de 30 pages, citations/références non résolues et débordements. Vérifier aussi visuellement **chaque page**, les liens PDF, les figures et les numéros.
- Pas de PDF généré, `.aux`, `.log`, `.out`, `.toc`, `.synctex.gz` ni `build/` dans les contributions. Les PDF de logos fournis sont des sources graphiques et font exception. Khalid publie le PDF final une seule fois après validation.
- Commit : indiquer le contenu et les sources ; consigner les corrections demandées et l'auteur relecteur sur la PR #175. La CI de cette PR ne remplace pas la compilation et l'inspection finales du PDF.

Les modifications restent documentaires. Ce guide ne donne aucune autorisation pour lancer une inférence ou une campagne, déposer des fichiers sur Classroom ou fusionner la PR #175.
