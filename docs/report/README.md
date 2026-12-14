# Rapport académique SOC RAG Assistant

**Brouillon, non prêt à imprimer.** Base : `dev` c717c8a, 14 décembre 2026. Filière SITCN, ENSA Agadir ; encadrant Aimad Qazdar confirmé par Khalid. Aucun modèle entraîné par l'équipe (confirmation de Khalid) : chaîne RAG sur modèles préentraînés.

- [Répartition et procédure anti-conflits](CONTRIBUTING.md)
- [Plan, budget et échéances](PLAN.md)
- [Registre des preuves](EVIDENCE.md)
- [Checklist impression / Classroom](DELIVERY.md)
- [Message prêt à partager, non envoyé](COORDINATION-MESSAGE.md)
- [Contrôles du brouillon](VALIDATION.md)

## Compilation

Dépendances : pdfLaTeX, latexmk, Poppler (`pdfinfo`, `pdftoppm`), paquets LaTeX du modèle (dont babel français, lmodern, tikz, titlesec, titletoc, geometry) et tabularx. Aucun téléchargement ni modèle ML n'est nécessaire à la compilation.

```bash
./docs/report/build.sh
```

Depuis `docs/report`, la commande manuelle est `latexmk -pdf -interaction=nonstopmode -halt-on-error -no-shell-escape -outdir=build main.tex`. Sortie locale ignorée : `build/main.pdf`. Le script échoue au-delà de 30 pages physiques, sur citations/références non résolues ou débordements. Il ne remplace ni la relecture du fond, ni le contrôle visuel des pages, ni la vérification des liens PDF.

Le squelette contient sept fichiers d'auteur ; les parties autres que Khalid restent à compléter/valider par leurs propriétaires. Le PDF actuel est une prévisualisation, pas une preuve de livraison finale. Les références internes sont épinglées au commit source ; ajouter une bibliographie primaire vérifiée avant finalisation. Aucun entraînement, campagne live ni changement applicatif n'est effectué ici.

## Modèle fourni

`ensa-a.sty`, `images/` et `README.txt` proviennent du ZIP fourni ; style **adapté de ensa-a d'Euler Med**. Le README d'origine est conservé. Les empreintes originales et l'absence de licence explicite dans le ZIP sont consignées dans [template-provenance.json](template-provenance.json). Les logos PDF sont des sources, pas des rapports générés. Garde et palette conservées ; structure modularisée, numérotation de sections et espacement adaptés sobrement sans réduire la police de 11pt ni les marges de 2 cm.

La [PR #171 d'Anass](https://github.com/nine11-tech/soc-rag-assistant/pull/171) gère les supports release et jury. Cette branche ne les modifie pas. Le PDF final sera publié une seule fois après validation ; aucun PDF généré n'est commité par les auteurs.
