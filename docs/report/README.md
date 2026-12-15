# Rapport académique SOC RAG Assistant

**Version finalisée et remise à l'enseignant, 15 décembre 2026.** Le rapport décrit l'application à la révision `c717c8a`, indiquée dans le document. Filière SITCN, ENSA Agadir ; noms et encadrant Aimad Qazdar confirmés par Khalid. Aucun modèle n'a été entraîné par l'équipe : la chaîne utilise des modèles préentraînés. La finalisation éditoriale ne transforme pas les résultats provisoires en métriques validées.

- [Répartition et procédure anti-conflits](CONTRIBUTING.md)
- [Plan, budget et échéances](PLAN.md)
- [Registre des preuves](EVIDENCE.md)
- [Checklist impression / Classroom](DELIVERY.md)
- [Message prêt à partager, non envoyé](COORDINATION-MESSAGE.md)
- [Contrôles de compilation et de rendu](VALIDATION.md)

## Compilation

Sur Debian ou Ubuntu, installer les outils de compilation si nécessaire :

```bash
sudo apt-get install latexmk texlive-latex-base texlive-latex-extra texlive-lang-french texlive-pictures lmodern poppler-utils
```

Depuis la racine du dépôt, lancer la compilation :

```bash
./docs/report/build.sh
```

Ouvrir le fichier `docs/report/build/main.pdf`. Le script vérifie la limite de 30 pages, les références et les débordements signalés par LaTeX. Les modèles et les services applicatifs sont indépendants de la compilation du PDF.

Le point d'entrée `main.tex` assemble la version remise : fondements, SOC, système, RAG, analyse, évaluation, sécurité, conclusion et bibliographie. Les contributions et les captures utilisées dans le rapport sont intégrées aux chapitres correspondants. Les schémas TikZ et Mermaid décrivent la pile Docker, le RAG, les canaux d'information et le parcours analyste. Les fichiers qui ne sont pas appelés par `main.tex` sont conservés comme sources de travail, mais ne font pas partie du PDF remis. Les références associent littérature primaire et sources versionnées du projet.

## Modèle fourni

`ensa-a.sty`, `images/` et `README.txt` proviennent du ZIP fourni ; style **adapté de ensa-a d'Euler Med**. Le README d'origine est conservé. Les empreintes originales et l'absence de licence explicite dans le ZIP sont consignées dans [template-provenance.json](template-provenance.json). Les logos PDF sont des sources, pas des rapports générés. Garde et palette conservées ; structure modularisée, numérotation de sections et espacement adaptés sobrement sans réduire la police de 11pt ni les marges de 2 cm.

Le PDF généré n'est pas commité : il peut être reconstruit à partir des sources avec la commande ci-dessus. Le périmètre et les limites de la remise sont consignés dans `DELIVERY.md`.
