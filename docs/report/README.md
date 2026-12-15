# Rapport académique SOC RAG Assistant

**Version finalisée pour remise, 15 décembre 2026.** Description applicative fondée sur `c717c8a`. Filière SITCN, ENSA Agadir ; noms et encadrant Aimad Qazdar confirmés par Khalid. Aucun modèle entraîné par l'équipe : chaîne RAG sur modèles préentraînés. La finalisation éditoriale ne transforme pas les résultats provisoires en métriques validées.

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

Le document assemblé par `main.tex` utilise les chapitres de `technical/`, les parties Khalid, Abdelhak et Abdelaziz, ainsi que la partie Chaoui appelée depuis le chapitre de déploiement. La provenance vérifiée par Anass est incluse dans la partie Abdelhak. Les fichiers d'auteur `sections/05` et `06` restent des brouillons jusqu'à leur validation et insertion. Les schémas TikZ et Mermaid décrivent la pile Docker, le RAG, les canaux d'information et le parcours analyste. Les anciens chapitres RAG et LLM restent dans les sources mais ne sont pas assemblés. Les références associent littérature primaire et sources versionnées du projet.

## Modèle fourni

`ensa-a.sty`, `images/` et `README.txt` proviennent du ZIP fourni ; style **adapté de ensa-a d'Euler Med**. Le README d'origine est conservé. Les empreintes originales et l'absence de licence explicite dans le ZIP sont consignées dans [template-provenance.json](template-provenance.json). Les logos PDF sont des sources, pas des rapports générés. Garde et palette conservées ; structure modularisée, numérotation de sections et espacement adaptés sobrement sans réduire la police de 11pt ni les marges de 2 cm.

La [PR #171 d'Anass](https://github.com/nine11-tech/soc-rag-assistant/pull/171) gère les supports release et jury. Cette branche ne les modifie pas. Aucun PDF généré n'est commité par les auteurs. Le périmètre de remise confirmé par Khalid est consigné dans `DELIVERY.md`.
