# Figures et aperçu de la contribution d'Abdelhak

Deux schémas Mermaid originaux expliquent le parcours RAG et les canaux
d'information. Ce sont des illustrations pédagogiques, pas des mesures ni des
captures d'une nouvelle inférence. Les entrées décrites sont synthétiques.

- Auteur : Abdelhak Ait Kadir ; préparation : 14 décembre 2026.
- Base technique : `c717c8a2d90989ddd4faf1fdc36d637b8615c022` ; rapport de départ :
  `5f3237b2e723d3e1b79b02153d7b2085c9cae2a6`.
  Synchronisation de l'assemblage : `8c3b59d9a7fa6e11e528ff759fff2a6c75c56629`.
- Sources : `abdelhak-rag.mmd`, `abdelhak-canaux.mmd` ; références techniques
  détaillées dans `references/abdelhak.tex`.
- Licence : aucun visuel tiers incorporé. Ces créations restent soumises aux
  droits du projet ; aucune licence de redistribution supplémentaire n'est accordée ici.
- Exports : SVG pour réutilisation, PNG pour LaTeX. Mermaid CLI **12.2.0**,
  thème local `mermaid-config.json`, Chrome installé localement, fond blanc.
  Version Mermaid résolue pour ces exports : **12.4.1**.

## Régénérer les diagrammes

Depuis ce dossier, avec Node/npm et Chrome disponibles :

```sh
PUPPETEER_SKIP_DOWNLOAD=true npm install --prefix /tmp/soc-mermaid-tools --no-audit --no-fund @mermaid-js/mermaid-cli@12.2.0 mermaid@12.4.1
# Créer /tmp/mermaid-browser.json avec executablePath vers Chrome et ses options locales.
for name in abdelhak-rag abdelhak-canaux; do
  /tmp/soc-mermaid-tools/node_modules/.bin/mmdc -p /tmp/mermaid-browser.json -c mermaid-config.json -i "$name.mmd" -o "$name.svg" -b white
  /tmp/soc-mermaid-tools/node_modules/.bin/mmdc -p /tmp/mermaid-browser.json -c mermaid-config.json -i "$name.mmd" -o "$name.png" -b white -s 2
done
```

L'installation du moteur nécessite un accès au registre npm ; le rendu utilise
les sources locales. Ne pas ajouter `node_modules` au dépôt.

## Intégration proposée au mainteneur

La contribution est `sections/03-abdelhak-rag.tex`. Dans **une copie** de
`main.tex`, remplacer les deux inclusions `technical/03-rag` et
`technical/04-llm` par cette section. Ne pas conserver les trois chapitres :
cela dupliquerait les explications. La bibliographie inclut déjà les références
d'Abdelhak. Le mainteneur Khalid décide de l'intégration finale ; le fichier
partagé `main.tex` n'est pas modifié par cette contribution.
L'inclusion de `sections/02-anass-connaissances` est conservée dans la
contribution proposée afin de ne pas perdre le paragraphe de provenance d'Anass.
La référence `ch:llm` de l'introduction doit alors pointer vers
`ch:abdelhak-rag` ; le script d'aperçu effectue ce changement dans sa copie.

Pour produire un aperçu complet avec cette substitution uniquement dans un
dossier ignoré, sans toucher au document partagé :

```sh
python3 figures/abdelhak/build-preview.py --tectonic /chemin/vers/tectonic
```

Commande à lancer depuis `docs/report` ; Tectonic 0.17.0 et son cache TeX sont
requis. Sortie : `build/abdelhak-preview/main.pdf`, explicitement marquée comme
aperçu d'intégration. Le plafond de 30 pages et les avertissements de mise en
page/références restent à contrôler. Le build final officiel reste `build.sh`
avec latexmk ; un aperçu Tectonic ne constitue ni validation finale ni accord
d'impression. Aucun PDF ou fichier auxiliaire n'est versionné.
Si le cache TeX est incomplet, ajouter `--fetch-resources` pour autoriser le
téléchargement des seuls fichiers TeX manquants. Dans la copie d'aperçu, les
apostrophes typographiques et tirets longs sont convertis en ponctuation TeX
équivalente pour éviter les glyphes absents de l'encodage Latin Modern utilisé
par Tectonic. Les textes partagés d'origine ne sont pas réécrits.

## Vérification locale du 14 décembre 2026

L'aperçu intégré compte **20 pages physiques**, dont trois pour cette
contribution. Compilation Tectonic réussie ; aucune citation/référence non
résolue, aucun débordement, aucune figure trop grande ni glyphe manquant dans
le journal final. Le PDF a été rendu avec Poppler et inspecté visuellement.
Ruff et le contrôle des espaces Git passent pour les fichiers ajoutés.
Des avertissements non bloquants persistent dans les parties inchangées
(espacement de tableaux et logos PDF 1.7 dans une sortie annoncée 1.5).
La compilation officielle avec latexmk et l'accord collectif final restent
à effectuer par le mainteneur. Aucune inférence n'a été lancée pour ce texte.
