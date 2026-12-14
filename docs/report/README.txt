MODÈLE LATEX — RAPPORT DE PROJET ENSA AGADIR

Overleaf : créez un projet via « Upload Project » et sélectionnez ce ZIP.
Document principal : main.tex. Compilateur : pdfLaTeX.

Dans main.tex, modifiez le bloc « À personnaliser » : titre, filière,
année universitaire, sept noms et nom de l’encadrant. Le seul chapitre
sert d’exemple ; modifiez-le ou dupliquez-le pour construire votre rapport.
La table des matières et les listes de figures et de tableaux se mettent
à jour automatiquement à la compilation grâce aux commandes \caption.

Complétez les Remerciements, le Résumé et la Bibliographie dans main.tex.
Pour citer une référence, utilisez \cite{ref-exemple} avec la clé de votre
entrée \bibitem. Pour afficher la liste des codes et son exemple,
remplacez \AvecCodesfalse par \AvecCodestrue.

Le PDF images/UIZ-LOGO.pdf fourni est affiché en filigrane sur la page
de garde uniquement. L’opacité se règle dans ensa-a.sty.

En local : extrayez le ZIP puis lancez `latexmk -pdf main.tex` ou lancez
`pdflatex main.tex` deux fois. Conservez ensa-a.sty et le dossier images.

Le fichier images/ENSA-Agadir.png est inclus. Si vous disposez du logo
vectoriel référencé dans le modèle d’origine, placez-le dans le dossier
images sous le nom ENSA-01.pdf : le modèle l’utilisera en priorité.

Style adapté de ensa-a d’Euler Med, avec la palette du fichier fourni.
Source du logo inclus : https://www.wadifapublic.ma/ar/tawjih/ensa-agadir
