#!/bin/sh
set -eu
cd "$(dirname "$0")"
mkdir -p build
latexmk -pdf -interaction=nonstopmode -halt-on-error -no-shell-escape -outdir=build main.tex > build/compile.txt 2>&1 || { cat build/compile.txt; exit 1; }
pages=$(pdfinfo build/main.pdf | awk '/^Pages:/ {print $2}')
printf 'Physical pages: %s / 30\n' "$pages"
test "$pages" -le 30
if grep -E 'undefined references|Citation .* undefined|Reference .* undefined|Overfull \\hbox|Overfull \\vbox' build/main.log; then
  echo 'FAIL: unresolved references or overflowing layout'; exit 1
fi
echo 'PASS: compilation, page ceiling and reference/layout log checks'
