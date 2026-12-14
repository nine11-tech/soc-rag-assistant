#!/usr/bin/env bash
# Copy the extracted MiniLM ONNX cache from ChromaDB's default cache to the
# real deployment cache, then verify the copy. Nothing is ever deleted.
set -euo pipefail

usage() {
    cat <<'USAGE'
Usage: scripts/copy_minilm_cache.sh [--help]

Copies the extracted MiniLM "onnx" directory left by the index build in
ChromaDB's default cache to the real deployment cache, then checks the copy
with diff -r and sha256sum -c on the six required files.

Refuses an existing destination "onnx" directory: move it aside yourself,
then rerun. Nothing is deleted automatically.

Environment overrides (defaults shown):
  MINILM_SOURCE_DIR  $HOME/.cache/chroma/onnx_models/all-MiniLM-L6-v2
  MINILM_DEST_DIR    $HOME/.cache/soc-rag-assistant/chroma/onnx_models/all-MiniLM-L6-v2

Prints "MiniLM cache copied and verified" and exits 0 on success. On any
failure it prints a "Stop:" line and exits non-zero, so a command chained
after it with && does not run.
USAGE
}

case "${1:-}" in
    -h|--help) usage; exit 0 ;;
    "") ;;
    *) usage >&2; exit 2 ;;
esac

# Any non-zero exit after this point prints the Stop line once.
trap 'status=$?; if [ "$status" -ne 0 ]; then echo "Stop: MiniLM cache not verified; do not run later steps" >&2; fi' EXIT

src="${MINILM_SOURCE_DIR:-$HOME/.cache/chroma/onnx_models/all-MiniLM-L6-v2}"
dest="${MINILM_DEST_DIR:-$HOME/.cache/soc-rag-assistant/chroma/onnx_models/all-MiniLM-L6-v2}"
files=(config.json model.onnx special_tokens_map.json tokenizer_config.json tokenizer.json vocab.txt)

if [ -e "$dest/onnx" ]; then
    echo "Refusing: $dest/onnx exists. Move it aside, then rerun this script." >&2
    exit 1
fi
# Check the source before creating anything, so a bad source leaves no partial copy.
for name in "${files[@]}"; do
    if [ ! -f "$src/onnx/$name" ]; then
        echo "Missing source file: $src/onnx/$name" >&2
        exit 1
    fi
done

mkdir -p "$dest"
cp -R "$src/onnx" "$dest/"
# Any extra, missing or different file fails here.
diff -r "$src/onnx" "$dest/onnx"
# Hash the six required files in the source, check them in the destination.
sums=$(cd "$src/onnx" && sha256sum "${files[@]}")
printf '%s\n' "$sums" | (cd "$dest/onnx" && sha256sum -c -)
echo "MiniLM cache copied and verified"
