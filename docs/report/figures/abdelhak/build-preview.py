"""Build an integration preview without changing the maintainer's main.tex."""

import argparse
import shutil
import subprocess
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tectonic", default="tectonic")
    parser.add_argument(
        "--fetch-resources",
        action="store_true",
        help="Allow Tectonic to download missing TeX resources.",
    )
    args = parser.parse_args()
    report = Path(__file__).resolve().parents[2]
    staging = report / "build" / "abdelhak-preview-src"
    output = report / "build" / "abdelhak-preview"
    staging.mkdir(parents=True, exist_ok=True)
    output.mkdir(parents=True, exist_ok=True)
    for name in ("frontmatter", "technical", "sections", "references", "figures", "images"):
        shutil.copytree(report / name, staging / name, dirs_exist_ok=True)
    shutil.copy2(report / "ensa-a.sty", staging / "ensa-a.sty")
    source = (report / "main.tex").read_text()
    original = "\\input{technical/03-rag}\n\\input{technical/04-llm}"
    if source.count(original) != 1:
        raise SystemExit("Main layout changed; ask the report maintainer to review integration.")
    source = source.replace(original, "\\input{sections/03-abdelhak-rag}")
    introduction = staging / "technical" / "01-introduction.tex"
    introduction.write_text(
        introduction.read_text().replace("\\ref{ch:llm}", "\\ref{ch:abdelhak-rag}")
    )
    source = source.replace(
        "\\begin{document}",
        "\\renewcommand{\\TitreProjet}{APERÇU D'INTÉGRATION\\\\"
        "\\Large Contribution Data/ML --- Abdelhak}\n\\begin{document}",
        1,
    )
    (staging / "main.tex").write_text(source)
    # Tectonic's legacy Latin Modern encoding lacks a few Unicode punctuation
    # glyphs. Use equivalent TeX punctuation in the preview copy only.
    for tex_file in staging.rglob("*.tex"):
        text = tex_file.read_text()
        tex_file.write_text(text.replace("\u2019", "'").replace("\u2014", "---"))
    subprocess.run(
        [
            args.tectonic,
            *([] if args.fetch_resources else ["--only-cached"]),
            "--keep-logs",
            "--keep-intermediates",
            "--outdir",
            str(output),
            "main.tex",
        ],
        cwd=staging,
        check=True,
    )
    print(f"Preview only; tracked main.tex unchanged: {output / 'main.pdf'}")


if __name__ == "__main__":
    main()
