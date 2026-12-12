"""Check the proposed S5-01 snapshot offline; this does not approve a freeze."""

from __future__ import annotations

import argparse
import hashlib
import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def check(path: Path) -> list[str]:
    errors: list[str] = []
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return ["manifest must be a mapping"]
        if data.get("status") != "proposed":
            errors.append("only proposed status is supported; approval is a separate process")
        if not re.fullmatch(r"[0-9a-f]{40}", str(data.get("code_commit", ""))):
            errors.append("code_commit must be a full Git SHA")
        cases = data.get("cases")
        if (
            not isinstance(cases, list)
            or not all(isinstance(c, dict) for c in cases)
            or [c.get("id") for c in cases] != [f"BM-{i:03}" for i in range(1, 21)]
        ):
            errors.append("cases must contain BM-001 through BM-020 in order")
        files = data.get("files")
        if not isinstance(files, dict) or not files:
            return [*errors, "files must be a nonempty mapping"]
        required = {
            "data/benchmark/manifest.csv",
            "data/benchmark/gold-v1.jsonl",
            "data/manifest.yml",
            "data/sigma/manifest.yml",
            "docs/evaluation/protocole-evaluation.md",
            "src/api/schemas.py",
            "src/generation/compact.py",
            "requirements.txt",
            "constraints.txt",
        }
        if isinstance(cases, list):
            for case in cases:
                if not isinstance(case, dict) or set(case) != {
                    "id",
                    "alert",
                    "context",
                    "reference",
                }:
                    errors.append("each case requires id, alert, context and reference")
                    continue
                for kind in ("alert", "context", "reference"):
                    if isinstance(case[kind], str):
                        required.add(case[kind])
                        suffix = "md" if kind == "reference" else "json"
                        directory = {
                            "alert": "alerts",
                            "context": "context",
                            "reference": "reference",
                        }[kind]
                        if case[kind] != f"data/benchmark/{directory}/{case['id']}.{suffix}":
                            errors.append(f"incorrect {kind} path for {case['id']}")
                    else:
                        errors.append(f"invalid {kind} path")
        for missing in sorted(required - files.keys()):
            errors.append(f"missing file identity: {missing}")
        for name, digest in files.items():
            if not isinstance(name, str) or not isinstance(digest, str):
                errors.append("file paths and digests must be strings")
                continue
            target = (ROOT / name).resolve()
            if not target.is_relative_to(ROOT) or not target.is_file():
                errors.append(f"missing or unsafe file: {name}")
                continue
            actual = hashlib.sha256(target.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
            if actual != digest:
                errors.append(f"hash mismatch: {name}")
        for key in ("benchmark", "corpus", "runtime", "scoring", "run", "approvals"):
            if not isinstance(data.get(key), dict) or not data[key]:
                errors.append(f"missing section: {key}")
        required_fields = {
            "corpus": {
                "attack_version",
                "attack_release_sha256",
                "sigma_revision",
                "index_identity",
            },
            "runtime": {
                "provider",
                "model",
                "model_sha256",
                "generation_strategy",
                "retrieval_parameters",
            },
            "scoring": {"protocol", "legacy_policy", "denominator_abstention_and_exclusions"},
            "run": {"state", "command", "storage", "receipt"},
            "approvals": {"legacy_policy", "benchmark_second_review", "reproducibility"},
        }
        for section, fields in required_fields.items():
            if isinstance(data.get(section), dict):
                for field in sorted(fields - data[section].keys()):
                    errors.append(f"missing field: {section}.{field}")
    except (OSError, ValueError, TypeError, yaml.YAMLError) as exc:
        errors.append(f"invalid manifest: {exc}")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "manifest", nargs="?", type=Path, default=ROOT / "reports/eval-manifest.yml"
    )
    args = parser.parse_args()
    errors = check(args.manifest)
    if errors:
        for error in errors:
            print(f"FAIL: {error}")
        return 1
    print("PASS: proposed snapshot files and hashes; this is not freeze approval")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
