"""Check the proposed S5-01 snapshot offline; this does not approve a freeze."""

from __future__ import annotations

import argparse
import hashlib
import re
import subprocess
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
FREEZE_REQUIREMENTS = frozenset(
    {
        "gold_policy",
        "benchmark_review",
        "scoring_protocol",
        "event_and_context_policy",
        "actual_runtime_and_assets",
        "execution_and_receipt",
        "repeatability",
        "human_approval",
    }
)

MAPPING_PATH = "docs/evaluation/s5-09-evidence-mapping.json"


def check_mapping_identity(candidate: object) -> list[str]:
    """Check the exact committed LF blob and its LF or CRLF working-tree checkout."""
    if not isinstance(candidate, dict):
        return ["missing endpoint_candidate mapping identity"]
    scope = candidate.get("mapping_identity_scope")
    if (
        not isinstance(scope, dict)
        or scope.get("file") != MAPPING_PATH
        or scope.get("byte_convention") != "git_blob_lf"
    ):
        return ["mapping identity must designate the Git LF blob and its repository path"]
    expected = candidate.get("mapping_sha256_exact")
    if not isinstance(expected, str) or not re.fullmatch(r"[0-9a-f]{64}", expected):
        return ["mapping_sha256_exact must be a SHA-256 digest"]
    try:
        blob = subprocess.run(
            ["git", "-C", str(ROOT), "show", f"HEAD:{MAPPING_PATH}"],
            check=True,
            capture_output=True,
            timeout=30,
        ).stdout
        checkout = (ROOT / MAPPING_PATH).read_bytes()
    except (OSError, subprocess.SubprocessError):
        return ["cannot read mapping Git blob or checkout"]
    if b"\r\n" in blob:
        return ["mapping Git blob is not LF-only"]
    errors = []
    if hashlib.sha256(blob).hexdigest() != expected:
        errors.append("hash mismatch: endpoint_candidate.mapping_sha256_exact (Git LF blob)")
    if checkout not in (blob, blob.replace(b"\n", b"\r\n")):
        errors.append("mapping checkout differs from the Git blob and its CRLF checkout")
    return errors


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
        errors.extend(check_mapping_identity(data.get("endpoint_candidate")))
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
        requirements = data.get("freeze_requirements")
        if not isinstance(requirements, dict):
            errors.append("freeze_requirements must be a mapping")
        else:
            for name in sorted(FREEZE_REQUIREMENTS):
                item = requirements.get(name)
                if not isinstance(item, dict) or any(
                    not isinstance(item.get(field), str) or not item[field].strip()
                    for field in ("status", "owner", "evidence")
                ):
                    errors.append(f"invalid freeze requirement: {name}")
    except (OSError, ValueError, TypeError, yaml.YAMLError) as exc:
        errors.append(f"invalid manifest: {exc}")
    return errors


def freeze_blockers(path: Path) -> list[str]:
    """Report outstanding requirements; never certify human or run evidence."""
    errors = check(path)
    if errors:
        return [f"structural: {error}" for error in errors]
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    requirements = data["freeze_requirements"]
    blockers = [
        f"{name}: {requirements[name]['status']} (owner: {requirements[name]['owner']}; "
        f"evidence: {requirements[name]['evidence']})"
        for name in sorted(FREEZE_REQUIREMENTS)
        if requirements[name]["status"] != "verified"
    ]
    blockers.append("human approvals and reproducibility evidence require independent verification")
    return blockers


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "manifest", nargs="?", type=Path, default=ROOT / "reports/eval-manifest.yml"
    )
    parser.add_argument(
        "--check-freeze-readiness",
        action="store_true",
        help="report blockers; offline checks never certify human approval or repeatability",
    )
    args = parser.parse_args()
    errors = freeze_blockers(args.manifest) if args.check_freeze_readiness else check(args.manifest)
    if errors:
        for error in errors:
            print(f"FAIL: {error}")
        return 1
    print("PASS: proposed snapshot structurally valid; freeze readiness was not established")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
