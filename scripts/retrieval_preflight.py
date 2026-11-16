"""Record S3-11 blockers and frozen input hashes without running a fake campaign.

Run from the repository root: python scripts/retrieval_preflight.py --output DIR
Exit 2 means the real campaign is blocked; the artifacts are still written.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import importlib.metadata
import json
import platform
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]


def digest(path: Path) -> str:
    """Match the benchmark's existing LF-normalized SHA-256 convention."""
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def inspect(root: Path) -> dict[str, Any]:
    """Keep all manifest cases, including missing or corrupt gold/input records."""
    with (root / "data/benchmark/manifest.csv").open(encoding="utf-8", newline="") as stream:
        cases = list(csv.DictReader(stream))
    gold: dict[str, dict[str, Any]] = {}
    gold_errors: list[dict[str, Any]] = []
    gold_path = root / "data/benchmark/gold-v1.jsonl"
    gold_text = gold_path.read_text(encoding="utf-8") if gold_path.is_file() else ""
    if not gold_path.is_file():
        gold_errors.append({"error": "missing_gold_file"})
    for number, line in enumerate(gold_text.splitlines(), 1):
        try:
            record = json.loads(line)
            if not isinstance(record, dict) or not isinstance(record.get("case_id"), str):
                raise ValueError("Invalid gold record")
            key = record["case_id"]
            if key in gold:
                gold_errors.append({"line": number, "error": "duplicate_gold_id"})
            gold[key] = record
        except (ValueError, KeyError, TypeError):
            gold_errors.append({"line": number, "error": "invalid_gold_record"})
    rows = []
    for case in cases:
        identifier = case["id"]
        record = gold.get(identifier)
        errors = []
        hashes = {}
        for field in ("alert_file", "context_file", "reference_file"):
            path = root / case[field]
            if not path.is_file():
                errors.append("missing_" + field)
            else:
                hashes[case[field]] = digest(path)
        if record is None:
            errors.append("missing_gold")
        elif hashes.get(case["alert_file"]) != record.get("alert_sha256"):
            errors.append("alert_hash_mismatch")
        blockers = ["multi_event_benchmark_adapter_missing", "document_relevance_judgments_missing"]
        if not (root / "data/index/ACTIVE.json").is_file():
            blockers.append("local_index_missing")
        if errors:
            blockers.append("input_integrity_error")
        rows.append(
            {
                "case_id": identifier,
                "status": "blocked",
                "input_errors": errors,
                "input_sha256": hashes,
                "expected_references": None,
                "reference_status": "unjudged",
                "retrieved_references": None,
                "duration_ms": None,
                "recall_at_5": None,
                "blockers": blockers,
            }
        )
    manifest_paths = sorted((root / "data/sources").rglob("manifest.yml"))
    tracked = [
        root / "data/benchmark/manifest.csv",
        root / "data/benchmark/gold-v1.jsonl",
        root / "data/manifest.yml",
        root / "data/sigma/manifest.yml",
        root / "docs/evaluation/protocole-v1.md",
        root / "pyproject.toml",
        root / "docs/evaluation/annotation-guide.md",
        root / "data/indexing/smoke_queries.yml",
        root / "requirements.txt",
        root / "requirements-dev.txt",
        root / "constraints.txt",
        *manifest_paths,
    ]
    # Include uncommitted implementation identities; HEAD alone cannot reproduce this work.
    tracked += sorted((root / "src").rglob("*.py"))
    tracked += [root / "scripts/retrieval_preflight.py"]
    return {
        "status": "blocked",
        "cases": rows,
        "gold_errors": gold_errors,
        "hash_method": "SHA-256 after CRLF to LF normalization (same as gold builder)",
        "duplicate_manifest_ids": sorted(
            {case["id"] for case in cases if sum(row["id"] == case["id"] for row in cases) > 1}
        ),
        "unexpected_gold_ids": sorted(set(gold) - {case["id"] for case in cases}),
        "counts": {
            "manifest": len(cases),
            "gold": len(gold),
            "attempted": 0,
            "judged_document_references": 0,
        },
        "file_sha256": {
            str(path.relative_to(root)).replace("\\", "/"): digest(path)
            for path in tracked
            if path.is_file()
        },
        "orchestrator_file_present": (root / "src/api/triage_orchestrator.py").is_file(),
        "index_directory_present": (root / "data/index").is_dir(),
        "active_index_pointer_present": (root / "data/index/ACTIVE.json").is_file(),
        "sigma_rule_files_present": len(
            [
                path
                for path in (root / "data/sources/sigma").rglob("*.yml")
                if path.name != "manifest.yml"
            ]
        ),
        "attack_artifact_present": (
            root / "data/sources/mitre_attack/v20.0/enterprise-attack.json"
        ).is_file(),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    # Never overwrite a previous run.
    args.output.mkdir(parents=True, exist_ok=False)
    report = inspect(ROOT)
    report["git_commit"] = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True
    ).strip()
    report["git_dirty"] = bool(
        subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT, text=True).strip()
    )
    report["created_at"] = datetime.now(UTC).isoformat()
    report["environment"] = {
        "python": platform.python_version(),
        "platform": platform.system(),
        "machine": platform.machine(),
        "packages": sorted(
            f"{dist.metadata['Name']}=={dist.version}"
            for dist in importlib.metadata.distributions()
        ),
    }
    report["configuration"] = {
        "mode": "preflight_only",
        "top_k": 5,
        "sources": ["attack", "sigma"],
        "repetitions_planned": 3,
        "warmup": 0,
        "automatic_retries": 0,
        "model": None,
        "embedding": None,
        "prompt": None,
    }
    rows = report.pop("cases")
    (args.output / "manifest.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8"
    )
    (args.output / "cases.jsonl").write_text(
        "".join(json.dumps(row, sort_keys=True) + "\n" for row in rows), encoding="utf-8"
    )
    print(
        "Blocked: real Chroma retriever/index integration and adjudicated "
        "document relevance labels are required."
    )
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
