"""S4-13 offline readiness snapshot. Never start services or submit model calls.

Run from the repository root: python -m scripts.latency_alpha [--output NEW_DIR]
Exit 2 means the real campaign is blocked, not that a latency was measured.
"""

from __future__ import annotations

import argparse
import csv
import importlib.metadata
import json
import platform
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from observability.latency import render_summary, summarize
from scripts.retrieval_preflight import digest

ROOT = Path(__file__).resolve().parents[1]
CASES = dict(
    zip(
        ("SC-01", "SC-02", "SC-03", "SC-04", "SC-05"),
        ("BM-001", "BM-005", "BM-009", "BM-013", "BM-017"),
        strict=True,
    )
)
IDENTITY_FILES = (
    "data/benchmark/manifest.csv",
    "docs/scenarios/catalogue-scenarios.md",
    "data/manifest.yml",
    "data/sigma/manifest.yml",
    "pyproject.toml",
    "requirements.txt",
    "requirements-dev.txt",
    "constraints.txt",
    "src/api/main.py",
    "src/api/pipeline.py",
    "src/api/triage_orchestrator.py",
    "src/api/settings.py",
    "src/generation/provider.py",
    "src/generation/report.py",
    "src/generation/prompts/report.py",
    "src/guardrails/mitre_ids.py",
    "src/guardrails/provenance.py",
    "src/observability/tracing.py",
    "src/observability/latency.py",
    "scripts/latency_alpha.py",
)


def inspect(root: Path) -> dict[str, Any]:
    """Freeze synthetic inputs and detect local prerequisites without importing API engines.

    File presence never certifies endpoint runtime readiness. A reviewed
    multi-event adapter and server-side timing capture are still required.
    """
    with (root / "data/benchmark/manifest.csv").open(encoding="utf-8", newline="") as stream:
        manifest = list(csv.DictReader(stream))
    cases: list[dict[str, Any]] = []
    for scenario, case_id in CASES.items():
        matches = [row for row in manifest if row["id"] == case_id]
        path = root / f"data/benchmark/alerts/{case_id}.json"
        errors = []
        if len(matches) != 1 or matches[0].get("scenario") != scenario:
            errors.append("manifest_case_mismatch")
        elif matches[0].get("source_type") != "synthetic":
            errors.append("non_synthetic_input")
        event_count = None
        if not path.is_file():
            errors.append("missing_input")
        else:
            try:
                payload = json.loads(path.read_text(encoding="utf-8"))
                if (
                    not isinstance(payload, list)
                    or not payload
                    or not all(isinstance(e, dict) for e in payload)
                ):
                    raise ValueError
                event_count = len(payload)
            except (ValueError, UnicodeError):
                errors.append("invalid_event_batch")
        cases.append(
            {
                "scenario": scenario,
                "case_id": case_id,
                "input_file": path.relative_to(root).as_posix(),
                "input_sha256": digest(path) if path.is_file() else None,
                "event_count": event_count,
                "input_errors": errors,
                "status": "blocked",
                "attempted": 0,
                "duration_ms": None,
            }
        )
    availability = {
        "s4_07_file_present": (root / "src/api/analyze.py").is_file(),
        "triage_library_present": (root / "src/api/triage_orchestrator.py").is_file(),
        "generation_library_present": (root / "src/generation/report.py").is_file(),
        "active_index_present": (root / "data/index/ACTIVE.json").is_file(),
        "attack_export_present": (
            root / "data/sources/mitre_attack/v20.0/enterprise-attack.json"
        ).is_file(),
        "runtime_probed": False,
        "in_process_stage_adapter_implemented": False,
    }
    blockers = [
        "in_process_stage_adapter_missing",
        "multi_event_adapter_missing",
    ]
    if not availability["active_index_present"]:
        blockers.append("local_index_missing")
    if not availability["attack_export_present"]:
        blockers.append("local_attack_export_missing")
    if any(case["input_errors"] for case in cases):
        blockers.append("input_integrity_error")
    identities = [root / name for name in IDENTITY_FILES]
    identities += [root / case["input_file"] for case in cases]
    identities += sorted((root / "src").rglob("*.py"))
    identities += sorted((root / "data/sources").rglob("manifest.yml"))
    packages: dict[str, str | None] = {}
    for name in ("pydantic", "httpx", "chromadb", "tokenizers", "pytest", "ruff", "mypy"):
        try:
            packages[name] = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            packages[name] = None
    return {
        "schema_version": 1,
        "status": "blocked",
        "mode": "preflight_only",
        "created_at": datetime.now(UTC).isoformat(),
        "availability": availability,
        "blockers": blockers,
        "cases": cases,
        "counts": {
            "scenarios": 5,
            "planned_attempts": 20,
            "attempted": 0,
            "errors": 0,
            "timeouts": 0,
        },
        "configuration": {
            "scope": "planned_in_process_analysis_through_json",
            "first_calls_per_scenario": 1,
            "warm_calls_per_scenario": 3,
            "concurrency": 1,
            "automatic_retries": 0,
            "top_k": 5,
            "sources": ["attack", "sigma"],
            "language": "both",
            "outer_timeout_seconds": 30.0,
            "provider_timeout_seconds": 25.0,
            "max_output_tokens": 2048,
            "temperature": 0.0,
            "seed": 42,
            "runtime_context_tokens": 4096,
            "runtime_slots": 1,
            "model_artifact_sha256": None,
            "runtime_image_digest": None,
            "index_identity": None,
            "hardware_details": None,
            "configuration_status": "planned_not_applied",
            "initialization_ms": None,
        },
        "environment": {
            "python": platform.python_version(),
            "system": platform.system(),
            "machine": platform.machine(),
            "packages": packages,
        },
        "hash_method": "SHA-256 after CRLF to LF normalization (existing benchmark convention)",
        "file_sha256": {
            path.relative_to(root).as_posix(): digest(path) for path in identities if path.is_file()
        },
    }


def write_preflight(output: Path, manifest: dict[str, Any]) -> None:
    """Exclusive directory reservation preserves every previous campaign."""
    output.mkdir(parents=True, exist_ok=False)
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    (output / "attempts.jsonl").write_text("", encoding="utf-8")
    planned = [
        {
            "scenario": case["scenario"],
            "phase": phase,
            "mode": "real",
            "status": "blocked",
            "attempted_events": 0,
        }
        for case in manifest["cases"]
        for phase in ("first_call", "warm", "warm", "warm")
    ]
    (output / "summary.json").write_text(
        json.dumps(summarize(planned, mode="real"), indent=2) + "\n", encoding="utf-8"
    )
    (output / "summary.md").write_text(render_summary(planned, mode="real"), encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    output = args.output or ROOT / "artifacts/latency" / (
        datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid4().hex
    )
    manifest = inspect(ROOT)
    manifest["git_commit"] = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True
    ).strip()
    manifest["git_dirty"] = bool(
        subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT, text=True).strip()
    )
    try:
        write_preflight(output, manifest)
    except FileExistsError:
        parser.error("Output already exists; choose a new campaign directory")
    print(
        "Blocked: a reviewed multi-event adapter and server-side timing are required. "
        "No analysis calls made."
    )
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
