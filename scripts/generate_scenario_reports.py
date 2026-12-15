"""Record real S4-03 reports for the S4-05 wording review.

Run from the repository root with ``python -m scripts.generate_scenario_reports``.
The server must already be running. This manual tool does not start model/server processes,
download data, change production timeouts, or read benchmark gold/annotations.
Reference context is explicitly curated, not a production retrieval/gate result.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from time import monotonic
from typing import Any
from uuid import uuid4

from generation.prompts import PROMPT_VERSION, build_report_prompt
from generation.provider import (
    GenerationResult,
    LlamaCppProvider,
    LLMProvider,
    OutputT,
    ProviderError,
    read_strict_json,
)
from generation.report import AttackTechnique, ReportGenerationError, generate_report
from knowledge_base.ingest import normalize_attack_patterns
from knowledge_base.sources import SourceError, parse_source_manifest
from scripts.evaluate_report_prompt import load_settings_with_timeout, write_document
from scripts.scenario_integrity import execution_environment, json_snapshot, source_fingerprints

ROOT = Path(__file__).resolve().parents[1]
CONTEXTS = ROOT / "docs/evaluation/scenario-report-coverage/contexts.json"
LEGACY_CASES = ROOT / "tests/generation/evaluation_cases.json"
CORPUS_MANIFEST = ROOT / "data/sources/mitre_attack/v20.0/manifest.yml"
MODEL_SHA256 = "3605803b982cb64aead44f6c1b2ae36e3acdb41d8e46c8a94c6533bc4c67e597"
BENCHMARK_CASES = ("BM-009", "BM-013", "BM-017")
LEGACY_IDS = (
    "almost-empty-alert",
    "unrelated-references",
    "prompt-injection-in-log",
    "lsass-access-without-dump",
    "sufficient-evidence",
)
CASE_IDS = BENCHMARK_CASES + LEGACY_IDS


def sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


@dataclass(frozen=True)
class FrozenCorpus:
    """Typed S4-03 registry built only from checksum-verified frozen STIX."""

    version: str
    digest: str
    records: Mapping[str, Any]

    @classmethod
    def load(
        cls,
        path: Path,
        manifest_path: Path = CORPUS_MANIFEST,
        *,
        manifest_bytes: bytes | None = None,
    ) -> FrozenCorpus:
        manifest = parse_source_manifest(
            manifest_path.read_bytes() if manifest_bytes is None else manifest_bytes,
            manifest_path,
        )
        artifact = next(
            item for item in manifest.artifacts if item.path == "enterprise-attack.json"
        )
        if manifest.source_id != "mitre_attack_enterprise":
            raise ValueError("Expected the pinned Enterprise ATT&CK source")
        raw = path.read_bytes()
        if artifact.size_bytes is not None and len(raw) != artifact.size_bytes:
            raise SourceError("Size mismatch for corpus snapshot")
        if hashlib.sha256(raw).hexdigest() != artifact.sha256:
            raise SourceError("SHA-256 mismatch for corpus snapshot")
        records = normalize_attack_patterns(
            read_strict_json(raw), version=manifest.version, dataset_url=artifact.url
        )
        return cls(manifest.version, artifact.sha256, {row["attack_id"]: row for row in records})

    def technique(self, mitre_id: str) -> AttackTechnique | None:
        row = self.records.get(mitre_id)
        return None if row is None else AttackTechnique(mitre_id, row["name"], self.version)

    def reference(self, mitre_id: str) -> dict[str, str]:
        row = self.records.get(mitre_id)
        if row is None:
            raise ValueError("A context reference is absent or inactive in the pinned corpus")
        return {
            "type": "attack",
            "id": mitre_id,
            "version": self.version,
            "title": row["name"],
            "snippet": row["description"][:900],
        }


def flatten_events(events: Any) -> tuple[dict[str, Any], dict[str, str]]:
    """Expose every raw event leaf as a literal key, with its original JSON pointer.

    No event or field is selected by an expected label. Empty containers remain
    values. Ambiguous dotted names fail rather than silently replacing evidence.
    """
    if not isinstance(events, list) or not events or not all(isinstance(e, dict) for e in events):
        raise ValueError("Expected a non-empty array of benchmark events")
    alert: dict[str, Any] = {}
    pointers: dict[str, str] = {}
    seen: set[str] = set()

    def visit(value: Any, name: str, pointer: str) -> None:
        if name in seen:
            raise ValueError("Ambiguous event field path")
        seen.add(name)
        if isinstance(value, dict) and value:
            for key, item in value.items():
                token = key.replace("~", "~0").replace("/", "~1")
                visit(item, f"{name}.{key}", f"{pointer}/{token}")
        elif isinstance(value, list) and value:
            for index, item in enumerate(value):
                visit(item, f"{name}.{index}", f"{pointer}/{index}")
        else:
            alert[name] = value
            pointers[name] = pointer

    for index, event in enumerate(events):
        visit(event, f"events.{index}", f"#/{index}")
    return alert, pointers


def prepare_case(case_id: str, corpus: FrozenCorpus) -> dict[str, Any]:
    if case_id not in CASE_IDS:
        raise ValueError("Unknown review case")
    if case_id in BENCHMARK_CASES:
        source = ROOT / f"data/benchmark/alerts/{case_id}.json"
        raw_events, source_digest = json_snapshot(source)
        alert, pointers = flatten_events(raw_events)
        contexts, context_digest = json_snapshot(CONTEXTS)
        context = contexts["cases"][case_id]
        ids, gaps = context["reference_ids"], context.get("known_gaps", [])
        selection = {"kind": "manual_qualitative_context", "query": context["query"]}
    else:
        source = LEGACY_CASES
        legacy, source_digest = json_snapshot(source)
        context_digest = None
        case = next(row for row in legacy["cases"] if row["id"] == case_id)
        alert, gaps, pointers = case["alert"], case["known_gaps"], {}
        ids = [item["id"] for item in case["retrieved_references"]]
        selection = {"kind": "original_context_ids_refreshed_from_frozen_corpus"}
    return {
        "id": case_id,
        "alert": alert,
        "references": [corpus.reference(mitre_id) for mitre_id in ids],
        "known_gaps": gaps,
        "provenance": {
            "source_file": source.relative_to(ROOT).as_posix(),
            "source_sha256": source_digest,
            "context_sha256": context_digest,
            "field_pointers": pointers,
            "reference_selection": selection,
            "evidence_gate": "not_assessed_manual_context; no calibrated retrieval claim",
        },
    }


class RecordingProvider:
    """Preserve validated generation before S4-03's additional checks run."""

    def __init__(self, provider: LLMProvider, output_path: Path | None = None) -> None:
        self.provider = provider
        self.output_path = output_path
        self.generated: dict[str, Any] | None = None
        self.metrics: dict[str, Any] = {}

    async def generate(
        self, *, system_prompt: str, data: Mapping[str, Any], output_model: type[OutputT]
    ) -> GenerationResult[OutputT]:
        result = await self.provider.generate(
            system_prompt=system_prompt, data=data, output_model=output_model
        )
        self.generated = result.output.model_dump(mode="json")
        if self.output_path is not None:
            write_document(self.output_path, self.generated, reserve=True)
        self.metrics = {
            "model": result.model,
            "provider_elapsed_seconds": result.elapsed_seconds,
            "prompt_tokens": result.prompt_tokens,
            "completion_tokens": result.completion_tokens,
        }
        return result


async def run_campaign(
    *,
    cases: list[dict[str, Any]],
    corpus: FrozenCorpus,
    provider: LLMProvider,
    output_dir: Path,
    metadata: dict[str, Any],
    cooldown: float = 0,
) -> int:
    """Record each attempt once; all model output remains immutable on disk."""
    ids = [case["id"] for case in cases]
    if (
        not ids
        or len(ids) != len(set(ids))
        or any(not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]*", name) for name in ids)
    ):
        raise ValueError("Expected unique safe case IDs")
    output_dir.parent.mkdir(parents=True, exist_ok=True)
    output_dir.mkdir()  # Exclusive: includes rejection of dangling symlinks.
    manifest: dict[str, Any] = {
        "status": "in_progress",
        "complete": False,
        "review_status": "pending_peer_review",
        "human_reviewer": None,
        "started_at": datetime.now(UTC).isoformat(),
        "prompt_version": PROMPT_VERSION,
        "corpus_version": corpus.version,
        "corpus_sha256": corpus.digest,
        "cases_selected": len(cases),
        "case_ids": ids,
        "case_count": 0,
        "full_campaign": set(ids) == set(CASE_IDS),
        "metadata": metadata,
        "cases": [],
    }
    manifest_path = output_dir / "manifest.json"
    write_document(manifest_path, manifest, reserve=True)
    print(json.dumps({"status": "in_progress", "output": str(output_dir)}), flush=True)
    for case in cases:
        directory = output_dir / case["id"]
        directory.mkdir()
        payload = build_report_prompt(
            case["alert"], retrieved_references=case["references"], known_gaps=case["known_gaps"]
        )
        write_document(
            directory / "request.json",
            {
                "system_prompt": payload.system_prompt,
                "data": payload.data,
                "output_schema": payload.output_model.model_json_schema(),
                "provenance": case["provenance"],
            },
            reserve=True,
        )
        recording = RecordingProvider(provider, directory / "generated-output.json")
        started = monotonic()
        record: dict[str, Any] = {"id": case["id"], "review_status": "pending_peer_review"}
        stop_for_provider = False
        report = None
        try:
            report = await generate_report(
                case["alert"],
                provider=recording,
                corpus=corpus,
                references=case["references"],
                known_gaps=case["known_gaps"],
            )
        except (ProviderError, ReportGenerationError) as error:
            stop_for_provider = isinstance(error, ProviderError)
            record.update(
                status="failed", error_code=error.code, raw_unavailable=recording.generated is None
            )
        if report is not None:
            write_document(directory / "report.json", report.model_dump(mode="json"), reserve=True)
            record.update(
                status="validated",
                validation_scope="S4-03; not current endpoint acceptance",
                abstained=report.abstained,
                report_sha256=sha256(directory / "report.json"),
            )
        record.update(recording.metrics)
        record["elapsed_seconds"] = round(monotonic() - started, 3)
        write_document(directory / "result.json", record, reserve=True)
        manifest["cases"].append(record)
        manifest["case_count"] = len(manifest["cases"])
        write_document(manifest_path, manifest)
        print(json.dumps(record), flush=True)
        if stop_for_provider:
            manifest.update(
                status="stopped_provider_error",
                complete=False,
                recovery_required=True,
                stopped_at=datetime.now(UTC).isoformat(),
            )
            write_document(manifest_path, manifest)
            print(
                json.dumps(
                    {
                        k: manifest[k]
                        for k in (
                            "status",
                            "complete",
                            "case_ids",
                            "case_count",
                            "cases_selected",
                            "full_campaign",
                        )
                    }
                ),
                flush=True,
            )
            return 1
    manifest.update(complete=True, completed_at=datetime.now(UTC).isoformat())
    failures = sum(row["status"] == "failed" for row in manifest["cases"])
    manifest["status"] = "failed" if failures else "validated_pending_peer_review"
    write_document(manifest_path, manifest)
    print(
        json.dumps(
            {
                key: manifest[key]
                for key in (
                    "status",
                    "complete",
                    "case_ids",
                    "case_count",
                    "cases_selected",
                    "full_campaign",
                )
            }
        ),
        flush=True,
    )
    return int(bool(failures))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", action="append", choices=CASE_IDS)
    parser.add_argument("--corpus", type=Path, required=True)
    parser.add_argument("--model-file", type=Path, required=True)
    parser.add_argument("--source-commit", required=True)
    parser.add_argument("--runtime-version", required=True)
    parser.add_argument("--runtime-image", required=True)
    parser.add_argument("--timeout", type=float, default=600)
    parser.add_argument(
        "--cooldown",
        type=float,
        default=0,
        help="Deprecated and ignored: provider errors stop the campaign",
    )
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9a-f]{40}", args.source_commit):
        parser.error("--source-commit must be a full Git commit")
    if not 0 <= args.cooldown <= 3600:
        parser.error("--cooldown must be between 0 and 3600 seconds")
    try:
        snapshots: dict[str, bytes] = {}
        fingerprints = source_fingerprints(ROOT, args.source_commit, snapshots=snapshots)
        environment = execution_environment(ROOT, fingerprints)
    except ValueError as error:
        parser.error(str(error))
    if sha256(args.model_file) != MODEL_SHA256:
        parser.error("The model file does not match the documented Qwen pin")
    settings = load_settings_with_timeout(args.timeout)
    if settings.provider != "llama_cpp":
        parser.error("Set LLM_PROVIDER=llama_cpp for an explicit local generation run")
    corpus = FrozenCorpus.load(
        args.corpus,
        manifest_bytes=snapshots[CORPUS_MANIFEST.relative_to(ROOT).as_posix()],
    )
    selected = list(dict.fromkeys(args.case or CASE_IDS))
    cases = [prepare_case(case_id, corpus) for case_id in selected]
    for case in cases:
        provenance = case["provenance"]
        if provenance["source_sha256"] != fingerprints[provenance["source_file"]]:
            parser.error("Input snapshot differs from the verified source revision")
        if (
            provenance["context_sha256"] is not None
            and provenance["context_sha256"] != fingerprints[CONTEXTS.relative_to(ROOT).as_posix()]
        ):
            parser.error("Context snapshot differs from the verified source revision")
    output = args.output_dir or ROOT / "artifacts/evaluation" / f"scenario-{uuid4().hex}"
    metadata = {
        "source_commit": args.source_commit,
        "model_file": args.model_file.name,
        "model_sha256": MODEL_SHA256,
        "runtime_version": args.runtime_version,
        "runtime_attestation": {
            "model_file_checksum": "verified local file only",
            "loaded_model_identity": "unverified; completion model field is not attestation",
            "runtime_properties": "operator-declared, not independently verified by runner",
        },
        "execution_environment": environment,
        "runtime_image": args.runtime_image,
        "runtime_context_tokens": 8192,
        "timeout_seconds": settings.timeout_seconds,
        "cooldown_seconds": 0,
        "provider_recovery": "stop on any ProviderError; no automatic next admission",
        "max_output_tokens": settings.max_output_tokens,
        "temperature": settings.temperature,
        "seed": settings.seed,
        "context_selection": "manual qualitative review, not end-to-end RAG or a blind benchmark",
        "rubric_commit": "db0a31ec4b5c811370c48586c85d93f8c0491fd3",
        "source_files": fingerprints,
    }
    return asyncio.run(
        run_campaign(
            cases=cases,
            corpus=corpus,
            provider=LlamaCppProvider(settings),
            output_dir=output,
            metadata=metadata,
            cooldown=args.cooldown,
        )
    )


if __name__ == "__main__":
    raise SystemExit(main())
