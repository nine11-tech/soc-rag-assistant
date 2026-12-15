"""Manual single-request probe. Never used by the API or offline tests.

Use an already running, isolated localhost model. This tool starts no runtime,
downloads nothing, reads no benchmark answers, and never retries generation.
Stop/recover the dedicated runtime after an uncertain failure before re-running.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from time import monotonic
from typing import Any

import httpx

from api.schemas import BilingualText, Source
from generation.compact import generate_compact_report
from generation.provider import LlamaCppProvider, ProviderError, ProviderSettings, read_strict_json
from generation.report import ReportGenerationError, generate_report
from guardrails.mitre_ids import TechniqueValidator
from guardrails.provenance import check_report_provenance

ROOT = Path(__file__).resolve().parents[1]
MODEL_SHA256 = "3605803b982cb64aead44f6c1b2ae36e3acdb41d8e46c8a94c6533bc4c67e597"


def save(path: Path, value: Any) -> None:
    # Each probe has a new directory. Never replace earlier evidence.
    with path.open("x", encoding="utf-8") as file:
        json.dump(value, file, indent=2, ensure_ascii=False, allow_nan=False)
        file.write("\n")


class RecordingTransport(httpx.AsyncBaseTransport):
    def __init__(self, directory: Path) -> None:
        self.directory = directory
        self.inner = httpx.AsyncHTTPTransport()

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        save(self.directory / "wire-request.json", read_strict_json(await request.aread()))
        response = await self.inner.handle_async_request(request)
        raw = bytearray()
        try:
            async for chunk in response.aiter_raw():
                if len(raw) + len(chunk) > 256 * 1024:
                    raise ProviderError("response_too_large")
                raw.extend(chunk)
        finally:
            await response.aclose()
        (self.directory / "wire-response.bin").write_bytes(raw)
        save(self.directory / "http-status.json", {"status": response.status_code})
        return httpx.Response(response.status_code, headers=response.headers, content=bytes(raw))

    async def aclose(self) -> None:
        await self.inner.aclose()


async def probe(args: argparse.Namespace) -> int:
    input_bytes = args.input.read_bytes()
    data = read_strict_json(input_bytes)
    gaps = [
        BilingualText.model_validate(gap, strict=True) if isinstance(gap, dict) else gap
        for gap in data.get("known_gaps", [])
    ]
    with args.model_file.open("rb") as model_file:
        model_digest = hashlib.file_digest(model_file, "sha256").hexdigest()
    if model_digest != MODEL_SHA256:
        raise ValueError("Model file checksum does not match the Qwen pin")
    corpus = TechniqueValidator.from_pinned_corpus(args.corpus_manifest)
    references = []
    for identifier in data["reference_ids"]:
        technique = corpus.technique(identifier)
        if technique is None:
            raise ValueError("Reference absent from pinned corpus")
        references.append(
            {"type": "attack", "id": identifier, "version": corpus.version, "title": technique.name}
        )
    args.output.mkdir(parents=True, exist_ok=False)
    save(args.output / "input.json", data)
    source_commit = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=ROOT, timeout=10, text=True
    ).strip()
    save(
        args.output / "metadata.json",
        {
            "source_commit": source_commit,
            "source_files": {
                p.relative_to(ROOT).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
                for folder in ("src", "scripts")
                for p in sorted((ROOT / folder).rglob("*.py"))
            },
            "input_sha256": hashlib.sha256(input_bytes).hexdigest(),
            "model_file_sha256": model_digest,
            "loaded_model_identity": "not attested; local file pin only",
            "corpus_sha256": corpus.corpus_sha256,
            "started_at": datetime.now(UTC).isoformat(),
            "strategy": args.strategy,
            "timeout_seconds": 300,
            "max_output_tokens": args.max_tokens,
            "context_selection": "manual synthetic context; not endpoint/dense acceptance",
            "human_review": "pending",
        },
    )
    provider = LlamaCppProvider(
        ProviderSettings(
            provider="llama_cpp",
            base_url="http://127.0.0.1:18080/v1",
            timeout_seconds=300,
            max_output_tokens=args.max_tokens,
        ),
        transport=RecordingTransport(args.output),
    )
    started = monotonic()
    outcome: dict[str, Any] = {"status": "failed"}
    try:
        generate = generate_compact_report if args.strategy == "compact" else generate_report
        report = await generate(
            data["alert"],
            provider=provider,
            corpus=corpus,
            references=references,
            known_gaps=(
                gaps
                if args.strategy == "compact"
                else [gap.en if isinstance(gap, BilingualText) else gap for gap in gaps]
            ),
        )
        save(args.output / "report.json", report.model_dump(mode="json"))
        findings = check_report_provenance(
            report,
            alert=data["alert"],
            references=[
                Source(type="attack", id=r["id"], version=r["version"]) for r in references
            ],
        )
        if findings:
            outcome.update(
                code="provenance_rejected",
                findings=[{"path": f.path, "code": f.code} for f in findings],
            )
        elif any(corpus.check(h.mitre_id) != "valid" for h in report.hypotheses):
            outcome.update(code="mitre_rejected")
        else:
            outcome.update(status="validated_pending_review", abstained=report.abstained)
    except (ProviderError, ReportGenerationError) as error:
        outcome.update(code=error.code)
    finally:
        outcome["elapsed_seconds"] = monotonic() - started
        save(args.output / "result.json", outcome)
    print(json.dumps(outcome))
    return 0 if outcome["status"] == "validated_pending_review" else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--corpus-manifest", type=Path, required=True)
    parser.add_argument("--model-file", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--strategy", choices=("baseline", "compact"), required=True)
    parser.add_argument("--max-tokens", type=int, default=1200)
    return asyncio.run(probe(parser.parse_args()))


if __name__ == "__main__":
    raise SystemExit(main())
