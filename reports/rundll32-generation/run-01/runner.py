"""One manual native generation replay of a preserved context; never an endpoint benchmark."""

import argparse
import asyncio
import hashlib
import importlib.metadata
import json
import platform
import subprocess
import sys
from pathlib import Path
from time import monotonic

import httpx
from generation.compact import COMPACT_VERSION, generate_compact_report
from guardrails.mitre_ids import TechniqueValidator
from guardrails.provenance import check_report_provenance

from api.pipeline import hash_alert
from api.schemas import IncidentReport, Source
from generation.provider import LlamaCppProvider, ProviderSettings, read_strict_json
from generation.report import _flatten_alert


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def write(path, raw):
    with path.open("xb") as stream:
        stream.write(raw)


def record(path, value):
    write(path, (json.dumps(value, ensure_ascii=True, indent=2, allow_nan=False) + "\n").encode())


def blob(root, commit, name):
    return subprocess.run(
        ["git", "-C", str(root), "show", f"{commit}:{name}"],
        check=True,
        capture_output=True,
        timeout=10,
    ).stdout


class Capture(httpx.AsyncBaseTransport):
    """Real HTTP with one count and one completion maximum, and bounded byte capture."""

    def __init__(self, output):
        self.output = output
        self.inner = httpx.AsyncHTTPTransport(retries=0)
        self.paths = []
        self.requests = []

    async def handle_async_request(self, request):
        expected = ["/v1/chat/completions/input_tokens", "/v1/chat/completions"]
        assert len(self.paths) < 2 and request.url.path == expected[len(self.paths)]
        assert request.method == "POST" and request.url.host == "127.0.0.1"
        label = "count" if not self.paths else "completion"
        self.paths.append(request.url.path)
        self.requests.append(request.content)
        write(self.output / f"native-{label}-request.json", request.content)
        response = await self.inner.handle_async_request(request)
        raw = bytearray()
        try:
            assert response.headers.get("Content-Encoding", "identity").lower() == "identity"
            async for chunk in response.aiter_raw():
                if len(raw) + len(chunk) > 256 * 1024:
                    raise ValueError("Native response exceeds capture/provider bound")
                raw.extend(chunk)
        finally:
            await response.aclose()
        write(self.output / f"native-{label}-response.json", bytes(raw))
        record(
            self.output / f"native-{label}-http.json",
            {
                "status": response.status_code,
                "headers": dict(response.headers),
            },
        )
        return httpx.Response(response.status_code, headers=response.headers, content=bytes(raw))

    async def aclose(self):
        await self.inner.aclose()


async def replay(args):
    package = args.package.resolve()
    output = args.output.resolve()
    root = Path.cwd().parent.resolve()  # Run from the combined checkout's src/.
    base = "c9294aad2e94d13328c2d41e0369882264ca3b21"
    generation = "9c204ec7743996c9bbda2c2a8495bde3a65abca1"
    changed = {"src/generation/access_claims.py", "src/generation/compact.py"}
    fingerprints = {}
    for path in sorted((root / "src").rglob("*")):
        if path.suffix not in {".py", ".json"} or "__pycache__" in path.parts:
            continue
        name = path.relative_to(root).as_posix()
        raw = path.read_bytes()
        assert raw == blob(root, generation if name in changed else base, name), name
        fingerprints[name] = digest(raw)
    for name, module in tuple(sys.modules.items()):
        if name.split(".")[0] not in {p.split("/")[1] for p in fingerprints}:
            continue
        file = getattr(module, "__file__", None)
        if file:
            path = Path(file).resolve()
            assert path.is_relative_to(root / "src"), name
            assert digest(path.read_bytes()) == fingerprints[path.relative_to(root).as_posix()]

    verified = {}
    for line in (package / "SHA256SUMS").read_text().splitlines():
        expected, name = line.split(None, 1)
        path = (package / name.lstrip("*")).resolve()
        assert path.is_relative_to(package) and digest(path.read_bytes()) == expected
        verified[name] = expected
    assert len(verified) == 48
    original = package / "original/inference-observation.8jIknQhB"
    raw_request = (original / "request.json").read_bytes()
    assert digest(raw_request) == "49ba1d6150a5482743b19d77dea662bbd0d70fedcbbb1b8987c3702aa983f4dc"
    request = read_strict_json(raw_request)
    wire = read_strict_json((original / "native-request.json").read_bytes())
    context = read_strict_json(wire["messages"][1]["content"])
    assert request["source"] == "sysmon" and request["language"] == "both"
    assert context["known_gaps"] == []
    original_report = read_strict_json((original / "response.json").read_bytes())
    assert hash_alert(request["alert"]) == original_report["input_hash"]
    assert dict(_flatten_alert(request["alert"])) == {
        f["field"]: f["value"] for f in original_report["observed_facts"]
    }
    corpus = TechniqueValidator.from_pinned_corpus(args.corpus_manifest)
    assert (
        corpus.corpus_sha256 == "2339a3c36353d5ee2c07e98af3fafbf00761e0e3979ede06402657445b7b4278"
    )
    assert args.corpus_manifest.read_bytes() == blob(
        root, generation, "data/sources/mitre_attack/v20.0/manifest.yml"
    )
    references = []
    for reference in context["references"]:
        technique = corpus.technique(reference["id"])
        assert technique and technique.name == reference["name"]
        references.append(
            {
                "type": "attack",
                "id": technique.id,
                "version": corpus.version,
                "snippet": reference["snippet"],
            }
        )
    authorized = tuple(f["field"] for f in context["facts"].values())
    assert all(
        dict(_flatten_alert(request["alert"]))[f["field"]] == f["value"]
        for f in context["facts"].values()
    )
    output.mkdir(parents=True, exist_ok=False)
    write(output / "runner.py", Path(__file__).read_bytes())
    write(output / "request.json", raw_request)
    write(output / "original-native-request.json", (original / "native-request.json").read_bytes())
    write(output / "original-report.json", (original / "response.json").read_bytes())
    record(output / "source-fingerprints.json", fingerprints)
    record(output / "package-checksums.json", verified)
    settings = ProviderSettings(
        provider="llama_cpp",
        base_url=args.base_url,
        model=wire["model"],
        timeout_seconds=300,
        max_output_tokens=wire["max_tokens"],
        temperature=wire["temperature"],
        seed=wire["seed"],
    )
    assert settings.max_output_tokens == 1200 and settings.temperature == 0 and settings.seed == 42
    record(
        output / "replay-configuration.json",
        {
            "scope": (
                "one native generation with frozen original retrieval context; "
                "no HTTP API/dense retrieval replay"
            ),
            "integration_base": base,
            "generation_commit": generation,
            "model": settings.model,
            "prompt_version": COMPACT_VERSION,
            "context_tokens": 8192,
            "max_output_tokens": 1200,
            "timeout_seconds": 300,
            "temperature": 0,
            "seed": 42,
            "cache_prompt": False,
            "authorized_evidence_fields": authorized,
            "corpus_sha256": corpus.corpus_sha256,
            "python": sys.version,
            "platform": platform.platform(),
            "dependencies": {
                d.metadata["Name"]: d.version
                for d in importlib.metadata.distributions()
                if d.metadata["Name"]
            },
        },
    )
    capture = Capture(output)
    provider = LlamaCppProvider(settings, transport=capture, context_tokens=8192)
    # A failed/partial dispatch consumes this output directory too. No retry.
    write(output / "single-attempt.claimed", b"Never delete this claim to redispatch.\n")
    started = monotonic()
    try:
        report = await generate_compact_report(
            request["alert"],
            provider=provider,
            corpus=corpus,
            references=references,
            authorized_evidence_fields=authorized,
        )
        seconds = monotonic() - started
        write(output / "report.json", (report.model_dump_json(indent=2) + "\n").encode())
        assert len(capture.paths) == 2 and capture.requests[0] == capture.requests[1]
        generated = read_strict_json(capture.requests[1])
        assert read_strict_json(generated["messages"][1]["content"]) == context
        native = read_strict_json((output / "native-completion-response.json").read_bytes())
        selected = read_strict_json(native["choices"][0]["message"]["content"])["hypotheses"]
        assert len(selected) == len(report.hypotheses)
        for choice, hypothesis in zip(selected, report.hypotheses, strict=True):
            assert hypothesis.confidence == choice["confidence"] == "low"
            assert hypothesis.evidence == [
                context["facts"][key]["field"] for key in choice["evidence"]
            ]
        assert IncidentReport.model_validate_json(report.model_dump_json(), strict=True) == report
        assert dict(_flatten_alert(request["alert"])) == {
            f.field: f.value for f in report.observed_facts
        }
        findings = check_report_provenance(
            report,
            alert=request["alert"],
            references=[Source(**{k: r[k] for k in ("type", "id", "version")}) for r in references],
        )
        assert findings == ()
        record(
            output / "result.json",
            {
                "status": "mechanical pass; actual FR/EN SOC review pending",
                "generation_seconds": seconds,
                "native_count_posts": 1,
                "native_completion_posts": 1,
                "api_posts": 0,
                "usage": native["usage"],
                "input_hash": report.input_hash,
                "report_id": report.report_id,
                "abstained": report.abstained,
                "hypotheses": [h.mitre_id for h in report.hypotheses],
                "provenance_findings": [],
            },
        )
        print((output / "result.json").read_text(), flush=True)
    except BaseException as exc:
        record(
            output / "failed.json",
            {
                "exception_type": type(exc).__name__,
                "code": getattr(exc, "code", None),
                "seconds": monotonic() - started,
                "paths": capture.paths,
            },
        )
        raise
    finally:
        lines = [
            f"{digest(p.read_bytes())}  {p.name}" for p in sorted(output.iterdir()) if p.is_file()
        ]
        write(output / "SHA256SUMS", ("\n".join(lines) + "\n").encode())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--package", type=Path, required=True)
    parser.add_argument("--corpus-manifest", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--base-url", required=True)
    asyncio.run(replay(parser.parse_args()))
