"""Measure one local endpoint request; no runtime or campaign is started here."""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import subprocess
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx

from observability.latency import PHASES, SCENARIOS
from observability.latency_http import measure_http

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path, help="new output directory")
    parser.add_argument("--url", required=True, help="local HTTP origin")
    parser.add_argument("--timeout", type=float, default=330.0)
    parser.add_argument("--scenario", choices=SCENARIOS)
    parser.add_argument("--phase", choices=PHASES)
    parser.add_argument("--mode", choices=("real", "simulated"))
    args = parser.parse_args()
    url = urlsplit(args.url)
    if (
        url.scheme != "http"
        or url.hostname not in {"127.0.0.1", "localhost", "::1"}
        or url.path not in {"", "/"}
        or url.username
        or url.password
        or url.query
        or url.fragment
    ):
        parser.error("url must be a loopback HTTP origin without credentials")
    input_bytes = args.input.read_bytes()
    events = json.loads(input_bytes)
    if not isinstance(events, list) or not all(isinstance(item, dict) for item in events):
        parser.error("input must be an array of event objects")
    try:
        evaluator_commit: str | None = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True, stderr=subprocess.DEVNULL
        ).strip()
        evaluator_dirty: bool | None = bool(
            subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT, text=True).strip()
        )
    except (OSError, subprocess.CalledProcessError):
        evaluator_commit = None
        evaluator_dirty = None
    args.output.mkdir(parents=True, exist_ok=False)

    async def run() -> dict[str, Any]:
        async with httpx.AsyncClient(
            base_url=args.url, timeout=args.timeout, trust_env=False
        ) as client:
            return await measure_http(
                client,
                events,
                timeout_seconds=args.timeout,
                scenario=args.scenario,
                phase=args.phase,
                mode=args.mode,
            )

    result = asyncio.run(run())
    result["input_sha256"] = hashlib.sha256(input_bytes).hexdigest()
    result["requested_timeout_seconds"] = args.timeout
    result["observed_runtime_configuration"] = None
    result["evaluator_commit"] = evaluator_commit
    result["evaluator_dirty"] = evaluator_dirty
    (args.output / "attempt.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"HTTP measurement: {result['status']} ({result['error_code']})")
    return 0 if result["status"] == "ok" else 2


if __name__ == "__main__":
    raise SystemExit(main())
