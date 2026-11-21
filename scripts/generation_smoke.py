"""Manual S4-01 smoke check against an already running local llama.cpp server.

Run: python scripts/generation_smoke.py --runs 3
Uses synthetic input only. Does not start a server or download a model.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import platform
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from generation.provider import ProviderError, get_provider


class BilingualSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")
    fr: str
    en: str


class SmokeOutput(BaseModel):
    """Transport/structure probe, not the IncidentReport contract or a quality metric."""

    model_config = ConfigDict(extra="forbid")
    summary: BilingualSummary
    abstained: Literal[True]
    requires_analyst_approval: Literal[True]
    citations: list[str] = Field(max_length=0)


async def run(runs: int) -> int:
    try:
        provider = get_provider()
    except ProviderError as error:
        print(json.dumps({"status": "error", "code": error.code}))
        return 1
    failed = False
    for number in range(1, runs + 1):
        try:
            result = await provider.generate(
                system_prompt=(
                    "This is a synthetic transport check. Explain in French and English "
                    "that there is insufficient evidence to conclude. No source documents "
                    "were supplied, so cite nothing. An analyst must review the result."
                ),
                data={"synthetic": True, "event_id": 3, "missing_evidence": ["command line"]},
                output_model=SmokeOutput,
            )
        except ProviderError as error:
            print(json.dumps({"attempt": number, "status": "error", "code": error.code}))
            failed = True
            continue
        print(
            json.dumps(
                {
                    "attempt": number,
                    "status": "ok",
                    "model": result.model,
                    "machine": platform.machine(),
                    "python": platform.python_version(),
                    "elapsed_seconds": round(result.elapsed_seconds, 3),
                    "prompt_tokens": result.prompt_tokens,
                    "completion_tokens": result.completion_tokens,
                    "output": result.output.model_dump(),
                },
                ensure_ascii=False,
            )
        )
    return int(failed)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--runs", type=int, default=3, help="Separate attempts, not automatic retries"
    )
    args = parser.parse_args()
    if not 1 <= args.runs <= 20:
        parser.error("--runs must be between 1 and 20")
    return asyncio.run(run(args.runs))


if __name__ == "__main__":
    raise SystemExit(main())
