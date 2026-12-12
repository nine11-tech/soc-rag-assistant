"""Prepare #65 inputs offline. Never dispatch or overwrite an existing run."""

import argparse
import hashlib
import json
from pathlib import Path

from api.pipeline import hash_alert
from api.retriever import flat_query_fields_with_paths
from api.schemas import AnalyzeRequest

RUN8 = "49ba1d6150a5482743b19d77dea662bbd0d70fedcbbb1b8987c3702aa983f4dc"
CASES = ("BM-001", "run8", "BM-012", "BM-015", "BM-020")
ABSTENTION_CONTROL = "SC-03"


def benchmark_request(raw: bytes) -> bytes:
    # The endpoint searches top-level Sysmon fields. Reject extra events.
    (record,) = json.loads(raw)
    event = record["Event"]
    system = event["System"]
    alert = {
        "EventID": int(system["EventID"]["#text"]),
        "Provider": system["Provider"]["@Name"],
        "TimeCreated": system["TimeCreated"]["@SystemTime"],
        "Channel": system["Channel"],
        "Computer": system["Computer"],
    }
    if alert.keys() & event["EventData"].keys():
        raise ValueError("Ambiguous Sysmon field")
    alert.update(event["EventData"])
    body = {"source": "sysmon", "language": "both", "alert": alert}
    return json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def prepare(archive: Path, output: Path) -> None:
    manifest = {}
    requests = {}
    for number, case in enumerate(CASES, 1):
        scenario = f"SC-{number:02}"
        path = archive if case == "run8" else Path(f"data/benchmark/alerts/{case}.json")
        raw = path.read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        if case == "run8" and digest != RUN8:
            raise ValueError("Run 8 request bytes changed")
        body = raw if case == "run8" else benchmark_request(raw)
        request = AnalyzeRequest.model_validate_json(body)
        fields = flat_query_fields_with_paths(request.alert)
        if not fields or request.language != "both" or request.source != "sysmon":
            raise ValueError(f"Invalid bilingual Sysmon input for {case}")
        requests[scenario] = body
        manifest[scenario] = {
            "case": case,
            "requires_abstention": scenario == ABSTENTION_CONTROL,
            "source_sha256": digest,
            "request_sha256": hashlib.sha256(body).hexdigest(),
            "input_hash": hash_alert(request.alert),
            "query_fields": [name for name, _, _ in fields],
        }
    output.mkdir(parents=True, exist_ok=False)
    for scenario, body in requests.items():
        (output / f"{scenario}.json").write_bytes(body)
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path, help="Run 8 request.json")
    parser.add_argument("output", type=Path, help="New private directory")
    args = parser.parse_args()
    prepare(args.archive, args.output)
