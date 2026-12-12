"""Validate the S5-02 claim annotation file (reports/claim-annotations.csv).

One row is one claim taken from one generated report of the frozen S5-01 run, labelled
independently by two reviewers. The checker only verifies structure and traceability:
it never decides a label, never resolves a disagreement and never implies approval.

    python scripts/check_claim_annotations.py                      # structure and traceability
    python scripts/check_claim_annotations.py --final              # also: 20 cases, no dispute
    python scripts/check_claim_annotations.py --file other.csv --root .
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import sys
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_FILE = Path("reports/claim-annotations.csv")
DEFAULT_GOLD = Path("data/benchmark/gold-v1.jsonl")

COLUMNS = [
    "run_id",
    "case_id",
    "alert_sha256",
    "report_path",
    "report_sha256",
    "claim_id",
    "claim_pointer",
    "claim_text",
    "claim_kind",
    "evidence_pointers",
    "corpus_version",
    "reported_mitre",
    "gold_mitre",
    "mitre_comparison",
    "annotator_a",
    "label_a",
    "rationale_a",
    "annotator_b",
    "label_b",
    "rationale_b",
    "agreement",
    "status",
    "final_label",
    "adjudicator",
    "adjudication_rationale",
]
LABELS = ("supported", "unsupported", "contradictory", "undecidable")
KINDS = (
    "observed_fact",
    "provided_context",
    "hypothesis",
    "mitre_mapping",
    "potential_impact",
    "recommendation",
    "limitation",
    "abstention",
)
STATUSES = ("agreed", "disputed", "adjudicated")
COMPARISONS = ("exact", "successor_candidate", "not_in_gold", "invalid_id")
# Labels that rest on evidence and must point to it.
NEEDS_EVIDENCE = ("supported", "contradictory")
# revoked-by links in the pinned ATT&CK Enterprise v20.0 release (data/manifest.yml).
# A successor is a candidate for comparison, never automatic proof of equivalence.
SUCCESSORS_V20 = {"T1562": "T1685", "T1070.001": "T1685.005"}

CASE_ID = re.compile(r"^BM-0(0[1-9]|1[0-9]|20)$")
CLAIM_ID = re.compile(r"^C[0-9]{1,3}$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")
MITRE = re.compile(r"^T[0-9]{4}(\.[0-9]{3})?$")
ALL_CASES = [f"BM-{number:03d}" for number in range(1, 21)]


@dataclass
class Report:
    errors: list[str] = field(default_factory=list)
    rows: int = 0
    cases: set[str] = field(default_factory=set)
    labels: Counter[str] = field(default_factory=Counter)
    statuses: Counter[str] = field(default_factory=Counter)

    def error(self, line: int, message: str) -> None:
        self.errors.append(f"line {line}: {message}")


def split_list(value: str) -> list[str]:
    return [item.strip() for item in value.split(";") if item.strip()]


def file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_gold(path: Path) -> dict[str, dict[str, object]]:
    gold: dict[str, dict[str, object]] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            record = json.loads(line)
            gold[str(record["case_id"])] = record
    return gold


def gold_mitre(record: dict[str, object]) -> list[str]:
    conclusion = record.get("expected_conclusion")
    if not isinstance(conclusion, dict):
        return []
    return [str(item) for item in conclusion.get("allowed_mitre", [])]


def _inside(root: Path, relative: str) -> Path | None:
    candidate = (root / relative).resolve()
    if root.resolve() not in candidate.parents:
        return None
    return candidate


def check_mitre(row: dict[str, str], line: int, gold_ids: list[str], report: Report) -> None:
    reported = split_list(row["reported_mitre"])
    listed_gold = split_list(row["gold_mitre"])
    comparison = row["mitre_comparison"]
    if sorted(listed_gold) != sorted(gold_ids):
        report.error(line, f"gold_mitre {listed_gold} differs from the gold record {gold_ids}")
    if row["claim_kind"] == "mitre_mapping" and len(reported) != 1:
        report.error(line, "a mitre_mapping claim names exactly one reported_mitre ID")
    if not reported:
        if comparison:
            report.error(line, "mitre_comparison is set without reported_mitre")
        return
    if comparison not in COMPARISONS:
        report.error(line, f"mitre_comparison must be one of {', '.join(COMPARISONS)}")
        return
    for technique in reported:
        valid = bool(MITRE.match(technique))
        if comparison == "invalid_id":
            continue
        if not valid:
            report.error(line, f"reported_mitre {technique!r} is not an ATT&CK ID")
        elif comparison == "exact" and technique not in gold_ids:
            report.error(line, f"{technique} is marked exact but is not in the gold record")
        elif comparison == "successor_candidate" and technique not in {
            SUCCESSORS_V20.get(old) for old in gold_ids
        }:
            report.error(line, f"{technique} is not a v20.0 successor of {gold_ids}")
        elif comparison == "not_in_gold" and technique in gold_ids:
            report.error(line, f"{technique} is in the gold record; use exact")


def check_review(row: dict[str, str], line: int, report: Report) -> None:
    for side in ("a", "b"):
        if not row[f"annotator_{side}"]:
            report.error(line, f"annotator_{side} is empty")
        if row[f"label_{side}"] not in LABELS:
            report.error(line, f"label_{side} must be one of {', '.join(LABELS)}")
        if not row[f"rationale_{side}"]:
            report.error(line, f"rationale_{side} is empty")
    annotators = {row["annotator_a"].casefold(), row["annotator_b"].casefold()}
    if row["annotator_a"] and len(annotators) == 1:
        report.error(line, "the two labels must come from two different reviewers")

    agree = row["label_a"] == row["label_b"]
    if row["agreement"] != ("yes" if agree else "no"):
        report.error(line, f"agreement must be {'yes' if agree else 'no'}")
    status = row["status"]
    if status not in STATUSES:
        report.error(line, f"status must be one of {', '.join(STATUSES)}")
        return
    report.statuses[status] += 1
    adjudication = (row["final_label"], row["adjudicator"], row["adjudication_rationale"])
    if agree:
        if status != "agreed" or row["final_label"] != row["label_a"]:
            report.error(line, "agreeing labels need status agreed and final_label = label_a")
        if row["adjudicator"] or row["adjudication_rationale"]:
            report.error(line, "an agreed claim has no adjudicator")
    elif status == "agreed":
        report.error(line, "different labels cannot have status agreed")
    elif status == "disputed" and any(adjudication):
        report.error(line, "a disputed claim keeps final_label and adjudicator empty")
    elif status == "adjudicated":
        if row["final_label"] not in LABELS:
            report.error(line, "an adjudicated claim needs a final_label")
        if not row["adjudicator"] or not row["adjudication_rationale"]:
            report.error(line, "an adjudicated claim needs adjudicator and adjudication_rationale")
        if row["adjudicator"].casefold() in annotators:
            report.error(line, "the adjudicator must not be one of the two reviewers")
    if row["final_label"] in LABELS:
        report.labels[row["final_label"]] += 1


def check_row(
    row: dict[str, str],
    line: int,
    root: Path,
    gold: dict[str, dict[str, object]],
    report: Report,
) -> None:
    case_id = row["case_id"]
    if not CASE_ID.match(case_id):
        report.error(line, f"case_id {case_id!r} is not BM-001..BM-020")
        return
    report.cases.add(case_id)
    record = gold.get(case_id)
    if record is None:
        report.error(line, f"{case_id} is not in the gold file")
        return
    if row["alert_sha256"] != record.get("alert_sha256"):
        report.error(line, f"alert_sha256 does not match the gold record of {case_id}")
    if not CLAIM_ID.match(row["claim_id"]):
        report.error(line, "claim_id must look like C1, C2, ...")
    if not row["claim_text"] or not row["claim_pointer"].startswith("/"):
        report.error(line, "claim_text is empty or claim_pointer is not a JSON pointer")
    if row["claim_kind"] not in KINDS:
        report.error(line, f"claim_kind must be one of {', '.join(KINDS)}")

    report_file = _inside(root, row["report_path"]) if row["report_path"] else None
    if report_file is None or not report_file.is_file():
        report.error(line, f"report_path {row['report_path']!r} is not a file in the repository")
    elif not SHA256.match(row["report_sha256"]):
        report.error(line, "report_sha256 is not a SHA-256 digest")
    elif file_sha256(report_file) != row["report_sha256"]:
        report.error(line, "report_sha256 does not match the report bytes")

    pointers = split_list(row["evidence_pointers"])
    for pointer in pointers:
        path = pointer.split("#", 1)[0]
        target = _inside(root, path) if path else None
        if "#" not in pointer or target is None or not target.is_file():
            report.error(line, f"evidence pointer {pointer!r} is not file#/json/pointer")
    labels = (row["label_a"], row["label_b"], row["final_label"])
    if not pointers and any(label in NEEDS_EVIDENCE for label in labels):
        report.error(line, "supported or contradictory labels need evidence_pointers")

    check_mitre(row, line, gold_mitre(record), report)
    check_review(row, line, report)


def check_rows(
    rows: Iterable[dict[str, str]],
    root: Path,
    gold: dict[str, dict[str, object]],
    *,
    final: bool = False,
) -> Report:
    report = Report()
    seen: set[tuple[str, str]] = set()
    runs: set[str] = set()
    corpora: set[str] = set()
    for line, row in enumerate(rows, start=2):
        report.rows += 1
        row = {name: (row.get(name) or "").strip() for name in COLUMNS}
        runs.add(row["run_id"])
        corpora.add(row["corpus_version"])
        key = (row["case_id"], row["claim_id"])
        if key in seen:
            report.error(line, f"duplicate claim {key[0]} {key[1]}")
        seen.add(key)
        check_row(row, line, root, gold, report)
    if report.rows == 0:
        report.errors.append("the file has no claim")
    if "" in runs or len(runs) > 1:
        report.errors.append(f"all rows need the same non-empty run_id, found {sorted(runs)}")
    if "" in corpora or len(corpora) > 1:
        report.errors.append(f"all rows need one corpus_version, found {sorted(corpora)}")
    if final:
        missing = [case for case in ALL_CASES if case not in report.cases]
        if missing:
            report.errors.append(f"cases without any claim: {', '.join(missing)}")
        if report.statuses["disputed"]:
            report.errors.append(f"{report.statuses['disputed']} claim(s) are still disputed")
    return report


def read_csv(path: Path) -> tuple[list[str], list[dict[str, str]]]:
    with path.open(encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        return list(reader.fieldnames or []), list(reader)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--file", type=Path, default=DEFAULT_FILE)
    parser.add_argument("--gold", type=Path, default=DEFAULT_GOLD)
    parser.add_argument("--final", action="store_true", help="require 20 cases and no dispute")
    args = parser.parse_args(argv)

    root = args.root.resolve()
    header, rows = read_csv(root / args.file)
    if header != COLUMNS:
        print(f"error: header must be exactly: {','.join(COLUMNS)}")
        return 1
    report = check_rows(rows, root, load_gold(root / args.gold), final=args.final)
    for message in report.errors:
        print(f"error: {message}")
    print(
        f"{report.rows} claims, {len(report.cases)} cases, "
        f"statuses {dict(sorted(report.statuses.items()))}, "
        f"final labels {dict(sorted(report.labels.items()))}"
    )
    return 1 if report.errors else 0


if __name__ == "__main__":
    sys.exit(main())
