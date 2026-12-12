"""Validate the S5-02 claim annotation file (reports/claim-annotations.csv).

One row is one claim taken from one generated report of the frozen S5-01 run, labelled
independently by two reviewers. The checker only verifies structure and traceability:
it never decides a label, never resolves a disagreement and never implies approval.

Traceability means: the alert file of the case (data/benchmark/manifest.csv) hashes to the
gold and CSV digest; the report is listed with the same digest in the run receipt
(reports/evaluation-runs/<run_id>/SHA256SUMS); every JSON pointer (RFC 6901) resolves; the
claim text is found in the pointed report value; evidence points only into the case's own
alert, context or report. Text files are hashed after CRLF -> LF normalization, the rule of
reports/eval-manifest.yml, unless --hash exact is given.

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
import unicodedata
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_FILE = Path("reports/claim-annotations.csv")
DEFAULT_GOLD = Path("data/benchmark/gold-v1.jsonl")
DEFAULT_MANIFEST = Path("data/benchmark/manifest.csv")
RUNS_DIR = "reports/evaluation-runs"
RECEIPT = "SHA256SUMS"
HASH_MODES = ("lf", "exact")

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


def file_sha256(path: Path, mode: str = "lf") -> str:
    data = path.read_bytes()
    if mode == "lf":
        data = data.replace(b"\r\n", b"\n")
    return hashlib.sha256(data).hexdigest()


class PointerError(ValueError):
    pass


_MISSING = object()


def resolve_pointer(document: object, pointer: str) -> object:
    """Resolve an RFC 6901 JSON pointer; raise PointerError if invalid or absent."""
    if not pointer.startswith("/"):
        raise PointerError("must start with /")
    value = document
    for raw in pointer[1:].split("/"):
        if re.search(r"~(?![01])", raw):
            raise PointerError(f"invalid escape in {raw!r}")
        token = raw.replace("~1", "/").replace("~0", "~")
        if isinstance(value, dict):
            value = value.get(token, _MISSING)
        elif isinstance(value, list):
            if not re.fullmatch(r"0|[1-9][0-9]*", token) or int(token) >= len(value):
                raise PointerError(f"no array item {token!r}")
            value = value[int(token)]
        else:
            raise PointerError(f"cannot descend into a scalar at {token!r}")
        if value is _MISSING:
            raise PointerError(f"no member {token!r}")
    return value


def text_leaves(value: object) -> list[str]:
    if isinstance(value, dict):
        return [leaf for item in value.values() for leaf in text_leaves(item)]
    if isinstance(value, list):
        return [leaf for item in value for leaf in text_leaves(item)]
    if value is None:
        return []
    return [str(value)]


def normalize(text: str) -> str:
    return " ".join(unicodedata.normalize("NFKC", text).casefold().split())


def claim_found(claim: str, value: object) -> bool:
    """True if the claim text, split on '...' for omitted words, appears in order in one
    text value of the pointed report content. A claim split out of a longer sentence is
    therefore a substring; a paraphrase is not accepted."""
    parts = [normalize(part).strip(" .;,") for part in re.split(r"\.\.\.|\u2026", claim)]
    parts = [part for part in parts if part]
    if not parts:
        return False
    for leaf in text_leaves(value):
        text, start = normalize(leaf), 0
        for part in parts:
            found = text.find(part, start)
            if found < 0:
                break
            start = found + len(part)
        else:
            return True
    return False


def read_receipt(path: Path) -> dict[str, str]:
    """SHA256SUMS lines: '<sha256>  <path relative to the run directory>'."""
    entries: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64}) [ *](.+)", line.strip())
        if match:
            entries[match.group(2).strip().replace("\\", "/")] = match.group(1)
    return entries


def load_manifest(path: Path) -> dict[str, dict[str, str]]:
    with path.open(encoding="utf-8", newline="") as handle:
        return {row["id"]: row for row in csv.DictReader(handle)}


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


@dataclass
class Context:
    root: Path
    gold: dict[str, dict[str, object]]
    manifest: dict[str, dict[str, str]]
    hash_mode: str = "lf"
    _json: dict[Path, object] = field(default_factory=dict)
    _receipts: dict[str, dict[str, str] | None] = field(default_factory=dict)

    def path(self, relative: str) -> Path | None:
        if not relative:
            return None
        candidate = (self.root / relative).resolve()
        if self.root.resolve() not in candidate.parents or not candidate.is_file():
            return None
        return candidate

    def json(self, path: Path) -> object:
        if path not in self._json:
            try:
                self._json[path] = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
                self._json[path] = PointerError(f"not readable JSON ({error.__class__.__name__})")
        return self._json[path]

    def receipt(self, run_id: str) -> dict[str, str] | None:
        if run_id not in self._receipts:
            path = self.path(f"{RUNS_DIR}/{run_id}/{RECEIPT}") if run_id else None
            self._receipts[run_id] = read_receipt(path) if path else None
        return self._receipts[run_id]

    def resolve(self, path: Path, pointer: str) -> object:
        document = self.json(path)
        if isinstance(document, PointerError):
            raise document
        return resolve_pointer(document, pointer)


def _case_files(case_id: str, ctx: Context) -> tuple[str, str]:
    entry = ctx.manifest.get(case_id, {})
    return entry.get("alert_file", "").strip(), entry.get("context_file", "").strip()


def check_alert(
    row: dict[str, str], line: int, record: dict[str, object], ctx: Context, report: Report
) -> None:
    case_id = row["case_id"]
    alert_file, _ = _case_files(case_id, ctx)
    expected = record.get("alert_sha256")
    if row["alert_sha256"] != expected:
        report.error(line, f"alert_sha256 does not match the gold record of {case_id}")
    alert = ctx.path(alert_file)
    if alert is None:
        report.error(line, f"{case_id} has no alert file in the benchmark manifest")
    elif file_sha256(alert, ctx.hash_mode) != expected:
        report.error(line, f"{alert_file} does not hash to the gold alert_sha256 of {case_id}")


def check_report(row: dict[str, str], line: int, ctx: Context, report: Report) -> Path | None:
    """The report must be a file of this run, named for this case, listed in the run
    receipt with the recorded digest, and hash to that digest."""
    run_id, case_id, relative = row["run_id"], row["case_id"], row["report_path"]
    prefix = f"{RUNS_DIR}/{run_id}/"
    if not run_id or not relative.startswith(prefix):
        report.error(line, f"report_path must be inside {prefix}")
        return None
    inner = relative[len(prefix) :]
    if case_id not in inner.split("/")[:-1] and Path(inner).stem != case_id:
        report.error(line, f"report_path {relative!r} is not the report of {case_id}")
        return None
    report_file = ctx.path(relative)
    if report_file is None:
        report.error(line, f"report_path {relative!r} is not a file in the repository")
        return None
    receipt = ctx.receipt(run_id)
    if receipt is None:
        report.error(line, f"run receipt {prefix}{RECEIPT} is missing")
        return None
    if not SHA256.match(row["report_sha256"]):
        report.error(line, "report_sha256 is not a SHA-256 digest")
        return None
    if receipt.get(inner) != row["report_sha256"]:
        report.error(line, f"{inner} is not listed with this digest in the run receipt")
    if file_sha256(report_file, ctx.hash_mode) != row["report_sha256"]:
        report.error(line, "report_sha256 does not match the report bytes")
        return None
    return report_file


def check_claim(
    row: dict[str, str], line: int, report_file: Path | None, ctx: Context, report: Report
) -> None:
    if not row["claim_text"]:
        report.error(line, "claim_text is empty")
        return
    if report_file is None:
        return
    try:
        value = ctx.resolve(report_file, row["claim_pointer"])
    except PointerError as error:
        report.error(line, f"claim_pointer {row['claim_pointer']!r} does not resolve: {error}")
        return
    if not claim_found(row["claim_text"], value):
        report.error(line, f"claim_text is not found at {row['claim_pointer']} in the report")
    for technique in split_list(row["reported_mitre"]):
        if technique not in text_leaves(value):
            report.error(line, f"reported_mitre {technique} is not at {row['claim_pointer']}")


def check_evidence(row: dict[str, str], line: int, ctx: Context, report: Report) -> list[str]:
    alert_file, context_file = _case_files(row["case_id"], ctx)
    allowed = {name for name in (alert_file, context_file, row["report_path"]) if name}
    pointers = split_list(row["evidence_pointers"])
    for pointer in pointers:
        path, _, fragment = pointer.partition("#")
        if path not in allowed:
            report.error(
                line, f"evidence {path!r} is not the alert, context or report of {row['case_id']}"
            )
            continue
        target = ctx.path(path)
        if target is None:
            report.error(line, f"evidence file {path!r} is missing")
            continue
        try:
            ctx.resolve(target, fragment)
        except PointerError as error:
            report.error(line, f"evidence pointer {pointer!r} does not resolve: {error}")
    return pointers


def check_row(row: dict[str, str], line: int, ctx: Context, report: Report) -> None:
    case_id = row["case_id"]
    if not CASE_ID.match(case_id):
        report.error(line, f"case_id {case_id!r} is not BM-001..BM-020")
        return
    report.cases.add(case_id)
    record = ctx.gold.get(case_id)
    if record is None:
        report.error(line, f"{case_id} is not in the gold file")
        return
    if not CLAIM_ID.match(row["claim_id"]):
        report.error(line, "claim_id must look like C1, C2, ...")
    if row["claim_kind"] not in KINDS:
        report.error(line, f"claim_kind must be one of {', '.join(KINDS)}")

    check_alert(row, line, record, ctx, report)
    report_file = check_report(row, line, ctx, report)
    check_claim(row, line, report_file, ctx, report)
    pointers = check_evidence(row, line, ctx, report)
    labels = (row["label_a"], row["label_b"], row["final_label"])
    if not pointers and any(label in NEEDS_EVIDENCE for label in labels):
        report.error(line, "supported or contradictory labels need evidence_pointers")

    check_mitre(row, line, gold_mitre(record), report)
    check_review(row, line, report)


def check_rows(rows: Iterable[dict[str, str]], ctx: Context, *, final: bool = False) -> Report:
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
        check_row(row, line, ctx, report)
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
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument(
        "--hash",
        choices=HASH_MODES,
        default="lf",
        help="lf: CRLF -> LF before hashing (eval manifest rule); exact: raw bytes",
    )
    parser.add_argument("--final", action="store_true", help="require 20 cases and no dispute")
    args = parser.parse_args(argv)

    root = args.root.resolve()
    header, rows = read_csv(root / args.file)
    if header != COLUMNS:
        print(f"error: header must be exactly: {','.join(COLUMNS)}")
        return 1
    ctx = Context(
        root=root,
        gold=load_gold(root / args.gold),
        manifest=load_manifest(root / args.manifest),
        hash_mode=args.hash,
    )
    report = check_rows(rows, ctx, final=args.final)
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
