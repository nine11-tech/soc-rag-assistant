"""Prepare the S5-02 claim annotation work (#43) from an exported run.

Three steps, run from the repository root. They never fill a label, an agreement or a
decision.

  units   Read reports/evaluation-runs/<run_id>/ (copied there by
          scripts/run_benchmark.py --export-run). Write two drafts in the work directory:
          claims.draft.csv, one row per text unit of each valid report, and
          claim-annotation-cases.draft.csv, the outcome of each of the 20 cases.
          Annotator A copies claims.draft.csv to claims.csv and splits each unit into
          claims there (one row per claim, words copied from the report).
  sheets  From claims.csv, write labels-A.csv and labels-B.csv: the same claims with empty
          label, rationale and evidence columns. Each reviewer fills only their own sheet;
          B never receives A's sheet (independence is a process rule the checker cannot
          verify).
  merge   Join claims.csv, labels-A.csv and labels-B.csv into reports/claim-annotations.csv:
          agreement, then status agreed (final_label = the shared label) or disputed (left
          for the S5-12 adjudicator). Then run scripts/check_claim_annotations.py.

The work directory defaults to artifacts/evaluation/claim-annotation/<run_id>/, which Git
ignores. Only the report text in one language (--language, default en) is extracted, so a
bilingual report is not counted twice.

Example:
  python scripts/prepare_claim_annotations.py units --run-id <run_id> --attack-stix <bundle>
  python scripts/prepare_claim_annotations.py sheets --run-id <run_id>
  python scripts/prepare_claim_annotations.py merge --run-id <run_id>
"""

from __future__ import annotations

import argparse
import csv
import importlib.util
import json
import sys
from collections.abc import Iterator
from pathlib import Path
from types import ModuleType
from typing import Any


def _load_checker() -> ModuleType:
    path = Path(__file__).resolve().with_name("check_claim_annotations.py")
    spec = importlib.util.spec_from_file_location("check_claim_annotations", path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules.setdefault(spec.name, module)
    spec.loader.exec_module(module)
    return module


checker = _load_checker()

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_GOLD = Path("data/benchmark/gold-v1.jsonl")
WORK_DIR = Path("artifacts/evaluation/claim-annotation")
DEFAULT_OUT = Path("reports/claim-annotations.csv")
CORPUS_VERSION = "ATT&CK Enterprise v20.0"
LANGUAGES = ("en", "fr")

CLAIM_COLUMNS = [
    "run_id",
    "case_id",
    "alert_sha256",
    "report_path",
    "report_sha256",
    "claim_id",
    "claim_pointer",
    "claim_text",
    "claim_kind",
    "corpus_version",
    "reported_mitre",
    "gold_mitre",
    "mitre_comparison",
    "note",
]
# The columns that identify a claim: a label sheet must carry them unchanged.
IDENTITY = ["case_id", "claim_id", "claim_pointer", "claim_text"]
SHEET_COLUMNS = [
    *IDENTITY,
    "claim_kind",
    "report_path",
    "reported_mitre",
    "gold_mitre",
    "mitre_comparison",
    "annotator",
    "label",
    "rationale",
    "evidence_pointers",
]


class SetupError(Exception):
    """A problem that stops the step; nothing is written."""


# --- CSV helpers --------------------------------------------------------------------


def read_rows(path: Path) -> tuple[list[str], list[dict[str, str]]]:
    """utf-8-sig accepts the byte-order mark that spreadsheet editors add."""
    if not path.is_file():
        raise SetupError(f"{path} not found")
    with path.open(encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        rows = [{key: (value or "").strip() for key, value in row.items() if key} for row in reader]
        return list(reader.fieldnames or []), rows


def write_rows(path: Path, columns: list[str], rows: list[dict[str, str]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def refuse_existing(*paths: Path) -> None:
    """Drafts, sheets and the merged file are never overwritten: they may hold labels."""
    existing = [str(path) for path in paths if path.exists()]
    if existing:
        raise SetupError(f"already exists, not overwritten: {', '.join(existing)}")


def require_columns(path: Path, header: list[str], columns: list[str]) -> None:
    missing = [name for name in columns if name not in header]
    if missing:
        raise SetupError(f"{path}: missing column(s) {', '.join(missing)}")


# --- step 1: units ------------------------------------------------------------------


def text_units(report: dict[str, Any], language: str) -> Iterator[dict[str, str]]:
    """Every text of an IncidentReport (contract v0.2) that can hold a claim.

    claim_kind is a suggestion; it is left empty for the summary, which mixes kinds.
    sources and pipeline_version are provenance, not claims; hypothesis evidence lists
    point to observed facts and are not claims either."""

    def bilingual(
        pointer: str, value: object, kind: str, note: str = ""
    ) -> Iterator[dict[str, str]]:
        if isinstance(value, dict) and isinstance(value.get(language), str) and value[language]:
            yield {
                "claim_pointer": f"{pointer}/{language}",
                "claim_text": value[language],
                "claim_kind": kind,
                "note": note,
            }

    yield from bilingual("/summary", report.get("summary"), "", "summary: split by kind")
    for index, fact in enumerate(report.get("observed_facts") or []):
        if isinstance(fact, dict) and isinstance(fact.get("value"), str):
            yield {
                "claim_pointer": f"/observed_facts/{index}/value",
                "claim_text": fact["value"],
                "claim_kind": "observed_fact",
                "note": f"field {fact.get('field', '')}",
            }
    for index, hypothesis in enumerate(report.get("hypotheses") or []):
        if not isinstance(hypothesis, dict):
            continue
        confidence = f"confidence {hypothesis.get('confidence', '')}"
        if isinstance(hypothesis.get("mitre_name"), str) and hypothesis.get("mitre_id"):
            yield {
                "claim_pointer": f"/hypotheses/{index}",
                "claim_text": hypothesis["mitre_name"],
                "claim_kind": "mitre_mapping",
                "reported_mitre": str(hypothesis["mitre_id"]),
                "note": confidence,
            }
        yield from bilingual(
            f"/hypotheses/{index}/justification",
            hypothesis.get("justification"),
            "hypothesis",
            confidence,
        )
    yield from bilingual("/potential_impact", report.get("potential_impact"), "potential_impact")
    for index, item in enumerate(report.get("recommendations") or []):
        if isinstance(item, dict):
            note = f"priority {item.get('priority', '')}"
            yield from bilingual(
                f"/recommendations/{index}/action", item.get("action"), "recommendation", note
            )
    for index, item in enumerate(report.get("missing_evidence") or []):
        yield from bilingual(f"/missing_evidence/{index}", item, "limitation")
    for index, item in enumerate(report.get("benign_alternatives") or []):
        yield from bilingual(
            f"/benign_alternatives/{index}", item, "hypothesis", "benign alternative"
        )
    yield from bilingual("/abstention_reason", report.get("abstention_reason"), "abstention")


def mitre_comparison(technique: str, gold_ids: list[str], corpus: Any) -> str:
    """The checker's categories. Empty without the frozen corpus: exact and exact_inactive
    cannot be told apart without it, so the value is filled by a rerun with --attack-stix."""
    if corpus is None:
        return ""
    state = corpus.status.get(technique, "unknown")
    if technique in gold_ids:
        return "exact" if state == "active" else "exact_inactive"
    if not checker.MITRE.match(technique) or state != "active":
        return "invalid_id"
    successors = {new for old in gold_ids for new in corpus.revoked_by.get(old, set())}
    return "successor_candidate" if technique in successors else "not_in_gold"


def case_outcome(run_id: str, case_dir: Path) -> dict[str, str]:
    """Draft outcome of one case from the runner's response-meta.json."""
    meta_path = case_dir / "response-meta.json"
    if not meta_path.is_file():
        return {"outcome": "missing", "note": "no output for this case in the run"}
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    status = meta.get("status")
    if status == "blocked":
        reason = meta.get("blocked_reason") or "no reason recorded"
        return {"outcome": "missing", "note": f"blocked before dispatch: {reason}"}
    if status == "ok" and (case_dir / "report.json").is_file():
        return {"outcome": "annotated"}
    relative = f"{checker.RUNS_DIR}/{run_id}/{case_dir.name}/response-meta.json"
    return {"outcome": "failed", "output_path": relative, "note": f"runner status {status}"}


def build_units(
    root: Path, run_id: str, gold_path: Path, language: str, corpus: Any
) -> tuple[list[dict[str, str]], list[dict[str, str]]]:
    run_dir = root / checker.RUNS_DIR / run_id
    receipt_path = run_dir / checker.DEFAULT_RECEIPT
    if not receipt_path.is_file():
        raise SetupError(
            f"{receipt_path} not found: export the run with run_benchmark.py --export-run"
        )
    receipt = checker.read_receipt(receipt_path)
    gold = checker.load_gold(root / gold_path)
    claims: list[dict[str, str]] = []
    outcomes: list[dict[str, str]] = []
    for case_id in checker.ALL_CASES:
        outcome = {"run_id": run_id, "case_id": case_id, "output_path": "", "note": ""}
        outcome.update(case_outcome(run_id, run_dir / case_id))
        outcomes.append(outcome)
        if outcome["outcome"] != "annotated":
            continue
        report_file = run_dir / case_id / "report.json"
        inner = f"{case_id}/report.json"
        digest = checker.file_sha256(report_file, "exact")
        if receipt.get(inner) != digest:
            raise SetupError(f"{inner} is not listed with its exact digest in {receipt_path.name}")
        report = json.loads(report_file.read_bytes().decode("utf-8"))
        if report.get("abstained") is True:
            outcome["note"] = "report-level abstention: label its claims, or declare abstained"
        record = gold.get(case_id, {})
        gold_ids = checker.gold_mitre(record)
        for number, unit in enumerate(text_units(report, language), start=1):
            technique = unit.get("reported_mitre", "")
            claims.append(
                {
                    "run_id": run_id,
                    "case_id": case_id,
                    "alert_sha256": str(record.get("alert_sha256", "")),
                    "report_path": f"{checker.RUNS_DIR}/{run_id}/{inner}",
                    "report_sha256": digest,
                    "claim_id": f"C{number}",
                    "corpus_version": CORPUS_VERSION,
                    "gold_mitre": ";".join(gold_ids),
                    "mitre_comparison": mitre_comparison(technique, gold_ids, corpus)
                    if technique
                    else "",
                    **unit,
                }
            )
    return claims, outcomes


# --- step 2: sheets -----------------------------------------------------------------


def validate_claims(path: Path, rows: list[dict[str, str]]) -> None:
    errors = []
    seen: set[tuple[str, str]] = set()
    for line, row in enumerate(rows, start=2):
        key = (row["case_id"], row["claim_id"])
        if key in seen:
            errors.append(f"line {line}: duplicate claim {key[0]} {key[1]}")
        seen.add(key)
        if not checker.CLAIM_ID.match(row["claim_id"]):
            errors.append(f"line {line}: claim_id must look like C1, C2, ...")
        if row["claim_kind"] not in checker.KINDS:
            errors.append(f"line {line}: claim_kind must be one of {', '.join(checker.KINDS)}")
        if not row["claim_text"] or not row["claim_pointer"]:
            errors.append(f"line {line}: claim_pointer and claim_text are required")
    if not rows:
        errors.append("no claim")
    if errors:
        raise SetupError(f"{path}:\n  " + "\n  ".join(errors))


def build_sheet(claims: list[dict[str, str]]) -> list[dict[str, str]]:
    """A blank sheet: the same for both reviewers, so neither sees the other's labels."""
    return [{name: row.get(name, "") for name in SHEET_COLUMNS[:9]} for row in claims]


# --- step 3: merge ------------------------------------------------------------------


def read_sheet(
    path: Path, claims: list[dict[str, str]]
) -> tuple[str, dict[tuple[str, str], dict[str, str]]]:
    header, rows = read_rows(path)
    require_columns(path, header, SHEET_COLUMNS)
    by_key = {(row["case_id"], row["claim_id"]): row for row in rows}
    errors = []
    if len(by_key) != len(rows):
        errors.append("duplicate claim rows")
    expected = {(row["case_id"], row["claim_id"]): row for row in claims}
    if set(by_key) != set(expected):
        missing = sorted(set(expected) - set(by_key))
        extra = sorted(set(by_key) - set(expected))
        errors.append(f"claims differ from claims.csv (missing {missing}, extra {extra})")
    names = {row["annotator"] for row in rows}
    if len(names) != 1 or "" in names:
        errors.append(f"one annotator name per sheet is required, found {sorted(names)}")
    for key, row in sorted(by_key.items()):
        claim = expected.get(key)
        if claim and any(row[name] != claim[name] for name in IDENTITY):
            errors.append(f"{key[0]} {key[1]}: pointer or text differs from claims.csv")
        if row["label"] not in checker.LABELS:
            errors.append(f"{key[0]} {key[1]}: label must be one of {', '.join(checker.LABELS)}")
        if not row["rationale"]:
            errors.append(f"{key[0]} {key[1]}: rationale is empty")
    if errors:
        raise SetupError(f"{path}:\n  " + "\n  ".join(errors))
    return next(iter(names)), by_key


def merge_rows(
    claims: list[dict[str, str]],
    sheet_a: dict[tuple[str, str], dict[str, str]],
    sheet_b: dict[tuple[str, str], dict[str, str]],
) -> list[dict[str, str]]:
    merged = []
    for claim in claims:
        key = (claim["case_id"], claim["claim_id"])
        a, b = sheet_a[key], sheet_b[key]
        pointers = checker.split_list(a["evidence_pointers"]) + checker.split_list(
            b["evidence_pointers"]
        )
        agree = a["label"] == b["label"]
        row = {name: claim.get(name, "") for name in checker.COLUMNS}
        row.update(
            evidence_pointers=";".join(dict.fromkeys(pointers)),
            annotator_a=a["annotator"],
            label_a=a["label"],
            rationale_a=a["rationale"],
            annotator_b=b["annotator"],
            label_b=b["label"],
            rationale_b=b["rationale"],
            agreement="yes" if agree else "no",
            status="agreed" if agree else "disputed",
            final_label=a["label"] if agree else "",
        )
        merged.append(row)
    return merged


# --- command line -------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Prepare the S5-02 claim annotation work.")
    parser.add_argument("step", choices=("units", "sheets", "merge"))
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--work-dir", type=Path, help=f"default: {WORK_DIR}/<run_id>")
    parser.add_argument("--gold", type=Path, default=DEFAULT_GOLD)
    parser.add_argument("--language", choices=LANGUAGES, default="en")
    parser.add_argument("--attack-stix", type=Path, help="frozen ATT&CK Enterprise v20.0 bundle")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    args = parser.parse_args(argv)
    root = args.root.resolve()
    work = root / (args.work_dir or WORK_DIR / args.run_id)
    claims_file = work / "claims.csv"
    sheets = (work / "labels-A.csv", work / "labels-B.csv")
    try:
        if args.step == "units":
            corpus = checker.load_corpus(args.attack_stix) if args.attack_stix else None
            claims, outcomes = build_units(root, args.run_id, args.gold, args.language, corpus)
            targets = (work / "claims.draft.csv", work / "claim-annotation-cases.draft.csv")
            refuse_existing(*targets)
            write_rows(targets[0], CLAIM_COLUMNS, claims)
            write_rows(targets[1], checker.OUTCOME_COLUMNS, outcomes)
            counts = {
                name: sum(o["outcome"] == name for o in outcomes) for name in checker.OUTCOMES
            }
            print(f"wrote {targets[0]} ({len(claims)} text units) and {targets[1]} {counts}")
            if corpus is None:
                print("note: mitre_comparison is empty without --attack-stix")
            print(
                f"next: copy claims.draft.csv to {claims_file.name}, "
                "split the units into claims, then run sheets"
            )
        elif args.step == "sheets":
            header, claims = read_rows(claims_file)
            require_columns(claims_file, header, CLAIM_COLUMNS[:-1])
            validate_claims(claims_file, claims)
            refuse_existing(*sheets)
            for sheet in sheets:
                write_rows(sheet, SHEET_COLUMNS, build_sheet(claims))
            print(f"wrote {sheets[0].name} and {sheets[1].name} ({len(claims)} claims each)")
            print("send each reviewer only their own sheet")
        else:
            header, claims = read_rows(claims_file)
            require_columns(claims_file, header, CLAIM_COLUMNS[:-1])
            validate_claims(claims_file, claims)
            name_a, sheet_a = read_sheet(sheets[0], claims)
            name_b, sheet_b = read_sheet(sheets[1], claims)
            if name_a.casefold() == name_b.casefold():
                raise SetupError("labels-A.csv and labels-B.csv have the same annotator")
            out = root / args.out
            refuse_existing(out)
            merged = merge_rows(claims, sheet_a, sheet_b)
            write_rows(out, checker.COLUMNS, merged)
            disputed = sum(row["status"] == "disputed" for row in merged)
            print(f"wrote {out} ({len(merged)} claims, {disputed} disputed)")
            print("next: python scripts/check_claim_annotations.py --attack-stix <bundle>")
    except (SetupError, ValueError, json.JSONDecodeError) as error:
        print(f"error: {error}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
