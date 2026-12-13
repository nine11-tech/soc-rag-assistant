"""Tests for scripts/prepare_claim_annotations.py (S5-02 annotation setup).

Everything is synthetic: a tiny gold file and an exported run written in a temporary
repository, laid out as scripts/run_benchmark.py --export-run writes it.
"""

from __future__ import annotations

import csv
import hashlib
import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "prepare_claim_annotations.py"
_spec = importlib.util.spec_from_file_location("prepare_claim_annotations", SCRIPT)
assert _spec is not None and _spec.loader is not None
setup = importlib.util.module_from_spec(_spec)
sys.modules.setdefault(_spec.name, setup)
_spec.loader.exec_module(setup)
checker = setup.checker

RUN = "run-test"
RUN_DIR = f"reports/evaluation-runs/{RUN}"


def text(en: str) -> dict[str, str]:
    return {"en": en, "fr": f"FR {en}"}


REPORT: dict[str, Any] = {
    "report_id": "r-1",
    "created_at": "2026-12-13T00:00:00Z",
    "input_hash": "0" * 64,
    "summary": text("Encoded PowerShell started from Word."),
    "observed_facts": [{"field": "CommandLine", "value": "powershell.exe -EncodedCommand x"}],
    "hypotheses": [
        {
            "mitre_id": "T1059.001",
            "mitre_name": "PowerShell",
            "confidence": "medium",
            "justification": text("The command line runs PowerShell."),
            "evidence": ["CommandLine"],
        }
    ],
    "potential_impact": text("Unknown until the command is decoded."),
    "recommendations": [
        {"action": text("Decode the command offline."), "priority": "high"},
    ],
    "missing_evidence": [text("No script block log.")],
    "benign_alternatives": [text("An approved admin script.")],
    "sources": [],
    "abstained": False,
    "abstention_reason": None,
    "pipeline_version": {"model": "m", "prompt_version": "p", "corpus_version": "c"},
}
ABSTAINED = {
    **REPORT,
    "hypotheses": [],
    "abstained": True,
    "abstention_reason": text("The alert has too little evidence."),
}
GOLD = {"BM-001": ["T1059.001"], "BM-017": ["T1562", "T1070.001"]}


def write_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value), encoding="utf-8")


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    gold = tmp_path / "data/benchmark/gold-v1.jsonl"
    gold.parent.mkdir(parents=True)
    records = [
        {
            "case_id": case,
            "alert_sha256": hashlib.sha256(case.encode()).hexdigest(),
            "expected_conclusion": {"allowed_mitre": GOLD.get(case, ["T1003.001"])},
        }
        for case in checker.ALL_CASES
    ]
    gold.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")
    run = tmp_path / RUN_DIR
    for case in checker.ALL_CASES:
        if case == "BM-020":
            continue  # no output at all
        meta: dict[str, str | None]
        if case in {"BM-005", "BM-013", "BM-017"}:
            meta = {"status": "blocked", "blocked_reason": "multi_event_unsupported_by_contract"}
        elif case == "BM-006":
            meta = {"status": "invalid_report", "blocked_reason": None}
        else:
            meta = {"status": "ok", "blocked_reason": None}
            write_json(run / case / "report.json", ABSTAINED if case == "BM-002" else REPORT)
        write_json(run / case / "response-meta.json", meta)
    write_receipt(run)
    return tmp_path


def write_receipt(run: Path) -> None:
    lines = [
        f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.relative_to(run).as_posix()}"
        for path in sorted(run.rglob("*"))
        if path.is_file() and path.name != "SHA256SUMS"
    ]
    (run / "SHA256SUMS").write_text("\n".join(lines) + "\n", encoding="utf-8")


def work(repo: Path) -> Path:
    return repo / "artifacts/evaluation/claim-annotation" / RUN


def read(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def write(path: Path, rows: list[dict[str, str]]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def run(repo: Path, step: str, *extra: str) -> int:
    code: int = setup.main([step, "--run-id", RUN, "--root", str(repo), *extra])
    return code


# --- units ----------------------------------------------------------------------------


def test_units_drafts_outcomes_of_all_20_cases(repo: Path) -> None:
    assert run(repo, "units") == 0
    outcomes = {
        row["case_id"]: row for row in read(work(repo) / "claim-annotation-cases.draft.csv")
    }
    assert list(outcomes) == checker.ALL_CASES
    assert outcomes["BM-001"]["outcome"] == "annotated"
    assert "report-level abstention" in outcomes["BM-002"]["note"]
    assert outcomes["BM-005"]["outcome"] == "missing"
    assert (
        outcomes["BM-005"]["note"] == "blocked before dispatch: multi_event_unsupported_by_contract"
    )
    assert outcomes["BM-006"]["outcome"] == "failed"
    assert outcomes["BM-006"]["output_path"] == f"{RUN_DIR}/BM-006/response-meta.json"
    assert outcomes["BM-020"] == {
        "run_id": RUN,
        "case_id": "BM-020",
        "outcome": "missing",
        "output_path": "",
        "note": "no output for this case in the run",
    }


def test_units_lists_each_text_once_in_one_language(repo: Path) -> None:
    assert run(repo, "units") == 0
    claims = [row for row in read(work(repo) / "claims.draft.csv") if row["case_id"] == "BM-001"]
    assert [(row["claim_id"], row["claim_pointer"], row["claim_kind"]) for row in claims] == [
        ("C1", "/summary/en", ""),
        ("C2", "/observed_facts/0/value", "observed_fact"),
        ("C3", "/hypotheses/0", "mitre_mapping"),
        ("C4", "/hypotheses/0/justification/en", "hypothesis"),
        ("C5", "/potential_impact/en", "potential_impact"),
        ("C6", "/recommendations/0/action/en", "recommendation"),
        ("C7", "/missing_evidence/0/en", "limitation"),
        ("C8", "/benign_alternatives/0/en", "hypothesis"),
    ]
    mapping = claims[2]
    assert (mapping["claim_text"], mapping["reported_mitre"]) == ("PowerShell", "T1059.001")
    assert mapping["gold_mitre"] == "T1059.001"
    report = repo / RUN_DIR / "BM-001/report.json"
    assert mapping["report_path"] == f"{RUN_DIR}/BM-001/report.json"
    assert mapping["report_sha256"] == hashlib.sha256(report.read_bytes()).hexdigest()
    assert mapping["alert_sha256"] == hashlib.sha256(b"BM-001").hexdigest()
    abstention = [
        row for row in read(work(repo) / "claims.draft.csv") if row["case_id"] == "BM-002"
    ]
    assert abstention[-1]["claim_pointer"] == "/abstention_reason/en"
    assert abstention[-1]["claim_kind"] == "abstention"


def test_units_french(repo: Path) -> None:
    assert run(repo, "units", "--language", "fr") == 0
    first = read(work(repo) / "claims.draft.csv")[0]
    assert (first["claim_pointer"], first["claim_text"]) == (
        "/summary/fr",
        "FR Encoded PowerShell started from Word.",
    )


def test_units_refuses_a_report_not_in_the_receipt(repo: Path) -> None:
    write_json(repo / RUN_DIR / "BM-003/report.json", {**REPORT, "report_id": "changed"})
    assert run(repo, "units") == 1
    assert not work(repo).exists()


def test_units_needs_the_receipt(repo: Path) -> None:
    (repo / RUN_DIR / "SHA256SUMS").unlink()
    assert run(repo, "units") == 1


def test_units_never_overwrites(repo: Path) -> None:
    assert run(repo, "units") == 0
    assert run(repo, "units") == 1


@pytest.mark.parametrize(
    ("technique", "gold", "status", "expected"),
    [
        ("T1059.001", ["T1059.001"], "active", "exact"),
        ("T1562", ["T1562"], "revoked", "exact_inactive"),
        ("T1685", ["T1562"], "active", "successor_candidate"),
        ("T1003.001", ["T1562"], "active", "not_in_gold"),
        ("T9999", ["T1562"], "unknown", "invalid_id"),
    ],
)
def test_mitre_comparison_follows_the_checker(
    technique: str, gold: list[str], status: str, expected: str
) -> None:
    corpus = checker.Corpus(
        status={technique: status} if status != "unknown" else {},
        revoked_by={"T1562": {"T1685"}},
    )
    assert setup.mitre_comparison(technique, gold, corpus) == expected
    assert setup.mitre_comparison(technique, gold, None) == ""
    report = checker.Report()
    row = {
        "reported_mitre": technique,
        "gold_mitre": ";".join(gold),
        "mitre_comparison": expected,
        "claim_kind": "mitre_mapping",
    }
    checker.check_mitre(row, 2, gold, corpus, report)
    assert report.errors == []


# --- sheets and merge -----------------------------------------------------------------


def prepare_claims(repo: Path) -> list[dict[str, str]]:
    """What annotator A does: keep two BM-001 units, set kinds, fill mitre_comparison."""
    assert run(repo, "units") == 0
    claims = [row for row in read(work(repo) / "claims.draft.csv") if row["case_id"] == "BM-001"][
        :3
    ]
    claims[0]["claim_kind"] = "hypothesis"
    claims[2]["mitre_comparison"] = "exact"
    write(work(repo) / "claims.csv", claims)
    return claims


def label(sheet: Path, annotator: str, labels: list[str], evidence: str = "") -> None:
    rows = read(sheet)
    for row, value in zip(rows, labels, strict=True):
        row.update(annotator=annotator, label=value, rationale=f"{annotator}: {value}")
        row["evidence_pointers"] = evidence
    write(sheet, rows)


def test_sheets_are_blank_and_identical(repo: Path) -> None:
    claims = prepare_claims(repo)
    assert run(repo, "sheets") == 0
    a, b = read(work(repo) / "labels-A.csv"), read(work(repo) / "labels-B.csv")
    assert a == b
    assert [row["claim_id"] for row in a] == [row["claim_id"] for row in claims]
    assert all(row["label"] == row["annotator"] == row["rationale"] == "" for row in a)
    assert run(repo, "sheets") == 1  # never overwrites a sheet that may hold labels


def test_sheets_refuse_a_claim_without_kind(repo: Path) -> None:
    assert run(repo, "units") == 0
    draft = read(work(repo) / "claims.draft.csv")
    write(work(repo) / "claims.csv", draft)  # the summary kind is still empty
    assert run(repo, "sheets") == 1
    assert not (work(repo) / "labels-A.csv").exists()


def test_merge_agreed_and_disputed(repo: Path) -> None:
    prepare_claims(repo)
    assert run(repo, "sheets") == 0
    pointer = f"{RUN_DIR}/BM-001/report.json#/observed_facts/0"
    label(
        work(repo) / "labels-A.csv", "Reviewer A", ["supported", "supported", "supported"], pointer
    )
    label(work(repo) / "labels-B.csv", "Reviewer B", ["supported", "unsupported", "supported"])
    assert run(repo, "merge") == 0
    rows = read(repo / "reports/claim-annotations.csv")
    assert list(rows[0]) == checker.COLUMNS
    assert [(r["agreement"], r["status"], r["final_label"]) for r in rows] == [
        ("yes", "agreed", "supported"),
        ("no", "disputed", ""),
        ("yes", "agreed", "supported"),
    ]
    assert rows[0]["evidence_pointers"] == pointer
    assert rows[2]["reported_mitre"] == "T1059.001"
    for line, row in enumerate(rows, start=2):
        report = checker.Report()
        checker.check_review(row, line, report)
        checker.check_mitre(row, line, ["T1059.001"], None, report)
        assert report.errors == []
    assert run(repo, "merge") == 1  # the merged file is never overwritten


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ("same annotator", "same annotator"),
        ("edited text", "pointer or text differs"),
        ("no label", "label must be one of"),
        ("no rationale", "rationale is empty"),
        ("dropped claim", "claims differ"),
        ("two names", "one annotator name per sheet"),
    ],
)
def test_merge_refuses_inconsistent_sheets(
    repo: Path, capsys: pytest.CaptureFixture[str], change: str, message: str
) -> None:
    prepare_claims(repo)
    assert run(repo, "sheets") == 0
    labels = ["supported", "unsupported", "supported"]
    label(work(repo) / "labels-A.csv", "Reviewer A", labels)
    name_b = "reviewer a" if change == "same annotator" else "Reviewer B"
    label(work(repo) / "labels-B.csv", name_b, labels)
    sheet = work(repo) / "labels-B.csv"
    rows = read(sheet)
    if change == "edited text":
        rows[0]["claim_text"] = "A paraphrase."
    elif change == "no label":
        rows[1]["label"] = ""
    elif change == "no rationale":
        rows[1]["rationale"] = ""
    elif change == "dropped claim":
        rows = rows[:2]
    elif change == "two names":
        rows[1]["annotator"] = "Someone Else"
    write(sheet, rows)
    capsys.readouterr()
    assert run(repo, "merge") == 1
    assert message in capsys.readouterr().out
    assert not (repo / "reports/claim-annotations.csv").exists()


def test_merge_accepts_a_spreadsheet_byte_order_mark(repo: Path) -> None:
    prepare_claims(repo)
    assert run(repo, "sheets") == 0
    label(work(repo) / "labels-A.csv", "Reviewer A", ["supported"] * 3)
    label(work(repo) / "labels-B.csv", "Reviewer B", ["supported"] * 3)
    sheet = work(repo) / "labels-B.csv"
    sheet.write_bytes(b"\xef\xbb\xbf" + sheet.read_bytes())
    assert run(repo, "merge") == 0
