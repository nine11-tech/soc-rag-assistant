"""S5-02 claim annotation checker (scripts/check_claim_annotations.py).

Synthetic fixtures only: a two-case gold file, one report and one alert in a temporary
repository. No label here is an official annotation.
"""

from __future__ import annotations

import csv
import hashlib
import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "check_claim_annotations.py"


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("check_claim_annotations", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


checker = _load()
ALERT_SHA = "a" * 64


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    (tmp_path / "data/benchmark/alerts").mkdir(parents=True)
    for case in ("BM-001", "BM-017"):
        (tmp_path / f"data/benchmark/alerts/{case}.json").write_text("[]", encoding="utf-8")
    records = [
        {
            "case_id": "BM-001",
            "alert_sha256": ALERT_SHA,
            "expected_conclusion": {"allowed_mitre": ["T1059.001"]},
        },
        {
            "case_id": "BM-017",
            "alert_sha256": "b" * 64,
            "expected_conclusion": {"allowed_mitre": ["T1562", "T1070.001"]},
        },
    ]
    gold = "\n".join(json.dumps(record) for record in records) + "\n"
    (tmp_path / "data/benchmark/gold-v1.jsonl").write_text(gold, encoding="utf-8")
    run = tmp_path / "reports/evaluation-runs/run-test"
    run.mkdir(parents=True)
    (run / "BM-001.json").write_text('{"summary": "synthetic"}', encoding="utf-8")
    (run / "BM-017.json").write_text('{"summary": "synthetic 17"}', encoding="utf-8")
    return tmp_path


def row(repo: Path, **changes: str) -> dict[str, str]:
    case = changes.get("case_id", "BM-001")
    report = f"reports/evaluation-runs/run-test/{'BM-017' if case == 'BM-017' else 'BM-001'}.json"
    digest = hashlib.sha256((repo / report).read_bytes()).hexdigest()
    base = {
        "run_id": "run-test",
        "case_id": case,
        "alert_sha256": ALERT_SHA if case == "BM-001" else "b" * 64,
        "report_path": report,
        "report_sha256": digest,
        "claim_id": "C1",
        "claim_pointer": "/observed_facts/0",
        "claim_text": "The command line contains -EncodedCommand.",
        "claim_kind": "observed_fact",
        "evidence_pointers": "data/benchmark/alerts/BM-001.json#/0/Event/EventData/CommandLine",
        "corpus_version": "ATT&CK Enterprise v20.0",
        "reported_mitre": "",
        "gold_mitre": "T1059.001" if case == "BM-001" else "T1562;T1070.001",
        "mitre_comparison": "",
        "annotator_a": "Abdelaziz",
        "label_a": "supported",
        "rationale_a": "Value present in the field.",
        "annotator_b": "Anass",
        "label_b": "supported",
        "rationale_b": "Same value in the alert.",
        "agreement": "yes",
        "status": "agreed",
        "final_label": "supported",
        "adjudicator": "",
        "adjudication_rationale": "",
    }
    base.update(changes)
    return base


def errors(repo: Path, rows: list[dict[str, str]], **options: Any) -> list[str]:
    gold = checker.load_gold(repo / "data/benchmark/gold-v1.jsonl")
    return list(checker.check_rows(rows, repo, gold, **options).errors)


def test_valid_agreed_claim(repo: Path) -> None:
    assert errors(repo, [row(repo)]) == []


def test_disputed_claim_is_kept_for_adjudication(repo: Path) -> None:
    disputed = row(repo, label_b="unsupported", agreement="no", status="disputed", final_label="")
    assert errors(repo, [disputed]) == []
    assert any("disputed" in e for e in errors(repo, [disputed], final=True))


def test_adjudicated_claim_needs_a_third_person(repo: Path) -> None:
    base = {"label_b": "unsupported", "agreement": "no", "status": "adjudicated"}
    good = row(
        repo,
        **base,
        final_label="supported",
        adjudicator="Khalid",
        adjudication_rationale="The field shows the value.",
    )
    assert errors(repo, [good]) == []
    same = row(
        repo, **base, final_label="supported", adjudicator="Anass", adjudication_rationale="x"
    )
    assert any("adjudicator must not" in e for e in errors(repo, [same]))
    empty = row(repo, **base, final_label="supported")
    assert any("adjudicator and" in e for e in errors(repo, [empty]))


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"label_a": "true"}, "label_a"),
        ({"annotator_b": "abdelaziz"}, "two different reviewers"),
        ({"agreement": "no"}, "agreement must be yes"),
        ({"final_label": "unsupported"}, "final_label = label_a"),
        ({"rationale_b": ""}, "rationale_b"),
        ({"case_id": "BM-021"}, "BM-001..BM-020"),
        ({"alert_sha256": "c" * 64}, "alert_sha256"),
        ({"report_sha256": "d" * 64}, "report bytes"),
        ({"report_path": "../outside.json"}, "report_path"),
        ({"claim_kind": "fact"}, "claim_kind"),
        ({"claim_id": "1"}, "claim_id"),
        ({"evidence_pointers": ""}, "need evidence_pointers"),
        ({"evidence_pointers": "data/benchmark/alerts/BM-001.json"}, "file#/json/pointer"),
        ({"gold_mitre": "T1059"}, "differs from the gold record"),
        ({"corpus_version": ""}, "corpus_version"),
    ],
)
def test_invalid_rows_are_refused(repo: Path, changes: dict[str, str], message: str) -> None:
    found = errors(repo, [row(repo, **changes)])
    assert any(message in e for e in found), found


def test_unsupported_claim_needs_no_evidence(repo: Path) -> None:
    claim = row(
        repo,
        evidence_pointers="",
        label_a="unsupported",
        label_b="unsupported",
        final_label="unsupported",
        claim_text="Data was exfiltrated.",
    )
    assert errors(repo, [claim]) == []


def test_duplicate_claims_and_mixed_runs_are_refused(repo: Path) -> None:
    assert any("duplicate" in e for e in errors(repo, [row(repo), row(repo)]))
    other = row(repo, claim_id="C2", run_id="run-other")
    assert any("same non-empty run_id" in e for e in errors(repo, [row(repo), other]))


def mapping(repo: Path, reported: str, comparison: str) -> dict[str, str]:
    return row(
        repo,
        case_id="BM-017",
        claim_kind="mitre_mapping",
        reported_mitre=reported,
        mitre_comparison=comparison,
        evidence_pointers="data/benchmark/alerts/BM-017.json#/0/Event/EventData/CommandLine",
    )


def test_exact_mitre_match(repo: Path) -> None:
    assert errors(repo, [mapping(repo, "T1070.001", "exact")]) == []
    assert any("not in the gold" in e for e in errors(repo, [mapping(repo, "T1685", "exact")]))


def test_successor_is_a_candidate_not_a_match(repo: Path) -> None:
    """T1685 replaces revoked T1562 in v20.0; the reviewers still judge the behavior."""
    assert errors(repo, [mapping(repo, "T1685", "successor_candidate")]) == []
    assert errors(repo, [mapping(repo, "T1685.005", "successor_candidate")]) == []
    found = errors(repo, [mapping(repo, "T1059.001", "successor_candidate")])
    assert any("not a v20.0 successor" in e for e in found)


def test_mitre_comparison_rules(repo: Path) -> None:
    assert errors(repo, [mapping(repo, "T1003.001", "not_in_gold")]) == []
    assert errors(repo, [mapping(repo, "T9999.999x", "invalid_id")]) == []
    assert any("use exact" in e for e in errors(repo, [mapping(repo, "T1562", "not_in_gold")]))
    assert any("not an ATT&CK ID" in e for e in errors(repo, [mapping(repo, "bad", "exact")]))
    assert any("exactly one" in e for e in errors(repo, [mapping(repo, "", "")]))
    no_id = row(repo, mitre_comparison="exact")
    assert any("without reported_mitre" in e for e in errors(repo, [no_id]))


def test_final_mode_requires_all_twenty_cases(repo: Path) -> None:
    found = errors(repo, [row(repo)], final=True)
    assert any("BM-020" in e for e in found)


def write_csv(path: Path, header: list[str], rows: list[dict[str, str]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=header)
        writer.writeheader()
        writer.writerows(rows)


def test_command_line(repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
    target = repo / "reports/claim-annotations.csv"
    write_csv(target, checker.COLUMNS, [row(repo)])
    assert checker.main(["--root", str(repo)]) == 0
    assert "1 claims, 1 cases" in capsys.readouterr().out
    assert checker.main(["--root", str(repo), "--final"]) == 1
    write_csv(target, checker.COLUMNS[:-1], [])
    assert checker.main(["--root", str(repo)]) == 1
    assert "header must be exactly" in capsys.readouterr().out


def test_template_header_matches_the_checker() -> None:
    template = SCRIPT.parents[1] / "docs/evaluation/claim-annotations.template.csv"
    header = template.read_text(encoding="utf-8").splitlines()[0]
    assert header.split(",") == checker.COLUMNS
