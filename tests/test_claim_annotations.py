"""S5-02 claim annotation checker (scripts/check_claim_annotations.py).

Synthetic fixtures only: two benchmark cases with real alert files, a gold file whose
digests are computed from those files (LF rule), a run directory with reports and a receipt
of their exact bytes, a tiny synthetic ATT&CK STIX bundle and a case outcome file. Every
pointer used by a valid row resolves. No label here is an official annotation, and the STIX
bundle is not the real ATT&CK release.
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
RUN = "reports/evaluation-runs/run-test"

ALERTS = {
    "BM-001": [
        {
            "Event": {
                "System": {"EventID": 1, "Computer": "WKS-SYN-01"},
                "EventData": {
                    "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                    "CommandLine": "powershell.exe -NoProfile -EncodedCommand <synthetic_b64>",
                },
            }
        }
    ],
    "BM-017": [
        {
            "Event": {
                "System": {"EventID": 1, "Computer": "SRV-SYN-02"},
                "EventData": {"CommandLine": "wevtutil.exe cl Security"},
            }
        }
    ],
}
# Hypotheses of the BM-017 report, one per technique the tests use.
MAPPINGS = [
    "T1070.001",
    "T1685",
    "T1685.005",
    "T1003.001",
    "T1562",
    "T9999.999x",
    "T9999",
    "T1999",
    "T1888",
]
REPORTS = {
    "BM-001": {
        "observed_facts": [
            {
                "field": "CommandLine",
                "value": "powershell.exe -NoProfile -EncodedCommand <synthetic_b64>",
                "text": {
                    "en": "The command line contains -EncodedCommand and -NoProfile.",
                    "fr": "La ligne de commande contient -EncodedCommand et -NoProfile.",
                },
            }
        ],
        "hypotheses": [
            {
                "mitre_id": "T1059.001",
                "statement": {"en": "PowerShell runs an encoded command and downloads a file."},
            }
        ],
    },
    "BM-017": {
        "hypotheses": [
            {"mitre_id": technique, "statement": {"en": f"Synthetic mapping to {technique}."}}
            for technique in MAPPINGS
        ]
    },
}
# T1888 is a gold ID unknown to the synthetic corpus (regression for exact matches).
GOLD_MITRE = {"BM-001": ["T1059.001"], "BM-017": ["T1562", "T1070.001", "T1888"]}


def lf_sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def exact_sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


# Synthetic STIX: status of each technique and the revoked-by links of ATT&CK v20.0.
STIX_TECHNIQUES = {
    "T1059.001": {},
    "T1003.001": {},
    "T1685": {},
    "T1685.005": {},
    "T1562": {"revoked": True},
    "T1070.001": {"revoked": True},
    "T1999": {"x_mitre_deprecated": True},
}
STIX_REVOKED_BY = [("T1562", "T1685"), ("T1070.001", "T1685.005")]


def write_stix(path: Path) -> str:
    objects: list[dict[str, Any]] = [
        {
            "type": "attack-pattern",
            "id": f"attack-pattern--{technique}",
            "external_references": [{"source_name": "mitre-attack", "external_id": technique}],
            **flags,
        }
        for technique, flags in STIX_TECHNIQUES.items()
    ]
    objects += [
        {
            "type": "relationship",
            "relationship_type": "revoked-by",
            "source_ref": f"attack-pattern--{old}",
            "target_ref": f"attack-pattern--{new}",
        }
        for old, new in STIX_REVOKED_BY
    ]
    path.write_text(json.dumps({"type": "bundle", "objects": objects}), encoding="utf-8")
    return exact_sha(path)


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    bench = tmp_path / "data/benchmark"
    (bench / "alerts").mkdir(parents=True)
    (bench / "context").mkdir()
    run = tmp_path / RUN
    records, sums = [], []
    for case, alert in ALERTS.items():
        alert_path = bench / f"alerts/{case}.json"
        alert_path.write_text(json.dumps(alert, indent=2) + "\n", encoding="utf-8")
        context = {"case_id": case, "provided_context": ["Synthetic change ticket CHG-0001"]}
        (bench / f"context/{case}.json").write_text(json.dumps(context), encoding="utf-8")
        records.append(
            {
                "case_id": case,
                "alert_sha256": lf_sha(alert_path),
                "expected_conclusion": {"allowed_mitre": GOLD_MITRE[case]},
            }
        )
        report_path = run / case / "report.json"
        report_path.parent.mkdir(parents=True)
        report_path.write_text(json.dumps(REPORTS[case], indent=2) + "\n", encoding="utf-8")
        sums.append(f"{exact_sha(report_path)}  {case}/report.json")
    (run / "SHA256SUMS").write_text("\n".join(sums) + "\n", encoding="utf-8")
    gold = "\n".join(json.dumps(record) for record in records) + "\n"
    (bench / "gold-v1.jsonl").write_text(gold, encoding="utf-8")
    with (bench / "manifest.csv").open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["id", "alert_file", "context_file"])
        for case in ALERTS:
            writer.writerow(
                [case, f"data/benchmark/alerts/{case}.json", f"data/benchmark/context/{case}.json"]
            )
    return tmp_path


def gold_sha(repo: Path, case: str) -> str:
    return lf_sha(repo / f"data/benchmark/alerts/{case}.json")


def row(repo: Path, **changes: str) -> dict[str, str]:
    case = changes.get("case_id", "BM-001")
    known = case if case in ALERTS else "BM-001"
    report = f"{RUN}/{known}/report.json"
    base = {
        "run_id": "run-test",
        "case_id": case,
        "alert_sha256": gold_sha(repo, known),
        "report_path": report,
        "report_sha256": exact_sha(repo / report),
        "claim_id": "C1",
        "claim_pointer": "/observed_facts/0/text/en",
        "claim_text": "The command line contains -EncodedCommand",
        "claim_kind": "observed_fact",
        "evidence_pointers": f"data/benchmark/alerts/{known}.json#/0/Event/EventData/CommandLine",
        "corpus_version": "ATT&CK Enterprise v20.0",
        "reported_mitre": "",
        "gold_mitre": ";".join(GOLD_MITRE[known]),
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


def corpus(repo: Path) -> Any:
    path = repo / "attack-synthetic.json"
    return checker.load_corpus(path, write_stix(path))


def context(repo: Path, input_hash: str = "lf", with_corpus: bool = False) -> Any:
    bench = repo / "data/benchmark"
    return checker.Context(
        root=repo,
        gold=checker.load_gold(bench / "gold-v1.jsonl"),
        manifest=checker.load_manifest(bench / "manifest.csv"),
        input_hash=input_hash,
        corpus=corpus(repo) if with_corpus else None,
    )


def errors(
    repo: Path,
    rows: list[dict[str, str]],
    input_hash: str = "lf",
    with_corpus: bool = False,
    **options: Any,
) -> list[str]:
    ctx = context(repo, input_hash, with_corpus)
    return list(checker.check_rows(rows, ctx, **options).errors)


def assert_error(found: list[str], message: str) -> None:
    assert any(message in error for error in found), found


# --- valid rows -------------------------------------------------------------------------


def test_valid_agreed_claim(repo: Path) -> None:
    assert errors(repo, [row(repo)]) == []


def test_evidence_may_point_to_context_and_report(repo: Path) -> None:
    claim = row(
        repo,
        evidence_pointers=(
            "data/benchmark/context/BM-001.json#/provided_context/0;"
            f"{RUN}/BM-001/report.json#/observed_facts/0/value"
        ),
    )
    assert errors(repo, [claim]) == []


def test_split_claims_are_traceable(repo: Path) -> None:
    """Two claims split from one hypothesis sentence each point to that sentence."""
    pointer = "/hypotheses/0/statement/en"
    first = row(repo, claim_pointer=pointer, claim_text="PowerShell runs an encoded command")
    second = row(repo, claim_id="C2", claim_pointer=pointer, claim_text="downloads a file.")
    elided = row(repo, claim_id="C3", claim_pointer=pointer, claim_text="PowerShell ... a file")
    french = row(
        repo,
        claim_id="C4",
        claim_pointer="/observed_facts/0/text/fr",
        claim_text="contient -EncodedCommand",
    )
    assert errors(repo, [first, second, elided, french]) == []


def test_disputed_claim_is_kept_for_adjudication(repo: Path) -> None:
    disputed = row(repo, label_b="unsupported", agreement="no", status="disputed", final_label="")
    assert errors(repo, [disputed]) == []
    assert_error(errors(repo, [disputed], final=True), "disputed")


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
    assert_error(errors(repo, [same]), "adjudicator must not")
    assert_error(errors(repo, [row(repo, **base, final_label="supported")]), "adjudicator and")


def test_unsupported_claim_needs_no_evidence(repo: Path) -> None:
    claim = row(
        repo,
        evidence_pointers="",
        label_a="unsupported",
        label_b="unsupported",
        final_label="unsupported",
    )
    assert errors(repo, [claim]) == []


# --- P1: pointers are resolved ----------------------------------------------------------


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"claim_pointer": "/does/not/exist"}, "does not resolve"),
        ({"claim_pointer": "/observed_facts/5/text/en"}, "does not resolve"),
        ({"claim_pointer": "/observed_facts/01/text/en"}, "does not resolve"),
        ({"claim_pointer": "/observed~2facts"}, "does not resolve"),
        ({"claim_pointer": "observed_facts/0"}, "does not resolve"),
        ({"claim_pointer": "/observed_facts/0/field/x"}, "does not resolve"),
        ({"claim_text": "The command downloads ransomware"}, "not found"),
        ({"claim_text": "The command line clearly contains -EncodedCommand"}, "not found"),
        ({"claim_pointer": "/hypotheses/0/statement/en"}, "not found"),
        ({"claim_text": ""}, "claim_text is empty"),
        (
            {"evidence_pointers": "data/benchmark/alerts/BM-001.json#/does/not/exist"},
            "does not resolve",
        ),
        ({"evidence_pointers": "data/benchmark/alerts/BM-001.json"}, "does not resolve"),
        (
            {"evidence_pointers": "data/benchmark/alerts/BM-017.json#/0/Event/EventData"},
            "not the alert, context or report of BM-001",
        ),
        (
            {"evidence_pointers": "data/benchmark/gold-v1.jsonl#/0"},
            "not the alert, context or report",
        ),
        (
            {"evidence_pointers": f"{RUN}/BM-017/report.json#/hypotheses/0"},
            "not the alert, context or report",
        ),
    ],
)
def test_untraceable_claims_are_refused(repo: Path, changes: dict[str, str], message: str) -> None:
    assert_error(errors(repo, [row(repo, **changes)]), message)


def test_unreadable_report_json_is_refused(repo: Path) -> None:
    report = repo / RUN / "BM-001/report.json"
    report.write_text("{not json", encoding="utf-8")
    digest = exact_sha(report)
    (repo / RUN / "SHA256SUMS").write_text(f"{digest}  BM-001/report.json\n", encoding="utf-8")
    assert_error(errors(repo, [row(repo, report_sha256=digest)]), "not readable JSON")


# --- P1: alert and report digests are bound to files and to the run receipt ------------


def test_altered_alert_is_refused(repo: Path) -> None:
    claim = row(repo)
    (repo / "data/benchmark/alerts/BM-001.json").write_text("[]", encoding="utf-8")
    assert_error(errors(repo, [claim]), "does not hash to the gold alert_sha256")


def test_dummy_alert_digest_is_refused(repo: Path) -> None:
    assert_error(errors(repo, [row(repo, alert_sha256="a" * 64)]), "does not match the gold")


def test_cross_case_alert_digest_is_refused(repo: Path) -> None:
    claim = row(repo, alert_sha256=gold_sha(repo, "BM-017"))
    assert_error(errors(repo, [claim]), "does not match the gold record of BM-001")


def test_crlf_checkout_follows_the_hash_policy(repo: Path) -> None:
    """Windows checkouts may add CR: accepted under the LF rule, refused with --hash exact."""
    alert = repo / "data/benchmark/alerts/BM-001.json"
    alert.write_bytes(alert.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))
    assert errors(repo, [row(repo)]) == []
    assert_error(errors(repo, [row(repo)], input_hash="exact"), "does not hash")


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"report_sha256": "d" * 64}, "not listed with this digest"),
        ({"report_sha256": "not-a-digest"}, "not a SHA-256 digest"),
        ({"report_path": "../outside.json"}, "must be inside"),
        ({"report_path": "data/benchmark/alerts/BM-001.json"}, "must be inside"),
        ({"report_path": f"{RUN}/BM-017/report.json"}, "is not the report of BM-001"),
        ({"report_path": f"{RUN}/BM-001/missing.json"}, "not a file in the repository"),
    ],
)
def test_report_must_belong_to_the_case_and_run(
    repo: Path, changes: dict[str, str], message: str
) -> None:
    assert_error(errors(repo, [row(repo, **changes)]), message)


def test_report_must_be_listed_in_the_receipt(repo: Path) -> None:
    (repo / RUN / "SHA256SUMS").write_text("", encoding="utf-8")
    assert_error(errors(repo, [row(repo)]), "not listed with this digest")
    (repo / RUN / "SHA256SUMS").unlink()
    assert_error(errors(repo, [row(repo)]), "run receipt")


def test_edited_report_is_refused(repo: Path) -> None:
    claim = row(repo)
    report = repo / RUN / "BM-001/report.json"
    report.write_text(
        report.read_text(encoding="utf-8").replace("-NoProfile", "-NoP"), encoding="utf-8"
    )
    assert_error(errors(repo, [claim]), "does not match the exact report bytes")


def test_report_identity_is_exact_bytes(repo: Path) -> None:
    """Run artifacts keep exact-byte identity: a report that differs only by line endings is
    a different artifact, even though benchmark inputs are compared after LF normalization."""
    report = repo / RUN / "BM-001/report.json"
    lf = json.dumps(REPORTS["BM-001"], indent=2).encode("utf-8") + b"\n"
    report.write_bytes(lf.replace(b"\n", b"\r\n"))
    crlf_digest = hashlib.sha256(lf.replace(b"\n", b"\r\n")).hexdigest()
    lf_digest = hashlib.sha256(lf).hexdigest()
    receipt = repo / RUN / "SHA256SUMS"
    receipt.write_bytes(f"{crlf_digest}  BM-001/report.json\n".encode())
    assert errors(repo, [row(repo, report_sha256=crlf_digest)]) == []
    assert_error(errors(repo, [row(repo, report_sha256=lf_digest)]), "not listed")
    receipt.write_bytes(f"{lf_digest}  BM-001/report.json\n".encode())
    found = errors(repo, [row(repo, report_sha256=lf_digest)])
    assert_error(found, "does not match the exact report bytes")


def test_receipt_name_is_configurable(repo: Path) -> None:
    (repo / RUN / "SHA256SUMS").rename(repo / RUN / "receipt.sha256")
    ctx = context(repo)
    ctx.receipt_name = "receipt.sha256"
    assert checker.check_rows([row(repo)], ctx).errors == []


# --- structure, review and MITRE rules --------------------------------------------------


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"label_a": "true"}, "label_a"),
        ({"annotator_b": "abdelaziz"}, "two different reviewers"),
        ({"agreement": "no"}, "agreement must be yes"),
        ({"final_label": "unsupported"}, "final_label = label_a"),
        ({"rationale_b": ""}, "rationale_b"),
        ({"case_id": "BM-021"}, "BM-001..BM-020"),
        ({"claim_kind": "fact"}, "claim_kind"),
        ({"claim_id": "1"}, "claim_id"),
        ({"evidence_pointers": ""}, "need evidence_pointers"),
        ({"gold_mitre": "T1059"}, "differs from the gold record"),
        ({"corpus_version": ""}, "corpus_version"),
    ],
)
def test_invalid_rows_are_refused(repo: Path, changes: dict[str, str], message: str) -> None:
    assert_error(errors(repo, [row(repo, **changes)]), message)


def test_duplicate_claims_and_mixed_runs_are_refused(repo: Path) -> None:
    assert_error(errors(repo, [row(repo), row(repo)]), "duplicate")
    other = row(repo, claim_id="C2", run_id="run-other")
    assert_error(errors(repo, [row(repo), other]), "same non-empty run_id")


def mapping(repo: Path, reported: str, comparison: str, index: int | None = None) -> dict[str, str]:
    position = MAPPINGS.index(reported) if index is None else index
    return row(
        repo,
        case_id="BM-017",
        claim_kind="mitre_mapping",
        claim_pointer=f"/hypotheses/{position}",
        claim_text=f"Synthetic mapping to {MAPPINGS[position]}",
        reported_mitre=reported,
        mitre_comparison=comparison,
        evidence_pointers="data/benchmark/alerts/BM-017.json#/0/Event/EventData/CommandLine",
    )


def test_exact_mitre_match(repo: Path) -> None:
    assert errors(repo, [mapping(repo, "T1070.001", "exact")]) == []
    assert_error(errors(repo, [mapping(repo, "T1685", "exact")]), "not in the gold")


def test_successor_is_a_candidate_not_a_match(repo: Path) -> None:
    """T1685 replaces revoked T1562 in v20.0; the reviewers still judge the behavior."""
    assert errors(repo, [mapping(repo, "T1685", "successor_candidate")]) == []
    assert errors(repo, [mapping(repo, "T1685.005", "successor_candidate")]) == []
    found = errors(repo, [mapping(repo, "T1003.001", "successor_candidate")])
    assert_error(found, "not a revoked-by successor")


def test_mitre_comparison_rules(repo: Path) -> None:
    assert errors(repo, [mapping(repo, "T1003.001", "not_in_gold")]) == []
    assert errors(repo, [mapping(repo, "T9999.999x", "invalid_id")]) == []
    assert_error(errors(repo, [mapping(repo, "T1562", "not_in_gold")]), "use exact")
    no_id = row(repo, mitre_comparison="exact")
    assert_error(errors(repo, [no_id]), "without reported_mitre")


def test_reported_mitre_must_be_at_the_pointer(repo: Path) -> None:
    found = errors(repo, [mapping(repo, "T1685", "successor_candidate", index=0)])
    assert_error(found, "reported_mitre T1685 is not at /hypotheses/0")
    empty = row(
        repo,
        case_id="BM-017",
        claim_kind="mitre_mapping",
        claim_pointer="/hypotheses/0",
        claim_text="Synthetic mapping to T1070.001",
        evidence_pointers="data/benchmark/alerts/BM-017.json#/0/Event/EventData/CommandLine",
    )
    assert_error(errors(repo, [empty]), "exactly one")


# --- frozen ATT&CK corpus -------------------------------------------------------------


def test_corpus_validation_is_pending_without_the_bundle(repo: Path) -> None:
    result = checker.check_rows([mapping(repo, "T9999", "not_in_gold")], context(repo))
    assert result.errors == []
    assert result.corpus_pending == 1


@pytest.mark.parametrize(
    ("reported", "comparison", "message"),
    [
        ("T9999", "not_in_gold", "T9999 is unknown in the frozen corpus"),
        ("T1999", "not_in_gold", "T1999 is deprecated in the frozen corpus"),
        ("T1003.001", "invalid_id", "active in the frozen corpus"),
        ("T1003.001", "successor_candidate", "not a revoked-by successor"),
        ("T1562", "exact", "T1562 is revoked in the frozen corpus; use exact_inactive"),
        ("T1070.001", "exact", "revoked in the frozen corpus; use exact_inactive"),
        ("T1888", "exact", "T1888 is unknown in the frozen corpus; use exact_inactive"),
        ("T1562", "invalid_id", "in the gold record; use exact or exact_inactive"),
        ("T1003.001", "exact_inactive", "not in the gold record"),
    ],
)
def test_corpus_rejects_wrong_categories(
    repo: Path, reported: str, comparison: str, message: str
) -> None:
    found = errors(repo, [mapping(repo, reported, comparison)], with_corpus=True)
    assert_error(found, message)


@pytest.mark.parametrize(
    ("reported", "comparison"),
    [
        ("T1003.001", "not_in_gold"),
        ("T1685", "successor_candidate"),
        ("T1685.005", "successor_candidate"),
        ("T9999", "invalid_id"),
        ("T1999", "invalid_id"),
        ("T9999.999x", "invalid_id"),
        ("T1070.001", "exact_inactive"),
        ("T1562", "exact_inactive"),
        ("T1888", "exact_inactive"),
    ],
)
def test_corpus_accepts_right_categories(repo: Path, reported: str, comparison: str) -> None:
    assert errors(repo, [mapping(repo, reported, comparison)], with_corpus=True) == []


def test_active_gold_id_is_exact(repo: Path) -> None:
    claim = {
        "claim_kind": "mitre_mapping",
        "claim_pointer": "/hypotheses/0",
        "claim_text": "PowerShell runs an encoded command",
        "reported_mitre": "T1059.001",
    }
    assert errors(repo, [row(repo, **claim, mitre_comparison="exact")], with_corpus=True) == []
    found = errors(repo, [row(repo, **claim, mitre_comparison="exact_inactive")], with_corpus=True)
    assert_error(found, "T1059.001 is active in the frozen corpus; use exact")


def test_exact_without_corpus_is_pending(repo: Path) -> None:
    result = checker.check_rows([mapping(repo, "T1562", "exact")], context(repo))
    assert result.errors == []
    assert result.corpus_pending == 1


def test_corpus_bundle_must_be_the_pinned_one(repo: Path) -> None:
    path = repo / "attack-synthetic.json"
    write_stix(path)
    with pytest.raises(ValueError, match="expected"):
        checker.load_corpus(path)


# --- --final: outcomes of all 20 cases, corpus, no dispute -----------------------------


def outcomes(repo: Path, **changes: dict[str, str]) -> list[dict[str, str]]:
    failure = repo / RUN / "BM-005/error.json"
    failure.parent.mkdir(parents=True, exist_ok=True)
    failure.write_text('{"error": "synthetic timeout"}', encoding="utf-8")
    items = []
    for case in checker.ALL_CASES:
        item = {"run_id": "run-test", "case_id": case, "output_path": "", "note": ""}
        if case == "BM-001":
            item["outcome"] = "annotated"
        elif case == "BM-005":
            item.update(outcome="failed", output_path=f"{RUN}/BM-005/error.json")
        else:
            item.update(outcome="missing", note="Synthetic: no output in the test run.")
        item.update(changes.get(case, {}))
        items.append(item)
    return items


def final_errors(repo: Path, items: list[dict[str, str]] | None) -> list[str]:
    return errors(repo, [row(repo)], with_corpus=True, final=True, outcomes=items)


def test_final_accepts_declared_failed_and_missing_cases(repo: Path) -> None:
    assert final_errors(repo, outcomes(repo)) == []


def test_final_needs_outcomes_and_corpus(repo: Path) -> None:
    assert_error(final_errors(repo, None), "--outcomes")
    found = errors(repo, [row(repo)], final=True, outcomes=outcomes(repo))
    assert_error(found, "--attack-stix")


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"BM-002": {"outcome": "annotated"}}, "BM-002 is annotated but has no claim"),
        ({"BM-001": {"outcome": "missing", "note": "x"}}, "BM-001 is missing but has claims"),
        ({"BM-005": {"output_path": ""}}, "failed case needs output_path"),
        ({"BM-005": {"output_path": "data/benchmark/manifest.csv"}}, "failed case needs"),
        ({"BM-006": {"note": ""}}, "missing case needs a note"),
        ({"BM-007": {"outcome": "skipped"}}, "outcome must be one of"),
        ({"BM-008": {"run_id": "run-other"}}, "run_id must be"),
        ({"BM-009": {"case_id": "BM-001"}}, "BM-009 must be declared exactly once"),
    ],
)
def test_final_rejects_inconsistent_outcomes(
    repo: Path, changes: dict[str, dict[str, str]], message: str
) -> None:
    assert_error(final_errors(repo, outcomes(repo, **changes)), message)


ABSTAINED = {"outcome": "abstained", "output_path": f"{RUN}/BM-017/report.json", "note": ""}


def test_final_accepts_an_abstained_case_without_claims(repo: Path) -> None:
    """A report-level abstention emits no claim: it is declared, not given invented claims."""
    write_case_report(repo, incident_report())
    assert final_errors(repo, outcomes(repo, **{"BM-017": ABSTAINED})) == []


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"BM-017": {**ABSTAINED, "output_path": ""}}, "abstained case needs output_path"),
        (
            {"BM-017": {**ABSTAINED, "output_path": f"{RUN}/BM-001/report.json"}},
            "abstained case needs output_path",
        ),
        (
            {"BM-017": {**ABSTAINED, "output_path": "data/benchmark/manifest.csv"}},
            "abstained case needs output_path",
        ),
        (
            {"BM-001": {**ABSTAINED, "output_path": f"{RUN}/BM-001/report.json"}},
            "BM-001 is abstained but has claims",
        ),
    ],
)
def test_final_rejects_inconsistent_abstentions(
    repo: Path, changes: dict[str, dict[str, str]], message: str
) -> None:
    assert_error(final_errors(repo, outcomes(repo, **changes)), message)


def test_abstained_report_must_match_the_run_receipt(repo: Path) -> None:
    (repo / RUN / "BM-017/report.json").write_text('{"abstained": true}\n', encoding="utf-8")
    found = final_errors(repo, outcomes(repo, **{"BM-017": ABSTAINED}))
    assert_error(found, "BM-017/report.json is not listed with its exact digest")
    (repo / RUN / "SHA256SUMS").unlink()
    found = final_errors(repo, outcomes(repo, **{"BM-017": ABSTAINED}))
    assert_error(found, "BM-017/report.json is not listed with its exact digest")


def relist_receipt(repo: Path) -> None:
    """Rewrite the run receipt so that every file of the run is listed with its digest."""
    run = repo / RUN
    files = sorted(p for p in run.rglob("*") if p.is_file() and p.name != "SHA256SUMS")
    lines = [f"{exact_sha(p)}  {p.relative_to(run).as_posix()}" for p in files]
    (run / "SHA256SUMS").write_text("\n".join(lines) + "\n", encoding="utf-8")


def test_abstained_case_must_point_to_the_case_report(repo: Path) -> None:
    """Another receipt-listed artifact of the same case folder is not its report."""
    request = {**ABSTAINED, "output_path": f"{RUN}/BM-017/request.json"}
    items = outcomes(repo, **{"BM-017": request})
    (repo / RUN / "BM-017/request.json").write_text('{"alert": {}}\n', encoding="utf-8")
    relist_receipt(repo)
    assert_error(final_errors(repo, items), "abstained case needs output_path")


SYNTHETIC_TEXT = {"fr": "Texte synthetique.", "en": "Synthetic text."}
HYPOTHESIS = {
    "mitre_id": "T1059.001",
    "mitre_name": "PowerShell",
    "confidence": "low",
    "justification": SYNTHETIC_TEXT,
    "evidence": ["CommandLine"],
}


def incident_report(**changes: object) -> str:
    """A minimal IncidentReport (contract v0.2) that abstains, as JSON text."""
    report: dict[str, object] = {
        "report_id": "synthetic-report",
        "created_at": "2026-01-01T00:00:00Z",
        "input_hash": "0" * 64,
        "summary": SYNTHETIC_TEXT,
        "observed_facts": [{"field": "EventID", "value": "1"}],
        "hypotheses": [],
        "potential_impact": SYNTHETIC_TEXT,
        "recommendations": [
            {"action": SYNTHETIC_TEXT, "priority": "low", "requires_analyst_approval": True}
        ],
        "missing_evidence": [SYNTHETIC_TEXT],
        "benign_alternatives": [],
        "sources": [],
        "abstained": True,
        "abstention_reason": SYNTHETIC_TEXT,
        "pipeline_version": {"model": "synthetic", "prompt_version": "0", "corpus_version": "0"},
    }
    report.update(changes)
    return json.dumps(report)


def write_case_report(repo: Path, content: str) -> None:
    (repo / RUN / "BM-017/report.json").write_text(content, encoding="utf-8")
    relist_receipt(repo)


@pytest.mark.parametrize(
    "content",
    [
        "{not json\n",
        "[]\n",
        '{"anything": true}\n',
        incident_report(abstained="true"),
        incident_report(abstained=1),
    ],
)
def test_abstained_report_must_follow_the_report_contract(repo: Path, content: str) -> None:
    """Only a strictly valid IncidentReport is accepted: no arbitrary object, no coercion."""
    items = outcomes(repo, **{"BM-017": ABSTAINED})
    write_case_report(repo, content)
    found = final_errors(repo, items)
    assert_error(found, "BM-017/report.json is not a valid IncidentReport")


@pytest.mark.parametrize(
    "changes",
    [
        {"abstained": False, "abstention_reason": None, "hypotheses": [HYPOTHESIS]},
        {"abstained": False, "abstention_reason": None},
        {"hypotheses": [HYPOTHESIS]},
        {"abstention_reason": None},
    ],
)
def test_abstained_report_must_be_a_genuine_abstention(
    repo: Path, changes: dict[str, object]
) -> None:
    """A valid IncidentReport that does not abstain cannot back an abstained case."""
    items = outcomes(repo, **{"BM-017": ABSTAINED})
    write_case_report(repo, incident_report(**changes))
    found = final_errors(repo, items)
    assert_error(found, "BM-017/report.json is not a report-level abstention")


def test_report_name_is_configurable(repo: Path) -> None:
    run = repo / RUN
    (run / "BM-017/report.json").unlink()
    (run / "BM-017/output.json").write_text(incident_report(), encoding="utf-8")
    output = {**ABSTAINED, "output_path": f"{RUN}/BM-017/output.json"}
    items = outcomes(repo, **{"BM-017": output})
    relist_receipt(repo)
    assert_error(final_errors(repo, items), "abstained case needs output_path")
    ctx = context(repo, with_corpus=True)
    ctx.report_name = "output.json"
    assert checker.check_rows([row(repo)], ctx, final=True, outcomes=items).errors == []


# --- pointer helper (RFC 6901) ---------------------------------------------------------


def test_rfc6901_escapes() -> None:
    document = {"a/b": {"m~n": [10, 20]}}
    assert checker.resolve_pointer(document, "/a~1b/m~0n/1") == 20
    with pytest.raises(checker.PointerError):
        checker.resolve_pointer(document, "/a~1b/m~0n/-")


# --- command line and template ---------------------------------------------------------


def write_csv(path: Path, header: list[str], rows: list[dict[str, str]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=header)
        writer.writeheader()
        writer.writerows(rows)


def test_command_line(
    repo: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    target = repo / "reports/claim-annotations.csv"
    write_csv(target, checker.COLUMNS, [row(repo)])
    assert checker.main(["--root", str(repo)]) == 0
    assert "1 claims, 1 cases" in capsys.readouterr().out
    assert checker.main(["--root", str(repo), "--final"]) == 1
    stix = repo / "attack-synthetic.json"
    digest = write_stix(stix)
    items = outcomes(repo)
    write_csv(repo / "reports/claim-annotation-cases.csv", checker.OUTCOME_COLUMNS, items)
    final = ["--root", str(repo), "--final", "--attack-stix", str(stix)]
    assert checker.main(final) == 1
    assert "expected 2339a3c3" in capsys.readouterr().out
    with pytest.raises(SystemExit):
        checker.main([*final, "--attack-sha256", digest])
    monkeypatch.setattr(checker, "PINNED_ATTACK_SHA256", digest)
    assert checker.main(final) == 0
    assert f"corpus: ATT&CK bundle sha256 {digest}" in capsys.readouterr().out
    write_csv(target, checker.COLUMNS, [row(repo, claim_pointer="/does/not/exist")])
    assert checker.main(["--root", str(repo)]) == 1
    assert "does not resolve" in capsys.readouterr().out
    write_csv(target, checker.COLUMNS[:-1], [])
    assert checker.main(["--root", str(repo)]) == 1
    assert "header must be exactly" in capsys.readouterr().out


def test_pinned_digest_matches_the_repository_source_manifest() -> None:
    """The pinned corpus digest is the one recorded for the ATT&CK v20.0 source."""
    manifest = SCRIPT.parents[1] / "data/sources/mitre_attack/v20.0/manifest.yml"
    if not manifest.is_file():
        pytest.skip("ATT&CK source manifest not in this checkout")
    assert checker.PINNED_ATTACK_SHA256 in manifest.read_text(encoding="utf-8")


def test_template_header_matches_the_checker() -> None:
    template = SCRIPT.parents[1] / "docs/evaluation/claim-annotations.template.csv"
    header = template.read_text(encoding="utf-8").splitlines()[0]
    assert header.split(",") == checker.COLUMNS
