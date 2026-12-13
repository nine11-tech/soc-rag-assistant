"""Validate the S5-02 claim annotation file (reports/claim-annotations.csv).

One row is one claim taken from one generated report of the frozen S5-01 run, labelled
independently by two reviewers. The checker only verifies structure and traceability:
it never decides a label, never resolves a disagreement and never implies approval.

Traceability means: the alert file of the case (data/benchmark/manifest.csv) hashes to the
gold and CSV digest; the report is listed with the same digest in the run receipt; every JSON
pointer (RFC 6901) resolves; the claim text is found in the pointed report value; evidence
points only into the case's own alert, context or report.

Two digest rules are kept apart. Benchmark inputs are repository files: they are hashed after
CRLF -> LF normalization (--input-hash exact to disable). Run artifacts (reports) are hashed on
their exact bytes, always. The receipt file name is set with --receipt until S5-01 fixes it.

MITRE IDs are checked against the frozen ATT&CK STIX bundle given with --attack-stix. Its
SHA-256 must equal PINNED_ATTACK_SHA256 (no command-line override); the digest is printed so it
can be recorded against the frozen run manifest. Without the bundle, corpus checks are
reported as pending and --final fails. --final also needs the case outcome file (--outcomes),
where abstained, failed or missing outputs are declared instead of being given invented
claims.

The checker cannot prove that every claim of a report was extracted, nor that the two reviewers
worked independently: those stay review-process duties.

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

from pydantic import ValidationError

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from api.schemas import IncidentReport  # noqa: E402  (report contract v0.2)

DEFAULT_FILE = Path("reports/claim-annotations.csv")
DEFAULT_GOLD = Path("data/benchmark/gold-v1.jsonl")
DEFAULT_MANIFEST = Path("data/benchmark/manifest.csv")
RUNS_DIR = "reports/evaluation-runs"
DEFAULT_RECEIPT = "SHA256SUMS"
DEFAULT_REPORT_NAME = "report.json"
DEFAULT_OUTCOMES = Path("reports/claim-annotation-cases.csv")
HASH_MODES = ("lf", "exact")
# SHA-256 of the pinned ATT&CK Enterprise v20.0 STIX bundle (data/sources/mitre_attack/v20.0).
PINNED_ATTACK_SHA256 = "2339a3c36353d5ee2c07e98af3fafbf00761e0e3979ede06402657445b7b4278"
OUTCOME_COLUMNS = ["run_id", "case_id", "outcome", "output_path", "note"]
OUTCOMES = ("annotated", "abstained", "failed", "missing")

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
COMPARISONS = ("exact", "exact_inactive", "successor_candidate", "not_in_gold", "invalid_id")
# Labels that rest on evidence and must point to it.
NEEDS_EVIDENCE = ("supported", "contradictory")
# revoked-by links in the pinned ATT&CK Enterprise v20.0 release (data/manifest.yml).
# A successor is a candidate for comparison, never automatic proof of equivalence.
# Used only when no corpus is given; with --attack-stix the bundle's revoked-by links are used.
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
    corpus_pending: int = 0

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


@dataclass(frozen=True)
class Corpus:
    """Technique status from an ATT&CK STIX bundle: active, revoked or deprecated."""

    status: dict[str, str]
    revoked_by: dict[str, set[str]]
    sha256: str = ""

    def active(self, technique: str) -> bool:
        return self.status.get(technique) == "active"


def load_corpus(path: Path, expected_sha256: str = PINNED_ATTACK_SHA256) -> Corpus:
    digest = file_sha256(path, "exact")
    if digest != expected_sha256:
        raise ValueError(f"{path.name} has SHA-256 {digest}, expected {expected_sha256}")
    objects = json.loads(path.read_text(encoding="utf-8")).get("objects", [])
    by_stix: dict[str, str] = {}
    status: dict[str, str] = {}
    for item in objects:
        if item.get("type") != "attack-pattern":
            continue
        external = next(
            (
                ref.get("external_id")
                for ref in item.get("external_references", [])
                if ref.get("source_name") == "mitre-attack"
            ),
            None,
        )
        if not external:
            continue
        by_stix[item["id"]] = external
        if item.get("revoked"):
            status[external] = "revoked"
        elif item.get("x_mitre_deprecated"):
            status.setdefault(external, "deprecated")
        else:
            status[external] = "active"
    revoked_by: dict[str, set[str]] = {}
    for item in objects:
        if item.get("type") == "relationship" and item.get("relationship_type") == "revoked-by":
            old, new = (
                by_stix.get(item.get("source_ref", "")),
                by_stix.get(item.get("target_ref", "")),
            )
            if old and new:
                revoked_by.setdefault(old, set()).add(new)
    return Corpus(status=status, revoked_by=revoked_by, sha256=digest)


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


def check_mitre(
    row: dict[str, str], line: int, gold_ids: list[str], corpus: Corpus | None, report: Report
) -> None:
    """Gold membership and current-corpus validity are separate facts.

    exact: in the gold record and active in the frozen corpus. exact_inactive: in the gold
    record (kept traceable, e.g. a legacy gold label) but unknown, revoked or deprecated in the
    frozen corpus, so the emitted ID is not valid. successor_candidate: an active revoked-by
    successor of a gold ID. not_in_gold: active and absent from gold. invalid_id: absent from
    gold and malformed, unknown, revoked or deprecated. Without a corpus, only gold membership
    and form are checked and the corpus part is counted as pending."""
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
        state = corpus.status.get(technique, "unknown") if corpus else None
        if comparison == "invalid_id":
            if technique in gold_ids:
                report.error(
                    line, f"{technique} is in the gold record; use exact or exact_inactive"
                )
            elif corpus is None:
                report.corpus_pending += 1
            elif state == "active":
                report.error(line, f"{technique} is active in the frozen corpus, not invalid_id")
            continue
        if not MITRE.match(technique):
            report.error(line, f"reported_mitre {technique!r} is not an ATT&CK ID")
            continue
        if comparison in ("exact", "exact_inactive"):
            if technique not in gold_ids:
                report.error(
                    line, f"{technique} is marked {comparison} but is not in the gold record"
                )
            elif corpus is None:
                report.corpus_pending += 1
            elif comparison == "exact" and state != "active":
                report.error(
                    line, f"{technique} is {state} in the frozen corpus; use exact_inactive"
                )
            elif comparison == "exact_inactive" and state == "active":
                report.error(line, f"{technique} is active in the frozen corpus; use exact")
            continue
        if comparison == "not_in_gold" and technique in gold_ids:
            report.error(line, f"{technique} is in the gold record; use exact or exact_inactive")
            continue
        if corpus is None:
            report.corpus_pending += 1
            successors = {SUCCESSORS_V20.get(old) for old in gold_ids}
        else:
            successors = {new for old in gold_ids for new in corpus.revoked_by.get(old, set())}
            if state != "active":
                report.error(line, f"{technique} is {state} in the frozen corpus")
        if comparison == "successor_candidate" and technique not in successors:
            report.error(line, f"{technique} is not a revoked-by successor of {gold_ids}")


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
    input_hash: str = "lf"
    receipt_name: str = DEFAULT_RECEIPT
    report_name: str = DEFAULT_REPORT_NAME
    corpus: Corpus | None = None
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
            path = self.path(f"{RUNS_DIR}/{run_id}/{self.receipt_name}") if run_id else None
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
    elif file_sha256(alert, ctx.input_hash) != expected:
        report.error(line, f"{alert_file} does not hash to the gold alert_sha256 of {case_id}")


def check_report(row: dict[str, str], line: int, ctx: Context, report: Report) -> Path | None:
    """The report must be a file of this run, named for this case, listed in the run
    receipt with the recorded digest, and its exact bytes must hash to that digest."""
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
        report.error(line, f"run receipt {prefix}{ctx.receipt_name} is missing")
        return None
    if not SHA256.match(row["report_sha256"]):
        report.error(line, "report_sha256 is not a SHA-256 digest")
        return None
    if receipt.get(inner) != row["report_sha256"]:
        report.error(line, f"{inner} is not listed with this digest in the run receipt")
    if file_sha256(report_file, "exact") != row["report_sha256"]:
        report.error(line, "report_sha256 does not match the exact report bytes")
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

    check_mitre(row, line, gold_mitre(record), ctx.corpus, report)
    check_review(row, line, report)


def check_abstention(
    item: dict[str, str], where: str, run_id: str, ctx: Context, report: Report
) -> None:
    """An abstained case produced a report with no claim to annotate. Its output_path must be
    the canonical report of the case in the run (<run>/<case_id>/<report name>, set with
    --report-name), not another artifact of the case folder. The report's exact bytes must be
    listed with the same digest in the run receipt. It must validate strictly as an
    IncidentReport (contract v0.2) and be a report-level abstention: abstained is true, an
    abstention_reason is given and there is no hypothesis."""
    prefix = f"{RUNS_DIR}/{run_id}/"
    expected = f"{prefix}{item['case_id']}/{ctx.report_name}"
    target = ctx.path(expected) if item["output_path"] == expected else None
    if target is None:
        report.errors.append(f"{where}: an abstained case needs output_path {expected}")
        return
    inner = expected[len(prefix) :]
    receipt = ctx.receipt(run_id)
    if receipt is None or receipt.get(inner) != file_sha256(target, "exact"):
        report.errors.append(
            f"{where}: {inner} is not listed with its exact digest in the run receipt"
        )
        return
    try:
        incident = IncidentReport.model_validate_json(target.read_bytes(), strict=True)
    except (OSError, ValidationError) as error:
        report.errors.append(
            f"{where}: {inner} is not a valid IncidentReport ({error.__class__.__name__})"
        )
        return
    if not incident.abstained or incident.abstention_reason is None or incident.hypotheses:
        report.errors.append(
            f"{where}: {inner} is not a report-level abstention (abstained must be true, "
            "with an abstention_reason and no hypothesis)"
        )


def check_outcomes(
    outcomes: list[dict[str, str]], run_id: str, ctx: Context, report: Report
) -> None:
    """Each of the 20 cases is declared once: annotated (it has claims), abstained (its report
    has no claim to annotate, for example a report-level abstention; output_path is that
    report, listed in the run receipt), failed (no usable output; output_path points to the
    run's record of the failure) or missing (no output at all; note says why). Only annotated
    cases have claims: none is invented."""
    seen: Counter[str] = Counter()
    for line, raw in enumerate(outcomes, start=2):
        item = {name: (raw.get(name) or "").strip() for name in OUTCOME_COLUMNS}
        case, outcome = item["case_id"], item["outcome"]
        where = f"outcomes line {line}"
        seen[case] += 1
        if item["run_id"] != run_id:
            report.errors.append(f"{where}: run_id must be {run_id!r}")
        if case not in ALL_CASES:
            report.errors.append(f"{where}: case_id {case!r} is not BM-001..BM-020")
            continue
        if outcome not in OUTCOMES:
            report.errors.append(f"{where}: outcome must be one of {', '.join(OUTCOMES)}")
            continue
        if outcome == "annotated" and case not in report.cases:
            report.errors.append(f"{where}: {case} is annotated but has no claim")
        if outcome != "annotated" and case in report.cases:
            report.errors.append(f"{where}: {case} is {outcome} but has claims")
        if outcome == "failed":
            path = item["output_path"]
            if not path.startswith(f"{RUNS_DIR}/{run_id}/") or ctx.path(path) is None:
                report.errors.append(f"{where}: a failed case needs output_path in the run")
        if outcome == "missing" and not item["note"]:
            report.errors.append(f"{where}: a missing case needs a note")
        if outcome == "abstained":
            check_abstention(item, where, run_id, ctx, report)
    for case in ALL_CASES:
        if seen[case] != 1:
            report.errors.append(f"outcomes: {case} must be declared exactly once")


def check_rows(
    rows: Iterable[dict[str, str]],
    ctx: Context,
    *,
    final: bool = False,
    outcomes: list[dict[str, str]] | None = None,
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
        check_row(row, line, ctx, report)
    if report.rows == 0:
        report.errors.append("the file has no claim")
    if "" in runs or len(runs) > 1:
        report.errors.append(f"all rows need the same non-empty run_id, found {sorted(runs)}")
    if "" in corpora or len(corpora) > 1:
        report.errors.append(f"all rows need one corpus_version, found {sorted(corpora)}")
    if final:
        if outcomes is None:
            report.errors.append("--final needs the case outcome file (--outcomes)")
        else:
            check_outcomes(outcomes, next(iter(runs)) if len(runs) == 1 else "", ctx, report)
        if ctx.corpus is None:
            report.errors.append("--final needs the frozen ATT&CK bundle (--attack-stix)")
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
        "--input-hash",
        choices=HASH_MODES,
        default="lf",
        help="benchmark input files: lf = CRLF -> LF before hashing (default), exact = raw bytes",
    )
    parser.add_argument("--receipt", default=DEFAULT_RECEIPT, help="run receipt file name")
    parser.add_argument(
        "--report-name",
        default=DEFAULT_REPORT_NAME,
        help="report file name in each case folder of the run (abstained cases)",
    )
    parser.add_argument("--attack-stix", type=Path, help="frozen ATT&CK Enterprise STIX bundle")
    parser.add_argument("--outcomes", type=Path, default=DEFAULT_OUTCOMES)
    parser.add_argument(
        "--final", action="store_true", help="also require outcomes, corpus and no dispute"
    )
    args = parser.parse_args(argv)

    root = args.root.resolve()
    header, rows = read_csv(root / args.file)
    if header != COLUMNS:
        print(f"error: header must be exactly: {','.join(COLUMNS)}")
        return 1
    try:
        # The digest is fixed in the code, not given by the caller.
        corpus = load_corpus(args.attack_stix, PINNED_ATTACK_SHA256) if args.attack_stix else None
    except (OSError, ValueError) as error:
        print(f"error: --attack-stix: {error}")
        return 1
    ctx = Context(
        root=root,
        gold=load_gold(root / args.gold),
        manifest=load_manifest(root / args.manifest),
        input_hash=args.input_hash,
        receipt_name=args.receipt,
        report_name=args.report_name,
        corpus=corpus,
    )
    outcomes_file = root / args.outcomes
    outcomes = None
    if outcomes_file.is_file():
        outcome_header, outcomes = read_csv(outcomes_file)
        if outcome_header != OUTCOME_COLUMNS:
            print(f"error: outcome header must be exactly: {','.join(OUTCOME_COLUMNS)}")
            return 1
    report = check_rows(rows, ctx, final=args.final, outcomes=outcomes)
    for message in report.errors:
        print(f"error: {message}")
    print(
        f"{report.rows} claims, {len(report.cases)} cases, "
        f"statuses {dict(sorted(report.statuses.items()))}, "
        f"final labels {dict(sorted(report.labels.items()))}"
    )
    if corpus is not None:
        print(f"corpus: ATT&CK bundle sha256 {corpus.sha256} (pinned value)")
    if report.corpus_pending:
        print(f"{report.corpus_pending} MITRE ID(s) pending frozen-corpus validation")
    return 1 if report.errors else 0


if __name__ == "__main__":
    sys.exit(main())
