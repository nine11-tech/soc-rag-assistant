"""Normalize MITRE ATT&CK Enterprise STIX 2.1 techniques to deterministic JSONL.

The parser deliberately uses only JSON/YAML source metadata and does not create
embeddings, perform retrieval, or infer technique mappings from log content.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any
from urllib.parse import quote

ATTACK_ID_RE = re.compile(r"^T[0-9]{4}(?:\.[0-9]{3})?$")
TACTIC_ID_RE = re.compile(r"^TA[0-9]{4}$")
STIX_ATTACK_PATTERN_ID_RE = re.compile(
    r"^attack-pattern--[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$"
)
ROOT = Path(__file__).resolve().parents[2]
DEFAULT_MANIFEST = ROOT / "data" / "manifest.yml"
DEFAULT_OUTPUT = ROOT / "data" / "processed" / "mitre_enterprise_active.jsonl"
DEFAULT_DATASET_URL = (
    "https://github.com/mitre-attack/attack-stix-data/releases/download/"
    "v20.0/enterprise-attack.json"
)


class IngestionError(ValueError):
    """Raised when source data cannot be normalized without ambiguity."""


def load_stix_bundle(path: Path) -> dict[str, Any]:
    """Read a STIX JSON bundle and validate its top-level shape."""
    try:
        with path.open("r", encoding="utf-8") as source:
            payload = json.load(source)
    except OSError as exc:
        raise IngestionError(f"Cannot read STIX input {path}: {exc}") from exc
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise IngestionError(f"Invalid JSON in STIX input {path}: {exc}") from exc

    if not isinstance(payload, dict) or payload.get("type") != "bundle":
        raise IngestionError("STIX input must be a JSON object with type 'bundle'")
    if not isinstance(payload.get("objects"), list):
        raise IngestionError("STIX bundle must contain an 'objects' array")
    return payload


def _external_attack_id(obj: dict[str, Any]) -> str:
    references = obj.get("external_references", [])
    if not isinstance(references, list):
        raise IngestionError(
            f"{obj.get('id', '<unknown STIX object>')}: external_references must be an array"
        )
    ids: set[str] = set()
    for ref in references:
        if not isinstance(ref, dict):
            continue
        source_name = ref.get("source_name")
        external_id = ref.get("external_id")
        if (
            isinstance(source_name, str)
            and source_name.casefold() == "mitre-attack"
            and isinstance(external_id, str)
        ):
            ids.add(external_id)
    if len(ids) != 1:
        raise IngestionError(
            f"{obj.get('id', '<unknown STIX object>')}: expected exactly one MITRE ATT&CK "
            f"external_id; found {sorted(ids)}"
        )
    attack_id = next(iter(ids))
    if not ATTACK_ID_RE.fullmatch(attack_id):
        raise IngestionError(
            f"{obj.get('id', '<unknown STIX object>')}: malformed MITRE ATT&CK technique ID "
            f"{attack_id!r}"
        )
    return attack_id


def _reference_records(obj: dict[str, Any]) -> list[dict[str, str | None]]:
    result: list[dict[str, str | None]] = []
    for ref in obj.get("external_references", []):
        if not isinstance(ref, dict):
            continue
        result.append(
            {
                "source_name": ref.get("source_name")
                if isinstance(ref.get("source_name"), str)
                else "",
                "external_id": ref.get("external_id")
                if isinstance(ref.get("external_id"), str)
                else None,
                "url": ref.get("url") if isinstance(ref.get("url"), str) else None,
                "description": ref.get("description")
                if isinstance(ref.get("description"), str)
                else None,
            }
        )
    return sorted(
        result,
        key=lambda item: (
            item["source_name"] or "",
            item["external_id"] or "",
            item["url"] or "",
            item["description"] or "",
        ),
    )


def _tactic_records(
    obj: dict[str, Any], tactic_by_short_name: dict[str, list[dict[str, str | None]]]
) -> list[dict[str, str | None]]:
    phases = obj.get("kill_chain_phases", [])
    if not isinstance(phases, list):
        raise IngestionError(
            f"{obj.get('id', '<unknown STIX object>')}: kill_chain_phases must be an array"
        )
    records: dict[str, dict[str, str | None]] = {}
    for phase in phases:
        if not isinstance(phase, dict):
            continue
        if phase.get("kill_chain_name") != "mitre-attack":
            continue
        short_name = phase.get("phase_name")
        if not isinstance(short_name, str) or not short_name:
            continue
        matches = tactic_by_short_name.get(short_name, [])
        if not matches:
            raise IngestionError(
                f"{obj.get('id', '<unknown STIX object>')}: referenced MITRE ATT&CK tactic "
                f"{short_name!r} cannot be resolved from the corpus"
            )
        if len(matches) > 1:
            raise IngestionError(
                f"{obj.get('id', '<unknown STIX object>')}: referenced MITRE ATT&CK tactic "
                f"{short_name!r} is ambiguous in the corpus"
            )
        records[short_name] = dict(matches[0])
    return [records[key] for key in sorted(records)]


def _build_tactic_lookup(objects: list[Any]) -> dict[str, list[dict[str, str | None]]]:
    result: dict[str, list[dict[str, str | None]]] = {}
    for obj in objects:
        if not isinstance(obj, dict) or obj.get("type") != "x-mitre-tactic":
            continue
        short_name = obj.get("x_mitre_shortname")
        name = obj.get("name")
        if (
            not isinstance(short_name, str)
            or not short_name
            or not isinstance(name, str)
            or not name
        ):
            continue
        tactic_ids: set[str] = set()
        refs = obj.get("external_references", [])
        if isinstance(refs, list):
            tactic_ids = {
                ref["external_id"]
                for ref in refs
                if isinstance(ref, dict)
                and ref.get("source_name") == "mitre-attack"
                and isinstance(ref.get("external_id"), str)
                and TACTIC_ID_RE.fullmatch(ref["external_id"])
            }
        result.setdefault(short_name, []).append(
            {
                "short_name": short_name,
                "name": name,
                "attack_id": sorted(tactic_ids)[0] if tactic_ids else None,
            }
        )
    return result


def _is_true(value: Any) -> bool:
    return value is True


def _parent_relationships(
    objects: list[Any], attack_id_by_stix_id: dict[str, str]
) -> dict[str, str]:
    parents: dict[str, str] = {}
    for obj in objects:
        if not isinstance(obj, dict) or obj.get("type") != "relationship":
            continue
        if obj.get("relationship_type") != "subtechnique-of":
            continue
        child_stix_id, parent_stix_id = obj.get("source_ref"), obj.get("target_ref")
        if child_stix_id not in attack_id_by_stix_id or parent_stix_id not in attack_id_by_stix_id:
            continue
        child_id, parent_id = (
            attack_id_by_stix_id[child_stix_id],
            attack_id_by_stix_id[parent_stix_id],
        )
        if "." not in child_id or "." in parent_id:
            raise IngestionError(
                f"Malformed subtechnique-of relationship: {child_id!r} -> {parent_id!r}"
            )
        if child_id in parents and parents[child_id] != parent_id:
            raise IngestionError(
                f"Conflicting parent techniques for {child_id}: {parents[child_id]} and {parent_id}"
            )
        parents[child_id] = parent_id
    return parents


def normalize_attack_patterns(
    bundle: dict[str, Any],
    *,
    version: str | None,
    dataset_url: str | None = DEFAULT_DATASET_URL,
    include_inactive: bool = False,
) -> list[dict[str, Any]]:
    """Extract techniques and sub-techniques into stable, validated records.

    Only ``external_references`` with ``source_name == mitre-attack`` may
    provide the ATT&CK ID. Invalid or ambiguous attack-pattern objects fail
    the full conversion instead of silently producing a partial index.
    """
    if not isinstance(bundle, dict):
        raise IngestionError("STIX data must be a bundle with an objects array")
    objects = bundle.get("objects")
    if bundle.get("type") != "bundle" or not isinstance(objects, list):
        raise IngestionError("STIX data must be a bundle with an objects array")

    tactic_lookup = _build_tactic_lookup(objects)
    patterns: list[dict[str, Any]] = []
    attack_id_by_stix_id: dict[str, str] = {}
    stix_ids: set[str] = set()
    attack_ids: set[str] = set()
    errors: list[str] = []

    for obj in objects:
        if not isinstance(obj, dict) or obj.get("type") != "attack-pattern":
            continue
        stix_id = obj.get("id")
        name = obj.get("name")
        if not isinstance(stix_id, str) or not STIX_ATTACK_PATTERN_ID_RE.fullmatch(stix_id):
            errors.append(f"attack-pattern has invalid STIX id {stix_id!r}")
            continue
        if not isinstance(name, str) or not name.strip():
            errors.append(f"{stix_id}: attack-pattern has no non-empty name")
            continue
        if stix_id in stix_ids:
            errors.append(f"duplicate attack-pattern STIX id {stix_id}")
            continue
        stix_ids.add(stix_id)
        try:
            attack_id = _external_attack_id(obj)
        except IngestionError as exc:
            errors.append(str(exc))
            continue
        if attack_id in attack_ids:
            errors.append(f"duplicate MITRE ATT&CK technique ID {attack_id}")
            continue
        attack_ids.add(attack_id)
        attack_id_by_stix_id[stix_id] = attack_id
        is_subtechnique = _is_true(obj.get("x_mitre_is_subtechnique")) or "." in attack_id
        description = obj.get("description", "")
        if description is None:
            description = ""
        if not isinstance(description, str):
            errors.append(f"{stix_id}: description must be a string")
            continue
        detection = obj.get("x_mitre_detection", obj.get("detection"))
        if detection is not None and not isinstance(detection, str):
            errors.append(f"{stix_id}: detection guidance must be a string or null")
            continue
        revoked = _is_true(obj.get("revoked"))
        deprecated = _is_true(obj.get("x_mitre_deprecated"))
        patterns.append(
            {
                "attack_id": attack_id,
                "stix_id": stix_id,
                "name": name.strip(),
                "description": description,
                "tactics": _tactic_records(obj, tactic_lookup),
                "is_subtechnique": is_subtechnique,
                "parent_technique_id": None,
                "detection_guidance": detection,
                "references": _reference_records(obj),
                "attack_url": "https://attack.mitre.org/techniques/"
                + quote(attack_id.replace(".", "/"))
                + "/",
                "source": {
                    "name": "MITRE ATT&CK Enterprise",
                    "version": version,
                    "dataset_url": dataset_url,
                },
                "revoked": revoked,
                "deprecated": deprecated,
                "active": not revoked and not deprecated,
            }
        )

    if errors:
        detail = "\n- ".join(errors)
        raise IngestionError(f"Invalid ATT&CK attack-pattern records ({len(errors)}):\n- {detail}")

    parent_by_child = _parent_relationships(objects, attack_id_by_stix_id)
    for record in patterns:
        parent_id = parent_by_child.get(record["attack_id"])
        if parent_id is not None:
            record["parent_technique_id"] = parent_id
        elif record["is_subtechnique"] and record["active"]:
            raise IngestionError(
                f"{record['attack_id']}: sub-technique has no resolvable subtechnique-of "
                "parent relationship"
            )

    patterns.sort(key=lambda record: record["attack_id"])
    if not include_inactive:
        patterns = [record for record in patterns if record["active"]]
    return patterns


def serialize_jsonl(records: list[dict[str, Any]]) -> str:
    """Serialize normalized records in stable key and record order."""
    ordered = sorted(records, key=lambda record: record["attack_id"])
    return "".join(
        json.dumps(record, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n"
        for record in ordered
    )


def write_jsonl_atomic(path: Path, records: list[dict[str, Any]]) -> None:
    """Write output atomically so a failed run cannot leave a partial index."""
    path.parent.mkdir(parents=True, exist_ok=True)
    content = serialize_jsonl(records)
    temp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            "w",
            encoding="utf-8",
            newline="\n",
            dir=path.parent,
            prefix=f".{path.name}.",
            delete=False,
        ) as temporary:
            temp_path = Path(temporary.name)
            temporary.write(content)
            temporary.flush()
            os.fsync(temporary.fileno())
        os.replace(temp_path, path)
    except OSError as exc:
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)
        raise IngestionError(f"Cannot write normalized output {path}: {exc}") from exc


def load_manifest_source(path: Path) -> tuple[dict[str, Any], Path, Path]:
    """Load MITRE path and output defaults from data/manifest.yml."""
    try:
        import yaml
    except ImportError as exc:  # pragma: no cover - covered by CLI error path in minimal installs
        raise IngestionError(
            "PyYAML is required to read data/manifest.yml; install requirements.txt"
        ) from exc
    try:
        manifest = yaml.safe_load(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise IngestionError(f"Cannot read source manifest {path}: {exc}") from exc
    except yaml.YAMLError as exc:
        raise IngestionError(f"Invalid YAML in source manifest {path}: {exc}") from exc
    if not isinstance(manifest, dict) or not isinstance(manifest.get("sources"), list):
        raise IngestionError("Source manifest must contain a 'sources' array")
    pipeline = manifest.get("pipeline")
    if not isinstance(pipeline, dict):
        raise IngestionError("Source manifest must contain a 'pipeline' object")
    source_id = pipeline.get("mitre_source_id")
    sources = [
        source
        for source in manifest["sources"]
        if isinstance(source, dict) and source.get("source_id") == source_id
    ]
    if len(sources) != 1:
        raise IngestionError(
            f"Manifest must contain exactly one source with source_id {source_id!r}"
        )
    source = sources[0]
    local_path = source.get("expected_local_storage_path")
    if not isinstance(local_path, str) or not local_path:
        raise IngestionError(f"Manifest source {source_id!r} has no expected_local_storage_path")
    root = path.resolve().parent.parent
    input_path = Path(local_path)
    if not input_path.is_absolute():
        input_path = root / input_path
    output_value = pipeline.get("normalized_output_path")
    if not isinstance(output_value, str) or not output_value:
        raise IngestionError("Manifest pipeline has no normalized_output_path")
    output_path = Path(output_value)
    if not output_path.is_absolute():
        output_path = root / output_path
    return source, input_path, output_path


def verify_source_checksum(source: dict[str, Any], input_path: Path) -> None:
    """Verify the downloaded source against its pinned manifest SHA-256, if present."""
    checksum = source.get("checksum")
    if not isinstance(checksum, dict):
        raise IngestionError("MITRE source manifest must contain a checksum object")
    expected = checksum.get("official_release_asset_digest") or checksum.get(
        "locally_downloaded_artifact_digest"
    )
    if expected is None:
        raise IngestionError("MITRE source manifest has no pinned SHA-256 digest")
    if not isinstance(expected, str) or not re.fullmatch(r"[a-fA-F0-9]{64}", expected):
        raise IngestionError("MITRE source manifest contains an invalid SHA-256 digest")

    digest = hashlib.sha256()
    try:
        with input_path.open("rb") as source_file:
            for chunk in iter(lambda: source_file.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError as exc:
        raise IngestionError(f"Cannot checksum MITRE STIX input {input_path}: {exc}") from exc

    actual = digest.hexdigest()
    if actual.casefold() != expected.casefold():
        raise IngestionError(
            f"MITRE STIX SHA-256 mismatch for {input_path}: expected {expected}, got {actual}"
        )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Normalize a pinned MITRE ATT&CK Enterprise STIX bundle to deterministic JSONL."
    )
    parser.add_argument(
        "--manifest", type=Path, default=DEFAULT_MANIFEST, help="source manifest YAML"
    )
    parser.add_argument(
        "--input", type=Path, help="STIX JSON bundle (overrides manifest local path)"
    )
    parser.add_argument(
        "--output", type=Path, help="JSONL output path (overrides manifest output path)"
    )
    parser.add_argument("--version", help="source release version (defaults to manifest version)")
    parser.add_argument("--source-url", help="source URL for a custom --input bundle")
    parser.add_argument(
        "--include-inactive",
        action="store_true",
        help="include revoked/deprecated records with flags",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        source, manifest_input, manifest_output = load_manifest_source(args.manifest)
        input_path = args.input or manifest_input
        output_path = args.output or manifest_output
        if args.input and not args.version:
            raise IngestionError(
                "When overriding --input, pass --version to keep source provenance accurate"
            )
        if args.input and not args.source_url:
            raise IngestionError(
                "When overriding --input, pass --source-url to keep source provenance traceable"
            )
        if input_path.resolve() == output_path.resolve():
            raise IngestionError("Input and output paths must differ")
        if not input_path.is_file():
            raise IngestionError(
                f"MITRE STIX input not found: {input_path}. Download the pinned release in "
                "data/manifest.yml "
                "to that path, or pass --input PATH."
            )
        if not args.input:
            verify_source_checksum(source, input_path)
        version = args.version or str(source.get("version") or "") or None
        dataset_url = (
            args.source_url
            if args.input
            else source.get("pinned_raw_url") or source.get("official_dataset_url")
        )
        bundle = load_stix_bundle(input_path)
        all_records = normalize_attack_patterns(
            bundle,
            version=version,
            dataset_url=dataset_url,
            include_inactive=args.include_inactive,
        )
        write_jsonl_atomic(output_path, all_records)
        counts: Counter[str] = Counter()
        for obj in bundle["objects"]:
            if isinstance(obj, dict) and obj.get("type") == "attack-pattern":
                counts["attack_patterns"] += 1
                if _is_true(obj.get("revoked")):
                    counts["revoked"] += 1
                if _is_true(obj.get("x_mitre_deprecated")):
                    counts["deprecated"] += 1
        print(
            "Source: "
            f"{source.get('descriptive_name', source.get('source_id'))} {version or ''}".rstrip()
        )
        print(f"Input: {input_path}")
        print(f"Output: {output_path}")
        print(f"ATT&CK attack-pattern objects: {counts['attack_patterns']}")
        print(f"Normalized records: {len(all_records)}")
        inactive_count = sum(
            1
            for obj in bundle["objects"]
            if isinstance(obj, dict)
            and obj.get("type") == "attack-pattern"
            and (_is_true(obj.get("revoked")) or _is_true(obj.get("x_mitre_deprecated")))
        )
        print(f"Excluded inactive records: {0 if args.include_inactive else inactive_count}")
        print(f"Sub-techniques: {sum(record['is_subtechnique'] for record in all_records)}")
        return 0
    except IngestionError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover - exercised as module/CLI
    raise SystemExit(main())
