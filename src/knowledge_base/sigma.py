"""Normalize selected Sigma rules from pinned YAML into deterministic JSONL.

The selection manifest decides *which* rules belong to the project and which
scenario they support. The pinned YAML provides the rule content. Both are
required: a manifest rule whose YAML is missing, whose hash differs, or whose
ID/title/logsource does not match fails the build instead of producing a
partial or invented record.

Rule YAML is treated strictly as data. It is never executed, and detection
logic is stored as the exact source block plus a parsed JSON object.
"""

from __future__ import annotations

import argparse
import datetime as dt
import fnmatch
import hashlib
import json
import os
import re
import sys
import tempfile
from pathlib import Path
from typing import Any

import yaml
from jsonschema import Draft202012Validator, FormatChecker

from . import paths
from .sources import SourceError, SourceVersion, load_source_manifest, verify_artifact

TECHNIQUE_TAG_RE = re.compile(r"^attack\.(t[0-9]{4}(?:\.[0-9]{3})?)$", re.IGNORECASE)
DETECTION_HEADER_RE = re.compile(r"^detection:\s*(?:#.*)?$")
TOP_LEVEL_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*:")
CONDITION_IDENTIFIER_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_*]*")
CONDITION_KEYWORDS = frozenset({"all", "and", "any", "not", "of", "or", "them"})
LOGSOURCE_KEYS = ("product", "category", "service", "definition")
RECORD_SCHEMA_VERSION = "1"


class SigmaError(ValueError):
    """Raised when a Sigma rule cannot be normalized without ambiguity."""


def _load_yaml_mapping(path: Path) -> dict[str, Any]:
    try:
        value = yaml.safe_load(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise SigmaError(f"Cannot read {path}: {exc}") from exc
    except yaml.YAMLError as exc:
        raise SigmaError(f"Invalid YAML in {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise SigmaError(f"{path} must contain a YAML mapping")
    return value


def _require_str(mapping: dict[str, Any], key: str, context: str) -> str:
    value = mapping.get(key)
    if not isinstance(value, str) or not value.strip():
        raise SigmaError(f"{context}.{key} must be a non-empty string")
    return value


def _normalize_optional_string(value: object, context: str) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        if not value.strip():
            raise SigmaError(f"{context} must not be blank")
        return value.strip()
    if isinstance(value, dt.datetime):
        return value.date().isoformat()
    if isinstance(value, dt.date):
        return value.isoformat()
    raise SigmaError(f"{context} must be a string, date or null")


def _normalize_string_list(
    value: object,
    context: str,
    *,
    required: bool = False,
) -> list[str]:
    if value is None:
        if required:
            raise SigmaError(f"{context} is required")
        return []
    items = [value] if isinstance(value, str) else value
    if not isinstance(items, list):
        raise SigmaError(f"{context} must be a string or an array of strings")
    result: list[str] = []
    for item in items:
        if not isinstance(item, str) or not item.strip():
            raise SigmaError(f"{context} must contain non-empty strings")
        result.append(item.strip())
    return result


def _normalize_alternative_fields(value: object, context: str) -> list[list[str]]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise SigmaError(f"{context} must be an array of field groups")
    groups: list[list[str]] = []
    for group in value:
        fields = _normalize_string_list(group, context, required=True)
        if len(fields) < 2:
            raise SigmaError(f"{context} groups must contain at least two fields")
        groups.append(fields)
    return groups


def _normalize_logsource(value: object, context: str) -> dict[str, str]:
    if not isinstance(value, dict):
        raise SigmaError(f"{context} must be an object")
    unknown = set(value) - set(LOGSOURCE_KEYS)
    if unknown:
        raise SigmaError(f"{context} has unsupported keys: {sorted(unknown)}")
    result: dict[str, str] = {}
    for key in LOGSOURCE_KEYS:
        if key not in value:
            continue
        item = value[key]
        if not isinstance(item, str) or not item.strip():
            raise SigmaError(f"{context}.{key} must be a non-empty string")
        result[key] = " ".join(item.split())
    if not result:
        raise SigmaError(f"{context} must contain at least one logsource field")
    return result


def _normalize_related(value: object, context: str) -> list[dict[str, str]]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise SigmaError(f"{context} must be an array")
    result: list[dict[str, str]] = []
    for index, item in enumerate(value):
        if not isinstance(item, dict):
            raise SigmaError(f"{context}[{index}] must be an object")
        related_id = item.get("id")
        related_type = item.get("type")
        if not isinstance(related_id, str) or not related_id.strip():
            raise SigmaError(f"{context}[{index}].id must be a non-empty string")
        if not isinstance(related_type, str) or not related_type.strip():
            raise SigmaError(f"{context}[{index}].type must be a non-empty string")
        result.append({"id": related_id.strip(), "type": related_type.strip()})
    return result


def _normalize_yaml_value(value: Any, context: str) -> Any:
    """Convert YAML values to JSON-serializable deterministic values."""
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise SigmaError(f"{context} mapping keys must be strings")
            result[key] = _normalize_yaml_value(item, f"{context}.{key}")
        return result
    if isinstance(value, list):
        return [
            _normalize_yaml_value(item, f"{context}[{index}]") for index, item in enumerate(value)
        ]
    if isinstance(value, dt.datetime):
        return value.date().isoformat()
    if isinstance(value, dt.date):
        return value.isoformat()
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    raise SigmaError(f"{context} contains unsupported YAML type {type(value).__name__}")


def extract_detection_block(text: str) -> str:
    """Return the exact ``detection:`` block, preserving comments and formatting."""
    lines = text.replace("\r\n", "\n").replace("\r", "\n").splitlines(keepends=True)
    start: int | None = None
    for index, line in enumerate(lines):
        if DETECTION_HEADER_RE.match(line.rstrip("\n")):
            start = index
            break
    if start is None:
        raise SigmaError("rule has no block-style 'detection:' section")
    end = len(lines)
    for index in range(start + 1, len(lines)):
        if TOP_LEVEL_KEY_RE.match(lines[index]):
            end = index
            break
    block = "".join(lines[start:end])
    if not block.strip():
        raise SigmaError("rule has an empty 'detection:' section")
    return block


def _attack_technique_ids(tags: list[str]) -> list[str]:
    technique_ids = {
        match.group(1).upper()
        for tag in tags
        if (match := TECHNIQUE_TAG_RE.fullmatch(tag)) is not None
    }
    return sorted(technique_ids)


def _collect_fields(value: Any, fields: set[str]) -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise SigmaError("detection keys must be strings")
            base = key.split("|", 1)[0]
            if base and base != "condition":
                fields.add(base)
            _collect_fields(item, fields)
    elif isinstance(value, list):
        for item in value:
            _collect_fields(item, fields)


def _selection_names(detection: dict[str, Any]) -> set[str]:
    names = {key for key in detection if key not in {"condition", "timeframe"}}
    if not names:
        raise SigmaError("detection must contain at least one selection")
    for name, value in detection.items():
        if name in {"condition", "timeframe"}:
            continue
        if not isinstance(value, (dict, list)):
            raise SigmaError(f"detection.{name} must be an object or an array")
        if isinstance(value, list) and not value:
            raise SigmaError(f"detection.{name} must not be empty")
        if isinstance(value, list):
            for item in value:
                if not isinstance(item, (dict, list)):
                    raise SigmaError(f"detection.{name} items must be objects or arrays")
    return names


def _validate_condition(condition: str, names: set[str]) -> None:
    for token in CONDITION_IDENTIFIER_RE.findall(condition):
        lowered = token.lower()
        if lowered in CONDITION_KEYWORDS:
            continue
        if token in names:
            continue
        if "*" in token:
            if not any(fnmatch.fnmatchcase(name, token) for name in names):
                raise SigmaError(f"condition references {token!r} but no selection matches")
            continue
        raise SigmaError(f"condition references unknown selection {token!r}")


def _derive_fields(
    detection: dict[str, Any],
) -> tuple[set[str], set[str], set[str]]:
    positive: set[str] = set()
    filters: set[str] = set()
    all_fields: set[str] = set()
    for name, value in detection.items():
        if name in {"condition", "timeframe"}:
            continue
        target = filters if name.lower().startswith("filter") else positive
        _collect_fields(value, all_fields)
        _collect_fields(value, target)
    return positive, filters, all_fields


def _validate_curated_fields(
    selection_rule: dict[str, Any],
    positive: set[str],
    filters: set[str],
    all_fields: set[str],
) -> tuple[list[str], list[list[str]], list[str]]:
    required = _normalize_string_list(
        selection_rule.get("required_fields"),
        "required_fields",
        required=True,
    )
    alternative = _normalize_alternative_fields(
        selection_rule.get("alternative_fields"), "alternative_fields"
    )
    filter_only = _normalize_string_list(
        selection_rule.get("filter_only_fields"), "filter_only_fields"
    )

    missing_positive = sorted(
        field
        for field in [*required, *[field for group in alternative for field in group]]
        if field not in positive
    )
    if missing_positive:
        raise SigmaError(
            "curated required/alternative fields absent from positive selections: "
            f"{missing_positive}"
        )
    missing_filters = sorted(field for field in filter_only if field not in filters)
    if missing_filters:
        raise SigmaError(
            f"curated filter-only fields absent from filter selections: {missing_filters}"
        )
    missing_any = sorted(field for field in [*required, *filter_only] if field not in all_fields)
    if missing_any:
        raise SigmaError(f"curated fields absent from detection: {missing_any}")
    return required, alternative, filter_only


def _validate_manifest_consistency(
    yaml_rule: dict[str, Any],
    yaml_logsource: dict[str, str],
    selection_rule: dict[str, Any],
) -> None:
    rule_id = _require_str(selection_rule, "rule_id", "selection rule")
    if yaml_rule.get("id") != rule_id:
        raise SigmaError(f"{rule_id}: YAML id {yaml_rule.get('id')!r} does not match the manifest")
    for key in ("title", "status", "level"):
        expected = _require_str(selection_rule, key, f"selection rule {rule_id}")
        if yaml_rule.get(key) != expected:
            raise SigmaError(
                f"{rule_id}: YAML {key} {yaml_rule.get(key)!r} does not match manifest {expected!r}"
            )
    manifest_logsource = _normalize_logsource(
        selection_rule.get("logsource"), f"selection rule {rule_id}.logsource"
    )
    if manifest_logsource != yaml_logsource:
        raise SigmaError(
            f"{rule_id}: YAML logsource {yaml_logsource!r} does not match "
            f"manifest {manifest_logsource!r}"
        )


def _normalize_rule(
    yaml_text: str,
    yaml_rule: dict[str, Any],
    selection_rule: dict[str, Any],
    version: SourceVersion,
) -> dict[str, Any]:
    rule_id = _require_str(selection_rule, "rule_id", "selection rule")
    title = _require_str(yaml_rule, "title", f"Sigma rule {rule_id}")
    description = _normalize_optional_string(yaml_rule.get("description"), f"{rule_id}.description")
    status = _require_str(yaml_rule, "status", f"Sigma rule {rule_id}")
    level = _require_str(yaml_rule, "level", f"Sigma rule {rule_id}")
    author_value = yaml_rule.get("author")
    author = (
        ", ".join(_normalize_string_list(author_value, f"{rule_id}.author", required=True))
        if isinstance(author_value, list)
        else _normalize_optional_string(author_value, f"{rule_id}.author")
    )
    date = _normalize_optional_string(yaml_rule.get("date"), f"{rule_id}.date")
    modified = _normalize_optional_string(yaml_rule.get("modified"), f"{rule_id}.modified")
    logsource = _normalize_logsource(yaml_rule.get("logsource"), f"{rule_id}.logsource")
    tags = _normalize_string_list(yaml_rule.get("tags"), f"{rule_id}.tags")
    falsepositives = _normalize_string_list(
        yaml_rule.get("falsepositives"), f"{rule_id}.falsepositives"
    )
    references = _normalize_string_list(yaml_rule.get("references"), f"{rule_id}.references")
    related = _normalize_related(yaml_rule.get("related"), f"{rule_id}.related")

    detection_value = yaml_rule.get("detection")
    detection = _normalize_yaml_value(detection_value, f"{rule_id}.detection")
    if not isinstance(detection, dict):
        raise SigmaError(f"{rule_id}: detection must be an object")
    names = _selection_names(detection)
    condition = detection.get("condition")
    if not isinstance(condition, str) or not condition.strip():
        raise SigmaError(f"{rule_id}: detection.condition must be a non-empty string")
    _validate_condition(condition, names)
    positive, filters, all_fields = _derive_fields(detection)
    required, alternative, filter_only = _validate_curated_fields(
        selection_rule, positive, filters, all_fields
    )
    _validate_manifest_consistency(yaml_rule, logsource, selection_rule)

    attack_ids = _attack_technique_ids(tags)
    curated_attack_ids = _normalize_string_list(
        selection_rule.get("upstream_attack_technique_ids"),
        f"{rule_id}.upstream_attack_technique_ids",
        required=True,
    )
    if attack_ids != sorted(curated_attack_ids):
        raise SigmaError(
            f"{rule_id}: YAML ATT&CK tags {attack_ids} do not match manifest "
            f"{sorted(curated_attack_ids)}"
        )

    source_path = _require_str(selection_rule, "source_path", f"selection rule {rule_id}")
    artifact = next((item for item in version.artifacts if item.path == source_path), None)
    if artifact is None:
        raise SigmaError(f"{rule_id}: {source_path} is absent from the version manifest")
    source_sha256 = _require_str(selection_rule, "source_sha256", f"selection rule {rule_id}")
    if source_sha256 != artifact.sha256:
        raise SigmaError(f"{rule_id}: selection SHA-256 does not match the version manifest")
    source_url = _require_str(selection_rule, "source_url", f"selection rule {rule_id}")
    if version.source_revision not in source_url or not source_url.endswith(source_path):
        raise SigmaError(f"{rule_id}: source_url does not point at the pinned revision and path")

    detection_raw = extract_detection_block(yaml_text)
    return {
        "record_schema_version": RECORD_SCHEMA_VERSION,
        "rule_id": rule_id,
        "title": title,
        "description": description,
        "status": status,
        "level": level,
        "author": author,
        "date": date,
        "modified": modified,
        "logsource": logsource,
        "detection": detection,
        "detection_raw": detection_raw,
        "condition": condition,
        "tags": tags,
        "upstream_attack_technique_ids": attack_ids,
        "falsepositives": falsepositives,
        "references": references,
        "related": related,
        "required_fields": required,
        "alternative_fields": alternative,
        "filter_only_fields": filter_only,
        "detected_fields": sorted(all_fields),
        "scenario_id": _require_str(selection_rule, "scenario_id", f"selection rule {rule_id}"),
        "scenario": _require_str(selection_rule, "scenario", f"selection rule {rule_id}"),
        "scenario_fit": _require_str(selection_rule, "scenario_fit", f"selection rule {rule_id}"),
        "limitations": _normalize_string_list(
            selection_rule.get("limitations"),
            f"{rule_id}.limitations",
            required=True,
        ),
        "verification_status": _require_str(
            selection_rule, "verification_status", f"selection rule {rule_id}"
        ),
        "content_completeness": "full",
        "source_id": version.source_id,
        "source_name": version.source_name,
        "source_version": f"commit:{version.source_revision}",
        "source_revision": version.source_revision,
        "source_url": source_url,
        "source_download_url": artifact.url,
        "source_path": source_path,
        "source_retrieved_at": version.retrieval_date,
        "source_sha256": artifact.sha256,
        "rule_content_sha256": hashlib.sha256(detection_raw.encode("utf-8")).hexdigest(),
        "license_identifier": _require_str(version.license, "identifier", "version license"),
        "license_url": _require_str(version.license, "url", "version license"),
    }


def normalize_source(
    selection_manifest_path: Path,
    *,
    source_dir: Path | None = None,
    version_manifest_path: Path | None = None,
) -> list[dict[str, Any]]:
    """Normalize every selected rule from its pinned YAML."""
    selection = _load_yaml_mapping(selection_manifest_path)
    source = selection.get("source")
    if not isinstance(source, dict):
        raise SigmaError(f"{selection_manifest_path}: source must be an object")
    revision = _require_str(source, "revision", "selection source")
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise SigmaError("selection source revision must be a 40-character Git commit")

    resolved_source_dir = source_dir or paths.sigma_source_dir(revision)
    manifest_path = version_manifest_path or resolved_source_dir / paths.SIGMA_SOURCE_MANIFEST_NAME
    version = load_source_manifest(manifest_path)
    if version.source_revision != revision:
        raise SigmaError(
            f"version manifest revision {version.source_revision} does not match "
            f"selection revision {revision}"
        )
    if version.source_id != source.get("source_id"):
        raise SigmaError("version manifest source_id does not match the selection")

    rules = selection.get("rules")
    if not isinstance(rules, list) or not rules:
        raise SigmaError(f"{selection_manifest_path}: rules must be a non-empty array")

    records: list[dict[str, Any]] = []
    seen_rule_ids: set[str] = set()
    for index, raw_rule in enumerate(rules):
        if not isinstance(raw_rule, dict):
            raise SigmaError(f"rules[{index}] must be an object")
        rule_id = _require_str(raw_rule, "rule_id", f"rules[{index}]")
        if rule_id in seen_rule_ids:
            raise SigmaError(f"duplicate Sigma rule ID {rule_id}")
        seen_rule_ids.add(rule_id)
        source_path = _require_str(raw_rule, "source_path", f"rules[{index}]")
        yaml_path = resolved_source_dir / source_path
        artifact = next((item for item in version.artifacts if item.path == source_path), None)
        if artifact is None:
            raise SigmaError(f"{rule_id}: {source_path} is absent from the version manifest")
        try:
            verify_artifact(artifact, yaml_path)
        except SourceError as exc:
            raise SigmaError(f"{rule_id}: {exc}") from exc
        try:
            yaml_text = yaml_path.read_text(encoding="utf-8")
        except OSError as exc:
            raise SigmaError(f"Cannot read {yaml_path}: {exc}") from exc
        yaml_rule = _load_yaml_mapping(yaml_path)
        records.append(_normalize_rule(yaml_text, yaml_rule, raw_rule, version))

    records.sort(key=lambda record: (str(record["scenario_id"]), str(record["rule_id"])))
    validate_records(records)
    return records


def validate_records(
    records: list[dict[str, Any]],
    *,
    schema_path: Path = paths.SIGMA_RECORD_SCHEMA,
) -> None:
    """Validate the JSON Schema plus cross-record invariants."""
    try:
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise SigmaError(f"Cannot read Sigma record schema {schema_path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise SigmaError(f"Invalid JSON in Sigma record schema {schema_path}: {exc}") from exc
    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    errors: list[str] = []
    seen_rule_ids: set[str] = set()
    for index, record in enumerate(records):
        for error in validator.iter_errors(record):
            location = "/".join(str(part) for part in error.absolute_path) or "<root>"
            errors.append(f"record[{index}] {location}: {error.message}")
        rule_id = record.get("rule_id")
        if isinstance(rule_id, str):
            if rule_id in seen_rule_ids:
                errors.append(f"record[{index}]: duplicate rule_id {rule_id}")
            seen_rule_ids.add(rule_id)
        detection_raw = record.get("detection_raw")
        if isinstance(detection_raw, str):
            actual = hashlib.sha256(detection_raw.encode("utf-8")).hexdigest()
            if actual != record.get("rule_content_sha256"):
                errors.append(f"record[{index}]: rule_content_sha256 does not match detection_raw")
    if errors:
        raise SigmaError("Sigma record validation failed:\n- " + "\n- ".join(errors))


def serialize_records(records: list[dict[str, Any]]) -> str:
    """Serialize records with sorted keys and deterministic order."""
    ordered = sorted(
        records, key=lambda record: (str(record["scenario_id"]), str(record["rule_id"]))
    )
    return "".join(
        json.dumps(record, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n"
        for record in ordered
    )


def write_jsonl_atomic(path: Path, records: list[dict[str, Any]]) -> None:
    """Write the normalized JSONL atomically so no partial file is published."""
    path.parent.mkdir(parents=True, exist_ok=True)
    content = serialize_records(records)
    temporary_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            "w",
            encoding="utf-8",
            newline="\n",
            dir=path.parent,
            prefix=f".{path.name}.",
            delete=False,
        ) as temporary:
            temporary_path = Path(temporary.name)
            temporary.write(content)
            temporary.flush()
            os.fsync(temporary.fileno())
        os.replace(temporary_path, path)
    except OSError as exc:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)
        raise SigmaError(f"Cannot write normalized Sigma output {path}: {exc}") from exc


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Normalize selected Sigma rules from pinned YAML to JSONL."
    )
    parser.add_argument(
        "--selection-manifest",
        type=Path,
        default=paths.LEGACY_SIGMA_MANIFEST,
        help="S2-05 selection manifest",
    )
    parser.add_argument(
        "--source-dir",
        type=Path,
        help="directory containing the pinned rule YAML (defaults from the revision)",
    )
    parser.add_argument(
        "--version-manifest",
        type=Path,
        help="version manifest (defaults to source-dir/manifest.yml)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=paths.NORMALIZED_SIGMA,
        help="normalized JSONL output",
    )
    parser.add_argument(
        "--schema",
        type=Path,
        default=paths.SIGMA_RECORD_SCHEMA,
        help="JSON Schema for normalized records",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        records = normalize_source(
            args.selection_manifest,
            source_dir=args.source_dir,
            version_manifest_path=args.version_manifest,
        )
        validate_records(records, schema_path=args.schema)
        write_jsonl_atomic(args.output, records)
        scenarios = sorted({str(record["scenario_id"]) for record in records})
        print(f"Sigma rules: {len(records)}")
        print(f"Scenarios: {', '.join(scenarios)}")
        print(f"Output: {args.output}")
        return 0
    except (SigmaError, SourceError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover - exercised as module/CLI
    raise SystemExit(main())
