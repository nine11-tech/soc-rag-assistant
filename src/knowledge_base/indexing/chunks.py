"""Build canonical knowledge chunks from the pinned ATT&CK and Sigma sources.

The builders are pure and deterministic: they only read JSON/YAML data, never
execute rule content, and never call an embedding model. Token-aware splitting
is injected through ``count_tokens`` so the chunk contract can be tested
without downloading the embedding model.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

import yaml
from jsonschema import Draft202012Validator, FormatChecker

from ..paths import CHUNK_SCHEMA

DEFAULT_CHUNK_SCHEMA = CHUNK_SCHEMA

CHUNK_SCHEMA_VERSION = "2"
ATTACK_CHUNK_TYPE = "mitre_technique"
SIGMA_CHUNK_TYPE = "sigma_rule"
ATTACK_SOURCE_ID = "mitre_attack_enterprise"
SIGMA_SOURCE_ID = "sigmahq_sigma"
SIGMA_SOURCE_NAME = "SigmaHQ main rule repository"
DEFAULT_MAX_CONTENT_TOKENS = 256

ATTACK_ID_RE = re.compile(r"^T[0-9]{4}(?:\.[0-9]{3})?$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
SENTENCE_BOUNDARY_RE = re.compile(r"(?<=[.!?])\s+")
STRONG_CLAUSE_BOUNDARY_RE = re.compile(r"(?<=[;:—])\s+")
WEAK_CLAUSE_BOUNDARY_RE = re.compile(r"(?<=,)\s+")
BULLET_PREFIX_RE = re.compile(r"^(?:[*+-]|•)\s+")

TokenCounter = Callable[[str], int]
Chunk = dict[str, Any]


class ChunkingError(ValueError):
    """Raised when a source record cannot be converted into a valid chunk."""


def _require_mapping(value: Any, context: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ChunkingError(f"{context} must be an object")
    return value


def _require_str(mapping: dict[str, Any], key: str, context: str) -> str:
    value = mapping.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ChunkingError(f"{context}.{key} must be a non-empty string")
    return value


def _require_sha256(mapping: dict[str, Any], key: str, context: str) -> str:
    value = _require_str(mapping, key, context)
    if not SHA256_RE.fullmatch(value):
        raise ChunkingError(f"{context}.{key} must be a lowercase SHA-256 digest")
    return value


def sha256_text(text: str) -> str:
    """Return the SHA-256 of ``text`` encoded as UTF-8."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _normalize_line(value: str) -> str:
    return " ".join(value.split())


def _normalize_paragraphs(value: str | None) -> list[str]:
    """Split a source field into normalized non-empty paragraphs.

    Blank lines separate paragraphs. Within a paragraph, whitespace is
    collapsed but the original wording is preserved.
    """
    if not isinstance(value, str) or not value.strip():
        return []
    paragraphs: list[str] = []
    current: list[str] = []
    for raw_line in value.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        line = _normalize_line(raw_line)
        if line and BULLET_PREFIX_RE.match(line) and current:
            paragraphs.append(" ".join(current))
            current = []
        if line:
            current.append(line)
        elif current:
            paragraphs.append(" ".join(current))
            current = []
    if current:
        paragraphs.append(" ".join(current))
    return paragraphs


def _tactic_label(tactic: dict[str, Any]) -> str:
    name = _require_str(tactic, "name", "tactic")
    attack_id = tactic.get("attack_id")
    if attack_id is None:
        return name
    if not isinstance(attack_id, str) or not attack_id:
        raise ChunkingError("tactic.attack_id must be a non-empty string or null")
    return f"{name} ({attack_id})"


def attack_header_lines(record: dict[str, Any], parent_title: str | None) -> list[str]:
    """Render the identification header repeated in every ATT&CK chunk part."""
    attack_id = _require_str(record, "attack_id", "ATT&CK record")
    if not ATTACK_ID_RE.fullmatch(attack_id):
        raise ChunkingError(f"malformed ATT&CK technique ID {attack_id!r}")
    name = _require_str(record, "name", "ATT&CK record")
    lines = [f"[MITRE ATT&CK] {attack_id} — {name}"]
    parent_id = record.get("parent_technique_id")
    if parent_id is not None:
        if not isinstance(parent_id, str) or not ATTACK_ID_RE.fullmatch(parent_id):
            raise ChunkingError(f"{attack_id}: malformed parent_technique_id {parent_id!r}")
        if not parent_title:
            raise ChunkingError(f"{attack_id}: parent title is required for {parent_id}")
        lines.append(f"[PARENT TECHNIQUE] {parent_id} — {parent_title}")
    tactics = record.get("tactics")
    if not isinstance(tactics, list):
        raise ChunkingError(f"{attack_id}: tactics must be an array")
    labels = [_tactic_label(_require_mapping(tactic, f"{attack_id}.tactic")) for tactic in tactics]
    if labels:
        lines.append(f"[TACTICS] {'; '.join(labels)}")
    return lines


def attack_body_units(record: dict[str, Any]) -> list[str]:
    """Render description and detection guidance as splittable units."""
    attack_id = _require_str(record, "attack_id", "ATT&CK record")
    units: list[str] = []
    description = _normalize_paragraphs(record.get("description"))
    if description:
        units.append("[DESCRIPTION]")
        units.extend(description)
    detection = _normalize_paragraphs(record.get("detection_guidance"))
    if detection:
        units.append("[DETECTION GUIDANCE — SOURCE TEXT, NOT ALERT EVIDENCE]")
        units.extend(detection)
    if not units:
        raise ChunkingError(f"{attack_id}: description and detection guidance are both empty")
    return units


def _attack_source_line(version: str, attack_url: str) -> str:
    return f"[SOURCE] MITRE ATT&CK Enterprise v{version} — {attack_url}"


def _split_on(pattern: re.Pattern[str], unit: str) -> list[str]:
    pieces = [piece for piece in pattern.split(unit) if piece]
    return pieces if len(pieces) > 1 else []


def _split_sentences(unit: str) -> list[str]:
    return _split_on(SENTENCE_BOUNDARY_RE, unit)


def _split_strong_clauses(unit: str) -> list[str]:
    return _split_on(STRONG_CLAUSE_BOUNDARY_RE, unit)


def _split_weak_clauses(unit: str) -> list[str]:
    return _split_on(WEAK_CLAUSE_BOUNDARY_RE, unit)


def _split_to_fit(
    unit: str,
    fits: Callable[[str], bool],
    context: str,
    max_tokens: int,
) -> list[str]:
    """Split a unit at sentence then clause boundaries until every piece fits.

    Splitting is only done at punctuation followed by whitespace, so words,
    identifiers, URLs, and code spans are never cut. If no boundary exists,
    the build fails instead of silently truncating content.
    """
    if fits(unit):
        return [unit]
    for splitter in (_split_sentences, _split_strong_clauses, _split_weak_clauses):
        pieces = splitter(unit)
        if len(pieces) <= 1:
            continue
        result: list[str] = []
        for piece in pieces:
            result.extend(_split_to_fit(piece, fits, context, max_tokens))
        return result
    raise ChunkingError(
        f"{context}: a single sentence or clause needs more than {max_tokens} tokens; "
        "the content must be revised rather than truncated"
    )


def _paginate(
    header: list[str],
    body: list[str],
    footer: str,
    count_tokens: TokenCounter,
    max_tokens: int,
    context: str,
) -> list[str]:
    """Pack units into pages under a token limit without cutting sentences."""
    prefix = "\n".join(header)
    if count_tokens("\n".join([prefix, *body, footer])) <= max_tokens:
        return ["\n".join([prefix, *body, footer])]

    pages: list[list[str]] = []
    current: list[str] = []

    def fits(units: list[str]) -> bool:
        return count_tokens("\n".join([prefix, *units, footer])) <= max_tokens

    def flush() -> None:
        nonlocal current
        if current:
            pages.append(current)
            current = []

    for unit in body:
        if fits([*current, unit]):
            current.append(unit)
            continue
        flush()
        for piece in _split_to_fit(unit, lambda candidate: fits([candidate]), context, max_tokens):
            if fits([*current, piece]):
                current.append(piece)
                continue
            flush()
            current = [piece]
    flush()
    if not pages:
        raise ChunkingError(f"{context}: pagination produced no content")
    return ["\n".join([prefix, *page, footer]) for page in pages]


def render_attack_parts(
    record: dict[str, Any],
    parent_title: str | None,
    *,
    version: str,
    count_tokens: TokenCounter | None,
    max_tokens: int,
) -> list[str]:
    """Render one or more deterministic ATT&CK content parts."""
    attack_id = _require_str(record, "attack_id", "ATT&CK record")
    attack_url = _require_str(record, "attack_url", f"ATT&CK record {attack_id}")
    header = attack_header_lines(record, parent_title)
    body = attack_body_units(record)
    footer = _attack_source_line(version, attack_url)
    if count_tokens is None:
        return ["\n".join([*header, *body, footer])]
    return _paginate(header, body, footer, count_tokens, max_tokens, attack_id)


def _format_logsource(logsource: Any) -> str:
    mapping = _require_mapping(logsource, "Sigma rule.logsource")
    ordered = ("product", "category", "service", "definition")
    parts: list[str] = []
    for key in ordered:
        value = mapping.get(key)
        if value is None:
            continue
        if not isinstance(value, str) or not value.strip():
            raise ChunkingError(f"Sigma rule.logsource.{key} must be a non-empty string")
        parts.append(f"{key}={_normalize_line(value)}")
    if not parts:
        raise ChunkingError(
            "Sigma rule.logsource must contain at least one of " + ", ".join(ordered)
        )
    return "; ".join(parts)


def _format_list(value: Any, *, context: str) -> str:
    if not isinstance(value, list):
        raise ChunkingError(f"{context} must be an array")
    rendered: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise ChunkingError(f"{context} must contain non-empty strings")
        rendered.append(_normalize_line(item))
    return ", ".join(rendered) if rendered else "None"


def _format_alternatives(value: Any) -> str:
    if not isinstance(value, list):
        raise ChunkingError("Sigma rule.alternative_fields must be an array")
    groups: list[str] = []
    for group in value:
        if not isinstance(group, list) or len(group) < 2:
            raise ChunkingError(
                "Sigma rule.alternative_fields must contain arrays of at least two fields"
            )
        fields: list[str] = []
        for field in group:
            if not isinstance(field, str) or not field.strip():
                raise ChunkingError("Sigma rule.alternative_fields must contain non-empty strings")
            fields.append(_normalize_line(field))
        groups.append(" | ".join(fields))
    return "; ".join(groups) if groups else "None"


def _format_limitations(value: Any) -> list[str]:
    if not isinstance(value, list):
        raise ChunkingError("Sigma rule.limitations must be an array")
    rendered: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise ChunkingError("Sigma rule.limitations must contain non-empty strings")
        rendered.append(_normalize_line(item))
    return rendered


def _normalize_items(value: Any, *, context: str) -> list[str]:
    if not isinstance(value, list):
        raise ChunkingError(f"{context} must be an array")
    items: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise ChunkingError(f"{context} must contain non-empty strings")
        items.append(_normalize_line(item))
    return items


def _sigma_header_lines(rule: dict[str, Any]) -> list[str]:
    rule_id = _require_str(rule, "rule_id", "Sigma rule")
    title = _require_str(rule, "title", f"Sigma rule {rule_id}")
    status = _require_str(rule, "status", f"Sigma rule {rule_id}")
    level = _require_str(rule, "level", f"Sigma rule {rule_id}")
    return [
        f"[SIGMA RULE] {title}",
        f"[RULE ID] {rule_id}",
        f"[STATUS / LEVEL] {status} / {level}",
        f"[LOG SOURCE] {_format_logsource(rule.get('logsource'))}",
    ]


def _detection_sections(rule: dict[str, Any]) -> list[tuple[str, str]]:
    """Return exact, atomic detection sections from ``detection_raw``.

    A section is a top-level selection/filter with all its indented lines and
    comments. Sections are never split (D-01); the caller fails if one does
    not fit the token window.
    """
    rule_id = _require_str(rule, "rule_id", "Sigma rule")
    raw = _require_str(rule, "detection_raw", f"Sigma rule {rule_id}")
    lines = raw.replace("\r\n", "\n").replace("\r", "\n").splitlines()
    if not lines or lines[0].strip() != "detection:":
        raise ChunkingError(f"Sigma rule {rule_id}: detection_raw must start with 'detection:'")
    top_indent: int | None = None
    for line in lines[1:]:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        match = re.match(r"^( +)([A-Za-z_][A-Za-z0-9_]*):", line)
        if match:
            top_indent = len(match.group(1))
            break
    if top_indent is None:
        raise ChunkingError(f"Sigma rule {rule_id}: detection_raw has no selections")

    key_re = re.compile(rf"^ {{{top_indent}}}([A-Za-z_][A-Za-z0-9_]*):")
    sections: list[tuple[str, str]] = []
    pending: list[str] = []
    current_name: str | None = None
    current: list[str] = []
    in_condition = False

    def flush() -> None:
        nonlocal current_name, current
        if current_name is not None:
            sections.append((current_name, "\n".join(current)))
            current_name = None
            current = []

    for line in lines[1:]:
        match = key_re.match(line)
        if match:
            name = match.group(1)
            flush()
            in_condition = name == "condition"
            if in_condition:
                continue
            current_name = name
            current = [*pending, line]
            pending = []
        elif in_condition:
            continue
        elif current_name is not None:
            current.append(line)
        elif line.strip():
            pending.append(line)
    flush()
    if not sections:
        raise ChunkingError(f"Sigma rule {rule_id}: detection has no selections")

    detection = _require_mapping(rule.get("detection"), f"Sigma rule {rule_id}.detection")
    expected = [name for name in detection if name not in {"condition", "timeframe"}]
    actual = [name for name, _ in sections]
    if actual != expected:
        # Fallback for unusual raw formatting: render parsed sections in order.
        sections = []
        for name in expected:
            text = yaml.safe_dump(
                {name: detection[name]},
                sort_keys=False,
                allow_unicode=True,
            ).rstrip("\n")
            sections.append((name, text))
    return sections


def _sigma_blocks(rule: dict[str, Any]) -> list[tuple[str, bool]]:
    """Return content blocks as ``(text, must_not_split)`` pairs."""
    rule_id = _require_str(rule, "rule_id", "Sigma rule")
    blocks: list[tuple[str, bool]] = []
    description = rule.get("description")
    if isinstance(description, str) and description.strip():
        blocks.append((f"[DESCRIPTION]\n{description.strip()}", False))

    tags = rule.get("tags")
    if tags is not None:
        normalized_tags = _normalize_items(tags, context=f"{rule_id}.tags")
        if normalized_tags:
            blocks.append((f"[TAGS]\n{', '.join(normalized_tags)}", False))

    scenario_id = _require_str(rule, "scenario_id", f"Sigma rule {rule_id}")
    scenario = _require_str(rule, "scenario", f"Sigma rule {rule_id}")
    upstream = rule.get("upstream_attack_technique_ids")
    if not isinstance(upstream, list) or not upstream:
        raise ChunkingError(f"Sigma rule {rule_id}: upstream_attack_technique_ids is required")
    required_fields = _format_list(
        rule.get("required_fields"), context=f"{rule_id}.required_fields"
    )
    filter_fields = _format_list(
        rule.get("filter_only_fields"), context=f"{rule_id}.filter_only_fields"
    )
    context_block = "\n".join(
        [
            f"[SCENARIO] {scenario_id} — {scenario}",
            "[ATT&CK TAGS — UPSTREAM METADATA, NOT EVENT EVIDENCE] "
            f"{_format_list(upstream, context=f'{rule_id}.upstream_attack_technique_ids')}",
            f"[REQUIRED FIELDS] {required_fields}",
            f"[ALTERNATIVE FIELDS] {_format_alternatives(rule.get('alternative_fields'))}",
            f"[FILTER-ONLY FIELDS] {filter_fields}",
        ]
    )
    blocks.append((context_block, False))

    for name, text in _detection_sections(rule):
        blocks.append((f"[DETECTION SECTION] {name}\n{text}", True))

    falsepositives = rule.get("falsepositives")
    if falsepositives is not None:
        for item in _normalize_items(falsepositives, context=f"{rule_id}.falsepositives"):
            blocks.append((f"[FALSE POSITIVES] - {item}", False))

    references = rule.get("references")
    if references is not None:
        for item in _normalize_items(references, context=f"{rule_id}.references"):
            blocks.append((f"[REFERENCES] - {item}", False))

    scenario_fit = _require_str(rule, "scenario_fit", f"Sigma rule {rule_id}")
    blocks.append((f"[SCENARIO FIT]\n{_normalize_line(scenario_fit)}", False))

    limitations = _format_limitations(rule.get("limitations"))
    if not limitations:
        raise ChunkingError(f"Sigma rule {rule_id}: limitations must not be empty")
    for item in limitations:
        blocks.append((f"[LIMITATIONS] - {item}", False))

    metadata_lines: list[str] = []
    author = rule.get("author")
    if isinstance(author, str) and author.strip():
        metadata_lines.append(f"author={_normalize_line(author)}")
    for key, label in (("date", "created"), ("modified", "modified")):
        value = rule.get(key)
        if isinstance(value, str) and value.strip():
            metadata_lines.append(f"{label}={_normalize_line(value)}")
    if metadata_lines:
        blocks.append(("[RULE METADATA]\n" + "; ".join(metadata_lines), False))
    return blocks


def _sigma_source_line(rule: dict[str, Any]) -> str:
    """Keep the footer small; the full revision and URL stay in chunk metadata."""
    rule_id = _require_str(rule, "rule_id", "Sigma rule")
    revision = _require_str(rule, "source_revision", f"Sigma rule {rule_id}")
    return f"[SOURCE] SigmaHQ commit {revision[:12]}"


def _split_detection_section(
    text: str,
    fits: Callable[[str], bool],
    context: str,
    max_tokens: int,
) -> list[str]:
    """Split one oversized selection at its top-level list-item boundaries.

    The selection key and any leading comments are repeated in every piece.
    Splitting is only allowed for a list of values; a single item that does not
    fit fails the build rather than being truncated.
    """
    lines = text.splitlines()
    if len(lines) < 2:
        raise ChunkingError(
            f"{context}: detection section exceeds {max_tokens} tokens and cannot be split"
        )
    item_indent: int | None = None
    first_item = 0
    for index, line in enumerate(lines[1:], start=1):
        match = re.match(r"^( +)-", line)
        if match:
            item_indent = len(match.group(1))
            first_item = index
            break
    if item_indent is None:
        raise ChunkingError(
            f"{context}: detection section exceeds {max_tokens} tokens "
            "and has no list items to split"
        )
    item_re = re.compile(rf"^ {{{item_indent}}}-")
    section_lead = lines[1:first_item]
    items: list[list[str]] = []
    current: list[str] | None = None
    for line in lines[first_item:]:
        if item_re.match(line):
            if current is not None:
                items.append(current)
            current = [line]
        elif current is not None:
            current.append(line)
    if current is not None:
        items.append(current)
    if not items:
        raise ChunkingError(
            f"{context}: detection section exceeds {max_tokens} tokens and has no items"
        )

    pages: list[list[str]] = []
    current_page: list[str] = []
    for item in items:
        candidate = "\n".join([lines[0], *section_lead, *current_page, *item])
        if fits(candidate):
            current_page.extend(item)
            continue
        if current_page:
            pages.append(current_page)
        current_page = list(item)
        if not fits("\n".join([lines[0], *section_lead, *current_page])):
            raise ChunkingError(
                f"{context}: a single detection list item exceeds {max_tokens} tokens"
            )
    if current_page:
        pages.append(current_page)
    return ["\n".join([lines[0], *section_lead, *page]) for page in pages]


def _paginate_blocks(
    prefix: str,
    blocks: list[tuple[str, bool]],
    footer: str,
    count_tokens: TokenCounter,
    max_tokens: int,
    context: str,
) -> list[str]:
    """Pack atomic detection sections and splittable metadata under one window.

    Every page repeats the header and ``condition`` prefix, so no page is a
    metadata-only placeholder, and no detection section is ever split.
    """

    def fits(units: list[str]) -> bool:
        return count_tokens("\n".join([prefix, *units, footer])) <= max_tokens

    pages: list[list[str]] = []
    current: list[str] = []
    for text, atomic in blocks:
        if fits([*current, text]):
            current.append(text)
            continue
        if current:
            pages.append(current)
            current = []
        if fits([text]):
            current = [text]
            continue
        if atomic:
            for piece in _split_detection_section(
                text, lambda candidate: fits([candidate]), context, max_tokens
            ):
                if fits([*current, piece]):
                    current.append(piece)
                else:
                    if current:
                        pages.append(current)
                    current = [piece]
            continue
        for piece in _split_to_fit(text, lambda candidate: fits([candidate]), context, max_tokens):
            if fits([*current, piece]):
                current.append(piece)
            else:
                if current:
                    pages.append(current)
                current = [piece]
    if current:
        pages.append(current)
    if not pages:
        raise ChunkingError(f"{context}: pagination produced no content")
    return ["\n".join([prefix, *page, footer]) for page in pages]


def render_sigma_parts(
    rule: dict[str, Any],
    *,
    count_tokens: TokenCounter | None,
    max_tokens: int,
) -> list[str]:
    """Render deterministic Sigma parts with full detection logic."""
    rule_id = _require_str(rule, "rule_id", "Sigma rule")
    if rule.get("content_completeness") != "full":
        raise ChunkingError(
            f"Sigma rule {rule_id}: content_completeness must be 'full' to index detection logic"
        )
    condition = _require_str(rule, "condition", f"Sigma rule {rule_id}")
    prefix = "\n".join(
        [
            *_sigma_header_lines(rule),
            "[DETECTION LOGIC — RULE DATA, NOT EVENT EVIDENCE]",
            f"condition: {_normalize_line(condition)}",
        ]
    )
    footer = _sigma_source_line(rule)
    blocks = _sigma_blocks(rule)
    content = "\n".join([prefix, *[text for text, _ in blocks], footer])
    if count_tokens is None:
        return [content]
    if count_tokens(content) <= max_tokens:
        return [content]
    return _paginate_blocks(prefix, blocks, footer, count_tokens, max_tokens, rule_id)


def load_yaml_mapping(path: Path) -> dict[str, Any]:
    """Load a YAML document that must be a mapping."""
    try:
        value = yaml.safe_load(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ChunkingError(f"Cannot read YAML source {path}: {exc}") from exc
    except yaml.YAMLError as exc:
        raise ChunkingError(f"Invalid YAML in {path}: {exc}") from exc
    return _require_mapping(value, str(path))


def load_attack_records(path: Path) -> list[dict[str, Any]]:
    """Load one JSON object per line without silently skipping malformed rows."""
    records: list[dict[str, Any]] = []
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise ChunkingError(f"Cannot read ATT&CK JSONL {path}: {exc}") from exc
    for line_number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ChunkingError(f"{path}:{line_number}: invalid JSON: {exc}") from exc
        records.append(_require_mapping(value, f"{path}:{line_number}"))
    if not records:
        raise ChunkingError(f"ATT&CK JSONL {path} contains no records")
    return records


def load_sigma_records(path: Path) -> list[dict[str, Any]]:
    """Load normalized Sigma records without silently skipping malformed rows."""
    return _load_jsonl_records(path, label="Sigma")


def _load_jsonl_records(path: Path, *, label: str) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise ChunkingError(f"Cannot read {label} JSONL {path}: {exc}") from exc
    for line_number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ChunkingError(f"{path}:{line_number}: invalid JSON: {exc}") from exc
        records.append(_require_mapping(value, f"{path}:{line_number}"))
    if not records:
        raise ChunkingError(f"{label} JSONL {path} contains no records")
    return records


def attack_source_definition(manifest: dict[str, Any]) -> dict[str, Any]:
    """Return the pinned ATT&CK source block from data/manifest.yml."""
    pipeline = _require_mapping(manifest.get("pipeline"), "manifest.pipeline")
    source_id = _require_str(pipeline, "mitre_source_id", "manifest.pipeline")
    sources = manifest.get("sources")
    if not isinstance(sources, list):
        raise ChunkingError("manifest.sources must be an array")
    matches = [
        source
        for source in sources
        if isinstance(source, dict) and source.get("source_id") == source_id
    ]
    if len(matches) != 1:
        raise ChunkingError(f"manifest must contain exactly one source {source_id!r}")
    return matches[0]


def attack_source_provenance(source: dict[str, Any]) -> dict[str, str]:
    """Extract the versioned provenance required on every ATT&CK chunk."""
    version = _require_str(source, "version", "ATT&CK source")
    if version.casefold() == "latest":
        raise ChunkingError("ATT&CK source version must be pinned, not 'latest'")
    checksum = _require_mapping(source.get("checksum"), "ATT&CK source.checksum")
    digest = checksum.get("official_release_asset_digest") or checksum.get(
        "locally_downloaded_artifact_digest"
    )
    if not isinstance(digest, str) or not SHA256_RE.fullmatch(digest):
        raise ChunkingError("ATT&CK source.checksum must contain a SHA-256 digest")
    license_block = _require_mapping(source.get("license"), "ATT&CK source.license")
    retrieval_date = source.get("retrieval_date")
    if retrieval_date is not None and not isinstance(retrieval_date, str):
        raise ChunkingError("ATT&CK source.retrieval_date must be a date string or null")
    return {
        "source_name": "MITRE ATT&CK Enterprise",
        "source_version": version,
        "source_revision": _require_str(source, "source_revision", "ATT&CK source"),
        "source_sha256": digest,
        "license_identifier": _require_str(license_block, "identifier", "ATT&CK source.license"),
        "license_url": _require_str(license_block, "url", "ATT&CK source.license"),
        "source_retrieved_at": retrieval_date or "",
    }


def sigma_source_provenance(sigma_manifest: dict[str, Any]) -> dict[str, str]:
    """Extract the versioned provenance required on every Sigma chunk."""
    source = _require_mapping(sigma_manifest.get("source"), "sigma_manifest.source")
    revision = _require_str(source, "revision", "sigma_manifest.source")
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ChunkingError("Sigma source revision must be a 40-character Git commit")
    selection_date = _require_str(sigma_manifest, "selection_date", "sigma_manifest")
    return {
        "source_name": SIGMA_SOURCE_NAME,
        "source_version": f"commit:{revision}",
        "source_revision": revision,
        "license_identifier": _require_str(source, "inherited_license", "sigma_manifest.source"),
        "license_url": _require_str(source, "license_url", "sigma_manifest.source"),
        "source_retrieved_at": selection_date,
    }


def _build_attack_chunk(
    record: dict[str, Any],
    *,
    parent_title: str | None,
    provenance: dict[str, str],
    content: str,
    part: int,
    count: int,
) -> Chunk:
    attack_id = _require_str(record, "attack_id", "ATT&CK record")
    version = provenance["source_version"]
    chunk_id = f"attack:{version}:{attack_id}"
    if count > 1:
        chunk_id += f":part-{part}-of-{count}"
    return {
        "chunk_id": chunk_id,
        "chunk_schema_version": CHUNK_SCHEMA_VERSION,
        "chunk_type": ATTACK_CHUNK_TYPE,
        "document_id": attack_id,
        "source_id": ATTACK_SOURCE_ID,
        "source_name": provenance["source_name"],
        "source_version": version,
        "source_revision": provenance["source_revision"],
        "source_url": _require_str(record, "attack_url", f"ATT&CK record {attack_id}"),
        "source_sha256": provenance["source_sha256"],
        "license_identifier": provenance["license_identifier"],
        "license_url": provenance["license_url"],
        "title": _require_str(record, "name", f"ATT&CK record {attack_id}"),
        "content": content,
        "content_sha256": sha256_text(content),
        "content_completeness": "full",
        "source_retrieved_at": provenance["source_retrieved_at"] or None,
        "active": True,
        "chunk_part": part,
        "chunk_count": count,
        "parent_technique_id": record.get("parent_technique_id"),
        "parent_title": parent_title,
        "tactics": record.get("tactics"),
        "is_subtechnique": record.get("is_subtechnique"),
        "detection_guidance": record.get("detection_guidance"),
        "attack_url": record.get("attack_url"),
        "revoked": record.get("revoked"),
        "deprecated": record.get("deprecated"),
    }


def build_attack_chunks(
    records: list[dict[str, Any]],
    *,
    source: dict[str, Any],
    count_tokens: TokenCounter | None = None,
    max_tokens: int = DEFAULT_MAX_CONTENT_TOKENS,
) -> list[Chunk]:
    """Build one chunk per active ATT&CK technique or sub-technique."""
    provenance = attack_source_provenance(source)
    version = provenance["source_version"]
    by_id: dict[str, dict[str, Any]] = {}
    for record in records:
        attack_id = _require_str(record, "attack_id", "ATT&CK record")
        if not ATTACK_ID_RE.fullmatch(attack_id):
            raise ChunkingError(f"malformed ATT&CK technique ID {attack_id!r}")
        if attack_id in by_id:
            raise ChunkingError(f"duplicate ATT&CK technique ID {attack_id}")
        if record.get("active") is not True:
            raise ChunkingError(
                f"{attack_id}: input must contain only active records; "
                "regenerate with S2-06 before indexing"
            )
        record_source = _require_mapping(record.get("source"), f"{attack_id}.source")
        if record_source.get("version") != version:
            raise ChunkingError(
                f"{attack_id}: record source version {record_source.get('version')!r} "
                f"does not match manifest version {version!r}"
            )
        by_id[attack_id] = record

    chunks: list[Chunk] = []
    for attack_id in sorted(by_id):
        record = by_id[attack_id]
        parent_id = record.get("parent_technique_id")
        parent = by_id.get(parent_id) if isinstance(parent_id, str) else None
        if parent_id is not None and parent is None:
            raise ChunkingError(f"{attack_id}: parent technique {parent_id!r} is not in the corpus")
        if record.get("is_subtechnique") is True and parent is None:
            raise ChunkingError(f"{attack_id}: sub-technique has no resolvable parent")
        if record.get("is_subtechnique") is not True and parent_id is not None:
            raise ChunkingError(f"{attack_id}: non-sub-technique declares a parent")
        if parent is not None and isinstance(parent_id, str) and "." in parent_id:
            raise ChunkingError(f"{attack_id}: parent {parent_id} is not a top-level technique")
        parent_title = _require_str(parent, "name", f"parent {parent_id}") if parent else None
        parts = render_attack_parts(
            record,
            parent_title,
            version=version,
            count_tokens=count_tokens,
            max_tokens=max_tokens,
        )
        for part_number, content in enumerate(parts, 1):
            chunks.append(
                _build_attack_chunk(
                    record,
                    parent_title=parent_title,
                    provenance=provenance,
                    content=content,
                    part=part_number,
                    count=len(parts),
                )
            )
    return chunks


def _build_sigma_chunk(
    rule: dict[str, Any],
    *,
    content: str,
    part: int,
    count: int,
) -> Chunk:
    rule_id = _require_str(rule, "rule_id", "Sigma rule")
    rule_sha256 = _require_sha256(rule, "source_sha256", f"Sigma rule {rule_id}")
    rule_content_sha256 = _require_sha256(rule, "rule_content_sha256", f"Sigma rule {rule_id}")
    source_id = _require_str(rule, "source_id", f"Sigma rule {rule_id}")
    if source_id != SIGMA_SOURCE_ID:
        raise ChunkingError(f"Sigma rule {rule_id}: source_id must be {SIGMA_SOURCE_ID!r}")
    if rule.get("content_completeness") != "full":
        raise ChunkingError(f"Sigma rule {rule_id}: content_completeness must be 'full'")
    chunk_id = f"sigma:{rule_id}:{rule_sha256[:16]}"
    if count > 1:
        chunk_id += f":part-{part}-of-{count}"
    return {
        "chunk_id": chunk_id,
        "chunk_schema_version": CHUNK_SCHEMA_VERSION,
        "chunk_type": SIGMA_CHUNK_TYPE,
        "document_id": rule_id,
        "source_id": source_id,
        "source_name": _require_str(rule, "source_name", f"Sigma rule {rule_id}"),
        "source_version": _require_str(rule, "source_version", f"Sigma rule {rule_id}"),
        "source_revision": _require_str(rule, "source_revision", f"Sigma rule {rule_id}"),
        "source_url": _require_str(rule, "source_url", f"Sigma rule {rule_id}"),
        "source_download_url": _require_str(rule, "source_download_url", f"Sigma rule {rule_id}"),
        "source_path": _require_str(rule, "source_path", f"Sigma rule {rule_id}"),
        "source_sha256": rule_sha256,
        "license_identifier": _require_str(rule, "license_identifier", f"Sigma rule {rule_id}"),
        "license_url": _require_str(rule, "license_url", f"Sigma rule {rule_id}"),
        "title": _require_str(rule, "title", f"Sigma rule {rule_id}"),
        "description": rule.get("description"),
        "author": rule.get("author"),
        "rule_created": rule.get("date"),
        "rule_modified": rule.get("modified"),
        "references": rule.get("references"),
        "tags": rule.get("tags"),
        "falsepositives": rule.get("falsepositives"),
        "related": rule.get("related"),
        "condition": _require_str(rule, "condition", f"Sigma rule {rule_id}"),
        "detected_fields": rule.get("detected_fields"),
        "content": content,
        "content_sha256": sha256_text(content),
        "content_completeness": "full",
        "source_retrieved_at": _require_str(rule, "source_retrieved_at", f"Sigma rule {rule_id}"),
        "active": True,
        "chunk_part": part,
        "chunk_count": count,
        "scenario_id": _require_str(rule, "scenario_id", f"Sigma rule {rule_id}"),
        "scenario": _require_str(rule, "scenario", f"Sigma rule {rule_id}"),
        "rule_status": _require_str(rule, "status", f"Sigma rule {rule_id}"),
        "rule_level": _require_str(rule, "level", f"Sigma rule {rule_id}"),
        "logsource": rule.get("logsource"),
        "required_fields": rule.get("required_fields"),
        "alternative_fields": rule.get("alternative_fields"),
        "filter_only_fields": rule.get("filter_only_fields"),
        "upstream_attack_technique_ids": rule.get("upstream_attack_technique_ids"),
        "attack_tags_are_evidence": False,
        "scenario_fit": _require_str(rule, "scenario_fit", f"Sigma rule {rule_id}"),
        "limitations": rule.get("limitations"),
        "verification_status": _require_str(rule, "verification_status", f"Sigma rule {rule_id}"),
        "rule_content_sha256": rule_content_sha256,
    }


def build_sigma_chunks(
    records: list[dict[str, Any]],
    *,
    attack_ids: Iterable[str],
    count_tokens: TokenCounter | None = None,
    max_tokens: int = DEFAULT_MAX_CONTENT_TOKENS,
) -> list[Chunk]:
    """Build full-content chunks from normalized Sigma records."""
    if not records:
        raise ChunkingError("Normalized Sigma records must not be empty")
    known_attack_ids = set(attack_ids)
    chunks: list[Chunk] = []
    seen_rule_ids: set[str] = set()
    for record in records:
        rule = _require_mapping(record, "Sigma record")
        rule_id = _require_str(rule, "rule_id", "Sigma record")
        if rule_id in seen_rule_ids:
            raise ChunkingError(f"duplicate Sigma rule ID {rule_id}")
        seen_rule_ids.add(rule_id)
        upstream = rule.get("upstream_attack_technique_ids")
        if not isinstance(upstream, list) or not upstream:
            raise ChunkingError(f"Sigma rule {rule_id}: upstream_attack_technique_ids is required")
        missing = sorted(
            tag for tag in upstream if not isinstance(tag, str) or tag not in known_attack_ids
        )
        if missing:
            raise ChunkingError(
                f"Sigma rule {rule_id}: ATT&CK tags absent from the pinned corpus: {missing}"
            )
        parts = render_sigma_parts(
            rule,
            count_tokens=count_tokens,
            max_tokens=max_tokens,
        )
        for part_number, content in enumerate(parts, 1):
            chunks.append(
                _build_sigma_chunk(
                    rule,
                    content=content,
                    part=part_number,
                    count=len(parts),
                )
            )
    return sorted(chunks, key=chunk_sort_key)


def chunk_sort_key(chunk: Chunk) -> tuple[str, str, str, int]:
    """Order chunks exactly as docs/architecture/knowledge-index.md §7 requires."""
    chunk_type = _require_str(chunk, "chunk_type", "chunk")
    document_id = _require_str(chunk, "document_id", "chunk")
    part = chunk.get("chunk_part")
    if not isinstance(part, int):
        raise ChunkingError("chunk.chunk_part must be an integer")
    scenario_id = chunk.get("scenario_id")
    if chunk_type == SIGMA_CHUNK_TYPE:
        if not isinstance(scenario_id, str):
            raise ChunkingError("Sigma chunk.scenario_id must be a string")
        return (chunk_type, scenario_id, document_id, part)
    return (chunk_type, "", document_id, part)


def serialize_chunks(chunks: list[Chunk]) -> str:
    """Serialize chunks with sorted keys and deterministic record order."""
    ordered = sorted(chunks, key=chunk_sort_key)
    return "".join(
        json.dumps(chunk, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n"
        for chunk in ordered
    )


def chunks_sha256(chunks: list[Chunk]) -> str:
    return hashlib.sha256(serialize_chunks(chunks).encode("utf-8")).hexdigest()


def _write_chunks_file(path: Path, chunks: list[Chunk]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    content = serialize_chunks(chunks)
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
        raise ChunkingError(f"Cannot write chunks to {path}: {exc}") from exc


def write_chunks_atomic(path: Path, chunks: list[Chunk]) -> None:
    """Write one canonical JSONL atomically so no partial file is published."""
    _write_chunks_file(path, chunks)


def write_chunk_sets_atomic(
    *,
    attack_path: Path,
    sigma_path: Path,
    attack_chunks: list[Chunk],
    sigma_chunks: list[Chunk],
) -> None:
    """Write the ATT&CK and Sigma chunk files, each atomically."""
    _write_chunks_file(attack_path, attack_chunks)
    _write_chunks_file(sigma_path, sigma_chunks)


def validate_chunks(
    chunks: list[Chunk],
    *,
    schema_path: Path = DEFAULT_CHUNK_SCHEMA,
) -> None:
    """Validate the JSON Schema and the cross-record invariants from §4.4."""
    try:
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ChunkingError(f"Cannot read chunk schema {schema_path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ChunkingError(f"Invalid JSON in chunk schema {schema_path}: {exc}") from exc
    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    errors: list[str] = []
    for index, chunk in enumerate(chunks):
        for error in validator.iter_errors(chunk):
            location = "/".join(str(part) for part in error.absolute_path) or "<root>"
            errors.append(f"chunk[{index}] {location}: {error.message}")
    if errors:
        raise ChunkingError("Chunk schema validation failed:\n- " + "\n- ".join(errors))

    chunk_ids: set[str] = set()
    parts: dict[tuple[str, str, str], list[int]] = {}
    for chunk in chunks:
        chunk_id = _require_str(chunk, "chunk_id", "chunk")
        if chunk_id in chunk_ids:
            raise ChunkingError(f"duplicate chunk_id {chunk_id}")
        chunk_ids.add(chunk_id)
        if sha256_text(_require_str(chunk, "content", chunk_id)) != chunk.get("content_sha256"):
            raise ChunkingError(f"{chunk_id}: content_sha256 does not match content")
        chunk_part = chunk.get("chunk_part")
        chunk_count = chunk.get("chunk_count")
        if not isinstance(chunk_part, int) or not isinstance(chunk_count, int):
            raise ChunkingError(f"{chunk_id}: chunk_part and chunk_count must be integers")
        if chunk_part < 1 or chunk_count < 1 or chunk_part > chunk_count:
            raise ChunkingError(f"{chunk_id}: invalid chunk_part/chunk_count")
        if chunk.get("active") is not True:
            raise ChunkingError(f"{chunk_id}: active index chunks must set active=true")
        key = (
            _require_str(chunk, "chunk_type", chunk_id),
            _require_str(chunk, "source_version", chunk_id),
            _require_str(chunk, "document_id", chunk_id),
        )
        parts.setdefault(key, []).append(chunk_part)
    for key, part_numbers in parts.items():
        chunk = next(
            candidate
            for candidate in chunks
            if (
                candidate.get("chunk_type"),
                candidate.get("source_version"),
                candidate.get("document_id"),
            )
            == key
        )
        expected = list(range(1, int(chunk["chunk_count"]) + 1))
        if sorted(part_numbers) != expected:
            raise ChunkingError(
                f"{key}: chunk parts {sorted(part_numbers)} do not match 1..{chunk['chunk_count']}"
            )


def build_chunk_sets(
    *,
    attack_records: list[dict[str, Any]],
    attack_manifest: dict[str, Any],
    sigma_records: list[dict[str, Any]],
    count_tokens: TokenCounter | None = None,
    max_tokens: int = DEFAULT_MAX_CONTENT_TOKENS,
    schema_path: Path = DEFAULT_CHUNK_SCHEMA,
) -> tuple[list[Chunk], list[Chunk]]:
    """Build and validate the ATT&CK and Sigma chunk sets separately."""
    source = attack_source_definition(attack_manifest)
    attack_chunks = build_attack_chunks(
        attack_records,
        source=source,
        count_tokens=count_tokens,
        max_tokens=max_tokens,
    )
    attack_ids = {chunk["document_id"] for chunk in attack_chunks}
    sigma_chunks = build_sigma_chunks(
        sigma_records,
        attack_ids=attack_ids,
        count_tokens=count_tokens,
        max_tokens=max_tokens,
    )
    validate_chunks([*attack_chunks, *sigma_chunks], schema_path=schema_path)
    return (
        sorted(attack_chunks, key=chunk_sort_key),
        sorted(sigma_chunks, key=chunk_sort_key),
    )


def build_chunks(
    *,
    attack_records: list[dict[str, Any]],
    attack_manifest: dict[str, Any],
    sigma_records: list[dict[str, Any]],
    count_tokens: TokenCounter | None = None,
    max_tokens: int = DEFAULT_MAX_CONTENT_TOKENS,
    schema_path: Path = DEFAULT_CHUNK_SCHEMA,
) -> list[Chunk]:
    """Build and validate the complete canonical chunk set."""
    attack_chunks, sigma_chunks = build_chunk_sets(
        attack_records=attack_records,
        attack_manifest=attack_manifest,
        sigma_records=sigma_records,
        count_tokens=count_tokens,
        max_tokens=max_tokens,
        schema_path=schema_path,
    )
    return sorted([*attack_chunks, *sigma_chunks], key=chunk_sort_key)
