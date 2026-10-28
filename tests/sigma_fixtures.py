"""Synthetic normalized Sigma records for chunk and index tests.

They mirror the schema produced by ``knowledge_base.sigma`` without depending on
the fetched raw YAML, so unit tests stay offline and deterministic.
"""

from __future__ import annotations

import hashlib
from typing import Any

REVISION = "f" * 40
SIGMA_RECORDS = [
    {"scenario_id": "SC-01", "techniques": ["T1059.001"]},
    {"scenario_id": "SC-02", "techniques": ["T1003.001"]},
    {"scenario_id": "SC-03", "techniques": ["T1053.005"]},
    {"scenario_id": "SC-04", "techniques": ["T1021.002"]},
    {"scenario_id": "SC-05", "techniques": ["T1685.001", "T1685.005"]},
]


def normalized_sigma_records() -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for index, item in enumerate(SIGMA_RECORDS, 1):
        scenario_id = str(item["scenario_id"])
        techniques = list(item["techniques"])
        rule_id = f"10000000-0000-4000-8000-{index:012d}"
        source_path = f"rules/windows/process_creation/synthetic_{scenario_id.lower()}.yml"
        detection_raw = (
            f"detection:\n    selection:\n        Field: 'value-{index}'\n    condition: selection"
        )
        source_sha256 = hashlib.sha256(f"source-{scenario_id}".encode()).hexdigest()
        records.append(
            {
                "record_schema_version": "1",
                "rule_id": rule_id,
                "title": f"Synthetic Sigma Rule {scenario_id}",
                "description": f"Synthetic detection for {scenario_id}.",
                "status": "stable" if scenario_id == "SC-05" else "test",
                "level": "high" if scenario_id == "SC-05" else "medium",
                "author": "Test Author",
                "date": "2024-01-02",
                "modified": "2025-03-04",
                "logsource": {
                    "product": "windows",
                    "category": "process_creation",
                },
                "detection": {
                    "selection": {"Field": f"value-{index}"},
                    "condition": "selection",
                },
                "detection_raw": detection_raw,
                "condition": "selection",
                "tags": [
                    "attack.test",
                    *[f"attack.{technique.lower()}" for technique in techniques],
                ],
                "upstream_attack_technique_ids": techniques,
                "falsepositives": ["Synthetic false positive."],
                "references": ["https://example.org/sigma"],
                "related": [],
                "required_fields": ["Field"],
                "alternative_fields": [],
                "filter_only_fields": [],
                "detected_fields": ["Field"],
                "scenario_id": scenario_id,
                "scenario": f"synthetic_{scenario_id.lower()}",
                "scenario_fit": "Synthetic scenario fit.",
                "limitations": ["Synthetic limitation."],
                "verification_status": "verified_candidate_not_executed",
                "content_completeness": "full",
                "source_id": "sigmahq_sigma",
                "source_name": "SigmaHQ main rule repository",
                "source_version": f"commit:{REVISION}",
                "source_revision": REVISION,
                "source_url": (f"https://github.com/SigmaHQ/sigma/blob/{REVISION}/{source_path}"),
                "source_download_url": (
                    f"https://raw.githubusercontent.com/SigmaHQ/sigma/{REVISION}/{source_path}"
                ),
                "source_path": source_path,
                "source_retrieved_at": "2026-10-26",
                "source_sha256": source_sha256,
                "rule_content_sha256": hashlib.sha256(detection_raw.encode()).hexdigest(),
                "license_identifier": "DRL-1.1",
                "license_url": (f"https://github.com/SigmaHQ/sigma/blob/{REVISION}/LICENSE"),
            }
        )
    return records
