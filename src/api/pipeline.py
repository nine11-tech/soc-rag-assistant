"""Analysis pipelines.

The API only talks to the `Pipeline` interface. Today we use `FakePipeline`
(a fixed example report). Later, a real RAG pipeline will implement the same
`analyze()` method and the API code will not need to change.
"""

import hashlib
import json
import os
import uuid
from datetime import datetime, timezone
from typing import Any

from .schemas import (
    BilingualText,
    Hypothesis,
    IncidentReport,
    ObservedFact,
    PipelineVersion,
    Recommendation,
    Source,
)


def hash_alert(alert: dict[str, Any]) -> str:
    """SHA-256 of the alert. Keys are sorted so the same alert gives the same hash."""
    canonical = json.dumps(alert, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class Pipeline:
    """Interface every pipeline must follow."""

    version: PipelineVersion

    def analyze(self, alert: dict[str, Any], language: str) -> IncidentReport:
        raise NotImplementedError


class FakePipeline(Pipeline):
    """Mock pipeline: ignores the alert content and returns a fixed example.

    The example is a suspicious encoded PowerShell started by WINWORD.EXE
    (MITRE T1059.001). Only report_id, created_at and input_hash change.
    `language` is accepted but not used yet: both FR and EN are always filled.
    """

    version = PipelineVersion(
        model="none-fake",
        prompt_version="v0-fake",
        corpus_version="fake-0",
    )

    def analyze(self, alert: dict[str, Any], language: str) -> IncidentReport:
        return IncidentReport(
            report_id=str(uuid.uuid4()),
            created_at=datetime.now(timezone.utc),
            input_hash=hash_alert(alert),
            summary=BilingualText(
                fr=(
                    "WINWORD.EXE a lancé powershell.exe avec une commande encodée en "
                    "Base64 (-EncodedCommand). Ce comportement est fréquent dans les "
                    "documents Office piégés et mérite une investigation."
                ),
                en=(
                    "WINWORD.EXE spawned powershell.exe with a Base64-encoded command "
                    "(-EncodedCommand). This behaviour is common in malicious Office "
                    "documents and should be investigated."
                ),
            ),
            observed_facts=[
                ObservedFact(field="EventID", value="1"),
                ObservedFact(field="ParentImage", value="C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE"),
                ObservedFact(field="Image", value="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"),
                ObservedFact(field="CommandLine", value="powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand <base64>"),
                ObservedFact(field="User", value="LAB\\user01"),
            ],
            hypotheses=[
                Hypothesis(
                    mitre_id="T1059.001",
                    mitre_name="Command and Scripting Interpreter: PowerShell",
                    confidence="medium",
                    justification=BilingualText(
                        fr=(
                            "PowerShell est exécuté avec une commande encodée et une "
                            "fenêtre cachée, lancé par un processus Office."
                        ),
                        en=(
                            "PowerShell runs with an encoded command and a hidden window, "
                            "started by an Office process."
                        ),
                    ),
                    evidence=["ParentImage", "Image", "CommandLine"],
                ),
            ],
            potential_impact=BilingualText(
                fr=(
                    "Exécution de code arbitraire sur le poste, pouvant mener au "
                    "téléchargement d'une charge malveillante ou à une persistance."
                ),
                en=(
                    "Arbitrary code execution on the host, which could lead to a "
                    "malicious payload download or persistence."
                ),
            ),
            recommendations=[
                Recommendation(
                    action=BilingualText(
                        fr="Décoder et analyser la commande PowerShell dans un environnement isolé.",
                        en="Decode and analyse the PowerShell command in an isolated environment.",
                    ),
                    priority="high",
                ),
                Recommendation(
                    action=BilingualText(
                        fr="Identifier et récupérer le document Word ouvert par l'utilisateur.",
                        en="Identify and collect the Word document opened by the user.",
                    ),
                    priority="high",
                ),
                Recommendation(
                    action=BilingualText(
                        fr="Envisager l'isolement réseau du poste après validation par un analyste.",
                        en="Consider network isolation of the host after analyst validation.",
                    ),
                    priority="medium",
                ),
            ],
            missing_evidence=[
                "Decoded content of the EncodedCommand",
                "Network connections from powershell.exe (Sysmon Event ID 3)",
                "File creations after execution (Sysmon Event ID 11)",
                "Origin of the Word document (email, download)",
            ],
            benign_alternatives=[
                "Legitimate Office add-in or macro used by IT that calls PowerShell",
                "Internal automation script deployed through Office templates",
            ],
            sources=[
                Source(type="attack", id="T1059.001", version="fake-0"),
                # Placeholder: no real Sigma rule has been selected or verified yet.
                Source(type="sigma", id="FAKE-SIGMA-0001", version="unverified"),
            ],
            abstained=False,
            abstention_reason=None,
            pipeline_version=self.version,
        )


def get_pipeline() -> Pipeline:
    """Pick the pipeline from the PIPELINE environment variable (default: fake)."""
    name = os.getenv("PIPELINE", "fake").strip().lower()
    if name == "fake":
        return FakePipeline()
    raise ValueError(f"Unknown PIPELINE value: {name!r} (only 'fake' is available)")
