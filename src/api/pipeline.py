"""Analysis pipelines.

The API only talks to the `Pipeline` interface. Today we use `FakePipeline`
(simple rules + fixed report templates, no LLM). Later, a real RAG pipeline
will implement the same `analyze()` method and the API code will not change.
"""

import hashlib
import json
import os
import re
import uuid
from datetime import UTC, datetime
from typing import Any

from . import normalized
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


# ---------------------------------------------------------------------------
# Reading alert fields (the alert is untrusted data: we only read strings)
# ---------------------------------------------------------------------------

# Fields copied into observed_facts when present, in this order.
FACT_FIELDS = [
    "EventID",
    "Computer",
    "User",
    "SourceUser",
    "UtcTime",
    "Image",
    "SourceImage",
    "TargetImage",
    "GrantedAccess",
    "CallTrace",
    "CommandLine",
    "ParentImage",
    "ParentCommandLine",
    "DestinationIp",
    "DestinationPort",
    "Hashes",
]
MAX_FACT_CHARS = 500  # long values are cut in the report
MAX_NAME_CHARS = 80  # names put inside sentences are cut too

OFFICE_PROCESSES = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"}
POWERSHELL_PROCESSES = {"powershell.exe", "pwsh.exe"}
# -e, -ec, -en, -enc, ..., -EncodedCommand (PowerShell accepts any prefix).
ENCODED_RE = re.compile(r"\s-e(c|n[a-z]*)?\s", re.IGNORECASE)
FILE_ARG_RE = re.compile(r"\s-file\s+(\"[^\"]+\"|\S+)", re.IGNORECASE)

# LSASS access (Sysmon Event ID 10): Windows processes that normally open lsass.exe.
LSASS_NORMAL_SOURCES = {
    "wininit.exe",
    "csrss.exe",
    "services.exe",
    "svchost.exe",
    "lsm.exe",
    "wmiprvse.exe",
    "msmpeng.exe",
    "taskmgr.exe",
    "lsass.exe",
}
# Access masks typical of memory reading / dumping tools.
LSASS_DUMP_ACCESS = {"0x1010", "0x1410", "0x1438", "0x143a", "0x1fffff", "0x1f3fff"}
# DLLs whose presence in the call trace points to a minidump.
LSASS_DUMP_DLLS = ("comsvcs.dll", "dbghelp.dll", "dbgcore.dll")


def _field(alert: dict[str, Any], name: str) -> str:
    """Value of a top-level field as a string ('' if missing). Case-insensitive."""
    for key, value in alert.items():
        if key.lower() == name.lower() and isinstance(value, (str, int, float)):
            return str(value)
    return ""


def _basename(path: str) -> str:
    """'C:\\Windows\\System32\\svchost.exe' -> 'svchost.exe'"""
    return path.replace("/", "\\").rsplit("\\", 1)[-1][:MAX_NAME_CHARS]


def classify_alert(alert: dict[str, Any]) -> str:
    """Pick the report template with simple rules on the alert fields.

    'lsass_access':      a non-system process opens lsass.exe with a dump-like access mask
                         or through comsvcs.dll / dbghelp.dll
    'office_powershell': PowerShell started by an Office program, or with an encoded command
    'admin_script':      PowerShell started by the Task Scheduler, or running a plain -File script
    'unknown':           anything else -> the pipeline abstains
    """
    if _basename(_field(alert, "TargetImage")).lower() == "lsass.exe":
        source = _basename(_field(alert, "SourceImage")).lower()
        access = _field(alert, "GrantedAccess").strip().lower()
        trace = _field(alert, "CallTrace").lower()
        dump_like = access in LSASS_DUMP_ACCESS or any(dll in trace for dll in LSASS_DUMP_DLLS)
        if source and source not in LSASS_NORMAL_SOURCES and dump_like:
            return "lsass_access"
        return "unknown"

    image = _basename(_field(alert, "Image")).lower()
    parent = _basename(_field(alert, "ParentImage")).lower()
    command = " " + _field(alert, "CommandLine") + " "
    parent_command = _field(alert, "ParentCommandLine").lower()

    if image not in POWERSHELL_PROCESSES:
        return "unknown"
    encoded = bool(ENCODED_RE.search(command))
    if parent in OFFICE_PROCESSES or encoded:
        return "office_powershell"
    scheduled = parent == "svchost.exe" and "schedule" in parent_command
    if scheduled or FILE_ARG_RE.search(command):
        return "admin_script"
    return "unknown"


def normalized_facts(alert: dict[str, Any]) -> list[ObservedFact]:
    """Facts of a normalized alert (S2-03), with HIS field names.

    Examples: 'command_line', 'network.destination_port'.
    """
    return [
        ObservedFact(field=path, value=normalized.as_text(value)[:MAX_FACT_CHARS])
        for path, value in normalized.present_fields(alert)
    ]


def observed_facts(alert: dict[str, Any]) -> list[ObservedFact]:
    """Facts copied from the real alert (Sysmon fields, or the first plain fields)."""
    facts = [
        ObservedFact(field=name, value=_field(alert, name)[:MAX_FACT_CHARS])
        for name in FACT_FIELDS
        if _field(alert, name)
    ]
    if not facts:  # not Sysmon: keep up to 8 simple top-level fields
        for key, value in list(alert.items())[:8]:
            if isinstance(value, (str, int, float, bool)) and not key.startswith("_"):
                facts.append(
                    ObservedFact(field=str(key)[:MAX_NAME_CHARS], value=str(value)[:MAX_FACT_CHARS])
                )
    return facts


def _items(*pairs: tuple[str, str]) -> list[BilingualText]:
    """Bilingual list items (report contract v0.2): _items(("fr", "en"), ...)."""
    return [BilingualText(fr=fr, en=en) for fr, en in pairs]


PIPELINE_VERSION = PipelineVersion(
    model="none-fake", prompt_version="v0-fake", corpus_version="fake-0"
)


class Pipeline:
    """Interface every pipeline must follow."""

    version: PipelineVersion

    def analyze(
        self, alert: dict[str, Any], language: str, source: str = "sysmon"
    ) -> IncidentReport:
        """`source` is "sysmon", "json" or "normalized" (S2-03 schema, already validated)."""
        raise NotImplementedError


class FakePipeline(Pipeline):
    """Mock pipeline: picks one of four report templates with simple rules.

    No LLM and no knowledge base: the texts are fixed templates, only a few
    names (process, script, account) are taken from the alert. `language` is
    accepted but not used yet: both FR and EN are always filled.
    """

    version = PIPELINE_VERSION

    def analyze(
        self, alert: dict[str, Any], language: str, source: str = "sysmon"
    ) -> IncidentReport:
        if source == "normalized":
            # The rules read Sysmon names; the facts keep the names the alert really used.
            fields = normalized.to_sysmon_fields(alert)
            facts = normalized_facts(alert)
            missing = normalized.missing_fields(alert)
        else:
            fields, facts, missing = alert, observed_facts(alert), ()

        kind = classify_alert(fields)
        build = {
            "lsass_access": self._lsass_access,
            "office_powershell": self._office_powershell,
            "admin_script": self._admin_script,
            "unknown": self._unknown,
        }[kind]
        content = build(fields)
        if missing:  # his own list of unavailable observables
            content["missing_evidence"] = content["missing_evidence"] + [
                BilingualText(
                    fr="Champs absents de l'alerte normalisée : " + ", ".join(missing),
                    en="Fields missing from the normalized alert: " + ", ".join(missing),
                )
            ]
        return IncidentReport(
            report_id=str(uuid.uuid4()),
            created_at=datetime.now(UTC),
            input_hash=hash_alert(alert),
            observed_facts=facts,
            pipeline_version=self.version,
            **content,
        )

    # --- 0. LSASS memory access (credential dumping) -----------------------

    def _lsass_access(self, alert: dict[str, Any]) -> dict[str, Any]:
        # Review #76: an access to lsass.exe is an observed fact, not a confirmed dump.
        # The report states the access, keeps credential access as a LOW-confidence
        # hypothesis, lists what would confirm it, and cites no Sigma rule (none was
        # evaluated against this alert).
        source = _basename(_field(alert, "SourceImage")) or "?"
        access = _field(alert, "GrantedAccess")[:20] or "?"
        user = (_field(alert, "SourceUser") or _field(alert, "User"))[:MAX_NAME_CHARS] or "?"

        return {
            "summary": BilingualText(
                fr=f"{source} a accédé au processus lsass.exe avec GrantedAccess {access} (compte "
                f"{user}). "
                "Cet accès est compatible avec une tentative d'accès aux identifiants, mais ne "
                "prouve pas "
                "à lui seul un dump de la mémoire.",
                en=f"{source} accessed the lsass.exe process with GrantedAccess {access} (account "
                f"{user}). "
                "This access is compatible with a credential-access attempt, but on its own it "
                "does not "
                "prove a memory dump.",
            ),
            "hypotheses": [
                Hypothesis(
                    mitre_id="T1003.001",
                    mitre_name="OS Credential Dumping: LSASS Memory",
                    confidence="low",
                    justification=BilingualText(
                        fr="Possible activité d'accès aux identifiants : le processus source "
                        f"enregistré ({source}) a accédé "
                        f"à lsass.exe (GrantedAccess {access}). Sans comportement de dump "
                        "confirmé, c'est une "
                        "hypothèse, pas une conclusion.",
                        en="Possible credential-access activity: the recorded source process "
                        f"({source}) accessed lsass.exe "
                        f"(GrantedAccess {access}). Without confirmed dump behaviour, this is a "
                        "hypothesis, "
                        "not a conclusion.",
                    ),
                    evidence=["SourceImage", "TargetImage", "GrantedAccess"],
                )
            ],
            "potential_impact": BilingualText(
                fr="Si un dump est confirmé : vol possible des identifiants des comptes connectés "
                "(mots de passe, "
                "hachages NTLM, tickets Kerberos). Non établi à ce stade.",
                en="If a dump is confirmed: possible theft of the credentials of logged-on "
                "accounts (passwords, "
                "NTLM hashes, Kerberos tickets). Not established at this stage.",
            ),
            "recommendations": [
                Recommendation(
                    priority="high",
                    action=BilingualText(
                        fr="Collecter la télémétrie associée avant toute conclusion : Sysmon Event "
                        "ID 1 du processus "
                        "source, Event ID 11 (fichier .dmp), alertes EDR.",
                        en="Collect the related telemetry before concluding: Sysmon Event ID 1 of "
                        "the source process, "
                        "Event ID 11 (.dmp file), EDR alerts.",
                    ),
                ),
                Recommendation(
                    priority="medium",
                    action=BilingualText(
                        fr=f"Vérifier si {source} correspond à un outil IT "
                        "ou de sécurité approuvé.",
                        en=f"Check whether {source} is an approved IT or security tool.",
                    ),
                ),
                Recommendation(
                    priority="medium",
                    action=BilingualText(
                        fr="Si un dump est confirmé, escalader au niveau 2 pour décider du "
                        "confinement et de la "
                        "réinitialisation des identifiants.",
                        en="If a dump is confirmed, escalate to L2 to decide on containment and "
                        "credential reset.",
                    ),
                ),
            ],
            "missing_evidence": _items(
                ("Comportement de dump confirmé", "Confirmed dump behaviour"),
                (
                    "Droits d'accès effectivement actifs correspondant à une lecture de la mémoire "
                    "(pas seulement le masque demandé)",
                    "Access rights really active and matching a memory read (not only the "
                    "requested mask)",
                ),
                (
                    "Analyse de la pile d'appels (CallTrace) confirmant une fonction de dump",
                    "Call trace (CallTrace) analysis confirming a dump function",
                ),
                (
                    "Fichier de dump (Sysmon Event ID 11, .dmp) ou télémétrie associée (EDR, Event "
                    "ID 1 du processus source)",
                    "Dump file (Sysmon Event ID 11, .dmp) or related telemetry (EDR, Event ID 1 of "
                    "the source process)",
                ),
            ),
            "benign_alternatives": _items(
                (
                    "Dépannage documenté par l'IT avec un outil de dump (doit être tracé dans un "
                    "ticket et approuvé)",
                    "Documented troubleshooting by IT with a dump tool (should be ticketed and "
                    "approved)",
                ),
                (
                    "Produit de sécurité qui analyse LSASS (normalement signé et autorisé)",
                    "Security product scanning LSASS (normally signed and allow-listed)",
                ),
            ),
            "sources": [Source(type="attack", id="T1003.001", version="fake-0")],
            "abstained": False,
            "abstention_reason": None,
        }

    # --- 1. Suspicious PowerShell (Office parent or encoded command) --------

    def _office_powershell(self, alert: dict[str, Any]) -> dict[str, Any]:
        parent = _basename(_field(alert, "ParentImage")) or "?"
        image = _basename(_field(alert, "Image"))
        from_office = parent.lower() in OFFICE_PROCESSES
        encoded = bool(ENCODED_RE.search(" " + _field(alert, "CommandLine") + " "))

        how_fr = " avec une commande encodée en Base64 (-EncodedCommand)" if encoded else ""
        how_en = " with a Base64-encoded command (-EncodedCommand)" if encoded else ""
        # #124: the payload is only ever decoded as text, never executed (not even in a sandbox).
        if encoded:
            inspect_fr = (
                "Décoder la commande encodée de façon statique, comme texte uniquement "
                "(Base64, UTF-16LE), sans jamais l'exécuter, puis analyser le texte obtenu."
            )
            inspect_en = (
                "Decode the encoded command statically, as text only (Base64, UTF-16LE), "
                "without ever executing it, then analyse the resulting text."
            )
        else:
            inspect_fr = (
                "Analyser la ligne de commande PowerShell de façon statique, comme texte "
                "uniquement, sans jamais l'exécuter."
            )
            inspect_en = (
                "Analyse the PowerShell command line statically, as text only, without ever "
                "executing it."
            )
        if from_office:
            why_fr = (
                "Ce comportement est fréquent dans les documents Office piégés et mérite une "
                "investigation."
            )
            why_en = (
                "This behaviour is common in malicious Office documents and should be investigated."
            )
        else:
            why_fr = (
                "Une commande encodée sert souvent à masquer une action ; ce comportement "
                "mérite une investigation."
            )
            why_en = (
                "An encoded command is often used to hide an action; this behaviour should be "
                "investigated."
            )

        return {
            "summary": BilingualText(
                fr=f"{parent} a lancé {image}{how_fr}. {why_fr}",
                en=f"{parent} spawned {image}{how_en}. {why_en}",
            ),
            "hypotheses": [
                Hypothesis(
                    mitre_id="T1059.001",
                    mitre_name="Command and Scripting Interpreter: PowerShell",
                    confidence="medium",
                    justification=BilingualText(
                        fr="PowerShell est "
                        f"exécuté{' avec une commande encodée' if encoded else ''}, "
                        f"lancé par {parent}{' (processus Office)' if from_office else ''}.",
                        en=f"PowerShell runs{' with an encoded command' if encoded else ''}, "
                        f"started by {parent}{' (an Office process)' if from_office else ''}.",
                    ),
                    evidence=["ParentImage", "Image", "CommandLine"],
                )
            ],
            "potential_impact": BilingualText(
                fr="Hypothèse non établie par les preuves : si le contenu de la commande s'est "
                "réellement exécuté, il a pu lancer du code arbitraire sur le poste "
                "(téléchargement d'une charge malveillante ou persistance). L'alerte montre "
                "seulement le lancement du processus, ni l'exécution effective de ce contenu "
                "ni ses effets.",
                en="Hypothesis not established by the evidence: if the command content actually "
                "ran, it may have executed arbitrary code on the host (malicious payload "
                "download or persistence). The alert only shows the process start, not that "
                "this content ran or what it did.",
            ),
            "recommendations": [
                Recommendation(
                    priority="high",
                    action=BilingualText(
                        fr=inspect_fr,
                        en=inspect_en,
                    ),
                ),
                Recommendation(
                    priority="high",
                    action=BilingualText(
                        fr=f"Identifier et récupérer le fichier ouvert dans {parent}.",
                        en=f"Identify and collect the file opened in {parent}.",
                    ),
                ),
                Recommendation(
                    priority="medium",
                    action=BilingualText(
                        fr="Envisager l'isolement réseau du poste "
                        "après validation par un analyste.",
                        en="Consider network isolation of the host after analyst validation.",
                    ),
                ),
            ],
            "missing_evidence": _items(
                ("Contenu décodé de l'EncodedCommand", "Decoded content of the EncodedCommand"),
                (
                    "Connexions réseau de powershell.exe (Sysmon Event ID 3)",
                    "Network connections from powershell.exe (Sysmon Event ID 3)",
                ),
                (
                    "Créations de fichiers après l'exécution (Sysmon Event ID 11)",
                    "File creations after execution (Sysmon Event ID 11)",
                ),
                (
                    "Origine du document (e-mail, téléchargement)",
                    "Origin of the document (email, download)",
                ),
            ),
            "benign_alternatives": _items(
                (
                    "Complément ou macro Office légitime de l'IT qui appelle PowerShell",
                    "Legitimate Office add-in or macro used by IT that calls PowerShell",
                ),
                (
                    "Script d'automatisation interne déployé via des modèles Office",
                    "Internal automation script deployed through Office templates",
                ),
            ),
            "sources": [
                Source(type="attack", id="T1059.001", version="fake-0"),
            ],
            "abstained": False,
            "abstention_reason": None,
        }

    # --- 2. Probably legitimate admin script (Task Scheduler / -File) -------

    def _admin_script(self, alert: dict[str, Any]) -> dict[str, Any]:
        image = _basename(_field(alert, "Image"))
        match = FILE_ARG_RE.search(" " + _field(alert, "CommandLine") + " ")
        script = match.group(1).strip('"')[:MAX_NAME_CHARS] if match else "?"
        user = _field(alert, "User")[:MAX_NAME_CHARS] or "?"
        parent = _basename(_field(alert, "ParentImage")) or "?"
        scheduled = (
            parent.lower() == "svchost.exe"
            and "schedule" in _field(alert, "ParentCommandLine").lower()
        )
        via_fr = (
            "via le Planificateur de tâches (svchost.exe, service Schedule)"
            if scheduled
            else f"lancé par {parent}"
        )
        via_en = (
            "via the Task Scheduler (svchost.exe, Schedule service)"
            if scheduled
            else f"started by {parent}"
        )

        return {
            "summary": BilingualText(
                fr=f"{image} exécute le script {script} {via_fr} avec le compte {user}. "
                "Il s'agit probablement d'une activité d'administration légitime, à confirmer.",
                en=f"{image} runs the script {script} {via_en} with the account {user}. "
                "This is probably legitimate admin activity, to be confirmed.",
            ),
            "hypotheses": [
                Hypothesis(
                    mitre_id="T1059.001",
                    mitre_name="Command and Scripting Interpreter: PowerShell",
                    confidence="low",
                    justification=BilingualText(
                        fr="PowerShell exécute un script local sans commande encodée, lancé de "
                        "façon planifiée : "
                        "schéma courant d'administration. La technique est notée par prudence.",
                        en="PowerShell runs a local script without an encoded command, started on "
                        "a schedule: "
                        "a common admin pattern. The technique is noted as a precaution.",
                    ),
                    evidence=["Image", "CommandLine", "ParentImage", "User"],
                )
            ],
            "potential_impact": BilingualText(
                fr="Faible si le script et le compte sont légitimes. Si la tâche a été créée par "
                "un "
                "attaquant, elle pourrait servir de persistance.",
                en="Low if the script and the account are legitimate. If the task was created by "
                "an "
                "attacker, it could be used for persistence.",
            ),
            "recommendations": [
                Recommendation(
                    priority="medium",
                    action=BilingualText(
                        fr=f"Vérifier le contenu et l'origine du script {script} (auteur, date de "
                        "modification, empreinte).",
                        en=f"Verify the content and origin of the script {script} (author, last "
                        "change, hash).",
                    ),
                ),
                Recommendation(
                    priority="medium",
                    action=BilingualText(
                        fr=f"Vérifier que le compte {user} est un compte d'administration autorisé "
                        "et que la tâche planifiée est documentée.",
                        en=f"Verify that the account {user} is an authorised admin account and "
                        "that the scheduled task is documented.",
                    ),
                ),
            ],
            "missing_evidence": _items(
                ("Contenu et empreinte du script", "Content and hash of the script"),
                (
                    "Définition de la tâche planifiée : auteur et date de création (Windows Event "
                    "ID 4698)",
                    "Scheduled task definition: author and creation date (Windows Event ID 4698)",
                ),
                (
                    "Ce compte d'administration est-il attendu sur ce serveur ?",
                    "Whether this admin account is expected on this server",
                ),
            ),
            "benign_alternatives": _items(
                (
                    "Tâche de maintenance IT documentée (par exemple un rapport disque)",
                    "Documented IT maintenance task (for example a disk report)",
                ),
                (
                    "Script de supervision ou d'inventaire exécuté par l'équipe IT",
                    "Monitoring or inventory script run by the IT team",
                ),
            ),
            "sources": [Source(type="attack", id="T1059.001", version="fake-0")],
            "abstained": False,
            "abstention_reason": None,
        }

    # --- 3. Unknown alert -> abstain -------------------------------------

    def _unknown(self, alert: dict[str, Any]) -> dict[str, Any]:
        return {
            "summary": BilingualText(
                fr="Preuves insuffisantes pour proposer une technique MITRE. Une revue manuelle "
                "est nécessaire.",
                en="Not enough evidence to propose a MITRE technique. A manual review is needed.",
            ),
            "hypotheses": [],
            "potential_impact": BilingualText(
                fr="Inconnu : l'alerte ne contient pas assez d'éléments pour l'évaluer.",
                en="Unknown: the alert does not contain enough information to assess it.",
            ),
            "recommendations": [
                Recommendation(
                    priority="medium",
                    action=BilingualText(
                        fr="Faire examiner l'alerte manuellement par un analyste L2.",
                        en="Have an L2 analyst review the alert manually.",
                    ),
                ),
            ],
            "missing_evidence": _abstention_missing_evidence(alert),
            "benign_alternatives": [],
            "sources": [],
            "abstained": True,
            "abstention_reason": BilingualText(
                fr="Aucune règle ne correspond à cette alerte (attendu : création de processus "
                "PowerShell).",
                en="No rule matches this alert (expected: a PowerShell process creation).",
            ),
        }


# #128 R1-F2: what an abstention report lists as missing. Each item names the alert
# fields it is about and is listed ONLY when none of them is in the alert, so a
# field that was observed (and appears in observed_facts) is never called missing.
ABSTENTION_GAPS: list[tuple[tuple[str, ...], str, str]] = [
    (
        ("Image",),
        "Image du processus (Image, Sysmon Event ID 1)",
        "Process image (Image, Sysmon Event ID 1)",
    ),
    (
        ("CommandLine",),
        "Ligne de commande du processus (CommandLine, Sysmon Event ID 1)",
        "Process command line (CommandLine, Sysmon Event ID 1)",
    ),
    (
        ("ParentImage", "ParentCommandLine"),
        "Processus parent (ParentImage, ParentCommandLine)",
        "Parent process (ParentImage, ParentCommandLine)",
    ),
    (("Computer",), "Hôte concerné (Computer)", "Affected host (Computer)"),
    (("User", "SourceUser"), "Compte utilisateur (User)", "User account (User)"),
]
# Always listed, names no alert field: the context an analyst still needs to decide.
ABSTENTION_CONTEXT = (
    "Activité liée sur le même hôte autour de cet événement (autres événements Sysmon, "
    "alertes EDR), nécessaire pour décider",
    "Related activity on the same host around this event (other Sysmon events, EDR "
    "alerts), needed to decide",
)


def _abstention_missing_evidence(alert: dict[str, Any]) -> list[BilingualText]:
    """Gaps of an abstention report, built from what THIS alert lacks (never empty)."""
    gaps = [
        (fr, en) for names, fr, en in ABSTENTION_GAPS if not any(_field(alert, n) for n in names)
    ]
    return _items(*gaps, ABSTENTION_CONTEXT)


def get_pipeline() -> Pipeline:
    """Pick the pipeline from the PIPELINE environment variable (default: fake)."""
    name = os.getenv("PIPELINE", "fake").strip().lower()
    if name == "fake":
        return FakePipeline()
    raise ValueError(f"Unknown PIPELINE value: {name!r} (only 'fake' is available)")
