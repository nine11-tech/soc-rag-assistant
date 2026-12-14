"""Controlled response when retrieval has no sufficient source (S3-06).

S3-01 defines the dense score as ``score = 1 - cosine_distance`` (higher is
better, in [-1, 1]). A high score alone is **not** evidence: a topically
related Sigma rule can score above the support threshold without having fired,
and an unrelated ATT&CK technique can also rank first on a short structured
query. This module therefore requires three things before citing:

1. the best score reaches the support threshold;
2. at least one result is an ATT&CK technique, not an unevaluated Sigma rule
   (Sigma evaluation is not available yet, so a rule is never support);
3. that ATT&CK document shares a distinctive token with the alert/query text
   in its **title**, or shares an identifier-like token (one containing a
   digit) anywhere in the document. The structured exception for Scheduled
   Task requires a recorded Schtasks creation invocation in fitted process
   fields. Description prose cannot authorize a citation by itself.

Only behavior-bearing alert artifacts participate in the token check: host and
user identity, event id, destination hostnames, short tokens (< 4 characters),
generic prose/tactics and pure numbers are excluded. Paths (drive, UNC and
relative; spaces in intermediate components, back/forward slashes) are removed
before tokenization, and every **terminal** executable stem is captured
separately: directories such as ``Injection``/``2015`` and even a directory
named ``powershell.exe`` are not evidence, and generic file names such as
``tool.exe`` are dropped, while real process names (``lsass``,
``powershell``, ``schtasks``...) remain available, including when a command
line contains several paths. ATT&CK ids used as command arguments
(``--technique T1003.001``) are captured before path removal. URLs stop at
whitespace, so text after a URL is preserved. A hostname such as
``MAY-LAB-01``, a path such as ``C:\\Injection\\2015\\run.exe``, the number
``2015`` or the word "may"/"tools" therefore cannot authorize an unrelated
technique. ATT&CK ids keep their suffix as one token (``T1003.001`` ->
``t1003_001``), so sibling sub-techniques cannot be confused. ``supported``
means an ATT&CK source is relevant to the query; it does not prove malicious
activity or that a rule fired. An ATT&CK id that appears only inside alert
telemetry (normalized, sysmon or json fields) is untrusted data and never
authorizes support or a citation; only an explicit analyst text query may use
an id as an exact lookup.

Decision statuses:

- ``none``: nothing was retrieved, or the best score is below the weak floor;
- ``weak``: matches exist, but they are below the support threshold or fail
  the relevance/Sigma checks above; they are candidates, never citations;
- ``supported``: at least one relevant ATT&CK document reaches the support
  threshold; only relevant ATT&CK results at or above the citation floor are
  cited.

``weak`` and ``none`` always return no citation, so an ambiguous alert gets a
controlled response instead of a fabricated reference.

Thresholds are calibrated on the S3-02 baseline and representative alerts
(2026-11-14, index ``idx-aad2587e22047acd``):

| Case | Dense top score | Gate result |
| --- | --- | --- |
| Off-domain query (`weather forecast…`) | 0.13 | none |
| Benign `Get-Process` alert | 0.45 | weak |
| Ambiguous SC-05 (`sc.exe query`) | 0.47 | weak |
| Encoded PowerShell alert | 0.55 (Sigma) | weak: Sigma is not evaluated |
| LSASS alert | 0.54 (unrelated ATT&CK) | weak: no relevant ATT&CK token |
| Supported query (`LSASS process memory access…`) | 0.76 (T1003.001) | supported |
| Supported query (`PowerShell encoded command…`) | 0.59 (Sigma) | weak: Sigma is not evaluated |

``0.50`` sits between the highest ambiguous/benign alert (0.47) and the
lowest supported semantic match (0.59). The margin is small and the relevance
check is lexical, so these values are provisional and must be re-tuned when
the 20-case benchmark has independent relevance judgments (the baseline's
stated blocker). The gate is applied only to retrievers that declare a
calibrated score scale; the fake retriever's keyword-fraction scores are not
calibrated and keep their previous behaviour.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from enum import StrEnum
from typing import Any

from api.schemas import BilingualText, RetrieveResult

# Score semantics for which the thresholds below are meaningful.
CALIBRATED_SEMANTICS = frozenset({"cosine_similarity"})

DEFAULT_WEAK_SCORE = 0.30
DEFAULT_SUPPORTED_SCORE = 0.50
DEFAULT_CITATION_SCORE = 0.35

# Two systematic passes:
#   1. collect every executable stem from the raw text (powershell.exe in a
#      long command line survives even when a second path follows);
#   2. remove every path/URL form before tokenization so directory fragments
#      such as "Injection" or "2015" can never authorize a document.
# Paths cover drive paths (spaces, back/forward slashes), UNC and relative
# paths. URLs stop at whitespace, so text after a URL is preserved. ATT&CK ids
# are normalized to one token with their suffix (T1003.001 -> t1003_001).
ATTACK_ID_RE = re.compile(r"\bT(\d{4})(?:\.(\d{3}))?\b", re.IGNORECASE)
EXECUTABLE_RE = re.compile(
    r"\b([A-Za-z0-9_.-]+)\.(?:exe|dll|sys|ps1|bat|cmd|js|vbs|scr|com|msi|jar|py)\b",
    re.IGNORECASE,
)
URL_RE = re.compile(r"https?://[^\s\"|]+", re.IGNORECASE)
QUOTED_DRIVE_PATH_RE = re.compile(r'"[A-Za-z]:[^"]*"')
# Path parser: intermediate components may contain spaces ("Program Files",
# "Injection Folder"), while the final component is one word. Options after a
# path (--technique, -Out) are not consumed, so command arguments survive.
# Separators accept one or more slashes for JSON-doubled backslashes.
_PATH_WORD = r"[^\s\"|/\\]+"
_REL_COMPONENT = rf"{_PATH_WORD}(?:\s+(?!-{{1,2}}[A-Za-z]){_PATH_WORD})*"
DRIVE_PATH_RE = re.compile(rf"[A-Za-z]:[\\/]+(?:{_REL_COMPONENT}[\\/]+)*{_PATH_WORD}")
# A UNC path starts a token; doubled separators inside a relative path must not
# be mistaken for one.
UNC_PATH_RE = re.compile(rf"(?<![\w.-])[\\/]{{2,}}(?:{_REL_COMPONENT}[\\/]+)*{_PATH_WORD}")
RELATIVE_PATH_RE = re.compile(rf"(?:\.{{1,2}}[\\/]+)?(?:{_REL_COMPONENT}[\\/]+)+{_PATH_WORD}")
FILE_NAME_RE = re.compile(
    r"\b[\w.-]+\.(?:exe|dll|sys|ps1|bat|cmd|js|vbs|scr|com|msi|jar|py)\b",
    re.IGNORECASE,
)
_SYSTEM_SCHTASKS = re.compile(
    r"[A-Z]:[\\/]Windows[\\/](?:System32|SysWOW64)[\\/]schtasks\.exe",
    re.ASCII | re.IGNORECASE,
)
_SCHTASKS_CREATE = re.compile(
    r'[ \t]*(?:"([^"\r\n]+)"|([^ \t"\r\n]+))[ \t]+/create(?=[ \t]|$)',
    re.ASCII | re.IGNORECASE,
)
_COMMAND_ARGUMENT = r'(?:"[^"\r\n]*"|[^ \t"\r\n]+)'
_COMMAND_ARGUMENTS = re.compile(rf"{_COMMAND_ARGUMENT}(?:[ \t]+{_COMMAND_ARGUMENT})*[ \t]*")
# Four characters minimum and underscores allowed: short particles, hostname
# labels such as "may" from MAY-LAB-01 and path fragments cannot authorize
# evidence, while "t1003_001" stays one token.
TOKEN_RE = re.compile(r"[a-z0-9_]{4,}")
# Compact word list: one token per literal would be several hundred lines.
_GENERIC_WORDS = (  # noqa: SIM905
    "about above after again against all also and any are as at been before being "
    "below between both but by can could did do does doing down during each few "
    "for from further had has have having he her here hers herself him himself his "
    "how i if in into is it its itself just me more most my myself no nor not now "
    "of off on once only or other our ours ourselves out over own same she should "
    "so some such than that the their theirs them themselves then there these they "
    "this those through to too under until up very was we were what when where "
    "which while who whom why will with you your yours yourself yourselves "
    "may might must shall would "
    "adversaries adversary malicious content behavior behaviors behaviour "
    "behaviours technique techniques method methods using used use case cases "
    "include includes including associated detect detection data value key name "
    "type path file files exe dll windows system system32 program microsoft local "
    "host hostname user event target image parent command line access granted call "
    "trace network source destination port protocol initiated process processes true "
    "false id mitre attack sigma rule rules registry "
    "command_line target_image parent_image parent_command_line granted_access "
    "call_trace event_id destination_hostname destination_port destination_ip "
    "source_ip source_port source_hostname "
    "public users temp appdata programdata office office16 root query create created "
    "creates creation execution persistence privilege escalation defense evasion "
    "credential discovery lateral movement collection exfiltration impact resource "
    "development tool tools test tests sample samples update updates updater install "
    "installer setup agent driver service services diagnostic payload payloads script "
    "scripts module modules library libraries binary binaries helper helpers loader "
    "loaders runner runners monitor monitors manager managers console backup backups "
    "database databases server servers client clients"
).split()
GENERIC_TOKENS = frozenset(_GENERIC_WORDS)


class EvidenceStatus(StrEnum):
    """Outcome of the evidence gate."""

    SUPPORTED = "supported"
    WEAK = "weak"
    NONE = "none"


NO_SOURCE_REASON = BilingualText(
    fr="Aucune source n'a été récupérée pour cette requête ; aucune référence n'est citée.",
    en="No source was retrieved for this query; no reference is cited.",
)
LOW_SCORE_REASON = BilingualText(
    fr="Le meilleur score est inférieur au seuil minimal ; aucune source n'est citée.",
    en="The best score is below the minimum threshold; no source is cited.",
)
WEAK_RESULTS_REASON = BilingualText(
    fr=(
        "Les meilleurs résultats sont trop faibles pour être cités ; "
        "aucune référence n'est renvoyée."
    ),
    en="The best matches are too weak to cite; no reference is returned.",
)
UNSUPPORTED_RESULTS_REASON = BilingualText(
    fr=(
        "Les meilleurs scores ne sont pas soutenus par une source ATT&CK pertinente "
        "pour cette alerte (les règles Sigma ne sont pas évaluées) ; "
        "aucune référence n'est citée."
    ),
    en=(
        "The best scores are not supported by an ATT&CK source relevant to this "
        "alert (Sigma rules are not evaluated); no reference is cited."
    ),
)


@dataclass(frozen=True)
class EvidenceDecision:
    """Whether the retrieved documents may be used as citations."""

    status: EvidenceStatus
    sufficient: bool
    top_score: float | None
    weak_score: float
    supported_score: float
    reason: BilingualText | None

    def as_json(self) -> dict[str, Any]:
        """Represent the decision, including the bilingual reason, as JSON data."""
        data = asdict(self)
        data["reason"] = self.reason.model_dump(mode="json") if self.reason is not None else None
        return data


def _validate_thresholds(
    weak_score: float,
    supported_score: float,
    citation_score: float,
) -> None:
    if not 0.0 < weak_score < supported_score <= 1.0:
        raise ValueError("thresholds must satisfy 0 < weak_score < supported_score <= 1")
    if not 0.0 < citation_score <= supported_score:
        raise ValueError("citation_score must satisfy 0 < citation_score <= supported_score")


def _executable_stems(text: str) -> set[str]:
    """Meaningful executable file names, captured before any path is removed.

    A match followed by a separator is a directory component, not the terminal
    executable: ``C:\\powershell.exe\\tool.exe`` yields ``tool`` (generic), not
    ``powershell``.
    """
    stems: set[str] = set()
    for match in EXECUTABLE_RE.finditer(text):
        if text[match.end() : match.end() + 1] in ("\\", "/"):
            continue
        stem = match.group(1).lower()
        if (
            len(stem) >= 4
            and stem not in GENERIC_TOKENS
            and any(character.isalpha() for character in stem)
        ):
            stems.add(stem)
    return stems


def _attack_identifiers(text: str) -> set[str]:
    """ATT&CK ids used as command arguments, not as path components."""
    identifiers: set[str] = set()
    for match in ATTACK_ID_RE.finditer(text):
        before = text[match.start() - 1] if match.start() else ""
        after = text[match.end()] if match.end() < len(text) else ""
        if before in "\\/" or after in "\\/":
            continue
        suffix = f"_{match.group(2)}" if match.group(2) else ""
        identifiers.add(f"t{match.group(1)}{suffix}")
    return identifiers


def _strip_paths(text: str) -> str:
    """Remove every drive/UNC/relative path, file name and URL."""
    text = URL_RE.sub(" ", text)
    text = QUOTED_DRIVE_PATH_RE.sub(" ", text)
    for pattern in (DRIVE_PATH_RE, UNC_PATH_RE, RELATIVE_PATH_RE, FILE_NAME_RE):
        text = pattern.sub(" ", text)
    return text


def _normalize_attack_ids(text: str) -> str:
    """Keep the full ATT&CK id as one token, suffix included."""

    def replace(match: re.Match[str]) -> str:
        suffix = f"_{match.group(2)}" if match.group(2) else ""
        return f"t{match.group(1)}{suffix}"

    return ATTACK_ID_RE.sub(replace, text)


def evidence_tokens(text: str, *, allow_attack_identifiers: bool = False) -> set[str]:
    """Distinctive lowercase tokens (4+ characters, no generic vocabulary).

    Paths and file names are removed first, so only explicit values (process
    names, command flags, observables) can authorize evidence. ATT&CK ids are
    included only for an explicit analyst text query (``allow_attack_identifiers``);
    an id found in alert telemetry is untrusted data and is scrubbed.
    """
    # Remove URLs first so "example.com" is not mistaken for a .com executable,
    # then capture executable stems before any path is stripped.
    without_urls = URL_RE.sub(" ", text)
    stems = _executable_stems(without_urls)
    if allow_attack_identifiers:
        identifiers = _attack_identifiers(without_urls)
        cleaned = _normalize_attack_ids(_strip_paths(without_urls))
    else:
        identifiers = set()
        cleaned = _strip_paths(ATTACK_ID_RE.sub(" ", without_urls))
    return (
        {
            token
            for token in TOKEN_RE.findall(cleaned.lower())
            if token not in GENERIC_TOKENS
            # Pure numbers (years, ports, counters) cannot authorize evidence.
            and any(character.isalpha() for character in token)
        }
        | stems
        | identifiers
    )


def observes_schtasks_create(event_id: object, image: object, command_line: object) -> bool:
    """Recognize a recorded command in process creation telemetry, without inferring its outcome."""
    if not ((type(event_id) is int and event_id == 1) or event_id == "1"):
        return False
    if not isinstance(image, str) or not _SYSTEM_SCHTASKS.fullmatch(image):
        return False
    if not isinstance(command_line, str) or any(char in command_line for char in "\r\n\0"):
        return False
    match = _SCHTASKS_CREATE.match(command_line)
    if match is None:
        return False
    executable = (match[1] or match[2]).replace("/", "\\").lower()
    if executable not in {"schtasks", "schtasks.exe", image.replace("/", "\\").lower()}:
        return False
    arguments = command_line[match.end() :].strip(" \t")
    if _COMMAND_ARGUMENTS.fullmatch(arguments) is None:
        return False
    tokens = re.findall(_COMMAND_ARGUMENT, arguments)
    lowered = [token.lower() for token in tokens]
    if any(token in lowered for token in ("/query", "/delete", "/change", "/run", "/end")):
        return False
    for switch in ("/tn", "/tr"):
        if lowered.count(switch) != 1:
            return False
        index = lowered.index(switch) + 1
        if index == len(tokens):
            return False
        value = tokens[index].strip('"').strip()
        if not value or value.startswith("/"):
            return False
    return True


def is_supporting_document(
    result: RetrieveResult,
    evidence_text: str,
    *,
    allow_attack_identifiers: bool = False,
    schtasks_create_observed: bool = False,
) -> bool:
    """Whether one ATT&CK document is tied to the alert/query by observed evidence.

    Relevance uses the document **title**, or an identifier-like token (one
    containing a digit) anywhere in the document. Free prose in the description
    cannot authorize a citation. ATT&CK ids are considered only for an explicit
    analyst text query: an id printed in alert telemetry (for example
    ``cmd.exe /c echo T1003.001``) is untrusted data, not observed behavior.

    Sigma rules always return ``False``: a rule title or a verification status
    does not mean the rule fired on this alert. Until rule evaluation exists,
    Sigma results stay candidates and are never cited as support.
    """
    if result.type != "attack" or not evidence_text.strip():
        return False
    query_tokens = evidence_tokens(evidence_text, allow_attack_identifiers=allow_attack_identifiers)
    # This flag identifies explicit analyst lookups at the /retrieve boundary.
    # Their relevance follows the existing title/identifier matching below.
    if (
        not allow_attack_identifiers
        and result.id == "T1053.005"
        and (schtasks_create_observed or "schtasks" in query_tokens)
    ):
        return schtasks_create_observed
    if not query_tokens:
        return False
    title_tokens = evidence_tokens(result.title, allow_attack_identifiers=allow_attack_identifiers)
    if query_tokens & title_tokens:
        return True
    document_tokens = evidence_tokens(
        f"{result.title} {result.snippet}",
        allow_attack_identifiers=allow_attack_identifiers,
    )
    identifier_tokens = {
        token for token in query_tokens if any(character.isdigit() for character in token)
    }
    return bool(identifier_tokens & document_tokens)


def assess_evidence(
    results: Sequence[RetrieveResult],
    *,
    evidence_text: str = "",
    allow_attack_identifiers: bool = False,
    schtasks_create_observed: bool = False,
    weak_score: float = DEFAULT_WEAK_SCORE,
    supported_score: float = DEFAULT_SUPPORTED_SCORE,
    citation_score: float = DEFAULT_CITATION_SCORE,
) -> EvidenceDecision:
    """Classify retrieval results and decide whether citations are allowed.

    The decision never uses the alert's apparent severity: a weak or unrelated
    match cannot become confident because the alert "sounds" malicious.
    """
    _validate_thresholds(weak_score, supported_score, citation_score)
    top_score = max((float(result.score) for result in results), default=None)
    if not results or top_score is None:
        return EvidenceDecision(
            status=EvidenceStatus.NONE,
            sufficient=False,
            top_score=None,
            weak_score=weak_score,
            supported_score=supported_score,
            reason=NO_SOURCE_REASON,
        )
    if top_score < weak_score:
        return EvidenceDecision(
            status=EvidenceStatus.NONE,
            sufficient=False,
            top_score=top_score,
            weak_score=weak_score,
            supported_score=supported_score,
            reason=LOW_SCORE_REASON,
        )
    if top_score < supported_score:
        return EvidenceDecision(
            status=EvidenceStatus.WEAK,
            sufficient=False,
            top_score=top_score,
            weak_score=weak_score,
            supported_score=supported_score,
            reason=WEAK_RESULTS_REASON,
        )
    supporting = [
        result
        for result in results
        if float(result.score) >= supported_score
        and is_supporting_document(
            result,
            evidence_text,
            allow_attack_identifiers=allow_attack_identifiers,
            schtasks_create_observed=schtasks_create_observed,
        )
    ]
    if supporting:
        return EvidenceDecision(
            status=EvidenceStatus.SUPPORTED,
            sufficient=True,
            top_score=top_score,
            weak_score=weak_score,
            supported_score=supported_score,
            reason=None,
        )
    return EvidenceDecision(
        status=EvidenceStatus.WEAK,
        sufficient=False,
        top_score=top_score,
        weak_score=weak_score,
        supported_score=supported_score,
        reason=UNSUPPORTED_RESULTS_REASON,
    )


def select_citations(
    results: Sequence[RetrieveResult],
    decision: EvidenceDecision,
    *,
    evidence_text: str = "",
    allow_attack_identifiers: bool = False,
    schtasks_create_observed: bool = False,
    citation_score: float = DEFAULT_CITATION_SCORE,
) -> list[RetrieveResult]:
    """The results a supported answer may cite, preserving the ranking.

    A non-supported decision always returns an empty list, even when some
    high-scoring results were retrieved. In a supported answer, Sigma results
    and documents that fail the relevance check are still not cited; the
    remaining citations are re-ranked 1..N so the response contract holds.
    """
    if not decision.sufficient:
        return []
    cited = [
        result
        for result in results
        if result.type == "attack"
        and float(result.score) >= citation_score
        and is_supporting_document(
            result,
            evidence_text,
            allow_attack_identifiers=allow_attack_identifiers,
            schtasks_create_observed=schtasks_create_observed,
        )
    ]
    return [result.model_copy(update={"rank": rank}) for rank, result in enumerate(cited, start=1)]


def apply_evidence_gate(
    results: Sequence[RetrieveResult],
    score_semantics: str,
    *,
    evidence_text: str = "",
    allow_attack_identifiers: bool = False,
    schtasks_create_observed: bool = False,
    weak_score: float = DEFAULT_WEAK_SCORE,
    supported_score: float = DEFAULT_SUPPORTED_SCORE,
    citation_score: float = DEFAULT_CITATION_SCORE,
) -> tuple[list[RetrieveResult], EvidenceDecision | None]:
    """Gate results for a calibrated retriever; leave other scales untouched.

    ``None`` means "not assessed", which is the case for the fake retriever:
    its keyword-fraction scores are a mock scale, not a calibrated similarity.
    """
    if score_semantics not in CALIBRATED_SEMANTICS:
        return list(results), None
    decision = assess_evidence(
        results,
        evidence_text=evidence_text,
        allow_attack_identifiers=allow_attack_identifiers,
        schtasks_create_observed=schtasks_create_observed,
        weak_score=weak_score,
        supported_score=supported_score,
        citation_score=citation_score,
    )
    return (
        select_citations(
            results,
            decision,
            evidence_text=evidence_text,
            allow_attack_identifiers=allow_attack_identifiers,
            schtasks_create_observed=schtasks_create_observed,
            citation_score=citation_score,
        ),
        decision,
    )


__all__ = [
    "CALIBRATED_SEMANTICS",
    "DEFAULT_CITATION_SCORE",
    "DEFAULT_SUPPORTED_SCORE",
    "DEFAULT_WEAK_SCORE",
    "LOW_SCORE_REASON",
    "NO_SOURCE_REASON",
    "UNSUPPORTED_RESULTS_REASON",
    "WEAK_RESULTS_REASON",
    "EvidenceDecision",
    "EvidenceStatus",
    "apply_evidence_gate",
    "assess_evidence",
    "evidence_tokens",
    "is_supporting_document",
    "observes_schtasks_create",
    "select_citations",
]
