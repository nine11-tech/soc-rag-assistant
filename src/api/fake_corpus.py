"""Small fixed corpus for FakeRetriever (mock-first, S3-07).

Rules (checked by tests/api/test_retrieve.py):
- ATT&CK entries use REAL technique ids with their official names and ALL
  their tactics. ATT&CK is frozen at v20.0 by S2-06 (data/manifest.yml,
  SHA-256 verified). This small subset was picked by hand for the fake
  retriever and has NOT yet been checked against the v20.0 export (the
  export is not committed). The real retriever (S3-01) will read the S2-06
  export instead of this file.
- Snippets are our own short descriptions, not text copied from ATT&CK.
- There is NO Sigma entry: no rule ID is invented. S2-05 selected 5 SigmaHQ
  candidates (data/sigma/manifest.yml, commit f083329), but none has been
  evaluated against our alerts (verified_candidate_not_executed), so nothing
  here cites them. /retrieve with sources=["sigma"] returns no result.
  A Sigma tag or match is never a detection (S3-03).
- `keywords` (lowercase text -> weight) are used only by the fake scoring.
  They cover our 4 samples and the 5 scenarios of docs/scenarios/catalogue-scenarios.md.
  A keyword can be a tuple of spellings of the same signal: it counts once if
  any spelling is found. Port keywords use ("port: 443", "port=443") so they
  match the flat Sysmon query ("DestinationPort: 443") and the S3-04 query
  built from a normalized alert ("network.destination_port=443").

The version matches what FakePipeline cites in its reports ("fake-0"),
so every report citation can be found here.
"""

from typing import Any

# One keyword, or several spellings of the same keyword (counted once).
Keyword = str | tuple[str, ...]

CORPUS_VERSION = "fake-0"
# None: this corpus is not the S2-06 export, so it does not claim the frozen v20.0.
ATTACK_VERSION: str | None = None

ATTACK_TECHNIQUES: list[dict[str, Any]] = [
    {
        "id": "T1059.001",
        "title": "Command and Scripting Interpreter: PowerShell",
        "tags": ["execution"],
        "snippet": "Use of PowerShell to run commands or scripts, often hidden or encoded.",
        "keywords": {
            "powershell": 3,
            "-encodedcommand": 2,
            "-noprofile": 1,
            "-windowstyle hidden": 1,
            ".ps1": 1,
        },
    },
    {
        "id": "T1027",
        "title": "Obfuscated Files or Information",
        "tags": ["defense-evasion"],
        "snippet": "Content encoded or hidden (for example Base64) to make analysis harder.",
        "keywords": {"-encodedcommand": 3, "base64": 2, "frombase64string": 2},
    },
    {
        "id": "T1204.002",
        "title": "User Execution: Malicious File",
        "tags": ["execution"],
        "snippet": "A user opens a file (for example an Office document with macros) that runs "
        "code.",
        "keywords": {"winword.exe": 2, "excel.exe": 2, ".docm": 2, ".xlsm": 2, "\\downloads\\": 1},
    },
    {
        "id": "T1566.001",
        "title": "Phishing: Spearphishing Attachment",
        "tags": ["initial-access"],
        "snippet": "A malicious file sent as an e-mail attachment to get a first foothold.",
        "keywords": {"outlook.exe": 2, ".docm": 1, ".xlsm": 1, "attachment": 2},
    },
    {
        "id": "T1003.001",
        "title": "OS Credential Dumping: LSASS Memory",
        "tags": ["credential-access"],
        "snippet": "Reading the memory of lsass.exe to steal credentials (passwords, hashes, "
        "tickets).",
        "keywords": {
            "lsass.exe": 3,
            "comsvcs.dll": 2,
            "minidump": 2,
            "dbghelp.dll": 1,
            "0x1010": 1,
            "0x1410": 1,
        },
    },
    {
        "id": "T1218.011",
        "title": "System Binary Proxy Execution: Rundll32",
        "tags": ["defense-evasion"],
        "snippet": "rundll32.exe used to run code from a DLL through a trusted Windows binary.",
        "keywords": {"rundll32.exe": 3, "comsvcs.dll": 1, ".dll,": 1},
    },
    {
        "id": "T1053.005",
        "title": "Scheduled Task/Job: Scheduled Task",
        "tags": ["execution", "persistence", "privilege-escalation"],
        "snippet": "Windows Task Scheduler used to run a program at a set time or at startup.",
        "keywords": {"schtasks": 3, "-s schedule": 2, "/create": 1, "taskeng.exe": 1},
    },
    {
        "id": "T1021",
        "title": "Remote Services",
        "tags": ["lateral-movement"],
        "snippet": "Remote services (RDP, SMB, WinRM...) used with valid accounts to move between "
        "hosts.",
        "keywords": {
            "psexec": 3,
            "winrm": 2,
            "mstsc.exe": 2,
            "admin$": 2,
            ("port: 445", "port=445"): 1,
            ("port: 3389", "port=3389"): 1,
        },
    },
    {
        "id": "T1071.001",
        "title": "Application Layer Protocol: Web Protocols",
        "tags": ["command-and-control"],
        "snippet": "Command and control traffic hidden in normal web protocols (HTTP/HTTPS).",
        "keywords": {("port: 443", "port=443"): 2, ("port: 80", "port=80"): 2, "http": 1},
    },
    {
        "id": "T1562.001",
        "title": "Impair Defenses: Disable or Modify Tools",
        "tags": ["defense-evasion"],
        "snippet": "Security tools (antivirus, EDR, logging) stopped or changed "
        "to avoid detection.",
        "keywords": {
            "set-mppreference": 3,
            "disablerealtimemonitoring": 3,
            "windefend": 2,
            "sc stop": 1,
        },
    },
]
