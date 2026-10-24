"""Small fixed corpus for FakeRetriever (mock-first, S3-07).

Rules (checked by tests/api/test_retrieve.py):
- ATT&CK entries use REAL technique ids with their official names and ALL
  their tactics. The list was written by hand: the data team must check it
  against the ATT&CK version that will be frozen (open question Q1).
- Snippets are our own short descriptions, not text copied from ATT&CK.
- Sigma entries are FAKE: ids start with "FAKE-SIGMA-", titles with "FAKE",
  verification_status is "unverified" and there is no link. No real Sigma
  rule has been selected yet (S2-05). A Sigma match is never a detection (S3-03).
- `keywords` (lowercase text -> weight) are used only by the fake scoring.
  They cover our 4 samples and the 5 scenarios of docs/scenarios/catalogue-scenarios.md.
  Port keywords are written "port: 443" so they match both the Sysmon label
  ("DestinationPort: 443") and the normalized one ("network.destination_port: 443").

The versions match what FakePipeline cites in its reports ("fake-0" for
ATT&CK, "unverified" for Sigma), so every report citation can be found here.
"""

CORPUS_VERSION = "fake-0"
ATTACK_VERSION = None  # not frozen yet (open question Q1)

ATTACK_TECHNIQUES = [
    {
        "id": "T1059.001",
        "title": "Command and Scripting Interpreter: PowerShell",
        "tags": ["execution"],
        "snippet": "Use of PowerShell to run commands or scripts, often hidden or encoded.",
        "keywords": {"powershell": 3, "-encodedcommand": 2, "-noprofile": 1, "-windowstyle hidden": 1, ".ps1": 1},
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
        "snippet": "A user opens a file (for example an Office document with macros) that runs code.",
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
        "snippet": "Reading the memory of lsass.exe to steal credentials (passwords, hashes, tickets).",
        "keywords": {"lsass.exe": 3, "comsvcs.dll": 2, "minidump": 2, "dbghelp.dll": 1, "0x1010": 1, "0x1410": 1},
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
        "snippet": "Remote services (RDP, SMB, WinRM...) used with valid accounts to move between hosts.",
        "keywords": {"psexec": 3, "winrm": 2, "mstsc.exe": 2, "admin$": 2, "port: 445": 1, "port: 3389": 1},
    },
    {
        "id": "T1071.001",
        "title": "Application Layer Protocol: Web Protocols",
        "tags": ["command-and-control"],
        "snippet": "Command and control traffic hidden in normal web protocols (HTTP/HTTPS).",
        "keywords": {"port: 443": 2, "port: 80": 2, "http": 1},
    },
    {
        "id": "T1562.001",
        "title": "Impair Defenses: Disable or Modify Tools",
        "tags": ["defense-evasion"],
        "snippet": "Security tools (antivirus, EDR, logging) stopped or changed to avoid detection.",
        "keywords": {"set-mppreference": 3, "disablerealtimemonitoring": 3, "windefend": 2, "sc stop": 1},
    },
]

FAKE_SIGMA_RULES = [
    {
        "id": "FAKE-SIGMA-0001",
        "title": "FAKE - Office application starting encoded PowerShell",
        "tags": ["attack.execution", "attack.t1059.001"],
        "snippet": "Placeholder rule: an Office program starts PowerShell with an encoded command.",
        "limitations": "Fake rule for tests and demos. A match is not a detection without the associated events (S3-03).",
        "keywords": {"winword.exe": 2, "excel.exe": 2, "powershell": 2, "-encodedcommand": 2},
    },
    {
        "id": "FAKE-SIGMA-0002",
        "title": "FAKE - LSASS memory access through comsvcs.dll",
        "tags": ["attack.credential-access", "attack.t1003.001"],
        "snippet": "Placeholder rule: a non-system process opens lsass.exe, for example with comsvcs.dll.",
        "limitations": "Fake rule for tests and demos. A match is not a detection without the associated events (S3-03).",
        "keywords": {"lsass.exe": 3, "comsvcs.dll": 2, "rundll32.exe": 1},
    },
    {
        "id": "FAKE-SIGMA-0003",
        "title": "FAKE - Scheduled task created from the command line",
        "tags": ["attack.persistence", "attack.t1053.005"],
        "snippet": "Placeholder rule: schtasks.exe used with /create.",
        "limitations": "Fake rule for tests and demos. A match is not a detection without the associated events (S3-03).",
        "keywords": {"schtasks": 3, "/create": 2},
    },
]
