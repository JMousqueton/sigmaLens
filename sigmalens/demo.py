"""Synthetic demo data and authored demo rules (not from SigmaHQ). Deterministic."""
import json
import os
import random
from datetime import UTC, datetime, timedelta

# (title, level, tactic tag, technique tag, field|modifier, value)
RULES = [
    ("Encoded PowerShell Command", "high", "execution", "t1059.001", "CommandLine|contains", " -enc "),
    ("Whoami Execution", "low", "discovery", "t1033", "Image|endswith", "\\whoami.exe"),
    ("Net User Enumeration", "medium", "discovery", "t1087.001", "CommandLine|contains", "net user"),
    ("Scheduled Task Creation", "medium", "persistence", "t1053.005", "Image|endswith", "\\schtasks.exe"),
    ("Registry Run Key Persistence", "high", "persistence", "t1547.001", "CommandLine|contains", "CurrentVersion\\Run"),
    ("Mshta Executing Remote Content", "high", "stealth", "t1218.005", "Image|endswith", "\\mshta.exe"),
    ("Rundll32 Suspicious Export", "medium", "stealth", "t1218.011", "Image|endswith", "\\rundll32.exe"),
    ("Certutil Download", "high", "command_and_control", "t1105", "CommandLine|contains", "certutil -urlcache"),
    ("LSASS Dump via Procdump", "critical", "credential_access", "t1003.001", "CommandLine|contains", "procdump -ma lsass"),
    ("Mimikatz Command Line", "critical", "credential_access", "t1003.001", "CommandLine|contains", "sekurlsa::"),
    ("PsExec Remote Execution", "high", "lateral_movement", "t1021.002", "Image|endswith", "\\psexec.exe"),
    ("WMI Remote Process Creation", "high", "execution", "t1047", "ParentImage|endswith", "\\wmiprvse.exe"),
    ("Shadow Copy Deletion", "critical", "impact", "t1490", "CommandLine|contains", "delete shadows"),
    ("Windows Defender Disabled", "high", "defense_impairment", "t1562.001", "CommandLine|contains", "Set-MpPreference -DisableRealtimeMonitoring"),
    ("Archive Created for Staging", "low", "collection", "t1560.001", "CommandLine|contains", "7z a "),
    ("Bitsadmin Transfer", "medium", "command_and_control", "t1197", "Image|endswith", "\\bitsadmin.exe"),
    ("Office Spawning Shell", "high", "initial_access", "t1566.001", "ParentImage|endswith", "\\winword.exe"),
    ("Cmd Spawned by Explorer", "informational", "execution", "t1059.003", "ParentImage|endswith", "\\explorer.exe"),
    ("Service Created via sc.exe", "medium", "persistence", "t1543.003", "CommandLine|contains", "sc create"),
    ("Clear Event Logs with wevtutil", "high", "stealth", "t1070.001", "CommandLine|contains", "wevtutil cl"),
    ("Network Share Discovery", "low", "discovery", "t1135", "CommandLine|contains", "net view"),
    ("Remote Desktop Enabled via Registry", "medium", "lateral_movement", "t1021.001", "CommandLine|contains", "fDenyTSConnections"),
    ("Data Exfil via Curl", "medium", "exfiltration", "t1048", "Image|endswith", "\\curl.exe"),
    ("Port Scan Tool Executed", "low", "reconnaissance", "t1595.001", "Image|endswith", "\\nmap.exe"),
]
HOSTS = ["WS-ALPHA01", "WS-BRAVO02", "SRV-DC01", "SRV-FILE02", "WS-CHARLIE03", "SRV-SQL01"]
USERS = ["CORP\\alice", "CORP\\bob", "CORP\\svc_backup", "CORP\\admin", "NT AUTHORITY\\SYSTEM"]
BENIGN = [("C:\\Windows\\System32\\svchost.exe", "svchost.exe -k netsvcs", "C:\\Windows\\System32\\services.exe"),
          ("C:\\Windows\\explorer.exe", "explorer.exe", "C:\\Windows\\System32\\userinit.exe"),
          ("C:\\Program Files\\Google\\Chrome\\chrome.exe", "chrome.exe --type=renderer", "C:\\Program Files\\Google\\Chrome\\chrome.exe")]


def _rule_yaml(i, r) -> str:
    title, level, tactic, tech, sel, val = r
    return f"""title: {title}
id: 00000000-0000-4000-8000-{i:012d}
status: stable
description: Demo rule authored for SigmaLens. Detects {title.lower()}.
references:
    - https://attack.mitre.org/techniques/{tech.upper().replace('.', '/')}/
author: SigmaLens demo
date: 2026-12-01
tags:
    - attack.{tactic}
    - attack.{tech}
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        {sel}: '{val}'
    condition: selection
falsepositives:
    - Administrative activity
level: {level}
"""


def write_rules(path: str) -> int:
    os.makedirs(path, exist_ok=True)
    for i, r in enumerate(RULES, 1):
        with open(os.path.join(path, f"demo_{i:02d}.yml"), "w") as f:
            f.write(_rule_yaml(i, r))
    return len(RULES)


def events_jsonl(n_benign=2500, seed=7, start=datetime(2026, 12, 1, tzinfo=UTC), days=6) -> bytes:
    rnd = random.Random(seed)
    out = []

    def ev(ts, host, user, image, cmd, parent):
        return {"Channel": "Microsoft-Windows-Sysmon/Operational", "EventID": 1, "Computer": host,
                "SystemTime": ts.strftime("%Y-%m-%dT%H:%M:%S.000Z"), "User": user, "Image": image,
                "CommandLine": cmd, "ParentImage": parent}

    for _ in range(n_benign):
        i, c, p = rnd.choice(BENIGN)
        out.append(ev(start + timedelta(seconds=rnd.randrange(days * 86400)), rnd.choice(HOSTS), rnd.choice(USERS), i, c, p))
    for k, r in enumerate(RULES):
        weight = {"critical": 3, "high": 12, "medium": 25, "low": 40, "informational": 60}[r[1]]
        centre = rnd.randrange(days * 86400)
        for _ in range(max(1, int(weight * rnd.uniform(.4, 1.6)))):
            ts = start + timedelta(seconds=max(0, min(days * 86400 - 1, int(rnd.gauss(centre, 7200)))))
            val = r[5]
            sel = r[4].split("|")[0]
            image = "C:\\Windows\\System32\\cmd.exe"
            cmd, parent = "cmd.exe /c run", "C:\\Windows\\explorer.exe"
            if sel == "Image":
                image = "C:\\Windows\\System32" + val
            elif sel == "CommandLine":
                cmd = f"cmd.exe /c {val} x"
            else:
                parent = "C:\\Windows\\System32" + val
            out.append(ev(ts, rnd.choice(HOSTS[:4] if k % 2 else HOSTS[2:]), rnd.choice(USERS), image, cmd, parent))
    rnd.shuffle(out)
    return ("\n".join(json.dumps(e) for e in out) + "\n").encode()
