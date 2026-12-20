---
title: "Microsoft IIS Webshell, w3wp.exe Shell Spawn & ASPX Drop Hunt"
date: 2026-12-18
category: "Threat Hunt"
severity: "critical"
lookback: "14d"
summary: "Dedicated Microsoft IIS post-exploitation hunt targeting w3wp.exe spawning cmd/PowerShell/LOLBins, Exchange/IIS .aspx/.ashx/.asmx webshell drops in inetpub, and suspicious csc.exe compilations."
platform: ["Defender XDR", "Sentinel"]
tables: ["DeviceProcessEvents", "DeviceFileEvents"]
cve: ["IIS-Webshell"]
mitre: ["T1505.003", "T1190", "T1059.001"]
tags: ["kql", "iis", "microsoft", "w3wp", "aspx", "webshell", "inetpub", "web-server", "defender-xdr"]
---

Dedicated **Microsoft IIS** post-exploitation hunt focusing strictly on `w3wp.exe` child shells, suspicious `.aspx` / `.ashx` / `.asmx` webshell writes to `inetpub\wwwroot`, and malicious IIS module installations (`appcmd.exe`).

## Query — IIS-Webshell-and-w3wp-Abuse-Hunt

```kql
// Dedicated Microsoft IIS Webshell & w3wp.exe Post-Exploitation Hunt (Defender XDR)
let Lookback = 14d;
let SuspiciousChildren = dynamic([
    "cmd.exe", "powershell.exe", "pwsh.exe", "whoami.exe", "net.exe", "net1.exe", "nltest.exe",
    "certutil.exe", "bitsadmin.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "curl.exe", "wmic.exe", "csc.exe"
]);
union
(
    DeviceProcessEvents
    | where Timestamp > ago(Lookback)
    | where InitiatingProcessFileName =~ "w3wp.exe" and FileName in~ (SuspiciousChildren)
    | project Timestamp, DeviceName, Signal = "IIS w3wp.exe spawned shell/LOLBin",
              AccountName, Parent = InitiatingProcessFileName, Process = FileName,
              CommandLine = ProcessCommandLine
),
(
    DeviceProcessEvents
    | where Timestamp > ago(Lookback)
    | where FileName =~ "appcmd.exe" and ProcessCommandLine has_any ("install module", "add module", "set config")
    | project Timestamp, DeviceName, Signal = "IIS native module installed via appcmd",
              AccountName, Parent = InitiatingProcessFileName, Process = FileName,
              CommandLine = ProcessCommandLine
),
(
    DeviceFileEvents
    | where Timestamp > ago(Lookback)
    | where ActionType in ("FileCreated", "FileModified", "FileRenamed")
    | where FileName has_any (".aspx", ".ashx", ".asmx", ".asp", ".cer", ".config")
    | where FolderPath has_any ("\\inetpub\\", "\\wwwroot\\", "\\Exchange Server\\FrontEnd\\")
    | where InitiatingProcessFileName in~ ("w3wp.exe", "cmd.exe", "powershell.exe", "pwsh.exe")
    | project Timestamp, DeviceName, Signal = "Suspicious ASPX/ASP file written in IIS path",
              AccountName = InitiatingProcessAccountName, Parent = InitiatingProcessFileName,
              Process = FileName, CommandLine = strcat(FolderPath, "\\", FileName)
)
| order by Timestamp desc
```
