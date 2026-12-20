---
title: "Suspicious Encoded PowerShell & Download Cradles"
date: 2026-12-14
summary: "Detect obfuscated PowerShell execution, Base64 encoded commands, and common LOLBin download cradles (curl, certutil, mshta, rundll32) across Defender endpoints."
platform: ["Defender XDR", "Sentinel"]
tables: ["DeviceProcessEvents"]
severity: "high"
mitre: ["T1059.001", "T1105", "T1218"]
tags: ["kql", "powershell", "lolbins", "defender", "execution"]
---

Hunts for common initial-access and post-exploitation execution patterns involving encoded PowerShell or Living-off-the-Land Binaries (LOLBins) fetching remote payloads.

## 1. Encoded PowerShell & Remote Download Cradles

```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName in~ ("powershell.exe", "pwsh.exe")
| where ProcessCommandLine has_any (
    "-enc", "-encodedcommand", "FromBase64String",
    "DownloadString", "DownloadFile", "Invoke-WebRequest", "iwr ", "irm ",
    "Net.WebClient", "Start-BitsTransfer", "Invoke-Expression", "iex "
)
| where not(ProcessCommandLine has_any ("C:\\ProgramData\\Microsoft\\Windows Defender", "SCCM", "IntuneManagementExtension"))
| project
    Timestamp,
    DeviceName,
    AccountName,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    FileName,
    ProcessCommandLine
| sort by Timestamp desc
```

## 2. High-Signal LOLBin Network / Script Execution

Catches `mshta`, `certutil`, `bitsadmin`, `regsvr32`, and `rundll32` reaching out to HTTP/HTTPS or SMB shares.

```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName in~ ("mshta.exe", "certutil.exe", "bitsadmin.exe", "regsvr32.exe", "rundll32.exe", "msiexec.exe")
| where ProcessCommandLine has_any ("http://", "https://", "\\\\", "urlcache", "javascript:", "vbscript:", "scrobj.dll")
| project
    Timestamp,
    DeviceName,
    AccountName,
    InitiatingProcessFileName,
    FileName,
    ProcessCommandLine
| sort by Timestamp desc
```
