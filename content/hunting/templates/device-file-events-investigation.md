---
title: "Device File Events & Dropped Payload Investigation"
date: 2026-12-18
queryType: "template"
category: "Device Investigation"
templatePattern: "Device Forensics & Timeline"
lookback: "7d"
summary: "Plug in a DeviceName and timeframe to inspect DeviceFileEvents (file creations, drops, renames, deletions, SHA-256 hashes, and originating URLs/processes) prioritized for suspicious staging paths and executable extensions."
platform: ["Defender XDR", "Sentinel"]
tables: ["DeviceFileEvents"]
severity: "high"
cve: ["Device-File-Investigation"]
mitre: ["T1105", "T1074", "T1027"]
tags: ["kql", "hunting-template", "device", "device-investigation", "devicefileevents", "file-events", "dfir", "timeline", "defender-xdr"]
---

Plug in a **`DeviceName`** and timeframe to investigate file drops, archive staging, script writes, and deletions on a specific host — flagging suspicious folders (`Temp`, `ProgramData`, `Users\Public`, `AppData`) and Mark-of-the-Web download URLs. Need a complete multi-table dump for AI/Copilot timeline analysis? Use the **[Bulk Device Timeline Export](/hunting/builder/?mode=device-export)** workbench!

## Query — Device-File-Events-Investigation

```kql
// Name: Device-File-Events-Investigation
// Purpose: Inspect DeviceFileEvents on a target device (creations, drops, renames, deletes & hashes).
// Lookback: 7 days (or replace with exact UTC between(datetime(...) .. datetime(...))).
// **********************
let TargetDevice = "WKSTN-001"; // <-- Replace with full or partial DeviceName
let Lookback = 7d;
let HighRiskExts = dynamic([".exe", ".dll", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".hta", ".msi", ".iso", ".lnk", ".zip", ".7z", ".rar", ".scr", ".sys", ".aspx", ".php", ".jsp"]);
DeviceFileEvents
| where Timestamp > ago(Lookback)
| where DeviceName has TargetDevice
| extend IsHighRiskExt = FileName has_any (HighRiskExts),
         IsStagingPath = FolderPath has_any ("\\Temp\\", "\\Users\\Public\\", "\\ProgramData\\", "\\AppData\\Local\\Temp", "\\Downloads\\", "/tmp/", "/dev/shm/")
| extend SignalPriority = case(
    IsHighRiskExt and IsStagingPath, "1 - High-Risk File in Staging/Temp Path",
    isnotempty(FileOriginUrl), "2 - Downloaded from Internet (Origin URL)",
    IsHighRiskExt, "3 - Executable / Script / Archive Activity",
    ActionType == "FileDeleted", "4 - File Deletion",
    "5 - General File Event"
)
| project Timestamp, SignalPriority, DeviceName, ActionType, FileName, FolderPath,
          FileSize, SHA256, FileOriginUrl, FileOriginReferrerUrl,
          InitiatingProcessFileName, InitiatingProcessAccountName, InitiatingProcessCommandLine
| order by Timestamp desc
```
