---
title: "Ransomware Pre-Impact Hunt (Shadow Copy Deletion, Defender Tampering & Mass File Rename)"
date: 2026-12-17
category: "Threat Hunt"
lookback: "7d"
summary: "Catches early ransomware kill-chain signals before full encryption — Volume Shadow Copy / backup deletion (vssadmin, wbadmin, bcdedit), Defender exclusion/tampering commands, and rapid mass file rename bursts."
platform: ["Defender XDR", "Sentinel"]
tables: ["DeviceProcessEvents", "DeviceFileEvents"]
severity: "critical"
mitre: ["T1490", "T1562.001", "T1486"]
tags: ["kql", "ransomware", "vssadmin", "shadow-copy", "defense-evasion", "defender-tampering", "impact"]
---

High-priority ransomware pre-impact hunt catching **recovery inhibition**, **security-tool disabling**, and **mass file rename bursts** in a single query.

```kql
// Name: Ransomware-Pre-Impact-VSS-Tampering-Mass-Rename
// Sources: DeviceProcessEvents, DeviceFileEvents
let Lookback = 7d;
union
(
    DeviceProcessEvents
    | where Timestamp > ago(Lookback)
    | where (FileName =~ "vssadmin.exe" and ProcessCommandLine has_any ("delete", "resize"))
        or (FileName =~ "wbadmin.exe" and ProcessCommandLine has_any ("delete", "disable"))
        or (FileName =~ "bcdedit.exe" and ProcessCommandLine has_any ("recoveryenabled no", "ignoreallfailures"))
        or (ProcessCommandLine has_all ("shadowcopy", "delete"))
        or (ProcessCommandLine has_any ("Set-MpPreference", "Add-MpPreference") and ProcessCommandLine has_any ("DisableRealtimeMonitoring", "ExclusionPath", "ExclusionExtension", "DisableBehaviorMonitoring"))
        or (FileName =~ "wevtutil.exe" and ProcessCommandLine has_any (" cl ", "clear-log"))
    | project Timestamp, DeviceName, AccountName,
              Signal = case(
                  ProcessCommandLine has_any ("Set-MpPreference", "Add-MpPreference"), "T1562.001 - Defender Tampering / Exclusion",
                  FileName =~ "wevtutil.exe", "T1070.001 - Event Log Clearing",
                  "T1490 - Shadow Copy / Backup / Recovery Deletion"
              ),
              Detail = strcat(FileName, " | Parent: ", InitiatingProcessFileName, " | Cmd: ", substring(ProcessCommandLine, 0, 260))
),
(
    DeviceFileEvents
    | where Timestamp > ago(Lookback)
    | where ActionType == "FileRenamed"
    | where FileName matches regex @"\.(locked|enc|encrypted|crypt|crypted|ransom|akira|blackcat|lockbit|play|rhysida|bianlian|medusa)$"
        or PreviousFileName != FileName
    | summarize RenamedCount = count(), SampleFiles = make_set(FileName, 8)
      by DeviceName, InitiatingProcessFileName, InitiatingProcessAccountName, bin(Timestamp, 5m)
    | where RenamedCount >= 75
    | project Timestamp, DeviceName, AccountName = InitiatingProcessAccountName,
              Signal = strcat("T1486 - Mass File Rename Burst (", RenamedCount, " files / 5m)"),
              Detail = strcat("Proc: ", InitiatingProcessFileName, " | Samples: ", tostring(SampleFiles))
)
| order by Timestamp desc
```
