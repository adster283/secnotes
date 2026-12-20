---
title: "Persistence Sweep (Scheduled Tasks, Rogue Services, WMI & New Admins)"
date: 2026-12-17
category: "Threat Hunt"
lookback: "14d"
summary: "Hunts attacker persistence mechanisms across Windows endpoints — suspicious schtasks/sc service installs, WMI event subscriptions, Run-key registry additions, and local/domain administrator group additions."
platform: ["Defender XDR", "Sentinel"]
tables: ["DeviceProcessEvents", "DeviceRegistryEvents", "IdentityDirectoryEvents"]
severity: "high"
mitre: ["T1053.005", "T1543.003", "T1546.003", "T1547.001", "T1098"]
tags: ["kql", "persistence", "scheduled-tasks", "services", "wmi", "local-admin", "registry"]
---

High-signal sweep across the 5 most common Windows persistence mechanisms used by ransomware affiliates and APTs.

```kql
// Name: Persistence-Sweep-Tasks-Services-WMI-Admins
// Sources: DeviceProcessEvents, DeviceRegistryEvents, IdentityDirectoryEvents
let Lookback = 14d;
let SuspiciousPaths = dynamic([
    "\\users\\public\\", "\\programdata\\", "\\appdata\\local\\temp\\",
    "\\windows\\temp\\", "\\perflogs\\", "powershell", "pwsh", "cmd.exe",
    "mshta", "wscript", "cscript", "rundll32", "regsvr32", "http://", "https://"
]);
union
(
    DeviceProcessEvents
    | where Timestamp > ago(Lookback)
    | where (FileName =~ "schtasks.exe" and ProcessCommandLine has "/create" and ProcessCommandLine has_any (SuspiciousPaths))
        or (FileName =~ "sc.exe" and ProcessCommandLine has "create" and ProcessCommandLine has_any (SuspiciousPaths))
        or (FileName in~ ("net.exe", "net1.exe") and ProcessCommandLine has_any ("localgroup administrators", "group \"domain admins\"", "group \"enterprise admins\"") and ProcessCommandLine has "/add")
        or (ProcessCommandLine has_any ("__EventFilter", "CommandLineEventConsumer", "__FilterToConsumerBinding"))
    | project Timestamp, DeviceName, AccountName,
              Technique = case(
                  FileName =~ "schtasks.exe", "T1053.005 - Suspicious Scheduled Task",
                  FileName =~ "sc.exe", "T1543.003 - Suspicious Windows Service",
                  FileName in~ ("net.exe", "net1.exe"), "T1098 - Privileged Group Addition",
                  "T1546.003 - WMI Event Subscription"
              ),
              Detail = strcat(FileName, " | Parent: ", InitiatingProcessFileName, " | Cmd: ", substring(ProcessCommandLine, 0, 260))
),
(
    DeviceRegistryEvents
    | where Timestamp > ago(Lookback)
    | where ActionType == "RegistryValueSet"
    | where RegistryKey has_any ("\\CurrentVersion\\Run", "\\CurrentVersion\\RunOnce", "\\Winlogon\\Shell", "\\Winlogon\\Userinit")
    | where RegistryValueData has_any (SuspiciousPaths)
    | project Timestamp, DeviceName, AccountName = InitiatingProcessAccountName,
              Technique = "T1547.001 - Suspicious Run/Winlogon Registry Persistence",
              Detail = strcat(RegistryKey, " -> ", RegistryValueName, " = ", substring(RegistryValueData, 0, 220))
),
(
    IdentityDirectoryEvents
    | where Timestamp > ago(Lookback)
    | where ActionType == "Group Membership changed"
    | where DestinationDeviceName != "" or AdditionalFields has_any ("Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators", "Backup Operators")
    | where AdditionalFields has "Added"
    | project Timestamp, DeviceName = DestinationDeviceName, AccountName,
              Technique = "T1098 - AD Privileged Group Addition",
              Detail = strcat("Target: ", TargetAccountUpn, " | ", substring(tostring(AdditionalFields), 0, 220))
)
| order by Timestamp desc
```
