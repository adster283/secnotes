---
title: "Device Process Execution, Logons & Persistence Timeline"
date: 2026-12-18
queryType: "template"
category: "Device Investigation"
templatePattern: "Device Forensics & Timeline"
lookback: "7d"
summary: "Plug in a DeviceName and timeframe to build a chronological timeline of process execution (DeviceProcessEvents), interactive/RDP/network logons (DeviceLogonEvents), and registry/service persistence (DeviceRegistryEvents)."
platform: ["Defender XDR", "Sentinel"]
tables: ["DeviceProcessEvents", "DeviceLogonEvents", "DeviceRegistryEvents", "AlertInfo", "AlertEvidence"]
severity: "high"
cve: ["Device-Timeline-Investigation"]
mitre: ["T1059", "T1547", "T1078"]
tags: ["kql", "hunting-template", "device", "device-investigation", "deviceprocessevents", "devicelogonevents", "deviceregistryevents", "timeline", "dfir", "defender-xdr"]
---

Plug in a **`DeviceName`** and timeframe to correlate **Defender Alerts**, **Logons (RDP/Interactive/Failed)**, **Process Executions**, and **Registry Persistence** in one clean chronological timeline. Need full raw multi-table CSV exports for **Copilot / AI timeline reconstruction**? Jump straight to the **[Bulk Device Timeline Export](/hunting/builder/?mode=device-export)** generator!

## Query — Device-Process-Logon-and-Persistence-Timeline

```kql
// Name: Device-Process-Logon-and-Persistence-Timeline
// Purpose: Chronological timeline of alerts, logons, processes & registry persistence on one host.
// Lookback: 7 days. Run in Defender XDR Advanced Hunting.
// **********************
let TargetDevice = "WKSTN-001"; // <-- Replace with full or partial DeviceName
let Lookback = 7d;
let PersistenceKeys = dynamic(["\\Run", "\\RunOnce", "\\Services\\", "\\CurrentVersion\\Winlogon", "\\Image File Execution Options", "\\Policies\\Explorer\\Run"]);
union
(
    AlertEvidence
    | where Timestamp > ago(Lookback) and DeviceName has TargetDevice
    | join kind=inner (AlertInfo | where Timestamp > ago(Lookback) | project AlertId, Title, Severity, Category) on AlertId
    | project Timestamp, Source = "ALERT", DeviceName, Actor = AccountName,
              Action = strcat(Severity, " | ", Category), Target = Title, Detail = strcat("AlertId: ", AlertId)
),
(
    DeviceLogonEvents
    | where Timestamp > ago(Lookback) and DeviceName has TargetDevice
    | where LogonType in ("Interactive", "RemoteInteractive", "Unlock", "Network") or ActionType == "LogonFailed"
    | project Timestamp, Source = "LOGON", DeviceName, Actor = strcat(AccountDomain, "\\", AccountName),
              Action = strcat(ActionType, " (", LogonType, ")"), Target = coalesce(RemoteDeviceName, RemoteIP, "Local"),
              Detail = strcat("RemoteIP: ", RemoteIP, " | Failure: ", FailureReason)
),
(
    DeviceProcessEvents
    | where Timestamp > ago(Lookback) and DeviceName has TargetDevice
    | project Timestamp, Source = "PROCESS", DeviceName, Actor = AccountName,
              Action = strcat(InitiatingProcessFileName, " -> ", FileName), Target = FolderPath,
              Detail = substring(ProcessCommandLine, 0, 260)
),
(
    DeviceRegistryEvents
    | where Timestamp > ago(Lookback) and DeviceName has TargetDevice
    | where RegistryKey has_any (PersistenceKeys)
    | project Timestamp, Source = "REGISTRY", DeviceName, Actor = InitiatingProcessAccountName,
              Action = ActionType, Target = strcat(RegistryKey, "\\", RegistryValueName),
              Detail = strcat("Data: ", RegistryValueData, " | Proc: ", InitiatingProcessFileName)
)
| order by Timestamp asc
```
