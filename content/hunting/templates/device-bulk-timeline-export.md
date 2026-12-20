---
title: "Bulk Device Timeline Export (AI / Copilot Incident Reconstruction)"
date: 2026-12-18
queryType: "template"
category: "Device Investigation"
templatePattern: "Device Forensics & Timeline"
lookback: "7d"
summary: "Plug in a compromised DeviceName and timeframe to export unified chronological telemetry (Processes, Files, Network, Logons, Registry, Image Loads & Alerts) ready to drop as CSV into Copilot or an AI assistant for full incident timeline reconstruction."
platform: ["Defender XDR", "Sentinel"]
tables: ["DeviceProcessEvents", "DeviceFileEvents", "DeviceNetworkEvents", "DeviceLogonEvents", "DeviceRegistryEvents", "DeviceImageLoadEvents", "AlertInfo", "AlertEvidence"]
severity: "critical"
cve: ["Device-Bulk-Export"]
mitre: ["T1059", "T1105", "T1071", "T1078", "T1547"]
tags: ["kql", "hunting-template", "device", "device-investigation", "bulk-export", "timeline", "copilot", "ai", "dfir", "ir", "defender-xdr"]
---

Complete compromised-host telemetry export designed to build a full incident timeline and feed cleanly into **Microsoft Copilot** or another AI analysis tool.

> **Tip:** Want per-table split queries (to avoid Defender's 10k row export cap), exact UTC start/end timestamps, table checkboxes, and a 1-click **Copy AI / Copilot Timeline Prompt**? Open the interactive **[🖥 Bulk Device Export Generator →](/hunting/builder/?mode=device-export)** (100% in-browser — zero device names leave your machine).

## Query — Bulk-Device-Timeline-Export-AI-Ready

```kql
// Name: Bulk-Device-Timeline-Export-AI-Ready
// Purpose: Normalized chronological multi-table export for a single compromised host.
//   Export results as CSV and feed into Copilot / AI for full timeline reconstruction.
// Lookback: 7 days (or swap TimeFilter to between(datetime(...) .. datetime(...))).
// **********************
let TargetDevice = "WKSTN-001"; // <-- Replace with compromised DeviceName
let StartTime = ago(7d);        // <-- Or exact UTC: datetime(2026-12-18T00:00:00Z)
let EndTime = now();            // <-- Or exact UTC: datetime(2026-12-19T00:00:00Z)
union
(
    AlertEvidence
    | where Timestamp between (StartTime .. EndTime) and DeviceName has TargetDevice
    | join kind=inner (AlertInfo | where Timestamp between (StartTime .. EndTime) | project AlertId, Title, Severity, Category) on AlertId
    | project EventTime = Timestamp, Table = "AlertInfo", ActionType = Severity,
              Actor = AccountName, Target = Title,
              Detail = strcat("Category: ", Category, " | AlertId: ", AlertId),
              RemoteOrHash = coalesce(RemoteIP, SHA256, "")
),
(
    DeviceLogonEvents
    | where Timestamp between (StartTime .. EndTime) and DeviceName has TargetDevice
    | project EventTime = Timestamp, Table = "DeviceLogonEvents", ActionType = strcat(ActionType, "/", LogonType),
              Actor = strcat(AccountDomain, "\\", AccountName), Target = coalesce(RemoteDeviceName, DeviceName),
              Detail = strcat("Protocol: ", Protocol, " | Failure: ", FailureReason, " | Proc: ", InitiatingProcessFileName),
              RemoteOrHash = RemoteIP
),
(
    DeviceProcessEvents
    | where Timestamp between (StartTime .. EndTime) and DeviceName has TargetDevice
    | project EventTime = Timestamp, Table = "DeviceProcessEvents", ActionType,
              Actor = AccountName, Target = strcat(InitiatingProcessFileName, " -> ", FileName),
              Detail = substring(ProcessCommandLine, 0, 350),
              RemoteOrHash = SHA256
),
(
    DeviceFileEvents
    | where Timestamp between (StartTime .. EndTime) and DeviceName has TargetDevice
    | project EventTime = Timestamp, Table = "DeviceFileEvents", ActionType,
              Actor = InitiatingProcessAccountName, Target = strcat(FolderPath, "\\", FileName),
              Detail = strcat("Proc: ", InitiatingProcessFileName, " | Size: ", tostring(FileSize), iff(isnotempty(FileOriginUrl), strcat(" | Origin: ", FileOriginUrl), "")),
              RemoteOrHash = SHA256
),
(
    DeviceNetworkEvents
    | where Timestamp between (StartTime .. EndTime) and DeviceName has TargetDevice
    | project EventTime = Timestamp, Table = "DeviceNetworkEvents", ActionType,
              Actor = InitiatingProcessAccountName, Target = strcat(InitiatingProcessFileName, " -> ", RemoteIP, ":", tostring(RemotePort)),
              Detail = strcat("Type: ", RemoteIPType, iff(isnotempty(RemoteUrl), strcat(" | Url: ", RemoteUrl), ""), " | LocalPort: ", tostring(LocalPort)),
              RemoteOrHash = RemoteIP
),
(
    DeviceRegistryEvents
    | where Timestamp between (StartTime .. EndTime) and DeviceName has TargetDevice
    | project EventTime = Timestamp, Table = "DeviceRegistryEvents", ActionType,
              Actor = InitiatingProcessAccountName, Target = strcat(RegistryKey, "\\", RegistryValueName),
              Detail = strcat("Data: ", substring(RegistryValueData, 0, 220), " | Proc: ", InitiatingProcessFileName),
              RemoteOrHash = ""
),
(
    DeviceImageLoadEvents
    | where Timestamp between (StartTime .. EndTime) and DeviceName has TargetDevice
    | where not(FolderPath has_any ("\\Windows\\System32", "\\Windows\\SysWOW64", "\\Windows\\WinSxS"))
    | project EventTime = Timestamp, Table = "DeviceImageLoadEvents", ActionType,
              Actor = InitiatingProcessAccountName, Target = strcat(InitiatingProcessFileName, " loaded ", FileName),
              Detail = FolderPath,
              RemoteOrHash = SHA256
)
| order by EventTime asc
```
