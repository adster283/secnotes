---
title: "7-Zip Exposure & Activity Report (Per-Device Triage Priority)"
date: 2026-12-17
queryType: "template"
category: "Libraries & Tools"
templatePattern: "Exposure & Triage Priority Report"
lookback: "30d"
summary: "Per-device Defender XDR exposure and triage report for 7-Zip (CVE-2025-0411 / MotW bypass & RCE CVEs) correlating TVM inventory, 7z.dll image loads, GUI/CLI execution, suspicious archive-spawned children, and Defender alerts into TriagePriority and PatchWave outputs."
platform: ["Defender XDR", "Sentinel"]
tables: ["DeviceTvmSoftwareInventory", "DeviceImageLoadEvents", "DeviceProcessEvents", "AlertInfo", "AlertEvidence", "DeviceInfo"]
severity: "high"
cve: ["CVE-2025-0411", "CVE-2024-11477"]
mitre: ["T1553.005", "T1204.002", "T1059"]
tags: ["kql", "hunting-template", "7-zip", "motw", "triage-priority", "patch-wave", "defender-xdr"]
---

Per-device exposure and triage report for **7-Zip** (`7z.exe`, `7zG.exe`, `7zFM.exe`, `7za.exe`, `7z.dll`). Particularly useful during recurring **Mark-of-the-Web (MotW) bypass** and **archive memory-corruption CVE** responses — catching both standalone installs and bundled `7z.dll` / `7za.exe` binaries shipped inside developer tools, installers, and backup agents.

## Query — 7Zip-Exposure-and-Activity-Report

```kql
// Name: 7Zip-Exposure-and-Activity-Report
// Purpose: Per-device report of 7-Zip installation, loaded 7z libraries,
//   GUI/CLI execution, suspicious child processes launched from archives,
//   exposure, and related Defender alerts.
// Sources: DeviceTvmSoftwareInventory, DeviceImageLoadEvents,
//   DeviceProcessEvents, AlertInfo, AlertEvidence, DeviceInfo.
// Output: TriagePriority, PatchWave, LegacyOS, and RecommendedActions.
// Lookback: 30 days. Run in Defender XDR Advanced Hunting.
// **********************
let Lookback = 30d;
let TargetSoftwareNames = dynamic([
    "7-zip", "7zip", "igor_pavlov"
]);
let TargetBinaries = dynamic([
    "7z.exe", "7zg.exe", "7zfm.exe", "7za.exe", "7zz", "7z"
]);
let LibraryNamePatterns = dynamic([
    "7z.dll", "7za.dll", "7zxa.dll", "7-zip.dll"
]);
let SuspiciousArchiveChildren = dynamic([
    "cmd.exe", "powershell.exe", "pwsh.exe", "mshta.exe",
    "wscript.exe", "cscript.exe", "rundll32.exe", "regsvr32.exe",
    "msiexec.exe", "certutil.exe", "bitsadmin.exe", "installutil.exe",
    "sh", "bash"
]);
let AlertTitles = dynamic([
    "Suspicious archive extraction",
    "Suspicious process launched from archive",
    "Potential human-operated malicious activity"
]);
union
(
    DeviceTvmSoftwareInventory
    | where SoftwareName has_any (TargetSoftwareNames)
    | project Timestamp = datetime(null), DeviceId, DeviceName,
              Kind = "Installed software",
              Value = strcat(SoftwareName, " ", SoftwareVersion),
              Detail = strcat("Vendor: ", SoftwareVendor,
                              " | OS: ", OSPlatform)
),
(
    DeviceImageLoadEvents
    | where Timestamp > ago(Lookback)
    | where FileName in~ (LibraryNamePatterns)
        or FolderPath contains "7-Zip"
    | project Timestamp, DeviceId, DeviceName,
              Kind = "7-Zip library loaded",
              Value = FileName,
              Detail = strcat("Path: ", FolderPath,
                              " | HostProc: ", InitiatingProcessFileName,
                              " | Cmd: ", InitiatingProcessCommandLine)
),
(
    DeviceProcessEvents
    | where Timestamp > ago(Lookback)
    | extend Is7zProc = FileName in~ (TargetBinaries)
    | extend Is7zChild =
        InitiatingProcessFileName in~ (TargetBinaries)
        and FileName in~ (SuspiciousArchiveChildren)
    | where Is7zProc or Is7zChild
    | project Timestamp, DeviceId, DeviceName,
              Kind = iff(Is7zChild, "Suspicious 7-Zip child", "7-Zip execution observed"),
              Value = FileName,
              Detail = strcat("Folder: ", FolderPath,
                              " | Parent: ", InitiatingProcessFileName,
                              " | Account: ", AccountName,
                              " | Cmd: ", ProcessCommandLine)
),
(
    AlertInfo
    | where Timestamp > ago(Lookback)
    | where Title in~ (AlertTitles)
        or Title has_any ("7-Zip", "7zip", "Mark of the Web")
    | project AlertId, AlertTime = Timestamp, Title, Severity
    | join kind=inner (
        AlertEvidence
        | where Timestamp > ago(Lookback)
        | where isnotempty(DeviceId)
        | summarize by AlertId, DeviceId
    ) on AlertId
    | project Timestamp = AlertTime, DeviceId, DeviceName = "",
              Kind = "Related Defender alert",
              Value = Title,
              Detail = strcat("Alert: ", AlertId,
                              " | Severity: ", Severity)
)
| where isnotempty(DeviceId)
| summarize
    ObservedName = take_any(DeviceName),
    InstalledVersions = make_set_if(Value, Kind == "Installed software", 15),
    InstalledDetails = make_set_if(Detail, Kind == "Installed software", 15),
    LoadedLibraries = make_set_if(Value, Kind == "7-Zip library loaded", 15),
    LibraryLoadEvents = countif(Kind == "7-Zip library loaded"),
    ExecEvents = countif(Kind == "7-Zip execution observed"),
    SuspiciousChildEvents = countif(Kind == "Suspicious 7-Zip child"),
    RelatedAlertEvents = countif(Kind == "Related Defender alert"),
    ObservedContexts = make_set_if(
        Detail,
        Kind in ("7-Zip library loaded", "7-Zip execution observed"),
        10
    ),
    LastActivity = max(Timestamp),
    ActivityExamples = make_set_if(
        strcat(tostring(Timestamp), " | ", Kind, " | ", Detail),
        Kind !in ("Installed software", "7-Zip library loaded", "7-Zip execution observed"),
        20
    )
  by DeviceId
| join kind=leftouter (
    DeviceInfo
    | where Timestamp > ago(Lookback)
    | summarize arg_max(Timestamp, *) by DeviceId
    | project DeviceId, InventoryName = DeviceName, OSPlatform,
              DeviceCategory, IsInternetFacing, ExposureLevel,
              OnboardingStatus, DeviceInfoTime = Timestamp
) on DeviceId
| extend DeviceName = coalesce(InventoryName, ObservedName, DeviceId)
| extend IsInstalled = array_length(InstalledVersions) > 0
| extend IsLibraryLoaded = LibraryLoadEvents > 0
| extend IsExecuting = ExecEvents > 0
| extend IsActive = IsLibraryLoaded or IsExecuting
| extend InternetFacing = case(
    isnull(IsInternetFacing), "Unknown",
    IsInternetFacing == true, "Yes",
    "No (Defender assessment)"
)
| extend LegacyOS = OSPlatform in~ (
    "WindowsServer2012", "WindowsServer2012R2",
    "WindowsServer2008", "WindowsServer2008R2"
)
| extend TriagePriority = case(
    RelatedAlertEvents > 0 or SuspiciousChildEvents > 0,
        "1 - Investigate immediately",
    IsActive and IsInternetFacing == true,
        "2 - High priority: active 7-Zip on internet-facing host",
    IsActive and ExposureLevel =~ "High",
        "3 - Elevated: active 7-Zip, high exposure",
    IsActive and not(IsInstalled),
        "4 - Review: uninventoried/bundled 7-Zip active",
    IsExecuting,
        "5 - Review: interactive/CLI 7-Zip usage",
    IsInstalled and IsInternetFacing == true,
        "6 - Audit/harden: installed on internet-facing host",
    IsInstalled,
        "7 - Inventory/lifecycle review",
    "8 - Review observed 7-Zip activity"
)
| extend PatchWave = case(
    not(IsInstalled) and not(IsActive), "Investigate only",
    IsInternetFacing == true and (IsActive or IsInstalled), "Wave 1",
    ExposureLevel =~ "High", "Wave 2",
    IsActive, "Wave 3",
    "Wave 4"
)
| extend RecommendedActions = strcat_array(array_concat(
    iff(RelatedAlertEvents > 0 or SuspiciousChildEvents > 0,
        dynamic(["Investigate suspicious child process spawned from 7-Zip (possible phishing archive / MotW bypass); review ActivityExamples"]),
        dynamic([])),
    iff(IsLibraryLoaded and not(IsInstalled),
        dynamic(["Bundled 7z.dll loaded without TVM inventory entry; inspect ObservedContexts to identify third-party host application"]),
        dynamic([])),
    iff(IsInstalled or IsActive,
        dynamic(["Upgrade 7-Zip to the latest patched release and verify auto-update / software deployment policy (7-Zip does not auto-update)"]),
        dynamic([])),
    iff(LegacyOS,
        dynamic(["Legacy OS detected: verify support/ESU status and isolate or migrate workload"]),
        dynamic([]))
), "; ")
| project TriagePriority, PatchWave, DeviceName, DeviceId, OSPlatform,
          DeviceCategory, InternetFacing, ExposureLevel, OnboardingStatus,
          IsInstalled, IsLibraryLoaded, IsExecuting, InstalledVersions,
          InstalledDetails, LoadedLibraries, LegacyOS, RecommendedActions,
          LibraryLoadEvents, ExecEvents, SuspiciousChildEvents,
          RelatedAlertEvents, LastActivity, DeviceInfoTime,
          ObservedContexts, ActivityExamples
| order by TriagePriority asc, PatchWave asc, LastActivity desc
```
