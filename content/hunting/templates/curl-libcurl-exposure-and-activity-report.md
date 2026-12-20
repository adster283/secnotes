---
title: "cURL & libcurl Exposure & Activity Report (Per-Device Triage Priority)"
date: 2026-12-17
queryType: "template"
category: "Libraries & Tools"
templatePattern: "Exposure & Triage Priority Report"
lookback: "30d"
summary: "Per-device Defender XDR triage report for cURL / libcurl — surfaces vulnerable installs, bundled libcurl DLLs, suspicious payload download/exfil CLI flags, public outbound connections, and Defender alerts with TriagePriority and PatchWave outputs."
platform: ["Defender XDR", "Sentinel"]
tables: ["DeviceTvmSoftwareInventory", "DeviceImageLoadEvents", "DeviceProcessEvents", "DeviceNetworkEvents", "AlertInfo", "AlertEvidence", "DeviceInfo"]
severity: "high"
cve: ["CVE-2023-38545", "cURL-Exposure"]
mitre: ["T1105", "T1041", "T1190"]
tags: ["kql", "hunting-template", "curl", "libcurl", "lolbin", "triage-priority", "patch-wave", "defender-xdr"]
---

Per-device exposure and activity report for **cURL / libcurl**. Like OpenSSL, `libcurl` is embedded in dozens of Windows and Linux applications outside OS package tracking — and `curl.exe` / `curl` is frequently abused as a living-off-the-land binary (LOLBin) for payload staging and data exfiltration (`-o`, `-T`, `--upload-file`, `-d @`, `socks5h://`).

## Query — Curl-Libcurl-Exposure-and-Activity-Report

```kql
// Name: Curl-Libcurl-Exposure-and-Activity-Report
// Purpose: Per-device report of cURL/libcurl installation, loaded libraries,
//   CLI execution (flagging suspicious download/exfil/proxy flags), outbound
//   public connections, exposure, and related Defender alerts.
// Sources: DeviceTvmSoftwareInventory, DeviceImageLoadEvents,
//   DeviceProcessEvents, DeviceNetworkEvents, AlertInfo, AlertEvidence,
//   DeviceInfo.
// Output: TriagePriority, PatchWave, LegacyOS, and RecommendedActions.
// Lookback: 30 days. Run in Defender XDR Advanced Hunting.
// **********************
let Lookback = 30d;
let TargetSoftwareNames = dynamic([
    "curl", "libcurl"
]);
let TargetBinaries = dynamic([
    "curl.exe", "curl"
]);
let LibraryNamePatterns = dynamic([
    "libcurl", "libcurl-x64.dll", "libcurl.so"
]);
let SuspiciousCurlFlags = dynamic([
    "socks5h://", "socks5://", "--upload-file", " -T ", " -F ",
    " --data-binary ", "| bash", "| sh", "| iex", " -o C:\\Users\\Public",
    " -o C:\\ProgramData", " -o /tmp/"
]);
let AlertTitles = dynamic([
    "Suspicious curl execution",
    "Suspicious file download",
    "Potential data exfiltration",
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
    | where FileName has_any (LibraryNamePatterns)
    | project Timestamp, DeviceId, DeviceName,
              Kind = "libcurl library loaded",
              Value = FileName,
              Detail = strcat("Path: ", FolderPath,
                              " | HostProc: ", InitiatingProcessFileName,
                              " | Cmd: ", InitiatingProcessCommandLine)
),
(
    DeviceProcessEvents
    | where Timestamp > ago(Lookback)
    | where FileName in~ (TargetBinaries)
    | extend IsSuspiciousCmd = ProcessCommandLine has_any (SuspiciousCurlFlags)
    | project Timestamp, DeviceId, DeviceName,
              Kind = iff(IsSuspiciousCmd, "Suspicious cURL CLI", "cURL CLI observed"),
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
        or Title has_any ("curl", "libcurl")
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
),
(
    DeviceNetworkEvents
    | where Timestamp > ago(Lookback)
    | where InitiatingProcessFileName in~ (TargetBinaries)
    | where ActionType == "ConnectionSuccess"
    | where RemoteIPType == "Public"
    | project Timestamp, DeviceId, DeviceName,
              Kind = "cURL public connection",
              Value = RemoteIP,
              Detail = strcat("Remote: ", RemoteIP, ":",
                              tostring(RemotePort), " | URL: ", RemoteUrl)
)
| where isnotempty(DeviceId)
| summarize
    ObservedName = take_any(DeviceName),
    InstalledVersions = make_set_if(Value, Kind == "Installed software", 15),
    InstalledDetails = make_set_if(Detail, Kind == "Installed software", 15),
    LoadedLibraries = make_set_if(Value, Kind == "libcurl library loaded", 15),
    LibraryLoadEvents = countif(Kind == "libcurl library loaded"),
    CurlCliEvents = countif(Kind in ("cURL CLI observed", "Suspicious cURL CLI")),
    SuspiciousCmdEvents = countif(Kind == "Suspicious cURL CLI"),
    RelatedAlertEvents = countif(Kind == "Related Defender alert"),
    PublicConnectionEvents = countif(Kind == "cURL public connection"),
    ObservedContexts = make_set_if(
        Detail,
        Kind in ("libcurl library loaded", "cURL CLI observed"),
        10
    ),
    LastActivity = max(Timestamp),
    ActivityExamples = make_set_if(
        strcat(tostring(Timestamp), " | ", Kind, " | ", Detail),
        Kind !in ("Installed software", "libcurl library loaded", "cURL CLI observed"),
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
| extend IsCliExecuting = CurlCliEvents > 0
| extend IsActive = IsLibraryLoaded or IsCliExecuting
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
    RelatedAlertEvents > 0 or SuspiciousCmdEvents > 0,
        "1 - Investigate immediately",
    IsActive and IsInternetFacing == true,
        "2 - High priority: active cURL/libcurl on internet-facing host",
    IsActive and ExposureLevel =~ "High",
        "3 - Elevated: active cURL/libcurl, high exposure",
    IsActive and not(IsInstalled),
        "4 - Review: uninventoried/bundled libcurl active",
    IsCliExecuting and PublicConnectionEvents > 0,
        "5 - Review: cURL CLI public outbound activity",
    IsInstalled and IsInternetFacing == true,
        "6 - Audit/harden: installed on internet-facing host",
    IsInstalled,
        "7 - Inventory/lifecycle review",
    "8 - Review observed cURL/libcurl activity"
)
| extend PatchWave = case(
    not(IsInstalled) and not(IsActive), "Investigate only",
    IsInternetFacing == true and (IsActive or IsInstalled), "Wave 1",
    ExposureLevel =~ "High", "Wave 2",
    IsActive, "Wave 3",
    "Wave 4"
)
| extend RecommendedActions = strcat_array(array_concat(
    iff(RelatedAlertEvents > 0 or SuspiciousCmdEvents > 0,
        dynamic(["Investigate suspicious cURL flags (upload/exfil/SOCKS5/pipe-to-shell) and related Defender alerts in ActivityExamples"]),
        dynamic([])),
    iff(IsLibraryLoaded and not(IsInstalled),
        dynamic(["Bundled libcurl loaded without TVM inventory match; check ObservedContexts for hosting application"]),
        dynamic([])),
    iff(IsInstalled or IsLibraryLoaded,
        dynamic(["Audit OS-shipped curl.exe (Windows System32) and bundled libcurl versions against latest security patches"]),
        dynamic([])),
    iff(LegacyOS,
        dynamic(["Legacy OS detected: verify support/ESU status and isolate or migrate workload"]),
        dynamic([]))
), "; ")
| project TriagePriority, PatchWave, DeviceName, DeviceId, OSPlatform,
          DeviceCategory, InternetFacing, ExposureLevel, OnboardingStatus,
          IsInstalled, IsLibraryLoaded, IsCliExecuting, InstalledVersions,
          InstalledDetails, LoadedLibraries, LegacyOS, RecommendedActions,
          LibraryLoadEvents, CurlCliEvents, SuspiciousCmdEvents,
          RelatedAlertEvents, PublicConnectionEvents, LastActivity,
          DeviceInfoTime, ObservedContexts, ActivityExamples
| order by TriagePriority asc, PatchWave asc, LastActivity desc
```
