---
title: "OpenSSL Exposure & Activity Report (Per-Device Triage Priority)"
date: 2026-12-17
queryType: "template"
category: "Libraries & Tools"
templatePattern: "Exposure & Triage Priority Report"
lookback: "30d"
summary: "Per-device Defender XDR report correlating OpenSSL TVM inventory, loaded crypto/TLS libraries (libcrypto/libssl), CLI execution, suspicious child spawns, public connections, and Defender alerts into ranked TriagePriority tiers, PatchWave buckets, and RecommendedActions."
platform: ["Defender XDR", "Sentinel"]
tables: ["DeviceTvmSoftwareInventory", "DeviceImageLoadEvents", "DeviceProcessEvents", "DeviceNetworkEvents", "AlertInfo", "AlertEvidence", "DeviceInfo"]
severity: "critical"
cve: ["OpenSSL-Exposure", "CVE-Template"]
mitre: ["T1190", "T1059", "T1573"]
tags: ["kql", "hunting-template", "openssl", "triage-priority", "patch-wave", "defender-xdr"]
---

Per-device exposure and activity report for **OpenSSL** (`openssl`, `libssl`, `libcrypto`, `boringssl`, `libressl`). Rather than returning raw noisy event rows, this query correlates **7 Defender XDR tables** into a single prioritized row per device — flagging uninventoried/embedded OpenSSL DLLs, internet-facing exposure, legacy OS hosts, suspicious child processes, and actionable remediation waves.

## Triage Priority Ladder & Patch Waves

| Triage Priority | Trigger Condition | Typical Patch Wave |
|---|---|---|
| **1 - Investigate immediately** | Related Defender alert **or** suspicious child spawned by `openssl` | Wave 1 / Investigate only |
| **2 - High priority** | Active OpenSSL (library loaded or CLI) on an **internet-facing** host | **Wave 1** |
| **3 - Elevated** | Active OpenSSL on a **High** Defender exposure-level device | **Wave 2** |
| **4 - Review (Embedded)** | OpenSSL libraries loaded without a matching TVM inventory entry | **Wave 3** |
| **5 - Review (CLI)** | `openssl` / `openssl.exe` CLI execution observed | **Wave 3** |
| **6 - Audit / harden** | OpenSSL installed in TVM on an internet-facing host (not active in 30d) | **Wave 1** |
| **7 - Inventory review** | OpenSSL installed in TVM (internal / non-active) | **Wave 4** |
| **8 - Review observed activity** | Other correlated OpenSSL telemetry | Investigate only |

## Query — OpenSSL-Exposure-and-Activity-Report

```kql
// Name: OpenSSL-Exposure-and-Activity-Report
// Purpose: Per-device report of OpenSSL installation, loaded crypto/TLS
//   libraries, CLI/process execution, exposure, and related activity.
// Sources: DeviceTvmSoftwareInventory, DeviceImageLoadEvents,
//   DeviceProcessEvents, DeviceNetworkEvents, AlertInfo, AlertEvidence,
//   DeviceInfo.
// Output: Triage priority, patch/remediation wave, legacy-OS flag,
//   and recommended actions per device.
// Lookback: 30 days. Run in Defender XDR Advanced Hunting.
// **********************
let Lookback = 30d;
let TargetSoftwareNames = dynamic([
    "openssl", "libssl", "libcrypto", "boringssl", "libressl"
]);
let TargetBinaries = dynamic([
    "openssl.exe", "openssl"
]);
let LibraryNamePatterns = dynamic([
    "libcrypto", "libssl", "ssleay32", "libeay32"
]);
let SuspiciousOpenSslChildren = dynamic([
    "cmd.exe", "powershell.exe", "pwsh.exe", "whoami.exe",
    "certutil.exe", "bitsadmin.exe", "rundll32.exe", "mshta.exe",
    "regsvr32.exe", "cscript.exe", "wscript.exe",
    "sh", "bash", "dash", "curl", "wget", "nc", "ncat"
]);
let AlertTitles = dynamic([
    "Suspicious OpenSSL execution",
    "Possible cryptographic library abuse",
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
        or FolderPath contains "openssl"
    | project Timestamp, DeviceId, DeviceName,
              Kind = "OpenSSL library loaded",
              Value = FileName,
              Detail = strcat("Path: ", FolderPath,
                              " | HostProc: ", InitiatingProcessFileName,
                              " | Cmd: ", InitiatingProcessCommandLine)
),
(
    DeviceProcessEvents
    | where Timestamp > ago(Lookback)
    | extend IsOpenSslProc = FileName in~ (TargetBinaries)
    | extend IsOpenSslChild =
        InitiatingProcessFileName in~ (TargetBinaries)
        and FileName in~ (SuspiciousOpenSslChildren)
    | where IsOpenSslProc or IsOpenSslChild
    | project Timestamp, DeviceId, DeviceName,
              Kind = iff(IsOpenSslChild, "Suspicious OpenSSL child", "OpenSSL CLI observed"),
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
        or Title contains "OpenSSL"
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
              Kind = "OpenSSL public connection",
              Value = RemoteIP,
              Detail = strcat("Remote: ", RemoteIP, ":",
                              tostring(RemotePort), " | URL: ", RemoteUrl)
)
| where isnotempty(DeviceId)
| summarize
    ObservedName = take_any(DeviceName),
    InstalledVersions = make_set_if(Value, Kind == "Installed software", 15),
    InstalledDetails = make_set_if(Detail, Kind == "Installed software", 15),
    LoadedLibraries = make_set_if(Value, Kind == "OpenSSL library loaded", 15),
    LibraryLoadEvents = countif(Kind == "OpenSSL library loaded"),
    OpenSslCliEvents = countif(Kind == "OpenSSL CLI observed"),
    SuspiciousChildEvents = countif(Kind == "Suspicious OpenSSL child"),
    RelatedAlertEvents = countif(Kind == "Related Defender alert"),
    PublicConnectionEvents = countif(Kind == "OpenSSL public connection"),
    ObservedContexts = make_set_if(
        Detail,
        Kind in ("OpenSSL library loaded", "OpenSSL CLI observed"),
        10
    ),
    LastActivity = max(Timestamp),
    ActivityExamples = make_set_if(
        strcat(tostring(Timestamp), " | ", Kind, " | ", Detail),
        Kind !in ("Installed software", "OpenSSL library loaded", "OpenSSL CLI observed"),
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
| extend IsCliExecuting = OpenSslCliEvents > 0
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
    RelatedAlertEvents > 0 or SuspiciousChildEvents > 0,
        "1 - Investigate immediately",
    IsActive and IsInternetFacing == true,
        "2 - High priority: active OpenSSL on internet-facing host",
    IsActive and ExposureLevel =~ "High",
        "3 - Elevated: active OpenSSL, high exposure",
    IsActive and not(IsInstalled),
        "4 - Review: uninventoried/embedded OpenSSL active",
    IsCliExecuting,
        "5 - Review: OpenSSL CLI/tool execution",
    IsInstalled and IsInternetFacing == true,
        "6 - Audit/harden: installed on internet-facing host",
    IsInstalled,
        "7 - Inventory/lifecycle review",
    "8 - Review observed OpenSSL activity"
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
        dynamic(["Investigate alerts and child processes; review ActivityExamples for unexpected OpenSSL usage or child spawns"]),
        dynamic([])),
    iff(IsLibraryLoaded and not(IsInstalled),
        dynamic(["OpenSSL libraries (e.g., libcrypto/libssl) loaded without matching TVM inventory entry; inspect ObservedContexts to identify hosting applications or bundled runtimes"]),
        dynamic([])),
    iff(IsCliExecuting,
        dynamic(["Review OpenSSL CLI commands in ObservedContexts (e.g., s_client, enc, req, or certificate/key operations) to confirm authorized admin/script activity"]),
        dynamic([])),
    iff(IsInstalled or IsLibraryLoaded,
        dynamic(["Audit OpenSSL versions against supported release branches and ensure dependent services/daemons are restarted after library updates"]),
        dynamic([])),
    iff(LegacyOS,
        dynamic(["Legacy OS detected: verify support/ESU status and isolate or migrate workload"]),
        dynamic([]))
), "; ")
| project TriagePriority, PatchWave, DeviceName, DeviceId, OSPlatform,
          DeviceCategory, InternetFacing, ExposureLevel, OnboardingStatus,
          IsInstalled, IsLibraryLoaded, IsCliExecuting, InstalledVersions,
          InstalledDetails, LoadedLibraries, LegacyOS, RecommendedActions,
          LibraryLoadEvents, OpenSslCliEvents, SuspiciousChildEvents,
          RelatedAlertEvents, PublicConnectionEvents, LastActivity,
          DeviceInfoTime, ObservedContexts, ActivityExamples
| order by TriagePriority asc, PatchWave asc, LastActivity desc
```

## Analyst Notes

- **Uninventoried / Bundled DLLs (Priority 4):** Many Windows apps (Python, Git, Electron, Node, VPN clients, agents) bundle private copies of `libcrypto-*.dll` / `libssl-*.dll` that never appear in `DeviceTvmSoftwareInventory`. The `DeviceImageLoadEvents` leg catches these immediately and surfaces the exact `FolderPath` and `HostProc` inside `ObservedContexts`.
- **Service Restarts:** On Linux and Windows servers, updating OpenSSL packages on disk does **not** remediate running daemons until those services are restarted.
- **Adapting for a New CVE:** Use the [Master Software & CVE Exposure Template](/hunting/templates/master-software-cve-exposure-template/) to swap in specific `CVE` IDs and target software arrays in under a minute.
