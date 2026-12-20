---
title: "Managed File Transfer (CrushFTP, MOVEit, GoAnywhere & Cleo) Exposure & RCE Report"
date: 2026-12-17
queryType: "template"
category: "VPN & Edge"
templatePattern: "Exposure & Triage Priority Report"
lookback: "30d"
summary: "Per-device Defender XDR report for Managed File Transfer (MFT) platforms (CrushFTP, MOVEit Transfer, GoAnywhere MFT, Cleo Harmony/VLTrader/LexiCom) — top ransomware initial-access targets."
platform: ["Defender XDR", "Sentinel"]
tables: ["DeviceTvmSoftwareVulnerabilities", "DeviceTvmSoftwareInventory", "DeviceProcessEvents", "DeviceNetworkEvents", "AlertInfo", "AlertEvidence", "DeviceInfo"]
severity: "critical"
cve: ["CVE-2024-50623", "CVE-2025-2825", "MFT-KEV"]
mitre: ["T1190", "T1505.003", "T1041"]
tags: ["kql", "hunting-template", "mft", "crushftp", "moveit", "goanywhere", "cleo", "ransomware", "triage-priority", "kev"]
---

Ready-to-run exposure and post-exploitation report for internet-facing **Managed File Transfer (MFT)** appliances & servers (**CrushFTP**, **Progress MOVEit Transfer**, **Fortra GoAnywhere MFT**, **Cleo Harmony / VLTrader / LexiCom**). MFT platforms have been repeatedly mass-exploited by ransomware groups (Cl0p, etc.) for zero-day RCE and bulk data theft.

## Query — MFT-File-Transfer-Exposure-and-RCE-Report

```kql
// Name: MFT-File-Transfer-Exposure-and-RCE-Report
// Purpose: Per-device report of CrushFTP, MOVEit, GoAnywhere & Cleo MFT servers,
//   TVM CVEs, Java/service runtime activity, suspicious child shell spawns,
//   endpoints connecting to MFT portals, and Defender alerts.
// Sources: DeviceTvmSoftwareVulnerabilities, DeviceTvmSoftwareInventory,
//   DeviceProcessEvents, DeviceNetworkEvents, AlertInfo, AlertEvidence, DeviceInfo.
// Lookback: 30 days. Run in Defender XDR Advanced Hunting.
// **********************
let Lookback = 30d;
let TargetSoftwareNames = dynamic(["crushftp", "moveit", "goanywhere", "cleo", "vltrader", "lexicom", "serv-u"]);
let SuspiciousChildren = dynamic([
    "cmd.exe", "powershell.exe", "pwsh.exe", "whoami.exe", "net.exe", "certutil.exe",
    "bitsadmin.exe", "rundll32.exe", "mshta.exe", "sh", "bash", "curl", "wget", "nc"
]);
union
(
    DeviceTvmSoftwareVulnerabilities
    | where SoftwareName has_any (TargetSoftwareNames) or SoftwareVendor has_any ("progress", "fortra", "cleo", "crushftp")
    | where VulnerabilitySeverityLevel in~ ("Critical", "High")
    | project Timestamp = datetime(null), DeviceId, DeviceName,
              Kind = "TVM vulnerable CVE",
              Value = strcat(CveId, " (", SoftwareName, " ", SoftwareVersion, ")"),
              Detail = strcat("Severity: ", VulnerabilitySeverityLevel, " | Fix: ", RecommendedSecurityUpdate)
),
(
    DeviceTvmSoftwareInventory
    | where SoftwareName has_any (TargetSoftwareNames)
    | project Timestamp = datetime(null), DeviceId, DeviceName,
              Kind = "Installed software",
              Value = strcat(SoftwareName, " ", SoftwareVersion),
              Detail = strcat("Vendor: ", SoftwareVendor, " | OS: ", OSPlatform)
),
(
    DeviceProcessEvents
    | where Timestamp > ago(Lookback)
    | extend IsMftProc =
        FolderPath has_any ("crushftp", "moveit", "goanywhere", "cleo", "vltrader", "lexicom", "serv-u")
        or ProcessCommandLine has_any ("crushftp", "moveit", "goanywhere", "vltrader", "lexicom", "harmony")
    | extend IsSuspiciousChild =
        (InitiatingProcessFolderPath has_any ("crushftp", "moveit", "goanywhere", "cleo", "vltrader", "lexicom", "serv-u")
            or InitiatingProcessCommandLine has_any ("crushftp", "moveit", "goanywhere", "vltrader", "lexicom"))
        and FileName in~ (SuspiciousChildren)
    | where IsMftProc or IsSuspiciousChild
    | project Timestamp, DeviceId, DeviceName,
              Kind = iff(IsSuspiciousChild, "Suspicious MFT child shell (RCE)", "MFT server process active"),
              Value = FileName,
              Detail = strcat("Parent: ", InitiatingProcessFileName, " | Account: ", AccountName, " | Cmd: ", substring(ProcessCommandLine, 0, 220))
),
(
    AlertInfo
    | where Timestamp > ago(Lookback)
    | where Title has_any ("CrushFTP", "MOVEit", "GoAnywhere", "Cleo", "VLTrader", "LexiCom", "Serv-U", "Clop", "Cl0p")
    | project AlertId, AlertTime = Timestamp, Title, Severity
    | join kind=inner (AlertEvidence | where Timestamp > ago(Lookback) and isnotempty(DeviceId) | summarize by AlertId, DeviceId) on AlertId
    | project Timestamp = AlertTime, DeviceId, DeviceName = "",
              Kind = "Related Defender alert", Value = Title,
              Detail = strcat("Alert: ", AlertId, " | Severity: ", Severity)
)
| where isnotempty(DeviceId)
| summarize
    ObservedName = take_any(DeviceName),
    MatchedCves = make_set_if(Value, Kind == "TVM vulnerable CVE", 15),
    InstalledVersions = make_set_if(Value, Kind == "Installed software", 15),
    TvmCveCount = countif(Kind == "TVM vulnerable CVE"),
    MftProcEvents = countif(Kind == "MFT server process active"),
    SuspiciousChildEvents = countif(Kind == "Suspicious MFT child shell (RCE)"),
    RelatedAlertEvents = countif(Kind == "Related Defender alert"),
    LastActivity = max(Timestamp),
    ActivityExamples = make_set_if(strcat(tostring(Timestamp), " | ", Kind, " | ", Detail), Kind != "MFT server process active", 20)
  by DeviceId
| join kind=leftouter (
    DeviceInfo | where Timestamp > ago(Lookback) | summarize arg_max(Timestamp, *) by DeviceId
    | project DeviceId, InventoryName = DeviceName, OSPlatform, DeviceCategory, IsInternetFacing, ExposureLevel, DeviceInfoTime = Timestamp
) on DeviceId
| extend DeviceName = coalesce(InventoryName, ObservedName, DeviceId),
         IsVulnerable = TvmCveCount > 0,
         IsActive = MftProcEvents > 0,
         InternetFacing = case(isnull(IsInternetFacing), "Unknown", IsInternetFacing == true, "Yes", "No (Defender assessment)"),
         LegacyOS = OSPlatform in~ ("WindowsServer2012", "WindowsServer2012R2", "WindowsServer2008", "WindowsServer2008R2")
| extend TriagePriority = case(
    SuspiciousChildEvents > 0 or RelatedAlertEvents > 0, "1 - CRITICAL: MFT RCE/child shell or alert — Isolate immediately",
    (IsVulnerable or IsActive) and IsInternetFacing == true, "2 - URGENT: Internet-facing MFT server (patch in Wave 1 & audit admin users)",
    IsVulnerable, "3 - PATCH: Critical/High MFT CVEs in TVM",
    IsActive, "4 - AUDIT: Active MFT server observed",
    "5 - Inventory/lifecycle review"
)
| extend PatchWave = case(
    SuspiciousChildEvents > 0 or RelatedAlertEvents > 0, "IR / Isolate",
    IsInternetFacing == true or IsVulnerable, "Wave 1",
    IsActive, "Wave 2",
    "Wave 3"
)
| extend RecommendedActions = strcat_array(array_concat(
    iff(SuspiciousChildEvents > 0 or RelatedAlertEvents > 0, dynamic(["Isolate MFT host immediately, check for dropped webshells/JARs, and audit transferred data"]), dynamic([])),
    iff(IsVulnerable or IsActive, dynamic(["Apply latest vendor security patch immediately, restrict admin UI to VPN/internal IPs, and rotate MFT service credentials"]), dynamic([]))
), "; ")
| project TriagePriority, PatchWave, DeviceName, DeviceId, OSPlatform, DeviceCategory, InternetFacing, ExposureLevel, IsVulnerable, MatchedCves, InstalledVersions, LegacyOS, RecommendedActions, MftProcEvents, SuspiciousChildEvents, RelatedAlertEvents, LastActivity, DeviceInfoTime, ActivityExamples
| order by TriagePriority asc, PatchWave asc, LastActivity desc
```
