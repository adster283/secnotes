---
title: "Palo Alto Networks (GlobalProtect, PAN-OS & Edge Portal) Exposure & Activity Report"
date: 2026-12-17
queryType: "template"
category: "VPN & Edge"
templatePattern: "Exposure & Triage Priority Report"
lookback: "30d"
summary: "Per-device Defender XDR report for Palo Alto Networks (GlobalProtect client, PAN-OS, Panorama, Expedition) — correlates endpoint GlobalProtect installs, TVM CVEs, suspicious VPN child spawns, and endpoints accessing PAN-OS / GlobalProtect management portals."
platform: ["Defender XDR", "Sentinel"]
tables: ["DeviceTvmSoftwareVulnerabilities", "DeviceTvmSoftwareInventory", "DeviceProcessEvents", "DeviceNetworkEvents", "AlertInfo", "AlertEvidence", "DeviceInfo"]
severity: "critical"
cve: ["CVE-2024-3400", "CVE-2024-0012", "PaloAlto-KEV"]
mitre: ["T1190", "T1133", "T1078"]
tags: ["kql", "hunting-template", "palo-alto", "pan-os", "globalprotect", "vpn", "edge", "triage-priority", "kev"]
---

Ready-to-run exposure and triage report for **Palo Alto Networks** (`GlobalProtect`, `Cortex XDR`, plus endpoint telemetry surfacing internal/external **PAN-OS / Panorama / GlobalProtect** portals). Even though firewalls themselves don't run Defender, this report immediately identifies:
1. All endpoints running **GlobalProtect** and any vulnerable TVM CVEs.
2. Which **admin workstations and jump hosts** manage PAN-OS / Panorama gateways (crucial when triaging auth bypass or command injection KEVs like `CVE-2024-3400` or `CVE-2024-0012`).

## Query — PaloAlto-GlobalProtect-Exposure-and-Activity-Report

```kql
// Name: PaloAlto-GlobalProtect-Exposure-and-Activity-Report
// Purpose: Per-device report of Palo Alto GlobalProtect installations, TVM CVEs,
//   VPN client activity, suspicious child spawns, endpoints connecting to
//   PAN-OS / Panorama / GlobalProtect portals, and related Defender alerts.
// Sources: DeviceTvmSoftwareVulnerabilities, DeviceTvmSoftwareInventory,
//   DeviceProcessEvents, DeviceNetworkEvents, AlertInfo, AlertEvidence, DeviceInfo.
// Output: TriagePriority (1-7), PatchWave (Wave 1-4), LegacyOS, RecommendedActions.
// Lookback: 30 days. Run in Defender XDR Advanced Hunting.
// **********************
let Lookback = 30d;
let TargetSoftwareNames = dynamic([
    "globalprotect", "palo alto", "pan-os", "panorama", "cortex"
]);
let TargetBinaries = dynamic([
    "pangpa.exe", "pangps.exe", "panportalcfg.exe", "pangphip.exe",
    "pangphipmp.exe", "globalprotect", "pangpa", "pangps"
]);
let SuspiciousChildren = dynamic([
    "cmd.exe", "powershell.exe", "pwsh.exe", "whoami.exe", "net.exe",
    "certutil.exe", "bitsadmin.exe", "rundll32.exe", "mshta.exe",
    "sh", "bash", "curl", "wget", "python.exe", "python3"
]);
union
(
    DeviceTvmSoftwareVulnerabilities
    | where SoftwareVendor has "palo alto" or SoftwareName has_any (TargetSoftwareNames)
    | where VulnerabilitySeverityLevel in~ ("Critical", "High")
    | project Timestamp = datetime(null), DeviceId, DeviceName,
              Kind = "TVM vulnerable CVE",
              Value = strcat(CveId, " (", SoftwareName, " ", SoftwareVersion, ")"),
              Detail = strcat("Severity: ", VulnerabilitySeverityLevel,
                              " | Fix: ", RecommendedSecurityUpdate)
),
(
    DeviceTvmSoftwareInventory
    | where SoftwareVendor has "palo alto" or SoftwareName has_any (TargetSoftwareNames)
    | project Timestamp = datetime(null), DeviceId, DeviceName,
              Kind = "Installed software",
              Value = strcat(SoftwareName, " ", SoftwareVersion),
              Detail = strcat("Vendor: ", SoftwareVendor, " | OS: ", OSPlatform)
),
(
    DeviceProcessEvents
    | where Timestamp > ago(Lookback)
    | extend IsPanProc = FileName in~ (TargetBinaries)
    | extend IsSuspiciousChild =
        InitiatingProcessFileName in~ (TargetBinaries)
        and FileName in~ (SuspiciousChildren)
    | where IsPanProc or IsSuspiciousChild
    | project Timestamp, DeviceId, DeviceName,
              Kind = iff(IsSuspiciousChild, "Suspicious GlobalProtect child", "GlobalProtect process observed"),
              Value = FileName,
              Detail = strcat("Parent: ", InitiatingProcessFileName,
                              " | Account: ", AccountName,
                              " | Cmd: ", ProcessCommandLine)
),
(
    AlertInfo
    | where Timestamp > ago(Lookback)
    | where Title has_any ("Palo Alto", "PAN-OS", "GlobalProtect", "Panorama", "Expedition")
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
              Detail = strcat("Alert: ", AlertId, " | Severity: ", Severity)
),
(
    DeviceNetworkEvents
    | where Timestamp > ago(Lookback)
    | where ActionType == "ConnectionSuccess"
    | where InitiatingProcessFileName in~ (TargetBinaries)
        or RemoteUrl has_any ("global-protect", "globalprotect", "panorama", "pan-os", "php/login.php")
    | project Timestamp, DeviceId, DeviceName,
              Kind = "PAN-OS/GlobalProtect portal connection",
              Value = strcat(RemoteIP, ":", tostring(RemotePort)),
              Detail = strcat("Proc: ", InitiatingProcessFileName,
                              " | Remote: ", RemoteIP, ":", tostring(RemotePort),
                              " | URL: ", RemoteUrl)
)
| where isnotempty(DeviceId)
| summarize
    ObservedName = take_any(DeviceName),
    MatchedCves = make_set_if(Value, Kind == "TVM vulnerable CVE", 15),
    InstalledVersions = make_set_if(Value, Kind == "Installed software", 15),
    ConnectedPortals = make_set_if(Value, Kind == "PAN-OS/GlobalProtect portal connection", 15),
    TvmCveCount = countif(Kind == "TVM vulnerable CVE"),
    PanProcEvents = countif(Kind == "GlobalProtect process observed"),
    SuspiciousChildEvents = countif(Kind == "Suspicious GlobalProtect child"),
    RelatedAlertEvents = countif(Kind == "Related Defender alert"),
    PortalConnEvents = countif(Kind == "PAN-OS/GlobalProtect portal connection"),
    LastActivity = max(Timestamp),
    ActivityExamples = make_set_if(
        strcat(tostring(Timestamp), " | ", Kind, " | ", Detail),
        Kind in ("Suspicious GlobalProtect child", "Related Defender alert", "PAN-OS/GlobalProtect portal connection"),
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
| extend IsVulnerable = TvmCveCount > 0
| extend IsInstalled = array_length(InstalledVersions) > 0 or IsVulnerable
| extend IsActive = PanProcEvents > 0 or PortalConnEvents > 0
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
        "1 - Investigate immediately (Palo Alto alert or suspicious child)",
    IsVulnerable and IsInternetFacing == true,
        "2 - High priority: internet-facing vulnerable GlobalProtect host",
    IsVulnerable and ExposureLevel =~ "High",
        "3 - Elevated: high-exposure vulnerable host",
    IsVulnerable,
        "4 - Patch: Critical/High Palo Alto CVEs in TVM",
    PortalConnEvents > 0,
        "5 - Edge audit: endpoint connects to PAN-OS/GlobalProtect portal (verify firewall patch level)",
    IsInstalled,
        "6 - Inventory/lifecycle review",
    "7 - Review observed Palo Alto activity"
)
| extend PatchWave = case(
    not(IsInstalled) and not(IsActive), "Investigate only",
    IsVulnerable and IsInternetFacing == true, "Wave 1",
    IsVulnerable or ExposureLevel =~ "High", "Wave 2",
    IsActive, "Wave 3",
    "Wave 4"
)
| extend RecommendedActions = strcat_array(array_concat(
    iff(RelatedAlertEvents > 0 or SuspiciousChildEvents > 0,
        dynamic(["Investigate Defender alerts and suspicious GlobalProtect child processes immediately"]),
        dynamic([])),
    iff(PortalConnEvents > 0,
        dynamic(["Audit ConnectedPortals to confirm PAN-OS/Panorama management interfaces are restricted from public internet and patched to latest hotfix"]),
        dynamic([])),
    iff(IsVulnerable,
        dynamic(["Upgrade GlobalProtect client to fixed release per Palo Alto Security Advisory"]),
        dynamic([])),
    iff(LegacyOS,
        dynamic(["Legacy OS detected: verify support/ESU status and isolate or migrate workload"]),
        dynamic([]))
), "; ")
| project TriagePriority, PatchWave, DeviceName, DeviceId, OSPlatform,
          DeviceCategory, InternetFacing, ExposureLevel, IsVulnerable,
          MatchedCves, InstalledVersions, ConnectedPortals, LegacyOS,
          RecommendedActions, PanProcEvents, SuspiciousChildEvents,
          RelatedAlertEvents, PortalConnEvents, LastActivity,
          DeviceInfoTime, ActivityExamples
| order by TriagePriority asc, PatchWave asc, LastActivity desc
```
