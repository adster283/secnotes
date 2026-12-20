---
title: "Ubiquiti UniFi, F5 BIG-IP, Juniper & SonicWall Edge Exposure & Activity Report"
date: 2026-12-17
queryType: "template"
category: "VPN & Edge"
templatePattern: "Exposure & Triage Priority Report"
lookback: "30d"
summary: "Per-device Defender XDR report for Ubiquiti UniFi Network Application, SonicWall NetExtender, F5 BIG-IP Edge Client, and endpoints accessing UniFi / F5 / Juniper / SonicWall edge management portals."
platform: ["Defender XDR", "Sentinel"]
tables: ["DeviceTvmSoftwareVulnerabilities", "DeviceTvmSoftwareInventory", "DeviceProcessEvents", "DeviceNetworkEvents", "AlertInfo", "AlertEvidence", "DeviceInfo"]
severity: "critical"
cve: ["CVE-2024-40766", "CVE-2023-46747", "Edge-KEV"]
mitre: ["T1190", "T1133", "T1078"]
tags: ["kql", "hunting-template", "ubiquiti", "unifi", "f5", "big-ip", "juniper", "sonicwall", "edge", "vpn", "triage-priority"]
---

Ready-to-run exposure and activity report covering **Ubiquiti UniFi** (self-hosted Network Application / controller hosts), **SonicWall** (`NetExtender`, `Global VPN Client`, `SMA`/`SonicOS` portals), **F5 BIG-IP** (`BIG-IP Edge Client` & `TMUI` management portals), and **Juniper** (`Junos` web/management portals).

## Query — UniFi-F5-Juniper-SonicWall-Edge-Exposure-Report

```kql
// Name: UniFi-F5-Juniper-SonicWall-Edge-Exposure-Report
// Purpose: Per-device report of Ubiquiti UniFi controllers, SonicWall / F5 VPN
//   clients, TVM CVEs, suspicious child spawns, endpoints connecting to
//   UniFi / F5 / Juniper / SonicWall management consoles, and Defender alerts.
// Sources: DeviceTvmSoftwareVulnerabilities, DeviceTvmSoftwareInventory,
//   DeviceProcessEvents, DeviceNetworkEvents, AlertInfo, AlertEvidence, DeviceInfo.
// Output: TriagePriority (1-7), PatchWave (Wave 1-4), LegacyOS, RecommendedActions.
// Lookback: 30 days. Run in Defender XDR Advanced Hunting.
// **********************
let Lookback = 30d;
let TargetSoftwareNames = dynamic([
    "unifi", "ubiquiti", "sonicwall", "netextender", "f5", "big-ip", "juniper", "junos"
]);
let TargetBinaries = dynamic([
    "unifi.exe", "negui.exe", "neservice.exe", "necli.exe", "swgvc.exe",
    "f5fpclientw.exe", "f5vpn.exe", "f5tsclient.exe", "juniper"
]);
let SuspiciousChildren = dynamic([
    "cmd.exe", "powershell.exe", "pwsh.exe", "whoami.exe", "net.exe",
    "certutil.exe", "bitsadmin.exe", "rundll32.exe", "mshta.exe",
    "sh", "bash", "curl", "wget"
]);
union
(
    DeviceTvmSoftwareVulnerabilities
    | where SoftwareVendor has_any ("ubiquiti", "sonicwall", "f5", "juniper")
        or SoftwareName has_any (TargetSoftwareNames)
    | where VulnerabilitySeverityLevel in~ ("Critical", "High")
    | project Timestamp = datetime(null), DeviceId, DeviceName,
              Kind = "TVM vulnerable CVE",
              Value = strcat(CveId, " (", SoftwareName, " ", SoftwareVersion, ")"),
              Detail = strcat("Severity: ", VulnerabilitySeverityLevel,
                              " | Fix: ", RecommendedSecurityUpdate)
),
(
    DeviceTvmSoftwareInventory
    | where SoftwareVendor has_any ("ubiquiti", "sonicwall", "f5", "juniper")
        or SoftwareName has_any (TargetSoftwareNames)
    | project Timestamp = datetime(null), DeviceId, DeviceName,
              Kind = "Installed software",
              Value = strcat(SoftwareName, " ", SoftwareVersion),
              Detail = strcat("Vendor: ", SoftwareVendor, " | OS: ", OSPlatform)
),
(
    DeviceProcessEvents
    | where Timestamp > ago(Lookback)
    | extend IsEdgeProc =
        FileName in~ (TargetBinaries)
        or (FileName in~ ("java.exe", "javaw.exe", "java") and ProcessCommandLine has "ace.jar")
    | extend IsSuspiciousChild =
        InitiatingProcessFileName in~ (TargetBinaries)
        and FileName in~ (SuspiciousChildren)
    | where IsEdgeProc or IsSuspiciousChild
    | project Timestamp, DeviceId, DeviceName,
              Kind = iff(IsSuspiciousChild, "Suspicious edge/controller child", "Edge/controller process observed"),
              Value = FileName,
              Detail = strcat("Parent: ", InitiatingProcessFileName,
                              " | Account: ", AccountName,
                              " | Cmd: ", ProcessCommandLine)
),
(
    AlertInfo
    | where Timestamp > ago(Lookback)
    | where Title has_any ("UniFi", "Ubiquiti", "SonicWall", "BIG-IP", "F5", "Juniper", "Junos")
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
        or RemoteUrl has_any ("unifi", "sonicwall", "tmui", "big-ip", "junos", "ui.com")
        or (RemotePort == 8443 and RemoteUrl has "unifi")
    | project Timestamp, DeviceId, DeviceName,
              Kind = "Edge management/portal connection",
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
    ConnectedPortals = make_set_if(Value, Kind == "Edge management/portal connection", 15),
    TvmCveCount = countif(Kind == "TVM vulnerable CVE"),
    EdgeProcEvents = countif(Kind == "Edge/controller process observed"),
    SuspiciousChildEvents = countif(Kind == "Suspicious edge/controller child"),
    RelatedAlertEvents = countif(Kind == "Related Defender alert"),
    PortalConnEvents = countif(Kind == "Edge management/portal connection"),
    LastActivity = max(Timestamp),
    ActivityExamples = make_set_if(
        strcat(tostring(Timestamp), " | ", Kind, " | ", Detail),
        Kind in ("Suspicious edge/controller child", "Related Defender alert", "Edge management/portal connection"),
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
| extend IsController = tostring(InstalledVersions) has "unifi" or tostring(ActivityExamples) has "ace.jar"
| extend IsInstalled = array_length(InstalledVersions) > 0 or IsVulnerable
| extend IsActive = EdgeProcEvents > 0 or PortalConnEvents > 0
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
        "1 - Investigate immediately (edge alert or suspicious child)",
    (IsController or IsVulnerable) and IsInternetFacing == true,
        "2 - High priority: internet-facing UniFi controller or vulnerable edge host",
    IsController or (IsVulnerable and ExposureLevel =~ "High"),
        "3 - Elevated: controller host or high-exposure vulnerable device",
    IsVulnerable,
        "4 - Patch: Critical/High edge software CVEs in TVM",
    PortalConnEvents > 0,
        "5 - Edge audit: host accesses UniFi/F5/Juniper/SonicWall portal (verify appliance patching)",
    IsInstalled,
        "6 - Inventory/lifecycle review",
    "7 - Review observed activity"
)
| extend PatchWave = case(
    not(IsInstalled) and not(IsActive), "Investigate only",
    IsController or IsInternetFacing == true, "Wave 1",
    IsVulnerable or ExposureLevel =~ "High", "Wave 2",
    IsActive, "Wave 3",
    "Wave 4"
)
| extend RecommendedActions = strcat_array(array_concat(
    iff(RelatedAlertEvents > 0 or SuspiciousChildEvents > 0,
        dynamic(["Investigate Defender alerts and suspicious child processes immediately"]),
        dynamic([])),
    iff(IsController,
        dynamic(["UniFi Network Controller detected: verify port 8443/8080 is not exposed to public internet and upgrade to latest UniFi Network Application"]),
        dynamic([])),
    iff(PortalConnEvents > 0,
        dynamic(["Audit ConnectedPortals to ensure F5 TMUI, SonicWall SSLVPN/mgmt, and Juniper J-Web are patched and isolated from public WAN"]),
        dynamic([])),
    iff(IsVulnerable,
        dynamic(["Upgrade vulnerable client/controller software per vendor advisory"]),
        dynamic([]))
), "; ")
| project TriagePriority, PatchWave, DeviceName, DeviceId, OSPlatform,
          DeviceCategory, InternetFacing, ExposureLevel, IsController,
          IsVulnerable, MatchedCves, InstalledVersions, ConnectedPortals,
          LegacyOS, RecommendedActions, EdgeProcEvents, SuspiciousChildEvents,
          RelatedAlertEvents, PortalConnEvents, LastActivity,
          DeviceInfoTime, ActivityExamples
| order by TriagePriority asc, PatchWave asc, LastActivity desc
```
