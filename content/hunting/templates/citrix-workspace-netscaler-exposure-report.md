---
title: "Citrix (Workspace, VDA, Session Recording & NetScaler) Exposure & Activity Report"
date: 2026-12-17
queryType: "template"
category: "VPN & Edge"
templatePattern: "Exposure & Triage Priority Report"
lookback: "30d"
summary: "Per-device Defender XDR triage report for Citrix (27 KEVs: NetScaler ADC/Gateway, Session Recording, Workspace, Virtual Apps) — flags Citrix server roles, vulnerable installs, suspicious child spawns, and discovered NetScaler gateway endpoints."
platform: ["Defender XDR", "Sentinel"]
tables: ["DeviceTvmSoftwareVulnerabilities", "DeviceTvmSoftwareInventory", "DeviceProcessEvents", "DeviceNetworkEvents", "AlertInfo", "AlertEvidence", "DeviceInfo"]
severity: "critical"
cve: ["Citrix-NetScaler-KEV"]
mitre: ["T1190", "T1133", "T1059"]
tags: ["kql", "hunting-template", "citrix", "netscaler", "vda", "session-recording", "triage-priority", "kev"]
---

Ready-to-run exposure and triage report for **Citrix** (`Citrix NetScaler / ADC`, `Citrix Session Recording`, `Citrix Virtual Delivery Agent / VDA`, and `Citrix Workspace / Receiver`). Automatically separates **Citrix Infrastructure Servers** (Delivery Controllers, StoreFront, Session Recording — Wave 1!) from endpoint Workspace clients while cataloging connected NetScaler gateways.

## Query — Citrix-Exposure-and-Activity-Report

```kql
// Name: Citrix-Exposure-and-Activity-Report
// Purpose: Per-device report of Citrix Workspace / VDA / StoreFront / Session
//   Recording installations, critical TVM CVEs, process activity, suspicious
//   child spawns, connected NetScaler gateways, and related Defender alerts.
// Sources: DeviceTvmSoftwareVulnerabilities, DeviceTvmSoftwareInventory,
//   DeviceProcessEvents, DeviceNetworkEvents, AlertInfo, AlertEvidence,
//   DeviceInfo.
// Output: TriagePriority (1-8), PatchWave (Wave 1-4), LegacyOS, RecommendedActions.
// Lookback: 30 days. Run in Defender XDR Advanced Hunting.
// **********************
let Lookback = 30d;
let TargetSoftwareNames = dynamic([
    "citrix", "netscaler", "workspace", "session_recording", "storefront", "xenapp", "xendesktop"
]);
let TargetBinaries = dynamic([
    "wfica32.exe", "concentr.exe", "cdviewer.exe", "selfservice.exe",
    "brokerservice.exe", "ssrecstorage.exe", "ssrecagent.exe", "ssrecplayer.exe",
    "ctxsession.exe", "nsload.exe"
]);
let SuspiciousChildren = dynamic([
    "cmd.exe", "powershell.exe", "pwsh.exe", "whoami.exe", "net.exe",
    "certutil.exe", "bitsadmin.exe", "rundll32.exe", "mshta.exe",
    "regsvr32.exe", "curl.exe", "sh", "bash"
]);
union
(
    DeviceTvmSoftwareVulnerabilities
    | where SoftwareVendor has_any ("citrix", "cloud_software_group")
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
    | where SoftwareVendor has_any ("citrix", "cloud_software_group")
        or SoftwareName has_any (TargetSoftwareNames)
    | project Timestamp = datetime(null), DeviceId, DeviceName,
              Kind = "Installed software",
              Value = strcat(SoftwareName, " ", SoftwareVersion),
              Detail = strcat("Vendor: ", SoftwareVendor, " | OS: ", OSPlatform)
),
(
    DeviceProcessEvents
    | where Timestamp > ago(Lookback)
    | extend IsCitrixProc = FileName in~ (TargetBinaries)
    | extend IsSuspiciousChild =
        InitiatingProcessFileName in~ (TargetBinaries)
        and FileName in~ (SuspiciousChildren)
    | where IsCitrixProc or IsSuspiciousChild
    | project Timestamp, DeviceId, DeviceName,
              Kind = iff(IsSuspiciousChild, "Suspicious Citrix child", "Citrix process observed"),
              Value = FileName,
              Detail = strcat("Parent: ", InitiatingProcessFileName,
                              " | Account: ", AccountName,
                              " | Cmd: ", ProcessCommandLine)
),
(
    AlertInfo
    | where Timestamp > ago(Lookback)
    | where Title has_any ("Citrix", "NetScaler", "CitrixBleed", "StoreFront")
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
    | where InitiatingProcessFileName in~ ("wfica32.exe", "selfservice.exe")
        or RemoteUrl has_any ("netscaler", "/vpn/index.html", "/logon/LogonPoint/", "citrix")
    | project Timestamp, DeviceId, DeviceName,
              Kind = "Citrix/NetScaler gateway connection",
              Value = strcat(RemoteIP, ":", tostring(RemotePort), iff(isnotempty(RemoteUrl), strcat(" (", RemoteUrl, ")"), "")),
              Detail = strcat("Remote: ", RemoteIP, ":", tostring(RemotePort), " | URL: ", RemoteUrl)
)
| where isnotempty(DeviceId)
| summarize
    ObservedName = take_any(DeviceName),
    MatchedCves = make_set_if(Value, Kind == "TVM vulnerable CVE", 15),
    InstalledVersions = make_set_if(Value, Kind == "Installed software", 15),
    ConnectedGateways = make_set_if(Value, Kind == "Citrix/NetScaler gateway connection", 15),
    TvmCveCount = countif(Kind == "TVM vulnerable CVE"),
    CitrixProcEvents = countif(Kind == "Citrix process observed"),
    SuspiciousChildEvents = countif(Kind == "Suspicious Citrix child"),
    RelatedAlertEvents = countif(Kind == "Related Defender alert"),
    GatewayConnEvents = countif(Kind == "Citrix/NetScaler gateway connection"),
    LastActivity = max(Timestamp),
    ActivityExamples = make_set_if(
        strcat(tostring(Timestamp), " | ", Kind, " | ", Detail),
        Kind in ("Suspicious Citrix child", "Related Defender alert", "Citrix/NetScaler gateway connection"),
        20
    )
  by DeviceId
| join kind=leftouter (
    DeviceInfo
    | where Timestamp > ago(Lookback)
    | summarize arg_max(Timestamp, *) by DeviceId
    | project DeviceId, InventoryName = DeviceName, OSPlatform,
              DeviceCategory, DeviceType, IsInternetFacing, ExposureLevel,
              OnboardingStatus, DeviceInfoTime = Timestamp
) on DeviceId
| extend DeviceName = coalesce(InventoryName, ObservedName, DeviceId)
| extend IsVulnerable = TvmCveCount > 0
| extend IsInfraServer = DeviceType =~ "Server" or tostring(InstalledVersions) has_any ("session_recording", "storefront", "delivery_controller")
| extend IsInstalled = array_length(InstalledVersions) > 0 or IsVulnerable
| extend IsActive = CitrixProcEvents > 0 or GatewayConnEvents > 0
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
        "1 - Investigate immediately (Citrix alert or suspicious child)",
    (IsInfraServer or IsVulnerable) and IsInternetFacing == true,
        "2 - High priority: internet-facing Citrix server / vulnerable host",
    IsInfraServer and IsInstalled,
        "3 - Elevated: Citrix infrastructure role (StoreFront / Session Recording / VDA)",
    IsVulnerable and ExposureLevel =~ "High",
        "4 - Review: vulnerable Citrix client, high exposure",
    IsVulnerable,
        "5 - Patch: Critical/High Citrix CVEs in TVM",
    GatewayConnEvents > 0,
        "6 - Edge audit: NetScaler/Citrix gateway discovered (verify ADC firmware & kill active sessions post-patch)",
    "7 - Inventory/lifecycle review"
)
| extend PatchWave = case(
    not(IsInstalled) and not(IsActive), "Investigate only",
    IsInternetFacing == true or (IsInfraServer and IsInstalled), "Wave 1",
    IsVulnerable or ExposureLevel =~ "High", "Wave 2",
    IsActive, "Wave 3",
    "Wave 4"
)
| extend RecommendedActions = strcat_array(array_concat(
    iff(RelatedAlertEvents > 0 or SuspiciousChildEvents > 0,
        dynamic(["Investigate suspicious Citrix child shell or Defender alert immediately"]),
        dynamic([])),
    iff(GatewayConnEvents > 0,
        dynamic(["Verify NetScaler ADC/Gateway appliances in ConnectedGateways are patched AND terminate all active ICA/AAA sessions after patching"]),
        dynamic([])),
    iff(IsVulnerable,
        dynamic(["Patch Citrix Workspace / Session Recording / VDA per Cloud Software Group advisory"]),
        dynamic([])),
    iff(LegacyOS,
        dynamic(["Legacy OS detected: verify ESU status and isolate or migrate server"]),
        dynamic([]))
), "; ")
| project TriagePriority, PatchWave, DeviceName, DeviceId, OSPlatform,
          DeviceType, InternetFacing, ExposureLevel, IsInfraServer,
          IsVulnerable, MatchedCves, InstalledVersions, ConnectedGateways,
          LegacyOS, RecommendedActions, CitrixProcEvents, SuspiciousChildEvents,
          RelatedAlertEvents, GatewayConnEvents, LastActivity,
          DeviceInfoTime, ActivityExamples
| order by TriagePriority asc, PatchWave asc, LastActivity desc
```
