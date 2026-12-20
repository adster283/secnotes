---
title: "Fortinet (FortiClient, FortiClient EMS & Edge Portal) Exposure & Activity Report"
date: 2026-12-17
queryType: "template"
category: "VPN & Edge"
templatePattern: "Exposure & Triage Priority Report"
lookback: "30d"
summary: "Per-device Defender XDR report for Fortinet (#4 KEV vendor in 2025–2026: FortiOS, FortiWeb, FortiClient EMS) — correlates endpoint FortiClient/EMS installs, TVM CVEs, suspicious VPN child spawns, and endpoints connecting to Fortinet edge/admin portals."
platform: ["Defender XDR", "Sentinel"]
tables: ["DeviceTvmSoftwareVulnerabilities", "DeviceTvmSoftwareInventory", "DeviceProcessEvents", "DeviceNetworkEvents", "AlertInfo", "AlertEvidence", "DeviceInfo"]
severity: "critical"
cve: ["CVE-2026-142383", "Fortinet-KEV"]
mitre: ["T1190", "T1133", "T1078"]
tags: ["kql", "hunting-template", "fortinet", "fortigate", "fortiweb", "forticlient", "vpn", "triage-priority", "kev"]
---

Ready-to-run exposure and triage report for **Fortinet** (`FortiClient`, `FortiClient EMS`, plus endpoint telemetry revealing internal/external **FortiGate / FortiWeb / FortiManager** portals). Even when Fortinet edge appliances don't run Defender directly, this query immediately surfaces:
1. All Windows/Linux hosts running **FortiClient / FortiClient EMS** and their vulnerable TVM CVEs.
2. Which **admin workstations and jump hosts** are managing or connecting to Fortinet gateways/FortiWeb consoles (critical when auditing for rogue backdoor admin accounts like in `CVE-2026-142383`).

## Query — Fortinet-Exposure-and-Activity-Report

```kql
// Name: Fortinet-Exposure-and-Activity-Report
// Purpose: Per-device report of Fortinet FortiClient / EMS installations,
//   TVM CVEs, VPN client execution, suspicious child spawns, endpoints
//   accessing Fortinet portals/gateways, and related Defender alerts.
// Sources: DeviceTvmSoftwareVulnerabilities, DeviceTvmSoftwareInventory,
//   DeviceProcessEvents, DeviceNetworkEvents, AlertInfo, AlertEvidence,
//   DeviceInfo.
// Output: TriagePriority (1-8), PatchWave (Wave 1-4), LegacyOS, RecommendedActions.
// Lookback: 30 days. Run in Defender XDR Advanced Hunting.
// **********************
let Lookback = 30d;
let TargetSoftwareNames = dynamic([
    "forticlient", "fortinet", "fortiems", "fortissl", "fortiedr", "fortiweb"
]);
let TargetBinaries = dynamic([
    "forticlient.exe", "fortitray.exe", "fortisslvpndaemon.exe",
    "fortiesnac.exe", "fcappdb.exe", "fcems.exe", "fortivpn"
]);
let SuspiciousChildren = dynamic([
    "cmd.exe", "powershell.exe", "pwsh.exe", "whoami.exe", "net.exe",
    "certutil.exe", "bitsadmin.exe", "rundll32.exe", "mshta.exe",
    "sh", "bash", "curl", "wget"
]);
union
(
    DeviceTvmSoftwareVulnerabilities
    | where SoftwareVendor has "fortinet" or SoftwareName has_any (TargetSoftwareNames)
    | where VulnerabilitySeverityLevel in~ ("Critical", "High")
    | project Timestamp = datetime(null), DeviceId, DeviceName,
              Kind = "TVM vulnerable CVE",
              Value = strcat(CveId, " (", SoftwareName, " ", SoftwareVersion, ")"),
              Detail = strcat("Severity: ", VulnerabilitySeverityLevel,
                              " | Fix: ", RecommendedSecurityUpdate)
),
(
    DeviceTvmSoftwareInventory
    | where SoftwareVendor has "fortinet" or SoftwareName has_any (TargetSoftwareNames)
    | project Timestamp = datetime(null), DeviceId, DeviceName,
              Kind = "Installed software",
              Value = strcat(SoftwareName, " ", SoftwareVersion),
              Detail = strcat("Vendor: ", SoftwareVendor, " | OS: ", OSPlatform)
),
(
    DeviceProcessEvents
    | where Timestamp > ago(Lookback)
    | extend IsFortiProc = FileName in~ (TargetBinaries)
    | extend IsSuspiciousChild =
        InitiatingProcessFileName in~ (TargetBinaries)
        and FileName in~ (SuspiciousChildren)
    | where IsFortiProc or IsSuspiciousChild
    | project Timestamp, DeviceId, DeviceName,
              Kind = iff(IsSuspiciousChild, "Suspicious Fortinet child", "Fortinet client observed"),
              Value = FileName,
              Detail = strcat("Parent: ", InitiatingProcessFileName,
                              " | Account: ", AccountName,
                              " | Cmd: ", ProcessCommandLine)
),
(
    AlertInfo
    | where Timestamp > ago(Lookback)
    | where Title has_any ("Fortinet", "FortiGate", "FortiWeb", "FortiClient", "FortiOS", "SSL VPN")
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
        or RemoteUrl has_any ("fortiweb", "fortigate", "fortimanager", "fortianalyzer", "fortiems")
    | project Timestamp, DeviceId, DeviceName,
              Kind = "Fortinet gateway/portal connection",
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
    ConnectedGateways = make_set_if(Value, Kind == "Fortinet gateway/portal connection", 15),
    TvmCveCount = countif(Kind == "TVM vulnerable CVE"),
    FortiProcEvents = countif(Kind == "Fortinet client observed"),
    SuspiciousChildEvents = countif(Kind == "Suspicious Fortinet child"),
    RelatedAlertEvents = countif(Kind == "Related Defender alert"),
    GatewayConnEvents = countif(Kind == "Fortinet gateway/portal connection"),
    LastActivity = max(Timestamp),
    ActivityExamples = make_set_if(
        strcat(tostring(Timestamp), " | ", Kind, " | ", Detail),
        Kind in ("Suspicious Fortinet child", "Related Defender alert", "Fortinet gateway/portal connection"),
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
| extend IsEmsServer = tostring(InstalledVersions) has "ems"
| extend IsInstalled = array_length(InstalledVersions) > 0 or IsVulnerable
| extend IsActive = FortiProcEvents > 0 or GatewayConnEvents > 0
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
        "1 - Investigate immediately (Fortinet alert or suspicious child)",
    (IsEmsServer or IsVulnerable) and IsInternetFacing == true,
        "2 - High priority: internet-facing FortiClient EMS / vulnerable host",
    IsEmsServer or (IsVulnerable and ExposureLevel =~ "High"),
        "3 - Elevated: FortiClient EMS server or high-exposure vulnerable host",
    IsVulnerable,
        "4 - Patch: Critical/High Fortinet CVEs in TVM",
    GatewayConnEvents > 0,
        "5 - Edge audit: endpoint connects to Fortinet gateway/portal (check ConnectedGateways)",
    IsInstalled,
        "6 - Inventory/lifecycle review",
    "7 - Review observed Fortinet activity"
)
| extend PatchWave = case(
    not(IsInstalled) and not(IsActive), "Investigate only",
    IsEmsServer or IsInternetFacing == true, "Wave 1",
    IsVulnerable or ExposureLevel =~ "High", "Wave 2",
    IsActive, "Wave 3",
    "Wave 4"
)
| extend RecommendedActions = strcat_array(array_concat(
    iff(RelatedAlertEvents > 0 or SuspiciousChildEvents > 0,
        dynamic(["Investigate related Defender alerts and suspicious child processes immediately"]),
        dynamic([])),
    iff(IsEmsServer,
        dynamic(["FortiClient EMS management server detected: patch in Wave 1 and restrict management UI from public internet"]),
        dynamic([])),
    iff(GatewayConnEvents > 0,
        dynamic(["Review ConnectedGateways to verify all FortiGate/FortiWeb appliances are patched, audit local admin accounts for backdoors, and rotate VPN/admin credentials"]),
        dynamic([])),
    iff(IsVulnerable,
        dynamic(["Upgrade FortiClient / EMS to fixed build per Fortinet PSIRT advisory"]),
        dynamic([])),
    iff(LegacyOS,
        dynamic(["Legacy OS detected: verify support/ESU status and isolate or migrate workload"]),
        dynamic([]))
), "; ")
| project TriagePriority, PatchWave, DeviceName, DeviceId, OSPlatform,
          DeviceCategory, InternetFacing, ExposureLevel, IsEmsServer,
          IsVulnerable, MatchedCves, InstalledVersions, ConnectedGateways,
          LegacyOS, RecommendedActions, FortiProcEvents, SuspiciousChildEvents,
          RelatedAlertEvents, GatewayConnEvents, LastActivity,
          DeviceInfoTime, ActivityExamples
| order by TriagePriority asc, PatchWave asc, LastActivity desc
```
