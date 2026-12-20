---
title: "Ivanti (EPM, Connect Secure & Pulse Secure) Exposure & Activity Report"
date: 2026-12-17
queryType: "template"
category: "VPN & Edge"
templatePattern: "Exposure & Triage Priority Report"
lookback: "30d"
summary: "Per-device Defender XDR triage report for Ivanti (38 KEVs: Connect Secure, EPM, EPMM, Pulse Secure) — surfaces Ivanti EPM servers & agents, Pulse/Ivanti VPN clients, suspicious child processes, connected Ivanti gateways, and Wave 1 remediation targets."
platform: ["Defender XDR", "Sentinel"]
tables: ["DeviceTvmSoftwareVulnerabilities", "DeviceTvmSoftwareInventory", "DeviceProcessEvents", "DeviceNetworkEvents", "AlertInfo", "AlertEvidence", "DeviceInfo"]
severity: "critical"
cve: ["Ivanti-KEV"]
mitre: ["T1190", "T1133", "T1059"]
tags: ["kql", "hunting-template", "ivanti", "pulse-secure", "epm", "vpn", "triage-priority", "kev"]
---

Ready-to-run exposure and triage report for **Ivanti** (`Ivanti Endpoint Manager / EPM / LANDESK`, `Ivanti Secure Access / Pulse Secure`, and connections to `Ivanti Connect Secure / Policy Secure / EPMM` gateways). Quickly distinguishes **EPM Core Servers** (highest risk — Wave 1!) from managed endpoints and VPN clients.

## Query — Ivanti-EPM-VPN-Exposure-Report

```kql
// Name: Ivanti-EPM-VPN-Exposure-Report
// Purpose: Per-device report of Ivanti EPM / LANDESK / Pulse Secure / Ivanti
//   Secure Access installations, critical TVM CVEs, agent/client execution,
//   suspicious child spawns, connected Ivanti gateways, and Defender alerts.
// Sources: DeviceTvmSoftwareVulnerabilities, DeviceTvmSoftwareInventory,
//   DeviceProcessEvents, DeviceNetworkEvents, AlertInfo, AlertEvidence,
//   DeviceInfo.
// Output: TriagePriority (1-8), PatchWave (Wave 1-4), LegacyOS, RecommendedActions.
// Lookback: 30 days. Run in Defender XDR Advanced Hunting.
// **********************
let Lookback = 30d;
let TargetSoftwareNames = dynamic([
    "ivanti", "pulse_secure", "landesk", "connect_secure", "endpoint_manager", "mobileiron"
]);
let TargetBinaries = dynamic([
    "pulse.exe", "dsaccessservice.exe", "jamui.exe", "pulsesecureservice.exe",
    "ldinv32.exe", "softmon.exe", "policysync.exe", "vulscan.exe", "brokerconfig.exe"
]);
let SuspiciousChildren = dynamic([
    "cmd.exe", "powershell.exe", "pwsh.exe", "whoami.exe", "net.exe",
    "certutil.exe", "bitsadmin.exe", "rundll32.exe", "mshta.exe",
    "regsvr32.exe", "curl.exe", "sh", "bash"
]);
union
(
    DeviceTvmSoftwareVulnerabilities
    | where SoftwareVendor has_any ("ivanti", "pulse", "landesk", "mobileiron")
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
    | where SoftwareVendor has_any ("ivanti", "pulse", "landesk", "mobileiron")
        or SoftwareName has_any (TargetSoftwareNames)
    | project Timestamp = datetime(null), DeviceId, DeviceName,
              Kind = "Installed software",
              Value = strcat(SoftwareName, " ", SoftwareVersion),
              Detail = strcat("Vendor: ", SoftwareVendor, " | OS: ", OSPlatform)
),
(
    DeviceProcessEvents
    | where Timestamp > ago(Lookback)
    | extend IsIvantiProc = FileName in~ (TargetBinaries)
    | extend IsSuspiciousChild =
        InitiatingProcessFileName in~ (TargetBinaries)
        and FileName in~ (SuspiciousChildren)
    | where IsIvantiProc or IsSuspiciousChild
    | project Timestamp, DeviceId, DeviceName,
              Kind = iff(IsSuspiciousChild, "Suspicious Ivanti child", "Ivanti client/agent observed"),
              Value = FileName,
              Detail = strcat("Parent: ", InitiatingProcessFileName,
                              " | Account: ", AccountName,
                              " | Cmd: ", ProcessCommandLine)
),
(
    AlertInfo
    | where Timestamp > ago(Lookback)
    | where Title has_any ("Ivanti", "Pulse", "Connect Secure", "LANDESK", "MobileIron")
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
    | where InitiatingProcessFileName in~ ("pulse.exe", "dsaccessservice.exe", "pulsesecureservice.exe")
        or RemoteUrl has_any ("ivanti", "pulsesecure", "/dana-na/", "/dana/")
    | project Timestamp, DeviceId, DeviceName,
              Kind = "Ivanti gateway/portal connection",
              Value = strcat(RemoteIP, ":", tostring(RemotePort), iff(isnotempty(RemoteUrl), strcat(" (", RemoteUrl, ")"), "")),
              Detail = strcat("Remote: ", RemoteIP, ":", tostring(RemotePort), " | URL: ", RemoteUrl)
)
| where isnotempty(DeviceId)
| summarize
    ObservedName = take_any(DeviceName),
    MatchedCves = make_set_if(Value, Kind == "TVM vulnerable CVE", 15),
    InstalledVersions = make_set_if(Value, Kind == "Installed software", 15),
    ConnectedGateways = make_set_if(Value, Kind == "Ivanti gateway/portal connection", 15),
    TvmCveCount = countif(Kind == "TVM vulnerable CVE"),
    IvantiProcEvents = countif(Kind == "Ivanti client/agent observed"),
    SuspiciousChildEvents = countif(Kind == "Suspicious Ivanti child"),
    RelatedAlertEvents = countif(Kind == "Related Defender alert"),
    GatewayConnEvents = countif(Kind == "Ivanti gateway/portal connection"),
    LastActivity = max(Timestamp),
    ActivityExamples = make_set_if(
        strcat(tostring(Timestamp), " | ", Kind, " | ", Detail),
        Kind in ("Suspicious Ivanti child", "Related Defender alert", "Ivanti gateway/portal connection"),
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
| extend IsServerRole = DeviceType =~ "Server" or OSPlatform has "Server"
| extend IsInstalled = array_length(InstalledVersions) > 0 or IsVulnerable
| extend IsActive = IvantiProcEvents > 0 or GatewayConnEvents > 0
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
        "1 - Investigate immediately (Ivanti alert or suspicious child)",
    (IsServerRole or IsVulnerable) and IsInternetFacing == true,
        "2 - High priority: internet-facing Ivanti server or vulnerable host",
    IsServerRole and IsInstalled,
        "3 - Elevated: Ivanti EPM / management server role",
    IsVulnerable and ExposureLevel =~ "High",
        "4 - Review: vulnerable Ivanti install, high exposure",
    IsVulnerable,
        "5 - Patch: Critical/High Ivanti CVEs in TVM",
    GatewayConnEvents > 0,
        "6 - Edge audit: Ivanti Connect Secure / Pulse gateway discovered",
    "7 - Inventory/lifecycle review"
)
| extend PatchWave = case(
    not(IsInstalled) and not(IsActive), "Investigate only",
    IsInternetFacing == true or (IsServerRole and IsInstalled), "Wave 1",
    IsVulnerable or ExposureLevel =~ "High", "Wave 2",
    IsActive, "Wave 3",
    "Wave 4"
)
| extend RecommendedActions = strcat_array(array_concat(
    iff(RelatedAlertEvents > 0 or SuspiciousChildEvents > 0,
        dynamic(["Investigate suspicious Ivanti/Pulse child process or Defender alert immediately"]),
        dynamic([])),
    iff(GatewayConnEvents > 0,
        dynamic(["Run Ivanti External Integrity Checker Tool (ICT) on all Connect Secure gateways listed in ConnectedGateways and verify latest patch level"]),
        dynamic([])),
    iff(IsServerRole and IsInstalled,
        dynamic(["Ivanti server role detected: patch EPM/Core in Wave 1 and restrict management ports"]),
        dynamic([])),
    iff(LegacyOS,
        dynamic(["Legacy OS detected: verify support/ESU status and isolate or migrate workload"]),
        dynamic([]))
), "; ")
| project TriagePriority, PatchWave, DeviceName, DeviceId, OSPlatform,
          DeviceType, InternetFacing, ExposureLevel, IsVulnerable,
          MatchedCves, InstalledVersions, ConnectedGateways, LegacyOS,
          RecommendedActions, IvantiProcEvents, SuspiciousChildEvents,
          RelatedAlertEvents, GatewayConnEvents, LastActivity,
          DeviceInfoTime, ActivityExamples
| order by TriagePriority asc, PatchWave asc, LastActivity desc
```
