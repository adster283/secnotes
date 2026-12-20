---
title: "Cisco (Secure Client, AnyConnect & ASA/FTD Edge) Exposure & Activity Report"
date: 2026-12-17
queryType: "template"
category: "VPN & Edge"
templatePattern: "Exposure & Triage Priority Report"
lookback: "30d"
summary: "Per-device Defender XDR triage report for Cisco (#2 all-time KEV vendor: ASA/FTD, IOS-XE, Secure Client/AnyConnect) — tracks vulnerable Cisco software, VPN agent execution, suspicious children, and every Cisco ASA/FTD/VPN gateway IP contacted by endpoints."
platform: ["Defender XDR", "Sentinel"]
tables: ["DeviceTvmSoftwareVulnerabilities", "DeviceTvmSoftwareInventory", "DeviceProcessEvents", "DeviceNetworkEvents", "AlertInfo", "AlertEvidence", "DeviceInfo"]
severity: "critical"
cve: ["CVE-2026-131524", "Cisco-ASA-AnyConnect-KEV"]
mitre: ["T1190", "T1133", "T1078"]
tags: ["kql", "hunting-template", "cisco", "asa", "ftd", "anyconnect", "vpn", "triage-priority", "kev"]
---

Ready-to-run exposure and triage report for **Cisco** (#2 most frequently exploited KEV vendor overall, including Cisco Secure Firewall ASA/FTD, IOS-XE, and Secure Client/AnyConnect). Surfaces vulnerable endpoint installations, suspicious VPN client child processes, AND extracts the exact list of **Cisco VPN/ASA/FTD gateway IPs & hostnames** actively used by your estate so you can audit edge patch status immediately.

## Query — Cisco-Secure-Client-Edge-Exposure-Report

```kql
// Name: Cisco-Secure-Client-Edge-Exposure-Report
// Purpose: Per-device report of Cisco Secure Client / AnyConnect / Webex
//   installations, critical TVM CVEs, VPN client execution, suspicious child
//   spawns, connected Cisco ASA/FTD/VPN gateways, and Defender alerts.
// Sources: DeviceTvmSoftwareVulnerabilities, DeviceTvmSoftwareInventory,
//   DeviceProcessEvents, DeviceNetworkEvents, AlertInfo, AlertEvidence,
//   DeviceInfo.
// Output: TriagePriority (1-8), PatchWave (Wave 1-4), LegacyOS, RecommendedActions.
// Lookback: 30 days. Run in Defender XDR Advanced Hunting.
// **********************
let Lookback = 30d;
let TargetSoftwareNames = dynamic([
    "anyconnect", "cisco_secure_client", "cisco", "umbrella", "jabber", "webex"
]);
let TargetBinaries = dynamic([
    "vpnagent.exe", "vpnui.exe", "csc_vpnagent.exe", "csc_ui.exe",
    "aciseagent.exe", "vpncli.exe", "vpnagentd"
]);
let SuspiciousChildren = dynamic([
    "cmd.exe", "powershell.exe", "pwsh.exe", "whoami.exe", "certutil.exe",
    "bitsadmin.exe", "rundll32.exe", "mshta.exe", "regsvr32.exe",
    "sh", "bash", "curl", "wget"
]);
union
(
    DeviceTvmSoftwareVulnerabilities
    | where SoftwareVendor has "cisco" or SoftwareName has_any (TargetSoftwareNames)
    | where VulnerabilitySeverityLevel in~ ("Critical", "High")
    | project Timestamp = datetime(null), DeviceId, DeviceName,
              Kind = "TVM vulnerable CVE",
              Value = strcat(CveId, " (", SoftwareName, " ", SoftwareVersion, ")"),
              Detail = strcat("Severity: ", VulnerabilitySeverityLevel,
                              " | Fix: ", RecommendedSecurityUpdate)
),
(
    DeviceTvmSoftwareInventory
    | where SoftwareVendor has "cisco" or SoftwareName has_any (TargetSoftwareNames)
    | project Timestamp = datetime(null), DeviceId, DeviceName,
              Kind = "Installed software",
              Value = strcat(SoftwareName, " ", SoftwareVersion),
              Detail = strcat("Vendor: ", SoftwareVendor, " | OS: ", OSPlatform)
),
(
    DeviceProcessEvents
    | where Timestamp > ago(Lookback)
    | extend IsCiscoProc = FileName in~ (TargetBinaries)
    | extend IsSuspiciousChild =
        InitiatingProcessFileName in~ (TargetBinaries)
        and FileName in~ (SuspiciousChildren)
    | where IsCiscoProc or IsSuspiciousChild
    | project Timestamp, DeviceId, DeviceName,
              Kind = iff(IsSuspiciousChild, "Suspicious Cisco child", "Cisco VPN client observed"),
              Value = FileName,
              Detail = strcat("Parent: ", InitiatingProcessFileName,
                              " | Account: ", AccountName,
                              " | Cmd: ", ProcessCommandLine)
),
(
    AlertInfo
    | where Timestamp > ago(Lookback)
    | where Title has_any ("Cisco", "AnyConnect", "ASA", "FTD", "VPN")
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
    | where InitiatingProcessFileName in~ (TargetBinaries)
    | where ActionType == "ConnectionSuccess"
    | where RemoteIPType == "Public"
    | project Timestamp, DeviceId, DeviceName,
              Kind = "Cisco VPN gateway connection",
              Value = strcat(RemoteIP, ":", tostring(RemotePort), iff(isnotempty(RemoteUrl), strcat(" (", RemoteUrl, ")"), "")),
              Detail = strcat("Remote: ", RemoteIP, ":", tostring(RemotePort), " | URL: ", RemoteUrl)
)
| where isnotempty(DeviceId)
| summarize
    ObservedName = take_any(DeviceName),
    MatchedCves = make_set_if(Value, Kind == "TVM vulnerable CVE", 15),
    InstalledVersions = make_set_if(Value, Kind == "Installed software", 15),
    ConnectedGateways = make_set_if(Value, Kind == "Cisco VPN gateway connection", 15),
    TvmCveCount = countif(Kind == "TVM vulnerable CVE"),
    CiscoProcEvents = countif(Kind == "Cisco VPN client observed"),
    SuspiciousChildEvents = countif(Kind == "Suspicious Cisco child"),
    RelatedAlertEvents = countif(Kind == "Related Defender alert"),
    GatewayConnEvents = countif(Kind == "Cisco VPN gateway connection"),
    LastActivity = max(Timestamp),
    ActivityExamples = make_set_if(
        strcat(tostring(Timestamp), " | ", Kind, " | ", Detail),
        Kind in ("Suspicious Cisco child", "Related Defender alert", "Cisco VPN gateway connection"),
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
| extend IsActive = CiscoProcEvents > 0 or GatewayConnEvents > 0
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
        "1 - Investigate immediately (Cisco alert or suspicious VPN child)",
    IsVulnerable and IsInternetFacing == true,
        "2 - High priority: vulnerable Cisco software on internet-facing host",
    IsVulnerable and ExposureLevel =~ "High",
        "3 - Elevated: vulnerable Cisco client, high exposure",
    IsVulnerable,
        "4 - Patch: Critical/High Cisco CVEs in TVM",
    GatewayConnEvents > 0,
        "5 - Edge audit: active Cisco VPN gateway discovered (verify ASA/FTD patch level)",
    IsInstalled,
        "6 - Inventory/lifecycle review",
    "7 - Review observed Cisco activity"
)
| extend PatchWave = case(
    not(IsInstalled) and not(IsActive), "Investigate only",
    IsInternetFacing == true and (IsVulnerable or IsInstalled), "Wave 1",
    IsVulnerable or ExposureLevel =~ "High", "Wave 2",
    IsActive, "Wave 3",
    "Wave 4"
)
| extend RecommendedActions = strcat_array(array_concat(
    iff(RelatedAlertEvents > 0 or SuspiciousChildEvents > 0,
        dynamic(["Investigate suspicious Cisco VPN child process or Defender alert in ActivityExamples"]),
        dynamic([])),
    iff(GatewayConnEvents > 0,
        dynamic(["Audit every ASA/FTD/VPN headend listed in ConnectedGateways against latest Cisco PSIRT advisories and inspect AAA/local VPN sessions"]),
        dynamic([])),
    iff(IsVulnerable,
        dynamic(["Deploy patched Cisco Secure Client / AnyConnect build from TVM remediation guidance"]),
        dynamic([])),
    iff(LegacyOS,
        dynamic(["Legacy OS detected: verify support/ESU status and isolate or migrate workload"]),
        dynamic([]))
), "; ")
| project TriagePriority, PatchWave, DeviceName, DeviceId, OSPlatform,
          DeviceCategory, InternetFacing, ExposureLevel, IsVulnerable,
          MatchedCves, InstalledVersions, ConnectedGateways, LegacyOS,
          RecommendedActions, CiscoProcEvents, SuspiciousChildEvents,
          RelatedAlertEvents, GatewayConnEvents, LastActivity,
          DeviceInfoTime, ActivityExamples
| order by TriagePriority asc, PatchWave asc, LastActivity desc
```
