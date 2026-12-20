---
title: "All-in-One Enterprise VPN, Edge & Remote Access Exposure Report"
date: 2026-12-18
queryType: "template"
category: "VPN & Edge"
templatePattern: "Exposure & Triage Priority Report"
lookback: "30d"
summary: "All-in-one Defender XDR / Sentinel sweep across VPN clients & remote access software (FortiClient, GlobalProtect, Cisco AnyConnect/Secure Client, Ivanti, Citrix, ScreenConnect, AnyDesk, TeamViewer) with dynamic TriageSummary and Top 15 Defender CVEs."
platform: ["Defender XDR", "Sentinel"]
tables: ["DeviceTvmSoftwareVulnerabilities", "DeviceTvmSoftwareInventory", "DeviceProcessEvents", "AlertInfo", "AlertEvidence", "DeviceInfo"]
severity: "critical"
cve: ["VPN-Remote-Access-Exposure"]
mitre: ["T1133", "T1219", "T1190"]
tags: ["kql", "hunting-template", "vpn", "remote-access", "fortinet", "cisco", "palo-alto", "ivanti", "citrix", "rmm", "screenconnect", "anydesk", "teamviewer", "triage-priority"]
builderPreset: "vpn-all"
---

Unified all-in-one inventory and vulnerability triage query spanning **Enterprise VPN clients & remote access tools** (**FortiClient**, **Palo Alto GlobalProtect**, **Cisco AnyConnect / Secure Client**, **Ivanti Connect Secure**, **Citrix Workspace**, **ScreenConnect**, **AnyDesk**, **TeamViewer**, and **Splashtop**). Need just one vendor? Use the dedicated [Fortinet](/hunting/templates/fortinet-forticlient-edge-exposure-report/), [Cisco](/hunting/templates/cisco-secure-client-edge-exposure-report/), [Palo Alto](/hunting/templates/palo-alto-globalprotect-edge-exposure-report/), [Ivanti](/hunting/templates/ivanti-epm-vpn-exposure-report/), [Citrix](/hunting/templates/citrix-workspace-netscaler-exposure-report/), or [RMM & Remote Access](/hunting/templates/rmm-and-remote-access-exposure-report/) templates.

## Query — All-In-One-VPN-Remote-Access-Exposure-Report

```kql
// Name: All-In-One-VPN-Remote-Access-Exposure-Report
// Purpose: Unified per-device VPN & Remote Access exposure report with
//   dynamic TriageSummary and Top 15 Defender TVM CVEs per host.
// Sources: DeviceTvmSoftwareVulnerabilities, DeviceTvmSoftwareInventory,
//   DeviceProcessEvents, AlertInfo, AlertEvidence, DeviceInfo.
// Lookback: 30 days. Run in Defender XDR Advanced Hunting.
// **********************
let Lookback = 30d;
let TargetSoftwareNames = dynamic([
    "forticlient", "globalprotect", "anyconnect", "cisco_secure_client",
    "ivanti", "pulse_secure", "citrix_workspace", "netscaler",
    "screenconnect", "connectwise", "anydesk", "teamviewer", "splashtop", "rustdesk"
]);
let TargetBinaries = dynamic([
    "forticlient.exe", "fortisslvpnclient.exe", "pangpa.exe", "pangps.exe",
    "vpnui.exe", "vpnagent.exe", "csc_ui.exe", "pulse.exe", "receiver.exe",
    "screenconnect.clientservice.exe", "anydesk.exe", "teamviewer.exe", "rustdesk.exe"
]);
let RawHits = union
(
    DeviceTvmSoftwareVulnerabilities
    | where SoftwareName has_any (TargetSoftwareNames)
    | project Timestamp = datetime(null), DeviceId, DeviceName,
              Kind = "TVM vulnerable CVE",
              Value = strcat(CveId, " (", SoftwareName, " ", SoftwareVersion, ")"),
              Severity = VulnerabilitySeverityLevel,
              Detail = strcat(VulnerabilitySeverityLevel, " | Fix: ", RecommendedSecurityUpdate)
),
(
    DeviceTvmSoftwareInventory
    | where SoftwareName has_any (TargetSoftwareNames)
    | project Timestamp = datetime(null), DeviceId, DeviceName,
              Kind = "Installed software",
              Value = strcat(SoftwareName, " ", SoftwareVersion),
              Severity = "",
              Detail = strcat("Vendor: ", SoftwareVendor, " | OS: ", OSPlatform)
),
(
    DeviceProcessEvents
    | where Timestamp > ago(Lookback)
    | where FileName in~ (TargetBinaries)
    | project Timestamp, DeviceId, DeviceName,
              Kind = "Active VPN/Remote Access process",
              Value = FileName,
              Severity = "",
              Detail = strcat("Account: ", AccountName, " | Path: ", FolderPath)
),
(
    AlertInfo
    | where Timestamp > ago(Lookback)
    | where Title has_any ("VPN", "Forti", "GlobalProtect", "AnyConnect", "Ivanti", "Citrix", "ScreenConnect", "AnyDesk", "Remote Monitoring")
    | project AlertId, AlertTime = Timestamp, Title, Severity
    | join kind=inner (AlertEvidence | where Timestamp > ago(Lookback) and isnotempty(DeviceId) | summarize by AlertId, DeviceId) on AlertId
    | project Timestamp = AlertTime, DeviceId, DeviceName = "", Kind = "Related Defender alert", Value = Title, Severity, Detail = strcat("Alert: ", AlertId)
)
| where isnotempty(DeviceId);
let CandidateDevices = materialize(RawHits | distinct DeviceId);
let TopDeviceCves = DeviceTvmSoftwareVulnerabilities
    | where DeviceId in (CandidateDevices)
    | extend SevRank = case(VulnerabilitySeverityLevel =~ "Critical", 1, VulnerabilitySeverityLevel =~ "High", 2, 3)
    | order by DeviceId asc, SevRank asc, CvssScore desc
    | summarize TopCves = make_set(strcat(CveId, " [", VulnerabilitySeverityLevel, " ", SoftwareName, "]"), 15), CriticalHighCveCount = countif(VulnerabilitySeverityLevel in~ ("Critical", "High")) by DeviceId;
RawHits
| summarize
    ObservedName = take_any(DeviceName),
    MatchedCves = make_set_if(Value, Kind == "TVM vulnerable CVE", 15),
    InstalledVersions = make_set_if(Value, Kind == "Installed software", 15),
    TargetCveCount = countif(Kind == "TVM vulnerable CVE" and Severity in~ ("Critical", "High")),
    ActiveProcEvents = countif(Kind == "Active VPN/Remote Access process"),
    RelatedAlertEvents = countif(Kind == "Related Defender alert"),
    ActiveAlerts = make_set_if(Value, Kind == "Related Defender alert", 10),
    LastActivity = max(Timestamp)
  by DeviceId
| join kind=leftouter TopDeviceCves on DeviceId
| join kind=leftouter (
    DeviceInfo | where Timestamp > ago(Lookback) | summarize arg_max(Timestamp, *) by DeviceId
    | project DeviceId, InventoryName = DeviceName, OSPlatform, OSVersionInfo, DeviceCategory, IsInternetFacing, ExposureLevel
) on DeviceId
| extend DeviceName = coalesce(InventoryName, ObservedName, DeviceId),
         CriticalHighCveCount = coalesce(CriticalHighCveCount, 0),
         IsVulnerable = TargetCveCount > 0,
         InternetFacing = case(isnull(IsInternetFacing), "Unknown", IsInternetFacing == true, "Yes", "No"),
         LegacyOS = OSPlatform in~ ("WindowsServer2012", "WindowsServer2012R2", "WindowsServer2008", "WindowsServer2008R2")
| extend TriagePriority = case(
    RelatedAlertEvents > 0, "1 - CRITICAL: Active VPN/Remote Access Defender alert",
    IsVulnerable and IsInternetFacing == true, "2 - URGENT PATCH: Internet-facing vulnerable VPN/Remote Access host",
    IsVulnerable, "3 - PATCH: Critical/High VPN/Remote Access CVEs in TVM",
    ActiveProcEvents > 0, "4 - AUDIT: Active VPN or remote access client observed",
    "5 - Inventory/lifecycle review"
)
| extend TriageSummary = strcat(
    case(RelatedAlertEvents > 0, "Critical investigate", IsVulnerable and IsInternetFacing == true, "Urgent patch", IsVulnerable, "Patch required", "Audit"),
    ": ",
    strcat_array(array_concat(
        iff(IsInternetFacing == true, dynamic(["internet exposed"]), dynamic([])),
        iff(LegacyOS, dynamic([strcat("outdated OS (", OSPlatform, ")")]), dynamic([])),
        iff(TargetCveCount > 0, dynamic([strcat(tostring(TargetCveCount), " critical/high VPN/RMM CVEs")]), dynamic([])),
        iff(CriticalHighCveCount > 0, dynamic([strcat(tostring(CriticalHighCveCount), " total device critical/high CVEs")]), dynamic([])),
        iff(RelatedAlertEvents > 0, dynamic([strcat(tostring(RelatedAlertEvents), " active alert(s)")]), dynamic([]))
    ), ", ")
)
| project TriagePriority, TriageSummary, DeviceName, DeviceId, OSPlatform, OSVersionInfo, InternetFacing, ExposureLevel, LegacyOS, InstalledVersions, MatchedCves, TopCves, ActiveAlerts, LastActivity
| order by TriagePriority asc, CriticalHighCveCount desc
```
