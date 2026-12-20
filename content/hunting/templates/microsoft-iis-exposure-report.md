---
title: "Microsoft IIS Web Server Exposure & Webshell Report"
date: 2026-12-18
queryType: "template"
category: "Web & App Servers"
templatePattern: "Exposure & Triage Priority Report"
lookback: "30d"
summary: "Dedicated Microsoft IIS (w3wp.exe) exposure & webshell report correlating TVM CVEs, installed IIS/HTTP.sys versions, suspicious worker child spawns, active alerts, dynamic TriageSummary, and Top 15 device CVEs."
platform: ["Defender XDR", "Sentinel"]
tables: ["DeviceTvmSoftwareVulnerabilities", "DeviceTvmSoftwareInventory", "DeviceProcessEvents", "AlertInfo", "AlertEvidence", "DeviceInfo"]
severity: "high"
cve: ["IIS-Exposure"]
mitre: ["T1190", "T1505.003", "T1059.001"]
tags: ["kql", "hunting-template", "iis", "microsoft", "w3wp", "web-hosting", "web-server", "webshell", "triage-priority"]
builderPreset: "iis"
---

Dedicated **Microsoft IIS** exposure and webshell triage report focused specifically on `w3wp.exe`, `inetinfo.exe`, IIS modules, and ASP.NET worker spawns — outputting a plain-English `TriageSummary` and Top 15 Defender CVEs per host.

## Query — Microsoft-IIS-Exposure-Report

```kql
// Name: Microsoft-IIS-Exposure-Report
// Purpose: Dedicated Microsoft IIS exposure, version, webshell spawn & alert report.
// Sources: DeviceTvmSoftwareVulnerabilities, DeviceTvmSoftwareInventory,
//   DeviceProcessEvents, AlertInfo, AlertEvidence, DeviceInfo.
// Lookback: 30 days. Run in Defender XDR Advanced Hunting.
// **********************
let Lookback = 30d;
let TargetSoftwareNames = dynamic(["iis", "internet_information_services", "iis_express", "url_rewrite"]);
let TargetBinaries = dynamic(["w3wp.exe", "inetinfo.exe", "iisexpress.exe"]);
let SuspiciousChildren = dynamic([
    "cmd.exe", "powershell.exe", "pwsh.exe", "whoami.exe", "net.exe", "net1.exe",
    "certutil.exe", "bitsadmin.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "nltest.exe"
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
    | extend IsIisProc = FileName in~ (TargetBinaries)
    | extend IsWebshellSpawn = InitiatingProcessFileName in~ (TargetBinaries) and FileName in~ (SuspiciousChildren)
    | where IsIisProc or IsWebshellSpawn
    | project Timestamp, DeviceId, DeviceName,
              Kind = iff(IsWebshellSpawn, "Suspicious IIS child shell", "Active IIS worker"),
              Value = FileName,
              Severity = iff(IsWebshellSpawn, "Critical", ""),
              Detail = strcat("Parent: ", InitiatingProcessFileName, " | Account: ", AccountName, " | Cmd: ", substring(ProcessCommandLine, 0, 200))
),
(
    AlertInfo
    | where Timestamp > ago(Lookback)
    | where Title has_any ("IIS", "w3wp", "Webshell", "ASP.NET")
    | project AlertId, AlertTime = Timestamp, Title, Severity
    | join kind=inner (AlertEvidence | where Timestamp > ago(Lookback) and isnotempty(DeviceId) | summarize by AlertId, DeviceId) on AlertId
    | project Timestamp = AlertTime, DeviceId, DeviceName = "",
              Kind = "Related Defender alert", Value = Title, Severity,
              Detail = strcat("Alert: ", AlertId, " | Severity: ", Severity)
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
    ActiveProcEvents = countif(Kind == "Active IIS worker"),
    SuspiciousChildEvents = countif(Kind == "Suspicious IIS child shell"),
    RelatedAlertEvents = countif(Kind == "Related Defender alert"),
    ActiveAlerts = make_set_if(Value, Kind == "Related Defender alert", 10),
    LastActivity = max(Timestamp),
    ActivityExamples = make_set_if(strcat(tostring(Timestamp), " | ", Kind, " | ", Detail), Kind != "Active IIS worker", 15)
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
    SuspiciousChildEvents > 0 or RelatedAlertEvents > 0, "1 - CRITICAL: Suspicious w3wp.exe child shell or IIS alert",
    IsVulnerable and IsInternetFacing == true, "2 - URGENT PATCH: Internet-facing vulnerable IIS host",
    IsVulnerable or (ActiveProcEvents > 0 and LegacyOS), "3 - ELEVATED: Vulnerable or legacy OS IIS host",
    ActiveProcEvents > 0 and IsInternetFacing == true, "4 - AUDIT: Internet-facing active IIS server",
    "5 - Inventory/lifecycle review"
)
| extend TriageSummary = strcat(
    case(SuspiciousChildEvents > 0 or RelatedAlertEvents > 0, "Critical investigate", IsVulnerable and IsInternetFacing == true, "Urgent patch", IsVulnerable, "Patch required", "Audit"),
    ": ",
    strcat_array(array_concat(
        iff(IsInternetFacing == true, dynamic(["internet exposed"]), dynamic([])),
        iff(LegacyOS, dynamic([strcat("outdated OS (", OSPlatform, ")")]), dynamic([])),
        iff(TargetCveCount > 0, dynamic([strcat(tostring(TargetCveCount), " critical/high IIS CVEs")]), dynamic([])),
        iff(CriticalHighCveCount > 0, dynamic([strcat(tostring(CriticalHighCveCount), " device critical/high CVEs")]), dynamic([])),
        iff(RelatedAlertEvents > 0, dynamic([strcat(tostring(RelatedAlertEvents), " active alert(s)")]), dynamic([])),
        iff(SuspiciousChildEvents > 0, dynamic(["suspicious w3wp child shell"]), dynamic([]))
    ), ", ")
)
| project TriagePriority, TriageSummary, DeviceName, DeviceId, OSPlatform, OSVersionInfo, InternetFacing, ExposureLevel, LegacyOS, InstalledVersions, MatchedCves, TopCves, ActiveAlerts, LastActivity, ActivityExamples
| order by TriagePriority asc, CriticalHighCveCount desc
```
