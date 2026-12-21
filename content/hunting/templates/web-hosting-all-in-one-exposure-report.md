---
title: "All-in-One Web Hosting & Reverse Proxies (IIS, Apache, Nginx, Tomcat) Exposure Report"
date: 2026-12-18
queryType: "template"
category: "Web & App Servers"
templatePattern: "Exposure & Triage Priority Report"
lookback: "30d"
summary: "All-in-one Defender XDR / Sentinel report across Microsoft IIS, Apache HTTPD, Apache Tomcat, Nginx, HAProxy, Caddy, and Traefik — outputs dynamic TriageSummary, PriorityTier, LegacyOS, Internet exposure, and Top 15 Defender CVEs per host."
platform: ["Defender XDR", "Sentinel"]
tables: ["DeviceTvmSoftwareVulnerabilities", "DeviceTvmSoftwareInventory", "DeviceProcessEvents", "AlertInfo", "AlertEvidence", "DeviceInfo"]
severity: "critical"
cve: ["Web-Hosting-Exposure"]
mitre: ["T1190", "T1505.003", "T1059"]
tags: ["kql", "hunting-template", "web-hosting", "iis", "apache", "tomcat", "nginx", "haproxy", "caddy", "traefik", "reverse-proxy", "web-server", "triage-priority"]
builderPreset: "web-hosting-all"
---

Unified all-in-one inventory, vulnerability, and webshell triage query covering every major web hosting & reverse proxy stack (**Microsoft IIS**, **Apache HTTPD**, **Apache Tomcat**, **Nginx**, **HAProxy**, **Caddy**, and **Traefik**). Need a focused query for just one server? See dedicated templates for [Microsoft IIS](/hunting/templates/microsoft-iis-exposure-report/), [Apache HTTPD & Tomcat](/hunting/templates/apache-httpd-tomcat-exposure-report/), or [Nginx](/hunting/templates/nginx-reverse-proxy-exposure-report/).

## Query — All-In-One-Web-Hosting-Exposure-Report

```kql
// Name: All-In-One-Web-Hosting-Exposure-Report
// Purpose: Unified per-device exposure report for IIS, Apache HTTPD, Tomcat,
//   Nginx, HAProxy, Caddy & Traefik with dynamic TriageSummary and Top 15 CVEs.
// Sources: DeviceTvmSoftwareVulnerabilities, DeviceTvmSoftwareInventory,
//   DeviceProcessEvents, AlertInfo, AlertEvidence, DeviceInfo.
// Lookback: 30 days. Run in Defender XDR Advanced Hunting.
// **********************
let Lookback = 30d;
let TargetSoftwareNames = dynamic([
    "iis", "internet_information_services", "apache", "httpd", "tomcat",
    "nginx", "haproxy", "caddy", "traefik", "openresty"
]);
let TargetBinaries = dynamic([
    "w3wp.exe", "httpd.exe", "httpd", "apache2", "nginx.exe", "nginx",
    "tomcat9.exe", "tomcat10.exe", "haproxy", "caddy", "traefik"
]);
let SuspiciousChildren = dynamic([
    "cmd.exe", "powershell.exe", "pwsh.exe", "whoami.exe", "net.exe", "certutil.exe",
    "bitsadmin.exe", "mshta.exe", "sh", "bash", "curl", "wget", "nc", "ncat"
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
    | extend IsWebProc = FileName in~ (TargetBinaries)
    | extend IsWebshellSpawn = InitiatingProcessFileName in~ (TargetBinaries) and FileName in~ (SuspiciousChildren)
    | where IsWebProc or IsWebshellSpawn
    | project Timestamp, DeviceId, DeviceName,
              Kind = iff(IsWebshellSpawn, "Suspicious web child shell", "Active web server process"),
              Value = FileName,
              Severity = iff(IsWebshellSpawn, "Critical", ""),
              Detail = strcat("Parent: ", InitiatingProcessFileName, " | Account: ", AccountName, " | Cmd: ", substring(ProcessCommandLine, 0, 200))
),
(
    AlertInfo
    | where Timestamp > ago(Lookback)
    | where Title has_any ("IIS", "Apache", "Tomcat", "Nginx", "Webshell", "w3wp", "HTTP")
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
    | extend SevRank = case(VulnerabilitySeverityLevel =~ "Critical", 1, VulnerabilitySeverityLevel =~ "High", 2, VulnerabilitySeverityLevel =~ "Medium", 3, 4)
    | order by DeviceId asc, SevRank asc, CveId desc
    | summarize
        TopCves = make_set(strcat(CveId, " [", VulnerabilitySeverityLevel, " ", SoftwareName, "]"), 15),
        CriticalHighCveCount = countif(VulnerabilitySeverityLevel in~ ("Critical", "High"))
      by DeviceId;
RawHits
| summarize
    ObservedName = take_any(DeviceName),
    MatchedCves = make_set_if(Value, Kind == "TVM vulnerable CVE", 15),
    InstalledVersions = make_set_if(Value, Kind == "Installed software", 15),
    TargetCveCount = countif(Kind == "TVM vulnerable CVE" and Severity in~ ("Critical", "High")),
    ActiveProcEvents = countif(Kind == "Active web server process"),
    SuspiciousChildEvents = countif(Kind == "Suspicious web child shell"),
    RelatedAlertEvents = countif(Kind == "Related Defender alert"),
    ActiveAlerts = make_set_if(Value, Kind == "Related Defender alert", 10),
    LastActivity = max(Timestamp),
    ActivityExamples = make_set_if(strcat(tostring(Timestamp), " | ", Kind, " | ", Detail), Kind != "Active web server process", 15)
  by DeviceId
| join kind=leftouter TopDeviceCves on DeviceId
| join kind=leftouter (
    DeviceInfo | where Timestamp > ago(Lookback) | summarize arg_max(Timestamp, *) by DeviceId
    | project DeviceId, LastCheckIn = Timestamp, InventoryName = DeviceName, OSPlatform, OSDistribution = column_ifexists("OSDistribution", ""), OSVersionInfo = column_ifexists("OSVersionInfo", ""), OSVersion = column_ifexists("OSVersion", ""), DeviceCategory, OnboardingStatus = column_ifexists("OnboardingStatus", ""), SensorHealthState = column_ifexists("SensorHealthState", ""), IsInternetFacing, ExposureLevel, DeviceInfoTime = Timestamp
) on DeviceId
| extend DeviceName = coalesce(InventoryName, ObservedName, DeviceId),
         CriticalHighCveCount = coalesce(CriticalHighCveCount, 0),
         IsVulnerable = TargetCveCount > 0,
         IsActive = ActiveProcEvents > 0,
         InternetFacing = case(isnull(IsInternetFacing), "Unknown", IsInternetFacing == true, "Yes", "No"),
         RawOS = case(isnotempty(OSVersionInfo), OSVersionInfo, isnotempty(OSPlatform), OSPlatform, isnotempty(OSDistribution), OSDistribution, isnotempty(OSVersion), OSVersion, "Unknown"),
         _OSCheck = strcat(OSPlatform, " ", OSDistribution, " ", OSVersionInfo),
         DefenderStatus = strcat("Enrolled: ", iff(isnotempty(OnboardingStatus), OnboardingStatus, "Unknown"), " | Sensor: ", iff(isnotempty(SensorHealthState), SensorHealthState, "Unknown"))
| extend OSDisplay = case(
    _OSCheck has_any ("WindowsServer2025", "Server 2025"), "Windows Server 2025",
    _OSCheck has_any ("WindowsServer2022", "Server 2022"), "Windows Server 2022",
    _OSCheck has_any ("WindowsServer2019", "Server 2019"), "Windows Server 2019",
    _OSCheck has_any ("WindowsServer2016", "Server 2016"), "Windows Server 2016",
    _OSCheck has_any ("WindowsServer2012R2", "Server 2012 R2"), "Windows Server 2012 R2",
    _OSCheck has_any ("WindowsServer2012", "Server 2012"), "Windows Server 2012",
    _OSCheck has_any ("WindowsServer2008R2", "Server 2008 R2"), "Windows Server 2008 R2",
    _OSCheck has_any ("WindowsServer2008", "Server 2008"), "Windows Server 2008",
    _OSCheck has_any ("Windows11", "Windows 11"), "Windows 11",
    _OSCheck has_any ("Windows10", "Windows 10"), "Windows 10",
    _OSCheck has_any ("Windows81", "Windows 8.1"), "Windows 8.1",
    _OSCheck has_any ("Windows8", "Windows 8"), "Windows 8",
    _OSCheck has_any ("Windows7", "Windows 7"), "Windows 7",
    RawOS
),
         LegacyOS = (_OSCheck has_any ("WindowsServer2012", "WindowsServer2012R2", "Server 2012", "WindowsServer2008", "WindowsServer2008R2", "Server 2008", "Windows7", "Windows 7", "Windows8", "Windows81", "Windows 8"))
| extend TriagePriority = case(
    SuspiciousChildEvents > 0 or RelatedAlertEvents > 0, "1 - CRITICAL: Active webshell spawn or Defender alert — Investigate immediately",
    IsVulnerable and IsInternetFacing == true, "2 - URGENT PATCH: Internet-facing vulnerable web host",
    IsVulnerable and (LegacyOS or ExposureLevel =~ "High"), "3 - ELEVATED: High-exposure or legacy OS vulnerable web host",
    IsVulnerable, "4 - PATCH: Critical/High web server CVEs in TVM",
    IsActive and IsInternetFacing == true, "5 - AUDIT: Internet-facing active web host",
    "6 - Inventory/lifecycle review"
)
| extend _Reasons = array_concat(
    iff(IsInternetFacing == true, pack_array("internet exposed"), dynamic([])),
    iff(LegacyOS, pack_array(strcat("outdated OS (", OSDisplay, ")")), dynamic([])),
    iff(TargetCveCount > 0, pack_array(strcat(tostring(TargetCveCount), " critical/high web CVEs")), dynamic([])),
    iff(CriticalHighCveCount > 0, pack_array(strcat(tostring(CriticalHighCveCount), " total device critical/high CVEs")), dynamic([])),
    iff(RelatedAlertEvents > 0, pack_array(strcat(tostring(RelatedAlertEvents), " active Defender alert(s)")), dynamic([])),
    iff(SuspiciousChildEvents > 0, pack_array("suspicious webshell child process"), dynamic([])),
    iff(IsActive and TargetCveCount == 0 and SuspiciousChildEvents == 0 and RelatedAlertEvents == 0, pack_array("active web hosting process observed"), dynamic([]))
)
| extend TriageSummary = strcat(
    case(
        SuspiciousChildEvents > 0 or RelatedAlertEvents > 0, "Critical investigate",
        IsVulnerable and IsInternetFacing == true, "Urgent patch",
        IsVulnerable, "Patch required",
        "Audit"
    ),
    ": ",
    iff(array_length(_Reasons) > 0, strcat_array(_Reasons, ", "), "target software detected — verify version")
)
| extend PatchWave = case(
    SuspiciousChildEvents > 0 or RelatedAlertEvents > 0, "IR / Isolate",
    IsInternetFacing == true, "Wave 1",
    IsVulnerable or ExposureLevel =~ "High", "Wave 2",
    IsActive, "Wave 3",
    "Wave 4"
)
| project TriagePriority, TriageSummary, PatchWave, DeviceName, DeviceId, CriticalHighCveCount, DefenderStatus, LastCheckIn, OSDisplay, RawOS, InternetFacing, ExposureLevel, LegacyOS, InstalledVersions, MatchedCves, TopCves, ActiveAlerts, LastActivity, ActivityExamples
| order by TriagePriority asc, CriticalHighCveCount desc
```
