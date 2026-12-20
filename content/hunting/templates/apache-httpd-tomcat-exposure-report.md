---
title: "Apache HTTP Server & Tomcat Exposure & Activity Report"
date: 2026-12-17
queryType: "template"
category: "Web & App Servers"
templatePattern: "Exposure & Triage Priority Report"
lookback: "30d"
summary: "Per-device Defender XDR triage report for Apache HTTP Server (httpd/apache2), Apache Tomcat, and ActiveMQ — detects vulnerable installs, uninventoried bundled Tomcat/httpd runtimes, web-to-shell RCE children, and internet-facing Wave 1 servers."
platform: ["Defender XDR", "Sentinel"]
tables: ["DeviceTvmSoftwareVulnerabilities", "DeviceTvmSoftwareInventory", "DeviceImageLoadEvents", "DeviceProcessEvents", "DeviceNetworkEvents", "AlertInfo", "AlertEvidence", "DeviceInfo"]
severity: "critical"
cve: ["CVE-2024-38474", "CVE-2023-45648"]
mitre: ["T1190", "T1505.003", "T1059"]
tags: ["kql", "hunting-template", "apache", "tomcat", "httpd", "triage-priority", "kev"]
---

Ready-to-run exposure and triage report for **Apache HTTP Server (`httpd` / `apache2`), Apache Tomcat, and Apache ActiveMQ/OFBiz** — top recurring CISA KEV entries across both Windows and Linux servers. Flags embedded Tomcat services (often bundled inside management apps), suspicious child shells, and internet-facing exposure.

## Query — Apache-HTTPD-Tomcat-Exposure-Report

```kql
// Name: Apache-HTTPD-Tomcat-Exposure-Report
// Purpose: Per-device report of Apache HTTP Server / Tomcat installations,
//   TVM CVEs, active web server processes, suspicious RCE shell children,
//   public outbound connections, and Defender alerts.
// Sources: DeviceTvmSoftwareVulnerabilities, DeviceTvmSoftwareInventory,
//   DeviceImageLoadEvents, DeviceProcessEvents, DeviceNetworkEvents,
//   AlertInfo, AlertEvidence, DeviceInfo.
// Output: TriagePriority (1-8), PatchWave (Wave 1-4), LegacyOS, RecommendedActions.
// Lookback: 30 days. Run in Defender XDR Advanced Hunting.
// **********************
let Lookback = 30d;
let TargetSoftwareNames = dynamic([
    "apache", "http_server", "httpd", "tomcat", "activemq", "ofbiz"
]);
let TargetBinaries = dynamic([
    "httpd.exe", "httpd", "apache2", "tomcat8.exe", "tomcat9.exe",
    "tomcat10.exe", "tomcat11.exe", "commons-daemon"
]);
let LibraryNamePatterns = dynamic([
    "libhttpd", "libapr", "mod_proxy", "mod_ssl", "tcnative"
]);
let SuspiciousChildren = dynamic([
    "cmd.exe", "powershell.exe", "pwsh.exe", "whoami.exe", "certutil.exe",
    "bitsadmin.exe", "rundll32.exe", "mshta.exe", "curl.exe",
    "sh", "bash", "dash", "curl", "wget", "nc", "ncat", "python", "python3", "perl"
]);
union
(
    DeviceTvmSoftwareVulnerabilities
    | where SoftwareName has_any (TargetSoftwareNames)
        or SoftwareVendor has "apache"
    | where VulnerabilitySeverityLevel in~ ("Critical", "High")
    | project Timestamp = datetime(null), DeviceId, DeviceName,
              Kind = "TVM vulnerable CVE",
              Value = strcat(CveId, " (", SoftwareName, " ", SoftwareVersion, ")"),
              Detail = strcat("Severity: ", VulnerabilitySeverityLevel,
                              " | Fix: ", RecommendedSecurityUpdate)
),
(
    DeviceTvmSoftwareInventory
    | where SoftwareName has_any (TargetSoftwareNames)
        or SoftwareVendor has "apache"
    | project Timestamp = datetime(null), DeviceId, DeviceName,
              Kind = "Installed software",
              Value = strcat(SoftwareName, " ", SoftwareVersion),
              Detail = strcat("Vendor: ", SoftwareVendor, " | OS: ", OSPlatform)
),
(
    DeviceImageLoadEvents
    | where Timestamp > ago(Lookback)
    | where FileName has_any (LibraryNamePatterns)
        or FolderPath has_any ("apache", "tomcat", "httpd")
    | project Timestamp, DeviceId, DeviceName,
              Kind = "Apache module loaded",
              Value = FileName,
              Detail = strcat("Path: ", FolderPath, " | HostProc: ", InitiatingProcessFileName)
),
(
    DeviceProcessEvents
    | where Timestamp > ago(Lookback)
    | extend IsApacheProc =
        FileName in~ (TargetBinaries)
        or (FileName in~ ("java.exe", "java") and ProcessCommandLine has_any ("catalina", "tomcat", "activemq"))
    | extend IsSuspiciousChild =
        (InitiatingProcessFileName in~ (TargetBinaries)
         or (InitiatingProcessFileName in~ ("java.exe", "java") and InitiatingProcessCommandLine has_any ("catalina", "tomcat")))
        and FileName in~ (SuspiciousChildren)
    | where IsApacheProc or IsSuspiciousChild
    | project Timestamp, DeviceId, DeviceName,
              Kind = iff(IsSuspiciousChild, "Suspicious Apache child", "Apache process observed"),
              Value = FileName,
              Detail = strcat("Parent: ", InitiatingProcessFileName,
                              " | Account: ", AccountName,
                              " | Cmd: ", ProcessCommandLine)
),
(
    AlertInfo
    | where Timestamp > ago(Lookback)
    | where Title has_any ("Apache", "Tomcat", "httpd", "ActiveMQ", "Web shell")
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
              Kind = "Apache public outbound",
              Value = strcat(RemoteIP, ":", tostring(RemotePort)),
              Detail = strcat("Remote: ", RemoteIP, ":", tostring(RemotePort), " | URL: ", RemoteUrl)
)
| where isnotempty(DeviceId)
| summarize
    ObservedName = take_any(DeviceName),
    MatchedCves = make_set_if(Value, Kind == "TVM vulnerable CVE", 15),
    InstalledVersions = make_set_if(Value, Kind == "Installed software", 15),
    LoadedModules = make_set_if(Value, Kind == "Apache module loaded", 15),
    TvmCveCount = countif(Kind == "TVM vulnerable CVE"),
    ModuleLoadEvents = countif(Kind == "Apache module loaded"),
    ApacheProcEvents = countif(Kind == "Apache process observed"),
    SuspiciousChildEvents = countif(Kind == "Suspicious Apache child"),
    RelatedAlertEvents = countif(Kind == "Related Defender alert"),
    PublicConnectionEvents = countif(Kind == "Apache public outbound"),
    ObservedContexts = make_set_if(Detail, Kind in ("Apache module loaded", "Apache process observed"), 10),
    LastActivity = max(Timestamp),
    ActivityExamples = make_set_if(
        strcat(tostring(Timestamp), " | ", Kind, " | ", Detail),
        Kind in ("Suspicious Apache child", "Related Defender alert", "Apache public outbound"),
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
| extend IsActive = ApacheProcEvents > 0 or ModuleLoadEvents > 0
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
        "1 - Investigate immediately (possible Apache/Tomcat RCE)",
    (IsVulnerable or IsActive) and IsInternetFacing == true,
        "2 - High priority: active/vulnerable Apache on internet-facing host",
    (IsVulnerable or IsActive) and ExposureLevel =~ "High",
        "3 - Elevated: active/vulnerable Apache, high exposure",
    IsActive and not(IsInstalled),
        "4 - Review: uninventoried/bundled Apache or Tomcat running",
    IsVulnerable,
        "5 - Review: Critical/High Apache CVEs in TVM",
    IsInstalled and IsInternetFacing == true,
        "6 - Audit/harden: installed on internet-facing host",
    IsInstalled,
        "7 - Inventory/lifecycle review",
    "8 - Review observed Apache activity"
)
| extend PatchWave = case(
    not(IsInstalled) and not(IsActive), "Investigate only",
    IsInternetFacing == true and (IsVulnerable or IsActive or IsInstalled), "Wave 1",
    ExposureLevel =~ "High" or IsVulnerable, "Wave 2",
    IsActive, "Wave 3",
    "Wave 4"
)
| extend RecommendedActions = strcat_array(array_concat(
    iff(RelatedAlertEvents > 0 or SuspiciousChildEvents > 0,
        dynamic(["Investigate suspicious child shells and inspect Tomcat webapps/ or Apache docroot for dropped JSP/PHP web shells"]),
        dynamic([])),
    iff(IsActive and not(IsInstalled),
        dynamic(["Bundled Apache/Tomcat runtime detected without TVM inventory entry; check ObservedContexts for vendor application"]),
        dynamic([])),
    iff(IsVulnerable or IsInstalled,
        dynamic(["Patch Apache HTTP Server / Tomcat to supported release and verify mod_proxy / Manager app is not exposed publicly"]),
        dynamic([])),
    iff(LegacyOS,
        dynamic(["Legacy OS detected: verify support/ESU status and isolate or migrate workload"]),
        dynamic([]))
), "; ")
| project TriagePriority, PatchWave, DeviceName, DeviceId, OSPlatform,
          DeviceCategory, InternetFacing, ExposureLevel, OnboardingStatus,
          IsVulnerable, MatchedCves, IsInstalled, IsActive, InstalledVersions,
          LoadedModules, LegacyOS, RecommendedActions, ApacheProcEvents,
          SuspiciousChildEvents, RelatedAlertEvents, PublicConnectionEvents,
          LastActivity, DeviceInfoTime, ObservedContexts, ActivityExamples
| order by TriagePriority asc, PatchWave asc, LastActivity desc
```
