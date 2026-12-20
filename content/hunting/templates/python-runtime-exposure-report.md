---
title: "Python Runtime & Web Frameworks (Django, FastAPI, Flask) Exposure Report"
date: 2026-12-18
queryType: "template"
category: "Web & App Servers"
templatePattern: "Exposure & Triage Priority Report"
lookback: "30d"
summary: "Dedicated Python exposure report tracking installed Python versions, TVM CVEs, active server processes (gunicorn/uvicorn/manage.py/flask), suspicious child shells, dynamic TriageSummary, and Top 15 device CVEs."
platform: ["Defender XDR", "Sentinel"]
tables: ["DeviceTvmSoftwareVulnerabilities", "DeviceTvmSoftwareInventory", "DeviceProcessEvents", "AlertInfo", "AlertEvidence", "DeviceInfo"]
severity: "high"
cve: ["Python-Runtime-Exposure"]
mitre: ["T1190", "T1059.006"]
tags: ["kql", "hunting-template", "python", "django", "fastapi", "flask", "uvicorn", "gunicorn", "runtime", "web-app", "triage-priority"]
builderPreset: "python"
---

Dedicated **Python** runtime and web application server exposure report (CPython, Django, FastAPI, Flask, Gunicorn, Uvicorn). Outputs dynamic `TriageSummary` sentences and the Top 15 Defender CVEs on each matched host.

## Query — Python-Runtime-Exposure-Report

```kql
// Name: Python-Runtime-Exposure-Report
// Purpose: Dedicated per-device Python runtime inventory, TVM CVEs, active web server
//   execution, suspicious child shells, dynamic TriageSummary, and Top 15 device CVEs.
// Sources: DeviceTvmSoftwareVulnerabilities, DeviceTvmSoftwareInventory,
//   DeviceProcessEvents, AlertInfo, AlertEvidence, DeviceInfo.
// Lookback: 30 days. Run in Defender XDR Advanced Hunting.
// **********************
let Lookback = 30d;
let TargetSoftwareNames = dynamic(["python", "cpython", "anaconda", "miniconda", "django", "flask"]);
let TargetBinaries = dynamic(["python.exe", "python3.exe", "pythonw.exe", "python", "python3", "uvicorn", "gunicorn"]);
let SuspiciousChildren = dynamic(["cmd.exe", "powershell.exe", "pwsh.exe", "whoami.exe", "certutil.exe", "sh", "bash", "curl", "wget", "nc", "ncat"]);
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
    | extend IsWebRuntime = FileName in~ (TargetBinaries) and ProcessCommandLine has_any ("uvicorn", "gunicorn", "manage.py", "flask", "fastapi", "http.server", "--host", "--port")
    | extend IsSuspiciousChild = InitiatingProcessFileName in~ (TargetBinaries) and FileName in~ (SuspiciousChildren) and ProcessCommandLine has_any ("whoami", "id", "curl ", "wget ", "http://", "https://", "base64", "/dev/tcp", "certutil")
    | where IsWebRuntime or IsSuspiciousChild
    | project Timestamp, DeviceId, DeviceName,
              Kind = iff(IsSuspiciousChild, "Suspicious Python child shell", "Active Python server"),
              Value = FileName,
              Severity = iff(IsSuspiciousChild, "Critical", ""),
              Detail = strcat("Parent: ", InitiatingProcessFileName, " | Cmd: ", substring(ProcessCommandLine, 0, 200))
),
(
    AlertInfo
    | where Timestamp > ago(Lookback)
    | where Title has_any ("Python", "Django", "Flask", "Webshell")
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
    ActiveProcEvents = countif(Kind == "Active Python server"),
    SuspiciousChildEvents = countif(Kind == "Suspicious Python child shell"),
    RelatedAlertEvents = countif(Kind == "Related Defender alert"),
    ActiveAlerts = make_set_if(Value, Kind == "Related Defender alert", 10),
    LastActivity = max(Timestamp),
    ActivityExamples = make_set_if(strcat(tostring(Timestamp), " | ", Kind, " | ", Detail), Kind != "Active Python server", 15)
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
    SuspiciousChildEvents > 0 or RelatedAlertEvents > 0, "1 - CRITICAL: Suspicious Python child shell or alert",
    IsVulnerable and IsInternetFacing == true, "2 - URGENT PATCH: Internet-facing vulnerable Python host",
    IsVulnerable, "3 - PATCH: Critical/High Python CVEs in TVM",
    ActiveProcEvents > 0, "4 - AUDIT: Active Python web service observed",
    "5 - Inventory/lifecycle review"
)
| extend TriageSummary = strcat(
    case(SuspiciousChildEvents > 0 or RelatedAlertEvents > 0, "Critical investigate", IsVulnerable and IsInternetFacing == true, "Urgent patch", IsVulnerable, "Patch required", "Audit"),
    ": ",
    strcat_array(array_concat(
        iff(IsInternetFacing == true, dynamic(["internet exposed"]), dynamic([])),
        iff(LegacyOS, dynamic([strcat("outdated OS (", OSPlatform, ")")]), dynamic([])),
        iff(TargetCveCount > 0, dynamic([strcat(tostring(TargetCveCount), " critical/high Python CVEs")]), dynamic([])),
        iff(CriticalHighCveCount > 0, dynamic([strcat(tostring(CriticalHighCveCount), " total device critical/high CVEs")]), dynamic([])),
        iff(RelatedAlertEvents > 0, dynamic([strcat(tostring(RelatedAlertEvents), " active alert(s)")]), dynamic([])),
        iff(SuspiciousChildEvents > 0, dynamic(["suspicious child shell"]), dynamic([]))
    ), ", ")
)
| project TriagePriority, TriageSummary, DeviceName, DeviceId, OSPlatform, OSVersionInfo, InternetFacing, ExposureLevel, LegacyOS, InstalledVersions, MatchedCves, TopCves, ActiveAlerts, LastActivity, ActivityExamples
| order by TriagePriority asc, CriticalHighCveCount desc
```
