---
title: "Web App Runtimes (Node.js, Python & .NET / Next.js) Exposure & Activity Report"
date: 2026-12-17
queryType: "template"
category: "Web & App Servers"
templatePattern: "Exposure & Triage Priority Report"
lookback: "30d"
summary: "Per-device Defender XDR report for Node.js (Next.js/Express), Python (Django/FastAPI), and .NET runtimes — correlates server-side TVM CVEs, active app processes, and suspicious child shells."
platform: ["Defender XDR", "Sentinel"]
tables: ["DeviceTvmSoftwareVulnerabilities", "DeviceTvmSoftwareInventory", "DeviceProcessEvents", "AlertInfo", "AlertEvidence", "DeviceInfo"]
severity: "high"
cve: ["CVE-2025-29927", "Runtime-Exposure"]
mitre: ["T1190", "T1059.006", "T1059.007"]
tags: ["kql", "hunting-template", "nodejs", "nextjs", "python", "dotnet", "aspnet", "runtime", "triage-priority"]
---

Ready-to-run server exposure and RCE report for modern web application runtimes (**Node.js / Next.js**, **Python**, and **ASP.NET / .NET Core**).

## Query — Node-Python-DotNet-Runtime-Exposure-Report

```kql
// Name: Node-Python-DotNet-Runtime-Exposure-Report
// Purpose: Per-device report of Node.js, Python & .NET runtime installations,
//   Critical/High TVM CVEs, active server-side execution, suspicious child shells,
//   and Defender alerts.
// Sources: DeviceTvmSoftwareVulnerabilities, DeviceTvmSoftwareInventory,
//   DeviceProcessEvents, AlertInfo, AlertEvidence, DeviceInfo.
// Lookback: 30 days. Run in Defender XDR Advanced Hunting.
// **********************
let Lookback = 30d;
let TargetSoftwareNames = dynamic(["node.js", "nodejs", "next.js", "python", "asp.net", "dotnet", ".net"]);
let TargetBinaries = dynamic(["node.exe", "node", "python.exe", "python3.exe", "python", "python3", "dotnet.exe", "dotnet"]);
let SuspiciousChildren = dynamic([
    "cmd.exe", "powershell.exe", "pwsh.exe", "whoami.exe", "net.exe", "certutil.exe",
    "bitsadmin.exe", "mshta.exe", "sh", "bash", "curl", "wget", "nc", "ncat"
]);
union
(
    DeviceTvmSoftwareVulnerabilities
    | where SoftwareName has_any (TargetSoftwareNames)
    | where VulnerabilitySeverityLevel in~ ("Critical", "High")
    | project Timestamp = datetime(null), DeviceId, DeviceName,
              Kind = "TVM vulnerable CVE",
              Value = strcat(CveId, " (", SoftwareName, " ", SoftwareVersion, ")"),
              Detail = strcat("Severity: ", VulnerabilitySeverityLevel, " | Fix: ", RecommendedSecurityUpdate)
),
(
    DeviceTvmSoftwareInventory
    | where SoftwareName has_any (TargetSoftwareNames)
    | project Timestamp = datetime(null), DeviceId, DeviceName,
              Kind = "Installed software",
              Value = strcat(SoftwareName, " ", SoftwareVersion),
              Detail = strcat("Vendor: ", SoftwareVendor, " | OS: ", OSPlatform)
),
(
    DeviceProcessEvents
    | where Timestamp > ago(Lookback)
    | extend IsRuntimeProc = FileName in~ (TargetBinaries)
        and (ProcessCommandLine has_any ("next", "server", "uvicorn", "gunicorn", "manage.py", "flask", "express", ".dll", "--port", "listen")
             or FolderPath has_any ("inetpub", "wwwroot", "/var/www", "/opt/", "/srv/"))
    | extend IsSuspiciousChild = InitiatingProcessFileName in~ (TargetBinaries)
        and FileName in~ (SuspiciousChildren)
        and ProcessCommandLine has_any ("whoami", "id", "curl ", "wget ", "http://", "https://", "-enc", "base64", "/dev/tcp", "net user", "certutil")
    | where IsRuntimeProc or IsSuspiciousChild
    | project Timestamp, DeviceId, DeviceName,
              Kind = iff(IsSuspiciousChild, "Suspicious runtime child shell", "Server runtime active"),
              Value = FileName,
              Detail = strcat("Parent: ", InitiatingProcessFileName, " | Account: ", AccountName, " | Cmd: ", substring(ProcessCommandLine, 0, 220))
),
(
    AlertInfo
    | where Timestamp > ago(Lookback)
    | where Title has_any ("Node.js", "Next.js", "Python", "ASP.NET", ".NET", "Webshell", "CVE-2025-29927")
    | project AlertId, AlertTime = Timestamp, Title, Severity
    | join kind=inner (AlertEvidence | where Timestamp > ago(Lookback) and isnotempty(DeviceId) | summarize by AlertId, DeviceId) on AlertId
    | project Timestamp = AlertTime, DeviceId, DeviceName = "",
              Kind = "Related Defender alert", Value = Title,
              Detail = strcat("Alert: ", AlertId, " | Severity: ", Severity)
)
| where isnotempty(DeviceId)
| summarize
    ObservedName = take_any(DeviceName),
    MatchedCves = make_set_if(Value, Kind == "TVM vulnerable CVE", 15),
    InstalledVersions = make_set_if(Value, Kind == "Installed software", 15),
    TvmCveCount = countif(Kind == "TVM vulnerable CVE"),
    RuntimeProcEvents = countif(Kind == "Server runtime active"),
    SuspiciousChildEvents = countif(Kind == "Suspicious runtime child shell"),
    RelatedAlertEvents = countif(Kind == "Related Defender alert"),
    LastActivity = max(Timestamp),
    ActivityExamples = make_set_if(strcat(tostring(Timestamp), " | ", Kind, " | ", Detail), Kind != "Server runtime active", 20)
  by DeviceId
| join kind=leftouter (
    DeviceInfo | where Timestamp > ago(Lookback) | summarize arg_max(Timestamp, *) by DeviceId
    | project DeviceId, InventoryName = DeviceName, OSPlatform, DeviceCategory, IsInternetFacing, ExposureLevel, DeviceInfoTime = Timestamp
) on DeviceId
| extend DeviceName = coalesce(InventoryName, ObservedName, DeviceId),
         IsVulnerable = TvmCveCount > 0,
         IsActive = RuntimeProcEvents > 0,
         InternetFacing = case(isnull(IsInternetFacing), "Unknown", IsInternetFacing == true, "Yes", "No (Defender assessment)"),
         LegacyOS = OSPlatform in~ ("WindowsServer2012", "WindowsServer2012R2", "WindowsServer2008", "WindowsServer2008R2")
| extend TriagePriority = case(
    SuspiciousChildEvents > 0 or RelatedAlertEvents > 0, "1 - CRITICAL: Suspicious runtime child shell or alert — Investigate immediately",
    IsVulnerable and IsInternetFacing == true, "2 - URGENT PATCH: Internet-facing vulnerable Node/Python/.NET host",
    IsVulnerable and ExposureLevel =~ "High", "3 - ELEVATED: High-exposure vulnerable runtime host",
    IsVulnerable, "4 - PATCH: Critical/High runtime CVEs in TVM",
    IsActive, "5 - AUDIT: Active web app runtime observed",
    "6 - Inventory/lifecycle review"
)
| extend PatchWave = case(
    SuspiciousChildEvents > 0 or RelatedAlertEvents > 0, "IR / Isolate",
    IsInternetFacing == true, "Wave 1",
    IsVulnerable or ExposureLevel =~ "High", "Wave 2",
    IsActive, "Wave 3",
    "Wave 4"
)
| extend RecommendedActions = strcat_array(array_concat(
    iff(SuspiciousChildEvents > 0 or RelatedAlertEvents > 0, dynamic(["Investigate runtime child shell commands and verify app dependencies for RCE/supply-chain compromise"]), dynamic([])),
    iff(IsVulnerable, dynamic(["Upgrade Node.js / Python / .NET runtime & frameworks (Next.js/Django/ASP.NET) to patched releases"]), dynamic([]))
), "; ")
| project TriagePriority, PatchWave, DeviceName, DeviceId, OSPlatform, DeviceCategory, InternetFacing, ExposureLevel, IsVulnerable, MatchedCves, InstalledVersions, LegacyOS, RecommendedActions, RuntimeProcEvents, SuspiciousChildEvents, RelatedAlertEvents, LastActivity, DeviceInfoTime, ActivityExamples
| order by TriagePriority asc, PatchWave asc, LastActivity desc
```
