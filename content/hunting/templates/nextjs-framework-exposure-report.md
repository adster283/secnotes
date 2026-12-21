---
title: "Next.js Web Framework Exposure & CVE-2025-29927 Report"
date: 2026-12-18
queryType: "template"
category: "Web & App Servers"
templatePattern: "Exposure & Triage Priority Report"
lookback: "30d"
summary: "Dedicated Next.js exposure report hunting next-server processes, package.json/node_modules deployments, CVE-2025-29927 middleware auth-bypass & RCE CVEs, dynamic TriageSummary, and Top 15 Defender CVEs."
platform: ["Defender XDR", "Sentinel"]
tables: ["DeviceTvmSoftwareVulnerabilities", "DeviceTvmSoftwareInventory", "DeviceProcessEvents", "DeviceFileEvents", "AlertInfo", "AlertEvidence", "DeviceInfo"]
severity: "critical"
cve: ["CVE-2025-29927"]
mitre: ["T1190", "T1059.007"]
tags: ["kql", "hunting-template", "nextjs", "next.js", "vercel", "nodejs", "react", "runtime", "web-app", "triage-priority"]
builderPreset: "nextjs"
---

Dedicated **Next.js** exposure and triage report — built for rapid response to **CVE-2025-29927** (middleware authorization bypass) and React/Next.js server RCE advisories. Catches both Defender TVM inventory entries and self-hosted `next-server` / `.next` deployments.

## Query — NextJS-Framework-Exposure-Report

```kql
// Name: NextJS-Framework-Exposure-Report
// Purpose: Dedicated Next.js server discovery, CVE-2025-29927 / TVM check,
//   suspicious child spawns, dynamic TriageSummary, and Top 15 device CVEs.
// Sources: DeviceTvmSoftwareVulnerabilities, DeviceTvmSoftwareInventory,
//   DeviceProcessEvents, DeviceFileEvents, AlertInfo, AlertEvidence, DeviceInfo.
// Lookback: 30 days. Run in Defender XDR Advanced Hunting.
// **********************
let Lookback = 30d;
let TargetSoftwareNames = dynamic(["next.js", "nextjs", "vercel_next"]);
let SuspiciousChildren = dynamic(["cmd.exe", "powershell.exe", "pwsh.exe", "whoami.exe", "sh", "bash", "curl", "wget", "nc", "ncat"]);
let RawHits = union
(
    DeviceTvmSoftwareVulnerabilities
    | where SoftwareName has_any (TargetSoftwareNames) or CveId =~ "CVE-2025-29927"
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
    | extend IsNextProc = FileName in~ ("node.exe", "node") and ProcessCommandLine has_any ("next-server", "next start", "/.next/", "\\.next\\", "next/dist/bin/next")
    | extend IsSuspiciousChild = InitiatingProcessFileName in~ ("node.exe", "node")
        and InitiatingProcessCommandLine has_any ("next-server", "next start", ".next")
        and FileName in~ (SuspiciousChildren)
    | where IsNextProc or IsSuspiciousChild
    | project Timestamp, DeviceId, DeviceName,
              Kind = iff(IsSuspiciousChild, "Suspicious Next.js child shell", "Active Next.js server"),
              Value = FileName,
              Severity = iff(IsSuspiciousChild, "Critical", ""),
              Detail = strcat("Cmd: ", substring(ProcessCommandLine, 0, 200))
),
(
    DeviceFileEvents
    | where Timestamp > ago(Lookback)
    | where FileName =~ "next.config.js" or FileName =~ "next.config.mjs" or FileName =~ "next.config.ts" or FolderPath has_any ("/node_modules/next", "\\node_modules\\next")
    | summarize Timestamp = max(Timestamp), SamplePath = take_any(FolderPath) by DeviceId, DeviceName
    | project Timestamp, DeviceId, DeviceName, Kind = "Next.js deployment artifact", Value = SamplePath, Severity = "", Detail = SamplePath
),
(
    AlertInfo
    | where Timestamp > ago(Lookback)
    | where Title has_any ("Next.js", "CVE-2025-29927", "Webshell")
    | project AlertId, AlertTime = Timestamp, Title, Severity
    | join kind=inner (AlertEvidence | where Timestamp > ago(Lookback) and isnotempty(DeviceId) | summarize by AlertId, DeviceId) on AlertId
    | project Timestamp = AlertTime, DeviceId, DeviceName = "", Kind = "Related Defender alert", Value = Title, Severity, Detail = strcat("Alert: ", AlertId)
)
| where isnotempty(DeviceId);
let CandidateDevices = materialize(RawHits | distinct DeviceId);
let TopDeviceCves = DeviceTvmSoftwareVulnerabilities
    | where DeviceId in (CandidateDevices)
    | extend SevRank = case(VulnerabilitySeverityLevel =~ "Critical", 1, VulnerabilitySeverityLevel =~ "High", 2, 3)
    | order by DeviceId asc, SevRank asc, CveId desc
    | summarize TopCves = make_set(strcat(CveId, " [", VulnerabilitySeverityLevel, " ", SoftwareName, "]"), 15), CriticalHighCveCount = countif(VulnerabilitySeverityLevel in~ ("Critical", "High")) by DeviceId;
RawHits
| summarize
    ObservedName = take_any(DeviceName),
    MatchedCves = make_set_if(Value, Kind == "TVM vulnerable CVE", 15),
    InstalledVersions = make_set_if(Value, Kind in ("Installed software", "Next.js deployment artifact"), 15),
    TargetCveCount = countif(Kind == "TVM vulnerable CVE" and Severity in~ ("Critical", "High")),
    ActiveProcEvents = countif(Kind == "Active Next.js server"),
    SuspiciousChildEvents = countif(Kind == "Suspicious Next.js child shell"),
    RelatedAlertEvents = countif(Kind == "Related Defender alert"),
    ActiveAlerts = make_set_if(Value, Kind == "Related Defender alert", 10),
    LastActivity = max(Timestamp),
    ActivityExamples = make_set_if(strcat(tostring(Timestamp), " | ", Kind, " | ", Detail), Kind != "Active Next.js server", 15)
  by DeviceId
| join kind=leftouter TopDeviceCves on DeviceId
| join kind=leftouter (
    DeviceInfo | where Timestamp > ago(Lookback) | summarize arg_max(Timestamp, *) by DeviceId
    | project DeviceId, LastCheckIn = Timestamp, InventoryName = DeviceName, OSPlatform, OSDistribution = column_ifexists("OSDistribution", ""), OSVersionInfo = column_ifexists("OSVersionInfo", ""), OSVersion = column_ifexists("OSVersion", ""), DeviceCategory, OnboardingStatus = column_ifexists("OnboardingStatus", ""), SensorHealthState = column_ifexists("SensorHealthState", ""), IsInternetFacing, ExposureLevel
) on DeviceId
| extend DeviceName = coalesce(InventoryName, ObservedName, DeviceId),
         CriticalHighCveCount = coalesce(CriticalHighCveCount, 0),
         IsVulnerable = TargetCveCount > 0,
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
    SuspiciousChildEvents > 0 or RelatedAlertEvents > 0, "1 - CRITICAL: Suspicious Next.js child shell or alert",
    IsVulnerable and IsInternetFacing == true, "2 - URGENT PATCH: Internet-facing vulnerable Next.js host",
    IsVulnerable or (ActiveProcEvents > 0 and IsInternetFacing == true), "3 - ELEVATED: Vulnerable or internet-exposed Next.js app",
    ActiveProcEvents > 0, "4 - AUDIT: Active Next.js server (verify package.json version)",
    "5 - Inventory/artifact review"
)
| extend _Reasons = array_concat(
    iff(IsInternetFacing == true, pack_array("internet exposed"), dynamic([])),
    iff(LegacyOS, pack_array(strcat("outdated OS (", OSDisplay, ")")), dynamic([])),
    iff(TargetCveCount > 0, pack_array(strcat(tostring(TargetCveCount), " critical/high Next.js CVEs")), dynamic([])),
    iff(CriticalHighCveCount > 0, pack_array(strcat(tostring(CriticalHighCveCount), " total device critical/high CVEs")), dynamic([])),
    iff(RelatedAlertEvents > 0, pack_array(strcat(tostring(RelatedAlertEvents), " active alert(s)")), dynamic([])),
    iff(SuspiciousChildEvents > 0, pack_array("suspicious Next.js child shell"), dynamic([]))
)
| extend TriageSummary = strcat(
    case(SuspiciousChildEvents > 0 or RelatedAlertEvents > 0, "Critical investigate", IsVulnerable and IsInternetFacing == true, "Urgent patch", IsVulnerable, "Patch required", "Audit"),
    ": ",
    iff(array_length(_Reasons) > 0, strcat_array(_Reasons, ", "), "target software detected — verify version")
)
| project TriagePriority, TriageSummary, DeviceName, DeviceId, CriticalHighCveCount, DefenderStatus, LastCheckIn, OSDisplay, RawOS, InternetFacing, ExposureLevel, LegacyOS, InstalledVersions, MatchedCves, TopCves, ActiveAlerts, LastActivity, ActivityExamples
| order by TriagePriority asc, CriticalHighCveCount desc
```
