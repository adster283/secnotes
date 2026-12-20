---
title: "Windows Server & Core OS Critical CVE Exposure Report (HTTP.sys / ADFS / .NET / SCCM)"
date: 2026-12-17
queryType: "template"
category: "Microsoft & OS"
templatePattern: "Exposure & Triage Priority Report"
lookback: "30d"
summary: "Per-device Defender XDR triage report for high-impact Windows OS, HTTP.sys, ADFS, .NET Framework, and SCCM/MECM CVEs — ranks internet-facing servers, exploit-available CVEs, active Defender alerts, and Legacy OS hosts into PatchWave 1–4."
platform: ["Defender XDR", "Sentinel"]
tables: ["DeviceTvmSoftwareVulnerabilities", "DeviceTvmSoftwareVulnerabilitiesKB", "AlertInfo", "AlertEvidence", "DeviceInfo"]
severity: "critical"
cve: ["CVE-2026-145705", "Microsoft-Windows-KEV"]
mitre: ["T1190", "T1068"]
tags: ["kql", "hunting-template", "windows", "microsoft", "patch-tuesday", "http.sys", "adfs", "sccm", "triage-priority", "kev"]
---

Ready-to-run **Patch Tuesday & Windows KEV** prioritization report. Microsoft accounts for the single largest share of CISA KEVs (`HTTP.sys`, `CLFS`, `Win32k`, `ADFS`, `SCCM/MECM`, `.NET`, `RDP/SMB`). Run this immediately after a Windows zero-day or KEV drops — optionally filter to a single CVE in `TargetCveIds`, or leave it empty to surface **every Exploit-Available or CVSS ≥ 9.0 Windows vulnerability** across your estate ranked by device risk.

## Query — Windows-Core-OS-Critical-CVE-Exposure-Report

```kql
// Name: Windows-Core-OS-Critical-CVE-Exposure-Report
// Purpose: Per-device Windows OS, HTTP.sys, ADFS, .NET, and SCCM/MECM
//   critical/exploitable CVE exposure report with internet-facing priority,
//   related Defender alerts, LegacyOS flag, and PatchWave 1-4 grouping.
// Tip: Add specific CVE(s) to TargetCveIds for surgical triage, OR leave
//   TargetCveIds empty to pull ALL Exploit-Available / CVSS >= 9.0 Windows CVEs.
// Lookback: 30 days. Run in Defender XDR Advanced Hunting.
// **********************
let Lookback = 30d;
let TargetCveIds = dynamic([
    // Leave empty for all Critical/Exploit-Available Windows CVEs,
    // or specify exact KEVs e.g.: "CVE-2026-145705"
]);
let TargetComponents = dynamic([
    "windows", "windows_server", ".net", "dotnet", "adfs",
    "configuration_manager", "sccm", "system_center"
]);
let ExploitKB = DeviceTvmSoftwareVulnerabilitiesKB
| where (array_length(TargetCveIds) > 0 and CveId in~ (TargetCveIds))
    or (array_length(TargetCveIds) == 0 and (IsExploitAvailable == 1 or CvssScore >= 9.0))
| project CveId, CvssScore, IsExploitAvailable, PublishedDate;
union
(
    DeviceTvmSoftwareVulnerabilities
    | where SoftwareVendor has "microsoft"
    | where SoftwareName has_any (TargetComponents) or array_length(TargetCveIds) > 0
    | join kind=inner ExploitKB on CveId
    | project Timestamp = datetime(null), DeviceId, DeviceName,
              Kind = iff(IsExploitAvailable == 1, "Exploit-available CVE", "Critical CVSS 9+ CVE"),
              Value = strcat(CveId, " [CVSS ", tostring(CvssScore), "] ", SoftwareName),
              Detail = strcat(CveId, " | ", SoftwareName, " ", SoftwareVersion,
                              " | Fix: ", RecommendedSecurityUpdate)
),
(
    AlertInfo
    | where Timestamp > ago(Lookback)
    | where Severity in~ ("High", "Medium")
    | project AlertId, AlertTime = Timestamp, Title, Severity
    | join kind=inner (
        AlertEvidence
        | where Timestamp > ago(Lookback)
        | where isnotempty(DeviceId)
        | summarize by AlertId, DeviceId
    ) on AlertId
    | project Timestamp = AlertTime, DeviceId, DeviceName = "",
              Kind = "Active Defender alert",
              Value = Title,
              Detail = strcat("Alert: ", AlertId, " | Severity: ", Severity, " | ", Title)
)
| where isnotempty(DeviceId)
| summarize
    ObservedName = take_any(DeviceName),
    ExploitCves = make_set_if(Value, Kind == "Exploit-available CVE", 15),
    CriticalCves = make_set_if(Value, Kind == "Critical CVSS 9+ CVE", 15),
    RemediationDetails = make_set_if(Detail, Kind in ("Exploit-available CVE", "Critical CVSS 9+ CVE"), 10),
    ExploitCveCount = countif(Kind == "Exploit-available CVE"),
    CriticalCveCount = countif(Kind == "Critical CVSS 9+ CVE"),
    ActiveAlertEvents = countif(Kind == "Active Defender alert"),
    LastAlertTime = max(Timestamp),
    AlertExamples = make_set_if(
        strcat(tostring(Timestamp), " | ", Detail),
        Kind == "Active Defender alert",
        10
    )
  by DeviceId
| where ExploitCveCount > 0 or CriticalCveCount > 0
| join kind=leftouter (
    DeviceInfo
    | where Timestamp > ago(Lookback)
    | summarize arg_max(Timestamp, *) by DeviceId
    | project DeviceId, InventoryName = DeviceName, OSPlatform, OSVersion,
              DeviceCategory, DeviceType, IsInternetFacing, ExposureLevel,
              OnboardingStatus, PublicIP, DeviceInfoTime = Timestamp
) on DeviceId
| extend DeviceName = coalesce(InventoryName, ObservedName, DeviceId)
| extend IsServer = DeviceType =~ "Server" or OSPlatform has "Server"
| extend InternetFacing = case(
    isnull(IsInternetFacing), "Unknown",
    IsInternetFacing == true, "Yes",
    "No (Defender assessment)"
)
| extend LegacyOS = OSPlatform in~ (
    "WindowsServer2012", "WindowsServer2012R2",
    "WindowsServer2008", "WindowsServer2008R2",
    "Windows7", "Windows8", "Windows81"
)
| extend TriagePriority = case(
    ActiveAlertEvents > 0 and IsInternetFacing == true,
        "1 - Investigate immediately: active alerts on exposed vulnerable host",
    ExploitCveCount > 0 and IsInternetFacing == true,
        "2 - High priority: exploit-available Windows CVE on internet-facing host",
    ActiveAlertEvents > 0 and ExploitCveCount > 0,
        "3 - Elevated: exploit-available CVE with recent Defender alerts",
    IsServer and ExploitCveCount > 0 and ExposureLevel =~ "High",
        "4 - High-value server: exploit-available CVE, high exposure",
    IsInternetFacing == true and CriticalCveCount > 0,
        "5 - Patch urgently: CVSS 9.0+ on internet-facing host",
    IsServer and (ExploitCveCount > 0 or CriticalCveCount > 0),
        "6 - Server patching: critical/exploitable Windows CVEs",
    "7 - Workstation / standard lifecycle patching"
)
| extend PatchWave = case(
    IsInternetFacing == true, "Wave 1",
    IsServer and (ExploitCveCount > 0 or ExposureLevel =~ "High"), "Wave 2",
    ExploitCveCount > 0 or ExposureLevel =~ "High", "Wave 3",
    "Wave 4"
)
| extend RecommendedActions = strcat_array(array_concat(
    iff(ActiveAlertEvents > 0,
        dynamic(["Review active Defender alerts in AlertExamples to rule out active exploitation before rebooting/patching"]),
        dynamic([])),
    iff(IsInternetFacing == true,
        dynamic(["Internet-facing host: deploy Windows Cumulative Update immediately in Wave 1 and verify reboot completion"]),
        dynamic([])),
    iff(IsServer,
        dynamic(["Coordinate emergency server maintenance window and validate HTTP.sys/ADFS/IIS exposure"]),
        dynamic([])),
    iff(LegacyOS,
        dynamic(["Legacy OS detected: verify ESU coverage or isolate/decommission host"]),
        dynamic([]))
), "; ")
| project TriagePriority, PatchWave, DeviceName, DeviceId, OSPlatform, OSVersion,
          DeviceType, InternetFacing, PublicIP, ExposureLevel, LegacyOS,
          ExploitCveCount, CriticalCveCount, ActiveAlertEvents, ExploitCves,
          CriticalCves, RecommendedActions, RemediationDetails,
          LastAlertTime, AlertExamples
| order by TriagePriority asc, PatchWave asc, ExploitCveCount desc, CriticalCveCount desc
```
