---
title: "Adobe Acrobat, Reader & ColdFusion Exposure & Activity Report"
date: 2026-12-17
queryType: "template"
category: "Libraries & Tools"
templatePattern: "Exposure & Triage Priority Report"
lookback: "30d"
summary: "Per-device Defender XDR triage report for Adobe Acrobat/Reader and ColdFusion (#4 all-time KEV vendor) — correlates unpatched installs, PDF-spawned suspicious shells/scripts, outbound public connections from Reader/ColdFusion, and Defender alerts."
platform: ["Defender XDR", "Sentinel"]
tables: ["DeviceTvmSoftwareVulnerabilities", "DeviceTvmSoftwareInventory", "DeviceProcessEvents", "DeviceNetworkEvents", "AlertInfo", "AlertEvidence", "DeviceInfo"]
severity: "high"
cve: ["Adobe-Acrobat-ColdFusion-KEV"]
mitre: ["T1204.002", "T1190", "T1059"]
tags: ["kql", "hunting-template", "adobe", "acrobat", "pdf", "coldfusion", "triage-priority", "kev"]
---

Ready-to-run exposure and exploitation triage report for **Adobe Acrobat / Reader and Adobe ColdFusion** (the #4 most frequently exploited vendor in CISA KEV history). Surfaces both **ColdFusion server exposure** and **suspicious child processes or outbound callbacks spawned from PDF readers** during phishing/document-exploit campaigns.

## Query — Adobe-Acrobat-ColdFusion-Exposure-Report

```kql
// Name: Adobe-Acrobat-ColdFusion-Exposure-Report
// Purpose: Per-device report of Adobe Acrobat, Reader, and ColdFusion
//   installations, critical TVM CVEs, process execution, suspicious PDF/CF
//   child processes, public outbound connections, and Defender alerts.
// Sources: DeviceTvmSoftwareVulnerabilities, DeviceTvmSoftwareInventory,
//   DeviceProcessEvents, DeviceNetworkEvents, AlertInfo, AlertEvidence,
//   DeviceInfo.
// Output: TriagePriority (1-8), PatchWave (Wave 1-4), LegacyOS, RecommendedActions.
// Lookback: 30 days. Run in Defender XDR Advanced Hunting.
// **********************
let Lookback = 30d;
let TargetSoftwareNames = dynamic([
    "acrobat", "acrobat_reader", "coldfusion", "adobe_reader"
]);
let TargetBinaries = dynamic([
    "acrobat.exe", "acrord32.exe", "coldfusion.exe", "cfusion.exe"
]);
let SuspiciousChildren = dynamic([
    "cmd.exe", "powershell.exe", "pwsh.exe", "mshta.exe", "wscript.exe",
    "cscript.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe",
    "bitsadmin.exe", "curl.exe", "whoami.exe", "sh", "bash"
]);
union
(
    DeviceTvmSoftwareVulnerabilities
    | where SoftwareVendor has "adobe"
    | where SoftwareName has_any (TargetSoftwareNames)
    | where VulnerabilitySeverityLevel in~ ("Critical", "High")
    | project Timestamp = datetime(null), DeviceId, DeviceName,
              Kind = "TVM vulnerable CVE",
              Value = strcat(CveId, " (", SoftwareName, " ", SoftwareVersion, ")"),
              Detail = strcat("Severity: ", VulnerabilitySeverityLevel,
                              " | Fix: ", RecommendedSecurityUpdate)
),
(
    DeviceTvmSoftwareInventory
    | where SoftwareVendor has "adobe"
    | where SoftwareName has_any (TargetSoftwareNames)
    | project Timestamp = datetime(null), DeviceId, DeviceName,
              Kind = "Installed software",
              Value = strcat(SoftwareName, " ", SoftwareVersion),
              Detail = strcat("Vendor: ", SoftwareVendor, " | OS: ", OSPlatform)
),
(
    DeviceProcessEvents
    | where Timestamp > ago(Lookback)
    | extend IsAdobeProc = FileName in~ (TargetBinaries)
    | extend IsSuspiciousChild =
        InitiatingProcessFileName in~ (TargetBinaries)
        and FileName in~ (SuspiciousChildren)
    | where IsAdobeProc or IsSuspiciousChild
    | project Timestamp, DeviceId, DeviceName,
              Kind = iff(IsSuspiciousChild, "Suspicious Adobe child", "Adobe process observed"),
              Value = FileName,
              Detail = strcat("Parent: ", InitiatingProcessFileName,
                              " | Account: ", AccountName,
                              " | Cmd: ", ProcessCommandLine)
),
(
    AlertInfo
    | where Timestamp > ago(Lookback)
    | where Title has_any ("Adobe", "Acrobat", "ColdFusion", "PDF")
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
    | where not(RemoteUrl has_any ("adobe.com", "adobe.io", "adobelogin.com", "digicert.com", "ocsp."))
    | project Timestamp, DeviceId, DeviceName,
              Kind = "Non-Adobe public connection",
              Value = strcat(RemoteIP, ":", tostring(RemotePort)),
              Detail = strcat("Proc: ", InitiatingProcessFileName,
                              " | Remote: ", RemoteIP, ":", tostring(RemotePort),
                              " | URL: ", RemoteUrl)
)
| where isnotempty(DeviceId)
| summarize
    ObservedName = take_any(DeviceName),
    MatchedCves = make_set_if(Value, Kind == "TVM vulnerable CVE", 15),
    InstalledVersions = make_set_if(Value, Kind == "Installed software", 15),
    TvmCveCount = countif(Kind == "TVM vulnerable CVE"),
    AdobeProcEvents = countif(Kind == "Adobe process observed"),
    SuspiciousChildEvents = countif(Kind == "Suspicious Adobe child"),
    RelatedAlertEvents = countif(Kind == "Related Defender alert"),
    SuspiciousNetEvents = countif(Kind == "Non-Adobe public connection"),
    LastActivity = max(Timestamp),
    ActivityExamples = make_set_if(
        strcat(tostring(Timestamp), " | ", Kind, " | ", Detail),
        Kind in ("Suspicious Adobe child", "Related Defender alert", "Non-Adobe public connection"),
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
| extend IsActive = AdobeProcEvents > 0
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
        "1 - Investigate immediately (suspicious PDF/ColdFusion child or alert)",
    IsVulnerable and IsInternetFacing == true,
        "2 - High priority: vulnerable Adobe/ColdFusion on internet-facing host",
    IsVulnerable and SuspiciousNetEvents > 0,
        "3 - Elevated: vulnerable Adobe host with non-Adobe outbound connections",
    IsVulnerable and ExposureLevel =~ "High",
        "4 - Review: vulnerable Adobe install on high-exposure host",
    IsVulnerable,
        "5 - Patch: Critical/High Adobe CVEs detected in TVM",
    IsInstalled and IsInternetFacing == true,
        "6 - Audit/harden: installed on internet-facing host",
    IsInstalled,
        "7 - Inventory/lifecycle review",
    "8 - Review observed Adobe activity"
)
| extend PatchWave = case(
    not(IsInstalled) and not(IsActive), "Investigate only",
    IsInternetFacing == true and (IsVulnerable or IsInstalled), "Wave 1",
    ExposureLevel =~ "High" or IsVulnerable, "Wave 2",
    IsActive, "Wave 3",
    "Wave 4"
)
| extend RecommendedActions = strcat_array(array_concat(
    iff(RelatedAlertEvents > 0 or SuspiciousChildEvents > 0,
        dynamic(["Investigate suspicious child shell spawned by Acrobat/Reader/ColdFusion; retrieve triggering PDF or web request"]),
        dynamic([])),
    iff(SuspiciousNetEvents > 0,
        dynamic(["Inspect non-Adobe public URLs/IPs contacted by Acrobat/Reader/ColdFusion in ActivityExamples (possible NTLM/SMB leak or phishing callback)"]),
        dynamic([])),
    iff(IsVulnerable,
        dynamic(["Push latest Adobe Acrobat/Reader continuous track update or ColdFusion hotfix; verify Protected Mode / ASR rules enabled"]),
        dynamic([])),
    iff(LegacyOS,
        dynamic(["Legacy OS detected: verify support/ESU status and isolate or migrate workload"]),
        dynamic([]))
), "; ")
| project TriagePriority, PatchWave, DeviceName, DeviceId, OSPlatform,
          DeviceCategory, InternetFacing, ExposureLevel, OnboardingStatus,
          IsVulnerable, MatchedCves, IsInstalled, InstalledVersions,
          LegacyOS, RecommendedActions, AdobeProcEvents, SuspiciousChildEvents,
          RelatedAlertEvents, SuspiciousNetEvents, LastActivity,
          DeviceInfoTime, ActivityExamples
| order by TriagePriority asc, PatchWave asc, LastActivity desc
```
