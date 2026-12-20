---
title: "Microsoft IIS, Exchange & SharePoint Exposure & Web Shell Triage Report"
date: 2026-12-17
queryType: "template"
category: "Web & App Servers"
templatePattern: "Exposure & Triage Priority Report"
lookback: "30d"
summary: "Per-device Defender XDR report for Microsoft IIS, Exchange Server, and SharePoint — correlates TVM CVE exposure, w3wp.exe worker execution, classic web shell child spawns, public outbound callbacks, and Defender alerts into TriagePriority and PatchWave buckets."
platform: ["Defender XDR", "Sentinel"]
tables: ["DeviceTvmSoftwareVulnerabilities", "DeviceTvmSoftwareInventory", "DeviceProcessEvents", "DeviceNetworkEvents", "AlertInfo", "AlertEvidence", "DeviceInfo"]
severity: "critical"
cve: ["CVE-2026-142748", "Microsoft-IIS-Exchange"]
mitre: ["T1190", "T1505.003", "T1059"]
tags: ["kql", "hunting-template", "microsoft", "iis", "exchange", "sharepoint", "webshell", "triage-priority", "kev"]
---

Ready-to-run per-device exposure and exploitation triage query for **Microsoft IIS, Exchange Server, and SharePoint** — consistently among the highest-impact CISA KEV targets (including IIS/HTTP.sys and ProxyLogon/ProxyShell-class flaws). Immediately separates active **web shell compromises (`Priority 1`)** from **internet-facing vulnerable servers (`Wave 1`)**.

## Query — Microsoft-IIS-Exchange-SharePoint-Exposure-Report

```kql
// Name: Microsoft-IIS-Exchange-SharePoint-Exposure-Report
// Purpose: Per-device report of Microsoft IIS, Exchange, and SharePoint
//   installations, critical TVM CVEs, w3wp/worker execution, web shell child
//   spawns, outbound public callbacks, exposure, and related Defender alerts.
// Sources: DeviceTvmSoftwareVulnerabilities, DeviceTvmSoftwareInventory,
//   DeviceProcessEvents, DeviceNetworkEvents, AlertInfo, AlertEvidence,
//   DeviceInfo.
// Output: TriagePriority (1-8), PatchWave (Wave 1-4), LegacyOS, RecommendedActions.
// Lookback: 30 days. Run in Defender XDR Advanced Hunting.
// **********************
let Lookback = 30d;
let TargetSoftwareNames = dynamic([
    "iis", "internet_information_services", "exchange_server",
    "sharepoint", "asp.net"
]);
let WebWorkerBinaries = dynamic([
    "w3wp.exe", "inetinfo.exe", "umworkerprocess.exe",
    "msexchangehmworker.exe", "edgetransport.exe"
]);
let SuspiciousWebChildren = dynamic([
    "cmd.exe", "powershell.exe", "pwsh.exe", "whoami.exe", "net.exe",
    "net1.exe", "nltest.exe", "certutil.exe", "bitsadmin.exe",
    "rundll32.exe", "mshta.exe", "regsvr32.exe", "cscript.exe",
    "wscript.exe", "curl.exe", "csc.exe", "msbuild.exe"
]);
let AlertTitles = dynamic([
    "Possible web shell installation",
    "Suspicious IIS worker process behavior",
    "Suspected Exchange Server exploitation",
    "Potential human-operated malicious activity"
]);
union
(
    DeviceTvmSoftwareVulnerabilities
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
    | where SoftwareName has_any (TargetSoftwareNames)
    | project Timestamp = datetime(null), DeviceId, DeviceName,
              Kind = "Installed software",
              Value = strcat(SoftwareName, " ", SoftwareVersion),
              Detail = strcat("Vendor: ", SoftwareVendor, " | OS: ", OSPlatform)
),
(
    DeviceProcessEvents
    | where Timestamp > ago(Lookback)
    | extend IsWebWorker = FileName in~ (WebWorkerBinaries)
    | extend IsWebShellChild =
        InitiatingProcessFileName in~ (WebWorkerBinaries)
        and FileName in~ (SuspiciousWebChildren)
    | where IsWebWorker or IsWebShellChild
    | project Timestamp, DeviceId, DeviceName,
              Kind = iff(IsWebShellChild, "Suspicious web worker child", "Web worker observed"),
              Value = FileName,
              Detail = strcat("Parent: ", InitiatingProcessFileName,
                              " | Account: ", AccountName,
                              " | Cmd: ", ProcessCommandLine)
),
(
    AlertInfo
    | where Timestamp > ago(Lookback)
    | where Title in~ (AlertTitles)
        or Title has_any ("IIS", "Exchange", "SharePoint", "Web shell", "w3wp")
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
    | where InitiatingProcessFileName in~ (WebWorkerBinaries)
    | where ActionType == "ConnectionSuccess"
    | where RemoteIPType == "Public"
    | project Timestamp, DeviceId, DeviceName,
              Kind = "Web worker public outbound",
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
    WebWorkerEvents = countif(Kind == "Web worker observed"),
    SuspiciousChildEvents = countif(Kind == "Suspicious web worker child"),
    RelatedAlertEvents = countif(Kind == "Related Defender alert"),
    PublicConnectionEvents = countif(Kind == "Web worker public outbound"),
    ObservedContexts = make_set_if(Detail, Kind == "Web worker observed", 8),
    LastActivity = max(Timestamp),
    ActivityExamples = make_set_if(
        strcat(tostring(Timestamp), " | ", Kind, " | ", Detail),
        Kind in ("Suspicious web worker child", "Related Defender alert", "Web worker public outbound"),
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
| extend IsActive = WebWorkerEvents > 0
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
        "1 - Investigate immediately (possible web shell / exploitation)",
    (IsVulnerable or IsActive) and IsInternetFacing == true,
        "2 - High priority: internet-facing IIS/Exchange/SharePoint host",
    IsVulnerable and ExposureLevel =~ "High",
        "3 - Elevated: vulnerable web server, high exposure",
    IsActive and PublicConnectionEvents > 0,
        "4 - Review: web worker initiating public outbound connections",
    IsVulnerable,
        "5 - Review: unpatched Critical/High IIS/Exchange/SharePoint CVEs",
    IsInstalled and IsInternetFacing == true,
        "6 - Audit/harden: internet-facing web server role",
    IsInstalled,
        "7 - Inventory/lifecycle review",
    "8 - Review observed web worker activity"
)
| extend PatchWave = case(
    not(IsInstalled) and not(IsActive), "Investigate only",
    IsInternetFacing == true and (IsVulnerable or IsActive), "Wave 1",
    ExposureLevel =~ "High" or IsVulnerable, "Wave 2",
    IsActive, "Wave 3",
    "Wave 4"
)
| extend RecommendedActions = strcat_array(array_concat(
    iff(RelatedAlertEvents > 0 or SuspiciousChildEvents > 0,
        dynamic(["URGENT: Inspect w3wp.exe child processes and recent .aspx/.ashx/.asmx files in inetpub/Exchange OWA directories"]),
        dynamic([])),
    iff(IsVulnerable,
        dynamic(["Apply latest Microsoft Exchange CU/SU, SharePoint, or Windows IIS/HTTP.sys security update"]),
        dynamic([])),
    iff(PublicConnectionEvents > 0,
        dynamic(["Validate outbound public connections initiated by web worker processes in ActivityExamples"]),
        dynamic([])),
    iff(LegacyOS,
        dynamic(["Legacy OS detected: verify ESU status and isolate or migrate web workload"]),
        dynamic([]))
), "; ")
| project TriagePriority, PatchWave, DeviceName, DeviceId, OSPlatform,
          DeviceCategory, InternetFacing, ExposureLevel, OnboardingStatus,
          IsVulnerable, MatchedCves, IsInstalled, IsActive, InstalledVersions,
          LegacyOS, RecommendedActions, WebWorkerEvents, SuspiciousChildEvents,
          RelatedAlertEvents, PublicConnectionEvents, LastActivity,
          DeviceInfoTime, ObservedContexts, ActivityExamples
| order by TriagePriority asc, PatchWave asc, LastActivity desc
```
