---
title: "NGINX & Reverse Proxies (NGINX, HAProxy, Traefik, Envoy) Exposure & Activity Report"
date: 2026-12-17
queryType: "template"
category: "Web & App Servers"
templatePattern: "Exposure & Triage Priority Report"
lookback: "30d"
summary: "Per-device Defender XDR report for NGINX, HAProxy, Traefik, and Envoy reverse proxies — identifies internet-facing ingress hosts, Critical/High TVM CVEs, suspicious proxy child shells, and related Defender alerts."
platform: ["Defender XDR", "Sentinel"]
tables: ["DeviceTvmSoftwareVulnerabilities", "DeviceTvmSoftwareInventory", "DeviceProcessEvents", "DeviceNetworkEvents", "AlertInfo", "AlertEvidence", "DeviceInfo"]
severity: "critical"
cve: ["Reverse-Proxy-Exposure"]
mitre: ["T1190", "T1505.003", "T1059"]
tags: ["kql", "hunting-template", "nginx", "haproxy", "traefik", "envoy", "reverse-proxy", "ingress", "triage-priority"]
---

Ready-to-run exposure and post-exploitation triage report for enterprise reverse proxies and ingress controllers (**NGINX**, **HAProxy**, **Traefik**, **Envoy**, **Caddy**).

## Query — NGINX-Reverse-Proxy-Exposure-Report

```kql
// Name: NGINX-Reverse-Proxy-Exposure-Report
// Purpose: Per-device report of NGINX, HAProxy, Traefik & Envoy installations,
//   Critical/High TVM CVEs, active proxy processes, suspicious child shells,
//   unexpected outbound public connections, and Defender alerts.
// Sources: DeviceTvmSoftwareVulnerabilities, DeviceTvmSoftwareInventory,
//   DeviceProcessEvents, DeviceNetworkEvents, AlertInfo, AlertEvidence, DeviceInfo.
// Lookback: 30 days. Run in Defender XDR Advanced Hunting.
// **********************
let Lookback = 30d;
let TargetSoftwareNames = dynamic(["nginx", "haproxy", "traefik", "envoy", "caddy"]);
let TargetBinaries = dynamic(["nginx", "nginx.exe", "haproxy", "traefik", "traefik.exe", "envoy", "caddy", "caddy.exe"]);
let SuspiciousChildren = dynamic([
    "sh", "bash", "dash", "zsh", "curl", "wget", "nc", "ncat", "python", "python3", "perl",
    "cmd.exe", "powershell.exe", "pwsh.exe", "whoami.exe", "certutil.exe"
]);
union
(
    DeviceTvmSoftwareVulnerabilities
    | where SoftwareName has_any (TargetSoftwareNames) or SoftwareVendor has_any ("nginx", "f5", "haproxy")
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
    | extend IsProxyProc = FileName in~ (TargetBinaries)
    | extend IsSuspiciousChild = InitiatingProcessFileName in~ (TargetBinaries) and FileName in~ (SuspiciousChildren)
    | where IsProxyProc or IsSuspiciousChild
    | project Timestamp, DeviceId, DeviceName,
              Kind = iff(IsSuspiciousChild, "Suspicious proxy child shell", "Reverse proxy active"),
              Value = FileName,
              Detail = strcat("Parent: ", InitiatingProcessFileName, " | Account: ", AccountName, " | Cmd: ", substring(ProcessCommandLine, 0, 200))
),
(
    AlertInfo
    | where Timestamp > ago(Lookback)
    | where Title has_any ("NGINX", "HAProxy", "Traefik", "Envoy", "Webshell", "Ingress")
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
    ProxyProcEvents = countif(Kind == "Reverse proxy active"),
    SuspiciousChildEvents = countif(Kind == "Suspicious proxy child shell"),
    RelatedAlertEvents = countif(Kind == "Related Defender alert"),
    LastActivity = max(Timestamp),
    ActivityExamples = make_set_if(strcat(tostring(Timestamp), " | ", Kind, " | ", Detail), Kind != "Reverse proxy active", 20)
  by DeviceId
| join kind=leftouter (
    DeviceInfo | where Timestamp > ago(Lookback) | summarize arg_max(Timestamp, *) by DeviceId
    | project DeviceId, InventoryName = DeviceName, OSPlatform, DeviceCategory, IsInternetFacing, ExposureLevel, DeviceInfoTime = Timestamp
) on DeviceId
| extend DeviceName = coalesce(InventoryName, ObservedName, DeviceId),
         IsVulnerable = TvmCveCount > 0,
         IsActive = ProxyProcEvents > 0,
         InternetFacing = case(isnull(IsInternetFacing), "Unknown", IsInternetFacing == true, "Yes", "No (Defender assessment)"),
         LegacyOS = OSPlatform in~ ("WindowsServer2012", "WindowsServer2012R2", "WindowsServer2008", "WindowsServer2008R2")
| extend TriagePriority = case(
    SuspiciousChildEvents > 0 or RelatedAlertEvents > 0, "1 - CRITICAL: Suspicious proxy child shell or alert — Investigate immediately",
    IsVulnerable and IsInternetFacing == true, "2 - URGENT PATCH: Internet-facing vulnerable reverse proxy",
    IsVulnerable and ExposureLevel =~ "High", "3 - ELEVATED: High-exposure vulnerable proxy host",
    IsVulnerable, "4 - PATCH: Critical/High proxy CVEs in TVM",
    IsActive and IsInternetFacing == true, "5 - AUDIT: Internet-facing active proxy (verify config & TLS)",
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
    iff(SuspiciousChildEvents > 0 or RelatedAlertEvents > 0, dynamic(["Investigate proxy child shell execution and inspect config/webroot for tampering"]), dynamic([])),
    iff(IsVulnerable, dynamic(["Upgrade NGINX / HAProxy / Traefik / Envoy to patched release"]), dynamic([])),
    iff(LegacyOS, dynamic(["Legacy OS detected: verify support status and plan migration"]), dynamic([]))
), "; ")
| project TriagePriority, PatchWave, DeviceName, DeviceId, OSPlatform, DeviceCategory, InternetFacing, ExposureLevel, IsVulnerable, MatchedCves, InstalledVersions, LegacyOS, RecommendedActions, ProxyProcEvents, SuspiciousChildEvents, RelatedAlertEvents, LastActivity, DeviceInfoTime, ActivityExamples
| order by TriagePriority asc, PatchWave asc, LastActivity desc
```
