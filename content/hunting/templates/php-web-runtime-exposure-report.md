---
title: "PHP & Web Runtime (PHP-CGI, PHP-FPM, XAMPP & Webshell RCE) Exposure & Activity Report"
date: 2026-12-17
queryType: "template"
category: "Web & App Servers"
templatePattern: "Exposure & Triage Priority Report"
lookback: "30d"
summary: "Per-device Defender XDR report for PHP (PHP-CGI, PHP-FPM, CLI, XAMPP/WAMP, IIS FastCGI) — surfaces installed/vulnerable PHP versions, TVM CVEs, suspicious PHP child shells (webshell/RCE), outbound C2 connections, and Defender alerts."
platform: ["Defender XDR", "Sentinel"]
tables: ["DeviceTvmSoftwareVulnerabilities", "DeviceTvmSoftwareInventory", "DeviceProcessEvents", "DeviceNetworkEvents", "AlertInfo", "AlertEvidence", "DeviceInfo"]
severity: "critical"
cve: ["CVE-2024-4577", "PHP-Advisory"]
mitre: ["T1190", "T1505.003", "T1059"]
tags: ["kql", "hunting-template", "php", "php-cgi", "php-fpm", "xampp", "webshell", "rce", "web-server", "triage-priority"]
---

Ready-to-run exposure and post-exploitation triage report for **PHP** (`php.exe`, `php-cgi.exe`, `php-win.exe`, `php`, `php-fpm`, `XAMPP`, `WAMP`, `IIS FastCGI`, `WordPress`/`Drupal`/`Laravel` servers).

Because PHP is frequently bundled inside third-party apps (XAMPP, WAMP, monitoring tools, legacy IIS/Apache sites) and often missed by standard patch cycles, this report surfaces:
1. Every Windows & Linux host with **PHP installed or flagged in Defender TVM** (including critical CGI/FPM RCE advisories like `CVE-2024-4577`).
2. **Active PHP execution** (`php.exe`, `php-cgi.exe`, `php-fpm`) — even portable/unregistered binaries that don't show up in Add/Remove Programs.
3. **Webshell / RCE indicators** — PHP processes spawning shells or downloaders (`cmd.exe`, `powershell.exe`, `sh`, `bash`, `whoami`, `certutil`, `curl`, `wget`, `nc`) or making outbound public connections.

## Query — PHP-Web-Runtime-Exposure-and-Activity-Report

```kql
// Name: PHP-Web-Runtime-Exposure-and-Activity-Report
// Purpose: Per-device report of PHP installations (PHP-CGI, PHP-FPM, CLI, XAMPP),
//   Critical/High TVM CVEs, active PHP runtime execution, suspicious child shells
//   (webshell / RCE), outbound public network connections from PHP, and alerts.
// Sources: DeviceTvmSoftwareVulnerabilities, DeviceTvmSoftwareInventory,
//   DeviceProcessEvents, DeviceNetworkEvents, AlertInfo, AlertEvidence, DeviceInfo.
// Output: TriagePriority (1-7), PatchWave (Wave 1-4), LegacyOS, RecommendedActions.
// Lookback: 30 days. Run in Defender XDR Advanced Hunting.
// **********************
let Lookback = 30d;
let TargetSoftwareNames = dynamic([
    "php", "xampp", "wampserver", "wamp", "laravel", "wordpress", "drupal"
]);
let TargetBinaries = dynamic([
    "php.exe", "php-cgi.exe", "php-win.exe", "phpdbg.exe",
    "php", "php-cgi", "php-fpm", "php8.1", "php8.2", "php8.3", "php8.4"
]);
let SuspiciousChildren = dynamic([
    "cmd.exe", "powershell.exe", "pwsh.exe", "whoami.exe", "net.exe", "net1.exe",
    "nltest.exe", "ipconfig.exe", "systeminfo.exe", "certutil.exe", "bitsadmin.exe",
    "rundll32.exe", "mshta.exe", "wscript.exe", "cscript.exe",
    "sh", "bash", "dash", "zsh", "curl", "wget", "nc", "ncat", "python", "python3", "perl"
]);
union
(
    DeviceTvmSoftwareVulnerabilities
    | where SoftwareVendor has "php"
        or SoftwareName =~ "php"
        or SoftwareName startswith "php_"
        or SoftwareName has_any ("php-cgi", "php-fpm", "xampp", "wamp")
    | where VulnerabilitySeverityLevel in~ ("Critical", "High")
    | project Timestamp = datetime(null), DeviceId, DeviceName,
              Kind = "TVM vulnerable CVE",
              Value = strcat(CveId, " (", SoftwareName, " ", SoftwareVersion, ")"),
              Detail = strcat("Severity: ", VulnerabilitySeverityLevel,
                              " | Fix: ", RecommendedSecurityUpdate)
),
(
    DeviceTvmSoftwareInventory
    | where SoftwareVendor has "php"
        or SoftwareName =~ "php"
        or SoftwareName startswith "php_"
        or SoftwareName has_any ("php-cgi", "php-fpm", "xampp", "wamp")
    | project Timestamp = datetime(null), DeviceId, DeviceName,
              Kind = "Installed software",
              Value = strcat(SoftwareName, " ", SoftwareVersion),
              Detail = strcat("Vendor: ", SoftwareVendor, " | OS: ", OSPlatform)
),
(
    DeviceProcessEvents
    | where Timestamp > ago(Lookback)
    | extend IsPhpProc =
        FileName in~ (TargetBinaries)
        or FileName matches regex @"^php-?fpm\d*(\.\d+)?$"
    | extend IsSuspiciousChild =
        (InitiatingProcessFileName in~ (TargetBinaries)
            or InitiatingProcessFileName matches regex @"^php-?fpm\d*(\.\d+)?$")
        and FileName in~ (SuspiciousChildren)
    | extend IsCgiArgInjection =
        FileName in~ ("php-cgi.exe", "php-cgi")
        and ProcessCommandLine has_any ("allow_url_include", "auto_prepend_file", "php://input", "-d ")
    | where IsPhpProc or IsSuspiciousChild or IsCgiArgInjection
    | project Timestamp, DeviceId, DeviceName,
              Kind = case(
                  IsCgiArgInjection, "PHP-CGI exploit/injection attempt",
                  IsSuspiciousChild, "Suspicious PHP child shell (Webshell/RCE)",
                  "PHP runtime active"
              ),
              Value = FileName,
              Detail = strcat("Parent: ", InitiatingProcessFileName,
                              " | Account: ", AccountName,
                              " | Path: ", FolderPath,
                              " | Cmd: ", substring(ProcessCommandLine, 0, 220))
),
(
    DeviceNetworkEvents
    | where Timestamp > ago(Lookback)
    | where ActionType == "ConnectionSuccess"
    | where InitiatingProcessFileName in~ (TargetBinaries)
        or InitiatingProcessFileName matches regex @"^php-?fpm\d*(\.\d+)?$"
    | where RemoteIPType == "Public"
    | project Timestamp, DeviceId, DeviceName,
              Kind = "PHP outbound public connection",
              Value = strcat(RemoteIP, ":", tostring(RemotePort)),
              Detail = strcat("Proc: ", InitiatingProcessFileName,
                              " | Remote: ", RemoteIP, ":", tostring(RemotePort),
                              " | URL: ", RemoteUrl)
),
(
    AlertInfo
    | where Timestamp > ago(Lookback)
    | where Title has_any ("PHP", "Webshell", "web shell", "XAMPP", "CVE-2024-4577")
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
)
| where isnotempty(DeviceId)
| summarize
    ObservedName = take_any(DeviceName),
    MatchedCves = make_set_if(Value, Kind == "TVM vulnerable CVE", 15),
    InstalledVersions = make_set_if(Value, Kind == "Installed software", 15),
    OutboundTargets = make_set_if(Value, Kind == "PHP outbound public connection", 15),
    TvmCveCount = countif(Kind == "TVM vulnerable CVE"),
    PhpProcEvents = countif(Kind == "PHP runtime active"),
    SuspiciousChildEvents = countif(Kind in ("Suspicious PHP child shell (Webshell/RCE)", "PHP-CGI exploit/injection attempt")),
    PublicConnEvents = countif(Kind == "PHP outbound public connection"),
    RelatedAlertEvents = countif(Kind == "Related Defender alert"),
    LastActivity = max(Timestamp),
    ActivityExamples = make_set_if(
        strcat(tostring(Timestamp), " | ", Kind, " | ", Detail),
        Kind in ("PHP-CGI exploit/injection attempt", "Suspicious PHP child shell (Webshell/RCE)", "Related Defender alert", "PHP outbound public connection"),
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
| extend IsActive = PhpProcEvents > 0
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
    SuspiciousChildEvents > 0 or RelatedAlertEvents > 0,
        "1 - CRITICAL: Suspicious PHP shell/exploit or Defender alert — Investigate immediately",
    IsVulnerable and IsInternetFacing == true,
        "2 - URGENT PATCH: Internet-facing host with vulnerable PHP",
    IsActive and IsInternetFacing == true,
        "3 - HIGH: Internet-facing host actively running PHP (verify patch level)",
    IsVulnerable and ExposureLevel =~ "High",
        "4 - ELEVATED: High-exposure host with Critical/High PHP CVEs",
    IsVulnerable,
        "5 - PATCH: Critical/High PHP CVEs in TVM",
    IsActive,
        "6 - AUDIT: Active PHP runtime observed (check bundled XAMPP/portable installs)",
    "7 - Inventory/lifecycle review"
)
| extend PatchWave = case(
    SuspiciousChildEvents > 0 or RelatedAlertEvents > 0, "IR / Isolate",
    IsInternetFacing == true and (IsVulnerable or IsActive), "Wave 1",
    IsVulnerable or ExposureLevel =~ "High", "Wave 2",
    IsActive, "Wave 3",
    "Wave 4"
)
| extend RecommendedActions = strcat_array(array_concat(
    iff(SuspiciousChildEvents > 0 or RelatedAlertEvents > 0,
        dynamic(["Investigate PHP child shell/exploit commands and check webroot for dropped .php webshells immediately"]),
        dynamic([])),
    iff(PublicConnEvents > 0,
        dynamic(["Review OutboundTargets for unexpected reverse shells or payload downloads from PHP processes"]),
        dynamic([])),
    iff(IsVulnerable or IsActive,
        dynamic(["Upgrade PHP to latest supported 8.x security release, disable CGI mode if unused, and check bundled XAMPP/IIS FastCGI installs"]),
        dynamic([])),
    iff(LegacyOS,
        dynamic(["Legacy OS detected: verify ESU status and plan migration"]),
        dynamic([]))
), "; ")
| project TriagePriority, PatchWave, DeviceName, DeviceId, OSPlatform,
          DeviceCategory, InternetFacing, ExposureLevel, IsVulnerable,
          MatchedCves, InstalledVersions, OutboundTargets, LegacyOS,
          RecommendedActions, PhpProcEvents, SuspiciousChildEvents,
          PublicConnEvents, RelatedAlertEvents, LastActivity,
          DeviceInfoTime, ActivityExamples
| order by TriagePriority asc, PatchWave asc, LastActivity desc
```
