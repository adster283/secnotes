---
title: "SASE & Zero Trust Agents (Zscaler Client Connector & Netskope Client) Exposure & Tampering Report"
date: 2026-12-17
queryType: "template"
category: "VPN & Edge"
templatePattern: "Exposure & Triage Priority Report"
lookback: "30d"
summary: "Per-device Defender XDR report for Zscaler Client Connector (ZCC) and Netskope Client — tracks installed versions, TVM CVEs, agent service stop/uninstall tampering attempts, and suspicious child process spawns."
platform: ["Defender XDR", "Sentinel"]
tables: ["DeviceTvmSoftwareVulnerabilities", "DeviceTvmSoftwareInventory", "DeviceProcessEvents", "AlertInfo", "AlertEvidence", "DeviceInfo"]
severity: "high"
cve: ["SASE-Agent-Exposure"]
mitre: ["T1562.001", "T1068", "T1133"]
tags: ["kql", "hunting-template", "zscaler", "netskope", "sase", "ztna", "tampering", "triage-priority"]
---

Ready-to-run exposure and tamper-detection report for enterprise SASE / ZTNA endpoint agents: **Zscaler Client Connector (ZCC)** and **Netskope Client**. Because these agents run with `SYSTEM` privileges and control web/tunnel egress, this query catches:
1. Vulnerable or outdated Zscaler / Netskope client versions across Windows, macOS, and Linux.
2. **Defense evasion / tampering attempts** (`sc stop`, `taskkill`, `msiexec /x`, `Stop-Service`, `net stop`) targeting Zscaler or Netskope services.
3. Suspicious child processes spawned by SASE binaries (local privilege escalation / DLL sideloading indicators).

## Query — Zscaler-Netskope-SASE-Exposure-and-Tampering-Report

```kql
// Name: Zscaler-Netskope-SASE-Exposure-and-Tampering-Report
// Purpose: Per-device report of Zscaler Client Connector & Netskope Client
//   installations, TVM CVEs, agent execution, service tampering/bypass attempts,
//   suspicious child spawns, and related Defender alerts.
// Sources: DeviceTvmSoftwareVulnerabilities, DeviceTvmSoftwareInventory,
//   DeviceProcessEvents, AlertInfo, AlertEvidence, DeviceInfo.
// Output: TriagePriority (1-6), PatchWave (Wave 1-4), LegacyOS, RecommendedActions.
// Lookback: 30 days. Run in Defender XDR Advanced Hunting.
// **********************
let Lookback = 30d;
let TargetSoftwareNames = dynamic([
    "zscaler", "netskope", "stagent"
]);
let TargetBinaries = dynamic([
    "zsatunnel.exe", "zsatray.exe", "zsatraymanager.exe", "zsaservice.exe",
    "zsaupdater.exe", "zsaupm.exe", "zdpapp.exe", "zdpservice.exe",
    "stagentsvc.exe", "stagentui.exe", "epdlp.exe", "nsclient", "zscaler"
]);
let TamperTools = dynamic([
    "sc.exe", "net.exe", "net1.exe", "taskkill.exe", "powershell.exe",
    "pwsh.exe", "cmd.exe", "msiexec.exe", "wmic.exe", "launchctl", "systemctl"
]);
let SuspiciousChildren = dynamic([
    "cmd.exe", "powershell.exe", "pwsh.exe", "whoami.exe", "net.exe",
    "certutil.exe", "bitsadmin.exe", "rundll32.exe", "mshta.exe",
    "sh", "bash", "curl", "wget"
]);
union
(
    DeviceTvmSoftwareVulnerabilities
    | where SoftwareVendor has_any ("zscaler", "netskope")
        or SoftwareName has_any (TargetSoftwareNames)
    | where VulnerabilitySeverityLevel in~ ("Critical", "High", "Medium")
    | project Timestamp = datetime(null), DeviceId, DeviceName,
              Kind = "TVM vulnerable CVE",
              Value = strcat(CveId, " (", SoftwareName, " ", SoftwareVersion, ")"),
              Detail = strcat("Severity: ", VulnerabilitySeverityLevel,
                              " | Fix: ", RecommendedSecurityUpdate)
),
(
    DeviceTvmSoftwareInventory
    | where SoftwareVendor has_any ("zscaler", "netskope")
        or SoftwareName has_any (TargetSoftwareNames)
    | project Timestamp = datetime(null), DeviceId, DeviceName,
              Kind = "Installed software",
              Value = strcat(SoftwareName, " ", SoftwareVersion),
              Detail = strcat("Vendor: ", SoftwareVendor, " | OS: ", OSPlatform)
),
(
    DeviceProcessEvents
    | where Timestamp > ago(Lookback)
    | extend IsSaseProc = FileName in~ (TargetBinaries)
    | extend IsSuspiciousChild =
        InitiatingProcessFileName in~ (TargetBinaries)
        and FileName in~ (SuspiciousChildren)
    | extend IsTamperAttempt =
        FileName in~ (TamperTools)
        and ProcessCommandLine has_any ("zsatunnel", "zsaservice", "zscaler", "stagentsvc", "netskope")
        and ProcessCommandLine has_any ("stop", "delete", "disable", "kill", "/x", "uninstall", "unload", "config")
    | where IsSaseProc or IsSuspiciousChild or IsTamperAttempt
    | project Timestamp, DeviceId, DeviceName,
              Kind = case(
                  IsTamperAttempt, "SASE agent tamper/bypass attempt",
                  IsSuspiciousChild, "Suspicious SASE child process",
                  "SASE agent active"
              ),
              Value = FileName,
              Detail = strcat("Parent: ", InitiatingProcessFileName,
                              " | Account: ", AccountName,
                              " | Cmd: ", ProcessCommandLine)
),
(
    AlertInfo
    | where Timestamp > ago(Lookback)
    | where Title has_any ("Zscaler", "Netskope", "SASE", "security agent")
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
    TvmCveCount = countif(Kind == "TVM vulnerable CVE"),
    SaseProcEvents = countif(Kind == "SASE agent active"),
    TamperEvents = countif(Kind == "SASE agent tamper/bypass attempt"),
    SuspiciousChildEvents = countif(Kind == "Suspicious SASE child process"),
    RelatedAlertEvents = countif(Kind == "Related Defender alert"),
    LastActivity = max(Timestamp),
    ActivityExamples = make_set_if(
        strcat(tostring(Timestamp), " | ", Kind, " | ", Detail),
        Kind in ("SASE agent tamper/bypass attempt", "Suspicious SASE child process", "Related Defender alert"),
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
| extend IsActive = SaseProcEvents > 0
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
    TamperEvents > 0 or SuspiciousChildEvents > 0 or RelatedAlertEvents > 0,
        "1 - Investigate immediately (SASE tampering, suspicious child, or alert)",
    IsVulnerable and IsInternetFacing == true,
        "2 - High priority: internet-facing vulnerable SASE endpoint",
    IsVulnerable and ExposureLevel =~ "High",
        "3 - Elevated: high-exposure vulnerable SASE endpoint",
    IsVulnerable,
        "4 - Patch: vulnerable Zscaler / Netskope client in TVM",
    IsInstalled and not(IsActive),
        "5 - Coverage gap: SASE client installed but no active process in 30d",
    "6 - Healthy inventory / lifecycle review"
)
| extend PatchWave = case(
    TamperEvents > 0 or SuspiciousChildEvents > 0, "IR / Investigate",
    IsVulnerable and IsInternetFacing == true, "Wave 1",
    IsVulnerable or ExposureLevel =~ "High", "Wave 2",
    IsInstalled and not(IsActive), "Wave 3",
    "Wave 4"
)
| extend RecommendedActions = strcat_array(array_concat(
    iff(TamperEvents > 0,
        dynamic(["Review TamperEvents commands immediately; verify tamper-protection password is enforced in Zscaler/Netskope tenant"]),
        dynamic([])),
    iff(SuspiciousChildEvents > 0 or RelatedAlertEvents > 0,
        dynamic(["Investigate suspicious child processes spawned by SASE SYSTEM services (possible LPE/DLL hijack)"]),
        dynamic([])),
    iff(IsVulnerable,
        dynamic(["Roll out updated Zscaler Client Connector / Netskope Client build via Intune/SCCM or tenant auto-update"]),
        dynamic([])),
    iff(IsInstalled and not(IsActive),
        dynamic(["Verify why SASE agent is installed but inactive (broken service, disabled tunnel, or stale host)"]),
        dynamic([]))
), "; ")
| project TriagePriority, PatchWave, DeviceName, DeviceId, OSPlatform,
          DeviceCategory, InternetFacing, ExposureLevel, IsVulnerable,
          MatchedCves, InstalledVersions, LegacyOS, RecommendedActions,
          SaseProcEvents, TamperEvents, SuspiciousChildEvents,
          RelatedAlertEvents, LastActivity, DeviceInfoTime, ActivityExamples
| order by TriagePriority asc, PatchWave asc, LastActivity desc
```
