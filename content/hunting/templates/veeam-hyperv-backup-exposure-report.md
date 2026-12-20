---
title: "Veeam Backup & Microsoft Hyper-V Infrastructure Exposure & Ransomware Triage Report"
date: 2026-12-17
queryType: "template"
category: "RMM & Virtualization"
templatePattern: "Exposure & Triage Priority Report"
lookback: "30d"
summary: "Per-device Defender XDR report for Veeam Backup & Replication / Veeam ONE and Microsoft Hyper-V hosts — surfaces vulnerable backup/hypervisor servers, suspicious child spawns, backup/shadow-copy deletion commands, and Defender alerts."
platform: ["Defender XDR", "Sentinel"]
tables: ["DeviceTvmSoftwareVulnerabilities", "DeviceTvmSoftwareInventory", "DeviceProcessEvents", "DeviceNetworkEvents", "AlertInfo", "AlertEvidence", "DeviceInfo"]
severity: "critical"
cve: ["CVE-2024-40711", "CVE-2023-27532", "Veeam-HyperV-KEV"]
mitre: ["T1490", "T1190", "T1003", "T1552"]
tags: ["kql", "hunting-template", "veeam", "hyper-v", "backup", "virtualization", "ransomware", "triage-priority", "kev"]
---

Ready-to-run Tier-0 infrastructure exposure and ransomware-defense report for **Veeam** (`Veeam Backup & Replication`, `Veeam ONE`, `Veeam Agent`, `Service Provider Console`) and **Microsoft Hyper-V** (`vmms.exe`, `vmwp.exe`, `vmcompute.exe`).

Backup servers and hypervisors are the **#1 ransomware kill-chain target**. This report immediately surfaces:
1. Every Veeam backup server, Veeam Agent, and Hyper-V host plus Critical/High TVM CVEs (e.g., `CVE-2024-40711` RCE, `CVE-2023-27532` credential theft).
2. Suspicious child processes spawned by Veeam or Hyper-V services (`powershell`, `cmd`, `net`, `whoami`, `certutil`).
3. **Backup inhibition / shadow-copy tampering commands** (`vssadmin delete`, `wbadmin delete`, `Remove-VBRBackup`, `Stop-Service Veeam*`, `bcdedit /set recoveryenabled no`) on or targeting these Tier-0 hosts.

## Query — Veeam-HyperV-Exposure-and-Ransomware-Triage-Report

```kql
// Name: Veeam-HyperV-Exposure-and-Ransomware-Triage-Report
// Purpose: Per-device Tier-0 report of Veeam Backup & Hyper-V hosts, TVM CVEs,
//   active backup/hypervisor services, suspicious child spawns, backup/shadow-copy
//   deletion attempts, Veeam port 9401/9392 exposure, and related Defender alerts.
// Sources: DeviceTvmSoftwareVulnerabilities, DeviceTvmSoftwareInventory,
//   DeviceProcessEvents, DeviceNetworkEvents, AlertInfo, AlertEvidence, DeviceInfo.
// Output: TriagePriority (1-7), PatchWave (Wave 1-4), LegacyOS, RecommendedActions.
// Lookback: 30 days. Run in Defender XDR Advanced Hunting.
// **********************
let Lookback = 30d;
let TargetSoftwareNames = dynamic([
    "veeam", "hyper-v", "hyperv"
]);
let TargetBinaries = dynamic([
    "veeam.backup.service.exe", "veeam.backup.manager.exe", "veeam.backup.mount.service.exe",
    "veeam.backup.catalogdataservice.exe", "veeam.backup.agent.configurationservice.exe",
    "veeamagent.exe", "veeamdeploymentservice.exe", "veeam.one.monitor.service.exe",
    "vmms.exe", "vmwp.exe", "vmcompute.exe"
]);
let SuspiciousChildren = dynamic([
    "cmd.exe", "powershell.exe", "pwsh.exe", "whoami.exe", "net.exe", "net1.exe",
    "nltest.exe", "certutil.exe", "bitsadmin.exe", "rundll32.exe", "mshta.exe",
    "reg.exe", "ntdsutil.exe", "procdump.exe"
]);
union
(
    DeviceTvmSoftwareVulnerabilities
    | where SoftwareVendor has "veeam"
        or SoftwareName has_any (TargetSoftwareNames)
        or CveId in~ ("CVE-2024-40711", "CVE-2023-27532", "CVE-2024-29849", "CVE-2025-23120")
    | where VulnerabilitySeverityLevel in~ ("Critical", "High")
    | project Timestamp = datetime(null), DeviceId, DeviceName,
              Kind = "TVM vulnerable CVE",
              Value = strcat(CveId, " (", SoftwareName, " ", SoftwareVersion, ")"),
              Detail = strcat("Severity: ", VulnerabilitySeverityLevel,
                              " | Fix: ", RecommendedSecurityUpdate)
),
(
    DeviceTvmSoftwareInventory
    | where SoftwareVendor has "veeam" or SoftwareName has_any (TargetSoftwareNames)
    | project Timestamp = datetime(null), DeviceId, DeviceName,
              Kind = "Installed software",
              Value = strcat(SoftwareName, " ", SoftwareVersion),
              Detail = strcat("Vendor: ", SoftwareVendor, " | OS: ", OSPlatform)
),
(
    DeviceProcessEvents
    | where Timestamp > ago(Lookback)
    | extend IsInfraProc = FileName in~ (TargetBinaries)
    | extend IsSuspiciousChild =
        InitiatingProcessFileName in~ (TargetBinaries)
        and FileName in~ (SuspiciousChildren)
    | extend IsBackupTamper =
        (ProcessCommandLine has_any ("vssadmin", "wbadmin", "bcdedit", "shadowcopy")
            and ProcessCommandLine has_any ("delete", "resize", "recoveryenabled no", "ignoreallfailures"))
        or (ProcessCommandLine has_any ("veeam", "vbrbackup", "vbrjob")
            and ProcessCommandLine has_any ("remove-vbr", "stop-service", "disable-vbr", "delete", "sc stop", "net stop"))
    | where IsInfraProc or IsSuspiciousChild or IsBackupTamper
    | project Timestamp, DeviceId, DeviceName,
              Kind = case(
                  IsBackupTamper, "Backup/shadow-copy tamper command",
                  IsSuspiciousChild, "Suspicious Veeam/Hyper-V child",
                  "Veeam/Hyper-V service active"
              ),
              Value = FileName,
              Detail = strcat("Parent: ", InitiatingProcessFileName,
                              " | Account: ", AccountName,
                              " | Cmd: ", ProcessCommandLine)
),
(
    DeviceNetworkEvents
    | where Timestamp > ago(Lookback)
    | where ActionType == "ConnectionSuccess"
    | where LocalPort in (9392, 9401, 9395, 6160, 6162, 2179)
        or RemotePort in (9392, 9401, 2179)
    | project Timestamp, DeviceId, DeviceName,
              Kind = "Veeam/Hyper-V management port traffic",
              Value = strcat(RemoteIP, ":", tostring(RemotePort), " (local:", tostring(LocalPort), ")"),
              Detail = strcat("Proc: ", InitiatingProcessFileName,
                              " | Remote: ", RemoteIP, ":", tostring(RemotePort))
),
(
    AlertInfo
    | where Timestamp > ago(Lookback)
    | where Title has_any ("Veeam", "Hyper-V", "shadow copy", "backup", "ransomware")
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
    InfraProcEvents = countif(Kind == "Veeam/Hyper-V service active"),
    BackupTamperEvents = countif(Kind == "Backup/shadow-copy tamper command"),
    SuspiciousChildEvents = countif(Kind == "Suspicious Veeam/Hyper-V child"),
    MgmtPortEvents = countif(Kind == "Veeam/Hyper-V management port traffic"),
    RelatedAlertEvents = countif(Kind == "Related Defender alert"),
    LastActivity = max(Timestamp),
    ActivityExamples = make_set_if(
        strcat(tostring(Timestamp), " | ", Kind, " | ", Detail),
        Kind in ("Backup/shadow-copy tamper command", "Suspicious Veeam/Hyper-V child", "Related Defender alert"),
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
| extend IsVeeamServer = tostring(InstalledVersions) has "backup" or tostring(InstalledVersions) has "veeam one"
| extend IsHyperVHost = tostring(ActivityExamples) has "vmms" or InfraProcEvents > 0 and tostring(InstalledVersions) has "hyper"
| extend IsInstalled = array_length(InstalledVersions) > 0 or IsVulnerable
| extend IsActive = InfraProcEvents > 0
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
    BackupTamperEvents > 0 or SuspiciousChildEvents > 0 or RelatedAlertEvents > 0,
        "1 - CRITICAL: Backup tamper, suspicious Veeam/Hyper-V child, or alert — Isolate & Investigate",
    (IsVeeamServer or IsVulnerable) and IsInternetFacing == true,
        "2 - URGENT: Internet-facing Veeam/Hyper-V host or Critical CVE",
    IsVeeamServer or (IsVulnerable and ExposureLevel =~ "High"),
        "3 - Tier-0 Elevated: Veeam backup server or high-exposure vulnerable host",
    IsVulnerable,
        "4 - Patch: Critical/High Veeam/Hyper-V CVEs in TVM",
    IsActive,
        "5 - Tier-0 Hardening: Active Veeam/Hyper-V host (verify immutable backups & domain isolation)",
    IsInstalled,
        "6 - Inventory/lifecycle review",
    "7 - Review management port activity"
)
| extend PatchWave = case(
    BackupTamperEvents > 0 or SuspiciousChildEvents > 0, "IR / Isolate",
    IsVeeamServer or IsInternetFacing == true, "Wave 1",
    IsVulnerable or ExposureLevel =~ "High", "Wave 2",
    IsActive, "Wave 3",
    "Wave 4"
)
| extend RecommendedActions = strcat_array(array_concat(
    iff(BackupTamperEvents > 0 or SuspiciousChildEvents > 0 or RelatedAlertEvents > 0,
        dynamic(["Investigate backup deletion commands, suspicious child spawns, and Defender alerts immediately"]),
        dynamic([])),
    iff(IsVeeamServer,
        dynamic(["Tier-0 Veeam Server: patch in Wave 1, verify MFA & immutable repositories, restrict ports 9392/9401, and keep off Active Directory domain where possible"]),
        dynamic([])),
    iff(IsVulnerable,
        dynamic(["Apply latest Veeam security patch / Windows Hyper-V cumulative update"]),
        dynamic([])),
    iff(LegacyOS,
        dynamic(["Legacy OS detected on Tier-0 workload: verify ESU status and plan urgent migration"]),
        dynamic([]))
), "; ")
| project TriagePriority, PatchWave, DeviceName, DeviceId, OSPlatform,
          DeviceCategory, InternetFacing, ExposureLevel, IsVeeamServer,
          IsVulnerable, MatchedCves, InstalledVersions, LegacyOS,
          RecommendedActions, InfraProcEvents, BackupTamperEvents,
          SuspiciousChildEvents, MgmtPortEvents, RelatedAlertEvents,
          LastActivity, DeviceInfoTime, ActivityExamples
| order by TriagePriority asc, PatchWave asc, LastActivity desc
```
