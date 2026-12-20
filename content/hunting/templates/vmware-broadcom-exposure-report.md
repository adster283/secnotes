---
title: "VMware / Broadcom (VMware Tools, Workstation & ESXi Guest Escape) Triage Report"
date: 2026-12-17
queryType: "template"
category: "RMM & Virtualization"
templatePattern: "Exposure & Triage Priority Report"
lookback: "30d"
summary: "Per-device Defender XDR triage report for VMware Tools, Workstation, Horizon, and vCenter (26+ KEVs, including CVE-2023-20867 guest-takeover ransomware abuse) — flags suspicious vmtoolsd.exe child shells, vulnerable TVM installs, and Wave 1 servers."
platform: ["Defender XDR", "Sentinel"]
tables: ["DeviceTvmSoftwareVulnerabilities", "DeviceTvmSoftwareInventory", "DeviceProcessEvents", "DeviceNetworkEvents", "AlertInfo", "AlertEvidence", "DeviceInfo"]
severity: "critical"
cve: ["CVE-2023-20867", "VMware-Broadcom-KEV"]
mitre: ["T1190", "T1059", "T1021"]
tags: ["kql", "hunting-template", "vmware", "broadcom", "vmtoolsd", "esxi", "ransomware", "triage-priority", "kev"]
---

Ready-to-run exposure and compromise-triage report for **VMware / Broadcom** (`VMware Tools`, `VMware Workstation`, `VMware Horizon`, `VMware Aria / vCenter`). Crucially, **`vmtoolsd.exe` spawning `cmd.exe`, `powershell.exe`, `sh`, or `bash`** is one of the highest-signal indicators of an attacker pivoting from a compromised ESXi host directly into guest VMs (as seen in `CVE-2023-20867` ransomware campaigns).

## Query — VMware-Broadcom-Exposure-Report

```kql
// Name: VMware-Broadcom-Exposure-Report
// Purpose: Per-device report of VMware Tools / Workstation / Horizon
//   installations, critical TVM CVEs, vmtoolsd execution, suspicious ESXi-to-
//   guest child shells (CVE-2023-20867 indicator), and Defender alerts.
// Sources: DeviceTvmSoftwareVulnerabilities, DeviceTvmSoftwareInventory,
//   DeviceProcessEvents, DeviceNetworkEvents, AlertInfo, AlertEvidence,
//   DeviceInfo.
// Output: TriagePriority (1-8), PatchWave (Wave 1-4), LegacyOS, RecommendedActions.
// Lookback: 30 days. Run in Defender XDR Advanced Hunting.
// **********************
let Lookback = 30d;
let TargetSoftwareNames = dynamic([
    "vmware_tools", "vmware_workstation", "vmware_horizon",
    "vmware_player", "vmware_vcenter", "vmware_aria", "vmware_remote_console"
]);
let TargetBinaries = dynamic([
    "vmtoolsd.exe", "vmtoolsd", "vmware-vmx.exe", "vmware.exe",
    "vmacthlp.exe", "vmware-view.exe"
]);
let SuspiciousGuestChildren = dynamic([
    "cmd.exe", "powershell.exe", "pwsh.exe", "whoami.exe", "net.exe",
    "net1.exe", "nltest.exe", "vssadmin.exe", "wbadmin.exe", "bcdedit.exe",
    "certutil.exe", "bitsadmin.exe", "rundll32.exe", "mshta.exe",
    "sh", "bash", "dash", "curl", "wget", "python", "python3"
]);
union
(
    DeviceTvmSoftwareVulnerabilities
    | where SoftwareVendor has_any ("vmware", "broadcom")
        or SoftwareName has_any (TargetSoftwareNames)
    | where VulnerabilitySeverityLevel in~ ("Critical", "High")
    | project Timestamp = datetime(null), DeviceId, DeviceName,
              Kind = "TVM vulnerable CVE",
              Value = strcat(CveId, " (", SoftwareName, " ", SoftwareVersion, ")"),
              Detail = strcat("Severity: ", VulnerabilitySeverityLevel,
                              " | Fix: ", RecommendedSecurityUpdate)
),
(
    DeviceTvmSoftwareInventory
    | where SoftwareVendor has_any ("vmware", "broadcom")
        or SoftwareName has_any (TargetSoftwareNames)
    | project Timestamp = datetime(null), DeviceId, DeviceName,
              Kind = "Installed software",
              Value = strcat(SoftwareName, " ", SoftwareVersion),
              Detail = strcat("Vendor: ", SoftwareVendor, " | OS: ", OSPlatform)
),
(
    DeviceProcessEvents
    | where Timestamp > ago(Lookback)
    | extend IsVmwareProc = FileName in~ (TargetBinaries)
    | extend IsSuspiciousChild =
        InitiatingProcessFileName in~ (TargetBinaries)
        and FileName in~ (SuspiciousGuestChildren)
        // Filter standard benign VMware power scripts if needed:
        and not(ProcessCommandLine has_any ("poweron-vm-default.bat", "poweroff-vm-default.bat", "resume-vm-default.bat", "suspend-vm-default.bat"))
    | where IsVmwareProc or IsSuspiciousChild
    | project Timestamp, DeviceId, DeviceName,
              Kind = iff(IsSuspiciousChild, "Suspicious vmtoolsd/VMware child", "VMware process observed"),
              Value = FileName,
              Detail = strcat("Parent: ", InitiatingProcessFileName,
                              " | Account: ", AccountName,
                              " | Cmd: ", ProcessCommandLine)
),
(
    AlertInfo
    | where Timestamp > ago(Lookback)
    | where Title has_any ("VMware", "ESXi", "vCenter", "vmtoolsd")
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
    VmwareProcEvents = countif(Kind == "VMware process observed"),
    SuspiciousChildEvents = countif(Kind == "Suspicious vmtoolsd/VMware child"),
    RelatedAlertEvents = countif(Kind == "Related Defender alert"),
    LastActivity = max(Timestamp),
    ActivityExamples = make_set_if(
        strcat(tostring(Timestamp), " | ", Kind, " | ", Detail),
        Kind in ("Suspicious vmtoolsd/VMware child", "Related Defender alert"),
        20
    )
  by DeviceId
| join kind=leftouter (
    DeviceInfo
    | where Timestamp > ago(Lookback)
    | summarize arg_max(Timestamp, *) by DeviceId
    | project DeviceId, InventoryName = DeviceName, OSPlatform,
              DeviceCategory, DeviceType, IsInternetFacing, ExposureLevel,
              OnboardingStatus, DeviceInfoTime = Timestamp
) on DeviceId
| extend DeviceName = coalesce(InventoryName, ObservedName, DeviceId)
| extend IsVulnerable = TvmCveCount > 0
| extend IsInstalled = array_length(InstalledVersions) > 0 or IsVulnerable
| extend IsActive = VmwareProcEvents > 0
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
        "1 - Investigate immediately (possible ESXi-to-guest command execution via vmtoolsd)",
    IsVulnerable and IsInternetFacing == true,
        "2 - High priority: vulnerable VMware software on internet-facing host",
    IsVulnerable and ExposureLevel =~ "High",
        "3 - Elevated: vulnerable VMware Tools/Workstation, high exposure",
    IsVulnerable,
        "4 - Patch: Critical/High VMware CVEs in TVM",
    IsInstalled and IsInternetFacing == true,
        "5 - Audit/harden: VMware guest/workstation on internet-facing host",
    IsInstalled,
        "6 - Inventory/lifecycle review",
    "7 - Review observed VMware activity"
)
| extend PatchWave = case(
    not(IsInstalled) and not(IsActive), "Investigate only",
    IsInternetFacing == true and (IsVulnerable or IsInstalled), "Wave 1",
    IsVulnerable or ExposureLevel =~ "High", "Wave 2",
    IsActive, "Wave 3",
    "Wave 4"
)
| extend RecommendedActions = strcat_array(array_concat(
    iff(RelatedAlertEvents > 0 or SuspiciousChildEvents > 0,
        dynamic(["URGENT: Inspect vmtoolsd child command lines in ActivityExamples and audit parent ESXi host / vCenter logs for unauthorized Guest Operations (CVE-2023-20867)"]),
        dynamic([])),
    iff(IsVulnerable,
        dynamic(["Update VMware Tools / Workstation / Horizon per Broadcom security advisory"]),
        dynamic([])),
    iff(LegacyOS,
        dynamic(["Legacy OS detected: verify ESU status and isolate or migrate VM"]),
        dynamic([]))
), "; ")
| project TriagePriority, PatchWave, DeviceName, DeviceId, OSPlatform,
          DeviceType, InternetFacing, ExposureLevel, IsVulnerable,
          MatchedCves, InstalledVersions, LegacyOS, RecommendedActions,
          VmwareProcEvents, SuspiciousChildEvents, RelatedAlertEvents,
          LastActivity, DeviceInfoTime, ActivityExamples
| order by TriagePriority asc, PatchWave asc, LastActivity desc
```
