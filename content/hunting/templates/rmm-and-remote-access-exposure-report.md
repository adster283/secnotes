---
title: "RMM & Remote Access Tools Exposure & Shadow-Agent Report (ScreenConnect, AnyDesk, N-able, TeamViewer, OpenSSH)"
date: 2026-12-17
queryType: "template"
category: "RMM & Virtualization"
templatePattern: "Exposure & Triage Priority Report"
lookback: "30d"
summary: "Per-device Defender XDR report for frequently exploited & ransomware-abused RMM/remote access tools (ScreenConnect, N-able N-central, SimpleHelp, AnyDesk, TeamViewer, MeshAgent, OpenSSH) — flags uninventoried portable RMMs, shell spawns, and Wave 1 internet-facing hosts."
platform: ["Defender XDR", "Sentinel"]
tables: ["DeviceTvmSoftwareVulnerabilities", "DeviceTvmSoftwareInventory", "DeviceProcessEvents", "DeviceNetworkEvents", "AlertInfo", "AlertEvidence", "DeviceInfo"]
severity: "critical"
cve: ["CVE-2024-1709", "RMM-Exposure-KEV"]
mitre: ["T1219", "T1133", "T1190"]
tags: ["kql", "hunting-template", "rmm", "screenconnect", "anydesk", "teamviewer", "nable", "openssh", "ransomware", "triage-priority", "kev"]
---

Ready-to-run exposure and shadow-agent hunt for **RMM and remote access tools** (`ConnectWise ScreenConnect`, `N-able N-central`, `SimpleHelp`, `AnyDesk`, `TeamViewer`, `Splashtop`, `Atera`, `MeshAgent`, `RustDesk`, `OpenSSH`). Covers BOTH recurring **RMM KEV vulnerabilities** AND **portable / unapproved RMM binaries** dropped by ransomware affiliates for persistence (caught via `Priority 4: uninventoried/portable RMM active`).

## Query — RMM-Remote-Access-Exposure-Report

```kql
// Name: RMM-Remote-Access-Exposure-Report
// Purpose: Per-device report of RMM and remote access tools (ScreenConnect,
//   N-able, SimpleHelp, AnyDesk, TeamViewer, Splashtop, Atera, MeshAgent,
//   RustDesk, OpenSSH) — flags vulnerable installs, portable/uninventoried RMM
//   execution, remote-tool shell spawns, public relay connections, and alerts.
// Sources: DeviceTvmSoftwareVulnerabilities, DeviceTvmSoftwareInventory,
//   DeviceProcessEvents, DeviceNetworkEvents, AlertInfo, AlertEvidence,
//   DeviceInfo.
// Output: TriagePriority (1-8), PatchWave (Wave 1-4), LegacyOS, RecommendedActions.
// Lookback: 30 days. Run in Defender XDR Advanced Hunting.
// **********************
let Lookback = 30d;
// Optional: list your organization's approved RMM binaries here to reduce noise
let ApprovedRmmBinaries = dynamic([
    // e.g. "screenconnect.clientservice.exe"
]);
let TargetSoftwareNames = dynamic([
    "screenconnect", "connectwise", "n-able", "n-central", "simplehelp",
    "anydesk", "teamviewer", "splashtop", "atera", "rustdesk",
    "meshcentral", "logmein", "gotomypc", "openssh"
]);
let TargetBinaries = dynamic([
    "screenconnect.clientservice.exe", "screenconnect.windowsclient.exe",
    "anydesk.exe", "teamviewer.exe", "teamviewer_service.exe",
    "splashtop.exe", "srmanager.exe", "srservice.exe", "ateraagent.exe",
    "meshagent.exe", "rustdesk.exe", "agent.exe", "takeControlAgent.exe",
    "sshd.exe", "sshd"
]);
let SuspiciousChildren = dynamic([
    "cmd.exe", "powershell.exe", "pwsh.exe", "whoami.exe", "net.exe",
    "nltest.exe", "vssadmin.exe", "certutil.exe", "bitsadmin.exe",
    "rundll32.exe", "mshta.exe", "sh", "bash"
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
    | where not(FileName in~ (ApprovedRmmBinaries))
    | extend IsRmmProc = FileName in~ (TargetBinaries)
    | extend IsSuspiciousChild =
        InitiatingProcessFileName in~ (TargetBinaries)
        and not(InitiatingProcessFileName in~ (ApprovedRmmBinaries))
        and FileName in~ (SuspiciousChildren)
    | where IsRmmProc or IsSuspiciousChild
    | project Timestamp, DeviceId, DeviceName,
              Kind = iff(IsSuspiciousChild, "Suspicious RMM child shell", "RMM binary observed"),
              Value = FileName,
              Detail = strcat("Folder: ", FolderPath,
                              " | Parent: ", InitiatingProcessFileName,
                              " | Account: ", AccountName,
                              " | Cmd: ", ProcessCommandLine)
),
(
    AlertInfo
    | where Timestamp > ago(Lookback)
    | where Title has_any ("Remote monitoring", "RMM", "AnyDesk", "ScreenConnect", "TeamViewer", "SimpleHelp", "MeshAgent")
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
    | where not(InitiatingProcessFileName in~ (ApprovedRmmBinaries))
    | where ActionType == "ConnectionSuccess"
    | where RemoteIPType == "Public"
    | project Timestamp, DeviceId, DeviceName,
              Kind = "RMM public relay connection",
              Value = strcat(InitiatingProcessFileName, " -> ", RemoteIP, ":", tostring(RemotePort)),
              Detail = strcat("Proc: ", InitiatingProcessFileName,
                              " | Remote: ", RemoteIP, ":", tostring(RemotePort),
                              " | URL: ", RemoteUrl)
)
| where isnotempty(DeviceId)
| summarize
    ObservedName = take_any(DeviceName),
    MatchedCves = make_set_if(Value, Kind == "TVM vulnerable CVE", 15),
    InstalledVersions = make_set_if(Value, Kind == "Installed software", 15),
    ObservedRmmBinaries = make_set_if(Value, Kind == "RMM binary observed", 15),
    PublicRelays = make_set_if(Value, Kind == "RMM public relay connection", 15),
    TvmCveCount = countif(Kind == "TVM vulnerable CVE"),
    RmmProcEvents = countif(Kind == "RMM binary observed"),
    SuspiciousChildEvents = countif(Kind == "Suspicious RMM child shell"),
    RelatedAlertEvents = countif(Kind == "Related Defender alert"),
    PublicRelayEvents = countif(Kind == "RMM public relay connection"),
    ObservedContexts = make_set_if(Detail, Kind == "RMM binary observed", 10),
    LastActivity = max(Timestamp),
    ActivityExamples = make_set_if(
        strcat(tostring(Timestamp), " | ", Kind, " | ", Detail),
        Kind in ("Suspicious RMM child shell", "Related Defender alert", "RMM public relay connection"),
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
| extend IsActive = RmmProcEvents > 0 or PublicRelayEvents > 0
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
        "1 - Investigate immediately (RMM alert or interactive shell spawned)",
    (IsVulnerable or IsActive) and IsInternetFacing == true,
        "2 - High priority: vulnerable/active RMM on internet-facing host",
    IsActive and not(IsInstalled),
        "3 - Elevated: portable/uninventoried RMM binary running (possible shadow/attacker RMM)",
    IsVulnerable and ExposureLevel =~ "High",
        "4 - Review: vulnerable RMM agent, high exposure",
    IsVulnerable,
        "5 - Patch: Critical/High RMM CVEs in TVM",
    PublicRelayEvents > 0,
        "6 - Audit: active RMM public relay connections (verify authorization)",
    "7 - Inventory/lifecycle review"
)
| extend PatchWave = case(
    not(IsInstalled) and not(IsActive), "Investigate only",
    IsInternetFacing == true or (IsActive and not(IsInstalled)), "Wave 1",
    IsVulnerable or ExposureLevel =~ "High", "Wave 2",
    IsActive, "Wave 3",
    "Wave 4"
)
| extend RecommendedActions = strcat_array(array_concat(
    iff(RelatedAlertEvents > 0 or SuspiciousChildEvents > 0,
        dynamic(["URGENT: Validate whether RMM shell activity in ActivityExamples is authorized IT support or attacker hands-on-keyboard access"]),
        dynamic([])),
    iff(IsActive and not(IsInstalled),
        dynamic(["Portable/uninstalled RMM binary executed (e.g. from Downloads/Temp/ProgramData); inspect FolderPath in ObservedContexts and remove/block if unauthorized"]),
        dynamic([])),
    iff(IsVulnerable,
        dynamic(["Upgrade vulnerable RMM/OpenSSH software immediately and restrict remote admin relays via firewall/WDAC"]),
        dynamic([])),
    iff(LegacyOS,
        dynamic(["Legacy OS detected: verify ESU status and isolate or migrate workload"]),
        dynamic([]))
), "; ")
| project TriagePriority, PatchWave, DeviceName, DeviceId, OSPlatform,
          DeviceType, InternetFacing, ExposureLevel, IsVulnerable,
          MatchedCves, InstalledVersions, ObservedRmmBinaries, PublicRelays,
          LegacyOS, RecommendedActions, RmmProcEvents, SuspiciousChildEvents,
          RelatedAlertEvents, PublicRelayEvents, LastActivity,
          DeviceInfoTime, ObservedContexts, ActivityExamples
| order by TriagePriority asc, PatchWave asc, LastActivity desc
```
