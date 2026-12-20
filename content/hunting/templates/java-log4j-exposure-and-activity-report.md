---
title: "Java / JVM & Log4j Exposure & Activity Report (Per-Device Triage Priority)"
date: 2026-12-17
queryType: "template"
category: "Web & App Servers"
templatePattern: "Exposure & Triage Priority Report"
lookback: "30d"
summary: "Per-device Defender XDR triage report for Java runtimes and Log4j/Spring/Tomcat stacks — correlates TVM inventory, loaded JVM libraries, java/javaw execution, shell child spawns, outbound LDAP/RMI/public connections, and Defender alerts into TriagePriority and PatchWave buckets."
platform: ["Defender XDR", "Sentinel"]
tables: ["DeviceTvmSoftwareInventory", "DeviceImageLoadEvents", "DeviceProcessEvents", "DeviceNetworkEvents", "AlertInfo", "AlertEvidence", "DeviceInfo"]
severity: "critical"
cve: ["CVE-2021-44228", "Java-JVM-Exposure"]
mitre: ["T1190", "T1059", "T1105"]
tags: ["kql", "hunting-template", "java", "log4j", "triage-priority", "patch-wave", "defender-xdr"]
---

Per-device exposure and triage report for **Java runtimes (OpenJDK, Oracle JRE/JDK, Corretto, Temurin, Zulu) and Log4j/JVM workloads**. Flags active internet-facing Java processes, bundled JREs missing from TVM inventory, web-app RCE child shell spawns (`java.exe` → `cmd.exe`/`powershell.exe`/`bash`), and suspicious outbound connections (including LDAP/RMI ports `389`, `636`, `1099`, `1389`).

## Key High-Risk Signals

- **Priority 1:** `java`/`javaw` spawning OS shells or downloaders, or any related Defender alert.
- **Priority 2:** Active JVM on an **internet-facing** server (Tomcat, Jenkins, Jira, Confluence, Spring Boot, etc.).
- **Priority 4 (Shadow JREs):** Embedded JREs (`jvm.dll` / `libjvm.so`) bundled inside third-party apps that bypass standard OS package management.

## Query — Java-JVM-Exposure-and-Activity-Report

```kql
// Name: Java-JVM-Exposure-and-Activity-Report
// Purpose: Per-device report of Java/JVM installation, loaded JVM libraries,
//   java/javaw process execution, suspicious RCE child shells, outbound public
//   connections (highlighting LDAP/RMI), exposure, and related Defender alerts.
// Sources: DeviceTvmSoftwareInventory, DeviceImageLoadEvents,
//   DeviceProcessEvents, DeviceNetworkEvents, AlertInfo, AlertEvidence,
//   DeviceInfo.
// Output: TriagePriority, PatchWave, LegacyOS, and RecommendedActions.
// Lookback: 30 days. Run in Defender XDR Advanced Hunting.
// **********************
let Lookback = 30d;
let TargetSoftwareNames = dynamic([
    "java", "jdk", "jre", "openjdk", "corretto", "temurin", "zulu", "log4j", "tomcat"
]);
let TargetBinaries = dynamic([
    "java.exe", "javaw.exe", "javaws.exe", "java"
]);
let LibraryNamePatterns = dynamic([
    "jvm.dll", "libjvm.so", "jli.dll", "log4j"
]);
let SuspiciousJavaChildren = dynamic([
    "cmd.exe", "powershell.exe", "pwsh.exe", "whoami.exe",
    "certutil.exe", "bitsadmin.exe", "rundll32.exe", "mshta.exe",
    "regsvr32.exe", "cscript.exe", "wscript.exe", "curl.exe",
    "sh", "bash", "dash", "curl", "wget", "nc", "ncat", "python", "python3"
]);
let HighRiskPorts = dynamic([389, 636, 1099, 1389, 4444]);
let AlertTitles = dynamic([
    "Possible Log4j exploitation",
    "Suspicious Java process execution",
    "Potential web shell activity",
    "Potential human-operated malicious activity"
]);
union
(
    DeviceTvmSoftwareInventory
    | where SoftwareName has_any (TargetSoftwareNames)
    | project Timestamp = datetime(null), DeviceId, DeviceName,
              Kind = "Installed software",
              Value = strcat(SoftwareName, " ", SoftwareVersion),
              Detail = strcat("Vendor: ", SoftwareVendor,
                              " | OS: ", OSPlatform)
),
(
    DeviceImageLoadEvents
    | where Timestamp > ago(Lookback)
    | where FileName has_any (LibraryNamePatterns)
        or FolderPath has_any ("log4j", "jdk", "jre")
    | project Timestamp, DeviceId, DeviceName,
              Kind = "JVM library loaded",
              Value = FileName,
              Detail = strcat("Path: ", FolderPath,
                              " | HostProc: ", InitiatingProcessFileName,
                              " | Cmd: ", InitiatingProcessCommandLine)
),
(
    DeviceProcessEvents
    | where Timestamp > ago(Lookback)
    | extend IsJavaProc = FileName in~ (TargetBinaries)
    | extend IsJavaChild =
        InitiatingProcessFileName in~ (TargetBinaries)
        and FileName in~ (SuspiciousJavaChildren)
    | where IsJavaProc or IsJavaChild
    | project Timestamp, DeviceId, DeviceName,
              Kind = iff(IsJavaChild, "Suspicious Java child", "Java process observed"),
              Value = FileName,
              Detail = strcat("Folder: ", FolderPath,
                              " | Parent: ", InitiatingProcessFileName,
                              " | Account: ", AccountName,
                              " | Cmd: ", ProcessCommandLine)
),
(
    AlertInfo
    | where Timestamp > ago(Lookback)
    | where Title in~ (AlertTitles)
        or Title has_any ("Java", "Log4j", "JNDI", "Tomcat")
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
              Detail = strcat("Alert: ", AlertId,
                              " | Severity: ", Severity)
),
(
    DeviceNetworkEvents
    | where Timestamp > ago(Lookback)
    | where InitiatingProcessFileName in~ (TargetBinaries)
    | where ActionType == "ConnectionSuccess"
    | where RemoteIPType == "Public"
    | extend IsHighRiskPort = RemotePort in (HighRiskPorts)
    | project Timestamp, DeviceId, DeviceName,
              Kind = iff(IsHighRiskPort, "High-risk Java outbound (LDAP/RMI)", "Java public connection"),
              Value = strcat(RemoteIP, ":", tostring(RemotePort)),
              Detail = strcat("Remote: ", RemoteIP, ":",
                              tostring(RemotePort), " | URL: ", RemoteUrl)
)
| where isnotempty(DeviceId)
| summarize
    ObservedName = take_any(DeviceName),
    InstalledVersions = make_set_if(Value, Kind == "Installed software", 15),
    InstalledDetails = make_set_if(Detail, Kind == "Installed software", 15),
    LoadedLibraries = make_set_if(Value, Kind == "JVM library loaded", 15),
    LibraryLoadEvents = countif(Kind == "JVM library loaded"),
    JavaProcEvents = countif(Kind == "Java process observed"),
    SuspiciousChildEvents = countif(Kind == "Suspicious Java child"),
    RelatedAlertEvents = countif(Kind == "Related Defender alert"),
    HighRiskNetEvents = countif(Kind == "High-risk Java outbound (LDAP/RMI)"),
    PublicConnectionEvents = countif(Kind in ("Java public connection", "High-risk Java outbound (LDAP/RMI)")),
    ObservedContexts = make_set_if(
        Detail,
        Kind in ("JVM library loaded", "Java process observed"),
        10
    ),
    LastActivity = max(Timestamp),
    ActivityExamples = make_set_if(
        strcat(tostring(Timestamp), " | ", Kind, " | ", Detail),
        Kind !in ("Installed software", "JVM library loaded", "Java process observed"),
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
| extend IsInstalled = array_length(InstalledVersions) > 0
| extend IsLibraryLoaded = LibraryLoadEvents > 0
| extend IsJavaRunning = JavaProcEvents > 0
| extend IsActive = IsLibraryLoaded or IsJavaRunning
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
    RelatedAlertEvents > 0 or SuspiciousChildEvents > 0 or HighRiskNetEvents > 0,
        "1 - Investigate immediately",
    IsActive and IsInternetFacing == true,
        "2 - High priority: active JVM on internet-facing host",
    IsActive and ExposureLevel =~ "High",
        "3 - Elevated: active JVM, high exposure",
    IsActive and not(IsInstalled),
        "4 - Review: uninventoried/bundled JRE active",
    IsJavaRunning,
        "5 - Review: Java runtime execution observed",
    IsInstalled and IsInternetFacing == true,
        "6 - Audit/harden: installed on internet-facing host",
    IsInstalled,
        "7 - Inventory/lifecycle review",
    "8 - Review observed Java activity"
)
| extend PatchWave = case(
    not(IsInstalled) and not(IsActive), "Investigate only",
    IsInternetFacing == true and (IsActive or IsInstalled), "Wave 1",
    ExposureLevel =~ "High", "Wave 2",
    IsActive, "Wave 3",
    "Wave 4"
)
| extend RecommendedActions = strcat_array(array_concat(
    iff(RelatedAlertEvents > 0 or SuspiciousChildEvents > 0 or HighRiskNetEvents > 0,
        dynamic(["Investigate alerts, suspicious shell children, or outbound LDAP/RMI connections in ActivityExamples immediately"]),
        dynamic([])),
    iff(IsLibraryLoaded and not(IsInstalled),
        dynamic(["Bundled/embedded JVM loaded without TVM inventory match; inspect ObservedContexts to identify application vendor"]),
        dynamic([])),
    iff(IsInstalled or IsActive,
        dynamic(["Verify JDK/JRE patch level (and embedded Log4j/Spring JARs) and restart dependent Java services after updates"]),
        dynamic([])),
    iff(LegacyOS,
        dynamic(["Legacy OS detected: verify support/ESU status and isolate or migrate workload"]),
        dynamic([]))
), "; ")
| project TriagePriority, PatchWave, DeviceName, DeviceId, OSPlatform,
          DeviceCategory, InternetFacing, ExposureLevel, OnboardingStatus,
          IsInstalled, IsLibraryLoaded, IsJavaRunning, InstalledVersions,
          InstalledDetails, LoadedLibraries, LegacyOS, RecommendedActions,
          LibraryLoadEvents, JavaProcEvents, SuspiciousChildEvents,
          RelatedAlertEvents, HighRiskNetEvents, PublicConnectionEvents,
          LastActivity, DeviceInfoTime, ObservedContexts, ActivityExamples
| order by TriagePriority asc, PatchWave asc, LastActivity desc
```
