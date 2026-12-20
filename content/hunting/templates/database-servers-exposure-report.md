---
title: "Database Servers (SQL Server, PostgreSQL, MySQL, Redis, MongoDB) Exposure & Shell-Spawn Report"
date: 2026-12-17
queryType: "template"
category: "Web & App Servers"
templatePattern: "Exposure & Triage Priority Report"
lookback: "30d"
summary: "Per-device Defender XDR report for Microsoft SQL Server, PostgreSQL, MySQL/MariaDB, Redis, and MongoDB — surfaces exposed DB servers, Critical/High TVM CVEs, and database shell spawns (xp_cmdshell / COPY TO PROGRAM)."
platform: ["Defender XDR", "Sentinel"]
tables: ["DeviceTvmSoftwareVulnerabilities", "DeviceTvmSoftwareInventory", "DeviceProcessEvents", "DeviceNetworkEvents", "AlertInfo", "AlertEvidence", "DeviceInfo"]
severity: "critical"
cve: ["Database-Exposure"]
mitre: ["T1190", "T1505.001", "T1059", "T1005"]
tags: ["kql", "hunting-template", "mssql", "sql-server", "postgresql", "mysql", "redis", "mongodb", "xp_cmdshell", "triage-priority"]
---

Ready-to-run Tier-1 database server exposure and RCE report covering **Microsoft SQL Server (`sqlservr.exe`)**, **PostgreSQL (`postgres`)**, **MySQL / MariaDB (`mysqld`)**, **Redis (`redis-server`)**, and **MongoDB (`mongod`)**. Flags database engines spawning OS shells (`xp_cmdshell`, PostgreSQL `COPY TO PROGRAM`, Redis rogue modules) and public DB port exposure (`1433`, `5432`, `3306`, `6379`, `27017`).

## Query — Database-Servers-Exposure-and-Shell-Spawn-Report

```kql
// Name: Database-Servers-Exposure-and-Shell-Spawn-Report
// Purpose: Per-device report of SQL Server, PostgreSQL, MySQL/MariaDB, Redis &
//   MongoDB installations, TVM CVEs, suspicious OS shell spawns (xp_cmdshell /
//   COPY TO PROGRAM), public database port traffic, and Defender alerts.
// Sources: DeviceTvmSoftwareVulnerabilities, DeviceTvmSoftwareInventory,
//   DeviceProcessEvents, DeviceNetworkEvents, AlertInfo, AlertEvidence, DeviceInfo.
// Lookback: 30 days. Run in Defender XDR Advanced Hunting.
// **********************
let Lookback = 30d;
let TargetSoftwareNames = dynamic(["sql server", "postgresql", "mysql", "mariadb", "redis", "mongodb"]);
let TargetBinaries = dynamic(["sqlservr.exe", "postgres.exe", "postgres", "mysqld.exe", "mysqld", "mariadbd", "redis-server", "redis-server.exe", "mongod.exe", "mongod"]);
let SuspiciousChildren = dynamic([
    "cmd.exe", "powershell.exe", "pwsh.exe", "whoami.exe", "net.exe", "net1.exe",
    "certutil.exe", "bitsadmin.exe", "rundll32.exe", "mshta.exe", "curl.exe",
    "sh", "bash", "curl", "wget", "nc", "ncat", "python", "python3"
]);
union
(
    DeviceTvmSoftwareVulnerabilities
    | where SoftwareName has_any (TargetSoftwareNames)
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
    | extend IsDbProc = FileName in~ (TargetBinaries)
    | extend IsSuspiciousChild = InitiatingProcessFileName in~ (TargetBinaries) and FileName in~ (SuspiciousChildren)
    | where IsDbProc or IsSuspiciousChild
    | project Timestamp, DeviceId, DeviceName,
              Kind = iff(IsSuspiciousChild, "Suspicious DB shell spawn (xp_cmdshell/RCE)", "Database engine active"),
              Value = FileName,
              Detail = strcat("Parent: ", InitiatingProcessFileName, " | Account: ", AccountName, " | Cmd: ", substring(ProcessCommandLine, 0, 220))
),
(
    DeviceNetworkEvents
    | where Timestamp > ago(Lookback)
    | where ActionType == "ConnectionSuccess" and RemoteIPType == "Public"
    | where LocalPort in (1433, 5432, 3306, 6379, 27017)
    | project Timestamp, DeviceId, DeviceName,
              Kind = "Public inbound DB port traffic",
              Value = strcat("Port ", tostring(LocalPort), " <- ", RemoteIP),
              Detail = strcat("Proc: ", InitiatingProcessFileName, " | RemoteIP: ", RemoteIP)
),
(
    AlertInfo
    | where Timestamp > ago(Lookback)
    | where Title has_any ("SQL", "xp_cmdshell", "PostgreSQL", "MySQL", "Redis", "MongoDB", "Database")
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
    PublicDbHits = make_set_if(Value, Kind == "Public inbound DB port traffic", 15),
    TvmCveCount = countif(Kind == "TVM vulnerable CVE"),
    DbProcEvents = countif(Kind == "Database engine active"),
    SuspiciousChildEvents = countif(Kind == "Suspicious DB shell spawn (xp_cmdshell/RCE)"),
    PublicPortEvents = countif(Kind == "Public inbound DB port traffic"),
    RelatedAlertEvents = countif(Kind == "Related Defender alert"),
    LastActivity = max(Timestamp),
    ActivityExamples = make_set_if(strcat(tostring(Timestamp), " | ", Kind, " | ", Detail), Kind != "Database engine active", 20)
  by DeviceId
| join kind=leftouter (
    DeviceInfo | where Timestamp > ago(Lookback) | summarize arg_max(Timestamp, *) by DeviceId
    | project DeviceId, InventoryName = DeviceName, OSPlatform, DeviceCategory, IsInternetFacing, ExposureLevel, DeviceInfoTime = Timestamp
) on DeviceId
| extend DeviceName = coalesce(InventoryName, ObservedName, DeviceId),
         IsVulnerable = TvmCveCount > 0,
         IsActive = DbProcEvents > 0,
         InternetFacing = case(isnull(IsInternetFacing), "Unknown", IsInternetFacing == true, "Yes", "No (Defender assessment)"),
         LegacyOS = OSPlatform in~ ("WindowsServer2012", "WindowsServer2012R2", "WindowsServer2008", "WindowsServer2008R2")
| extend TriagePriority = case(
    SuspiciousChildEvents > 0 or RelatedAlertEvents > 0, "1 - CRITICAL: Database engine spawned shell (xp_cmdshell/RCE) or alert — Isolate & Investigate",
    PublicPortEvents > 0 or (IsVulnerable and IsInternetFacing == true), "2 - URGENT: Database port exposed to public internet or internet-facing vulnerable DB",
    IsVulnerable and ExposureLevel =~ "High", "3 - ELEVATED: High-exposure vulnerable database server",
    IsVulnerable, "4 - PATCH: Critical/High database CVEs in TVM",
    IsActive, "5 - AUDIT: Active database server (verify least privilege & disable xp_cmdshell)",
    "6 - Inventory/lifecycle review"
)
| extend PatchWave = case(
    SuspiciousChildEvents > 0 or RelatedAlertEvents > 0, "IR / Isolate",
    PublicPortEvents > 0 or IsInternetFacing == true, "Wave 1",
    IsVulnerable or ExposureLevel =~ "High", "Wave 2",
    IsActive, "Wave 3",
    "Wave 4"
)
| extend RecommendedActions = strcat_array(array_concat(
    iff(SuspiciousChildEvents > 0 or RelatedAlertEvents > 0, dynamic(["Investigate database shell spawn immediately (check xp_cmdshell, SQL jobs, PostgreSQL extensions, or Redis modules)"]), dynamic([])),
    iff(PublicPortEvents > 0, dynamic(["Block public internet access to ports 1433/5432/3306/6379/27017 immediately"]), dynamic([])),
    iff(IsVulnerable, dynamic(["Apply latest SQL Server CU / PostgreSQL / MySQL / Redis / MongoDB security release"]), dynamic([]))
), "; ")
| project TriagePriority, PatchWave, DeviceName, DeviceId, OSPlatform, DeviceCategory, InternetFacing, ExposureLevel, IsVulnerable, MatchedCves, InstalledVersions, PublicDbHits, LegacyOS, RecommendedActions, DbProcEvents, SuspiciousChildEvents, PublicPortEvents, RelatedAlertEvents, LastActivity, DeviceInfoTime, ActivityExamples
| order by TriagePriority asc, PatchWave asc, LastActivity desc
```
