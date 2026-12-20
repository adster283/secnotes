---
title: "DevOps & Collaboration Servers (Atlassian Confluence/Jira, GitLab, Jenkins, TeamCity & Docker) Exposure Report"
date: 2026-12-17
queryType: "template"
category: "Web & App Servers"
templatePattern: "Exposure & Triage Priority Report"
lookback: "30d"
summary: "Per-device Defender XDR report for self-hosted Atlassian Confluence/Jira, GitLab, Jenkins, JetBrains TeamCity, and Docker — surfaces vulnerable CI/CD & wiki servers, suspicious build/shell spawns, and Defender alerts."
platform: ["Defender XDR", "Sentinel"]
tables: ["DeviceTvmSoftwareVulnerabilities", "DeviceTvmSoftwareInventory", "DeviceProcessEvents", "DeviceNetworkEvents", "AlertInfo", "AlertEvidence", "DeviceInfo"]
severity: "critical"
cve: ["CVE-2024-23897", "CVE-2023-22515", "DevOps-KEV"]
mitre: ["T1190", "T1195", "T1059", "T1552"]
tags: ["kql", "hunting-template", "atlassian", "confluence", "jira", "gitlab", "jenkins", "teamcity", "docker", "devops", "triage-priority"]
---

Ready-to-run exposure and compromise-triage report for self-hosted **Atlassian Confluence / Jira**, **GitLab**, **Jenkins**, **JetBrains TeamCity**, and **Docker** hosts. CI/CD and internal wikis hold source code, deployment keys, and cloud secrets — making them high-value KEV targets.

## Query — DevOps-Atlassian-GitLab-Jenkins-Exposure-Report

```kql
// Name: DevOps-Atlassian-GitLab-Jenkins-Exposure-Report
// Purpose: Per-device report of Atlassian Confluence/Jira, GitLab, Jenkins,
//   TeamCity & Docker installations, Critical/High TVM CVEs, active server
//   processes, suspicious child spawns, and Defender alerts.
// Sources: DeviceTvmSoftwareVulnerabilities, DeviceTvmSoftwareInventory,
//   DeviceProcessEvents, AlertInfo, AlertEvidence, DeviceInfo.
// Lookback: 30 days. Run in Defender XDR Advanced Hunting.
// **********************
let Lookback = 30d;
let TargetSoftwareNames = dynamic(["confluence", "jira", "bitbucket", "gitlab", "jenkins", "teamcity", "docker"]);
let SuspiciousChildren = dynamic([
    "whoami.exe", "net.exe", "nltest.exe", "certutil.exe", "bitsadmin.exe", "mshta.exe",
    "nc", "ncat", "socat", "xmrig"
]);
union
(
    DeviceTvmSoftwareVulnerabilities
    | where SoftwareName has_any (TargetSoftwareNames) or SoftwareVendor has_any ("atlassian", "gitlab", "jenkins", "jetbrains", "docker")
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
    | extend IsDevOpsProc =
        FolderPath has_any ("confluence", "jira", "atlassian", "gitlab", "jenkins", "teamcity")
        or ProcessCommandLine has_any ("jenkins.war", "teamcity", "confluence", "gitlab-runner")
        or FileName in~ ("dockerd", "dockerd.exe", "gitlab-runner", "gitlab-runner.exe")
    | extend IsSuspiciousChild =
        (InitiatingProcessFolderPath has_any ("confluence", "jira", "atlassian", "gitlab", "jenkins", "teamcity")
            or InitiatingProcessCommandLine has_any ("jenkins.war", "teamcity", "confluence"))
        and (FileName in~ (SuspiciousChildren)
             or ProcessCommandLine has_any ("/dev/tcp", "curl | sh", "wget -qO-", "-enc ", "base64 -d", "169.254.169.254"))
    | where IsDevOpsProc or IsSuspiciousChild
    | project Timestamp, DeviceId, DeviceName,
              Kind = iff(IsSuspiciousChild, "Suspicious DevOps server child/command", "DevOps server active"),
              Value = FileName,
              Detail = strcat("Parent: ", InitiatingProcessFileName, " | Account: ", AccountName, " | Cmd: ", substring(ProcessCommandLine, 0, 220))
),
(
    AlertInfo
    | where Timestamp > ago(Lookback)
    | where Title has_any ("Confluence", "Jira", "Atlassian", "GitLab", "Jenkins", "TeamCity", "Docker", "Container")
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
    DevOpsProcEvents = countif(Kind == "DevOps server active"),
    SuspiciousChildEvents = countif(Kind == "Suspicious DevOps server child/command"),
    RelatedAlertEvents = countif(Kind == "Related Defender alert"),
    LastActivity = max(Timestamp),
    ActivityExamples = make_set_if(strcat(tostring(Timestamp), " | ", Kind, " | ", Detail), Kind != "DevOps server active", 20)
  by DeviceId
| join kind=leftouter (
    DeviceInfo | where Timestamp > ago(Lookback) | summarize arg_max(Timestamp, *) by DeviceId
    | project DeviceId, InventoryName = DeviceName, OSPlatform, DeviceCategory, IsInternetFacing, ExposureLevel, DeviceInfoTime = Timestamp
) on DeviceId
| extend DeviceName = coalesce(InventoryName, ObservedName, DeviceId),
         IsVulnerable = TvmCveCount > 0,
         IsActive = DevOpsProcEvents > 0,
         InternetFacing = case(isnull(IsInternetFacing), "Unknown", IsInternetFacing == true, "Yes", "No (Defender assessment)"),
         LegacyOS = OSPlatform in~ ("WindowsServer2012", "WindowsServer2012R2", "WindowsServer2008", "WindowsServer2008R2")
| extend TriagePriority = case(
    SuspiciousChildEvents > 0 or RelatedAlertEvents > 0, "1 - CRITICAL: Suspicious CI/CD command or alert — Investigate & rotate secrets",
    IsVulnerable and IsInternetFacing == true, "2 - URGENT PATCH: Internet-facing vulnerable DevOps/Atlassian server",
    IsVulnerable and ExposureLevel =~ "High", "3 - ELEVATED: High-exposure vulnerable DevOps server",
    IsVulnerable, "4 - PATCH: Critical/High DevOps CVEs in TVM",
    IsActive, "5 - AUDIT: Active DevOps/CI server (verify SSO, MFA & private network access)",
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
    iff(SuspiciousChildEvents > 0 or RelatedAlertEvents > 0, dynamic(["Investigate suspicious child commands immediately and rotate CI/CD secrets, PATs, and SSH deploy keys"]), dynamic([])),
    iff(IsVulnerable, dynamic(["Upgrade Confluence / Jira / GitLab / Jenkins / TeamCity / Docker to patched release"]), dynamic([]))
), "; ")
| project TriagePriority, PatchWave, DeviceName, DeviceId, OSPlatform, DeviceCategory, InternetFacing, ExposureLevel, IsVulnerable, MatchedCves, InstalledVersions, LegacyOS, RecommendedActions, DevOpsProcEvents, SuspiciousChildEvents, RelatedAlertEvents, LastActivity, DeviceInfoTime, ActivityExamples
| order by TriagePriority asc, PatchWave asc, LastActivity desc
```
