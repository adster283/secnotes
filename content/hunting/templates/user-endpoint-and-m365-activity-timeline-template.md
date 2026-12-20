---
title: "User Full Activity & Endpoint Blast-Radius Investigation"
date: 2026-12-17
queryType: "template"
category: "User Investigation"
templatePattern: "User Investigation Summary"
lookback: "14d"
summary: "Plug in a user's Display Name, UPN/email, SamAccountName, or Object ID to correlate endpoint logons, suspicious processes/LOLBins, M365 cloud actions, URL clicks, email activity, and Defender alerts into one timeline."
platform: ["Defender XDR", "Sentinel"]
tables: ["IdentityInfo", "DeviceLogonEvents", "DeviceProcessEvents", "CloudAppEvents", "UrlClickEvents", "EmailEvents", "AlertInfo", "AlertEvidence"]
severity: "high"
cve: ["User-Activity-Timeline"]
mitre: ["T1078", "T1059", "T1566", "T1530"]
tags: ["kql", "hunting-template", "user-investigation", "timeline", "endpoint", "m365", "blast-radius"]
---

Single-pane-of-glass **user activity & blast-radius investigation** for Defender XDR. Paste any identifier (**Display Name**, **UPN/Email**, **SamAccountName**, or **Entra Object ID**) into `TargetUser` to answer:
- **Which devices** did this user log into (and did any fail)?
- **Did they click phishing links** (`UrlClickEvents`) or run suspicious scripts/LOLBins (`DeviceProcessEvents`)?
- **What high-risk M365 / Entra actions** happened under their account (`CloudAppEvents`)?
- **What Defender alerts** fired involving this user?

## Query 1 — Unified User Activity & Blast-Radius Summary

```kql
// Name: User-Full-Activity-Blast-Radius-Summary
// Purpose: Plug in Display Name, UPN, SamAccountName, or Entra ObjectId to
//   summarize devices used, logon failures, high-risk CloudApp actions,
//   URL clicks, suspicious processes, and Defender alerts for one user.
// Sources: IdentityInfo, DeviceLogonEvents, DeviceProcessEvents, CloudAppEvents,
//   UrlClickEvents, AlertInfo, AlertEvidence.
// Lookback: 14 days. Run in Defender XDR Advanced Hunting.
// **********************
let Lookback = 14d;
let TargetUser = "jane.smith@company.co.nz"; // <-- Paste Display Name, UPN, SamAccountName, OR Entra ObjectId
let ResolvedIdentity = IdentityInfo
    | where Timestamp > ago(30d)
    | summarize arg_max(Timestamp, *) by AccountObjectId
    | where AccountDisplayName has TargetUser
        or AccountUpn =~ TargetUser
        or AccountName =~ TargetUser
        or AccountObjectId =~ TargetUser;
let TargetUpns = toscalar(ResolvedIdentity | summarize make_set(tolower(AccountUpn)));
let TargetSams = toscalar(ResolvedIdentity | summarize make_set(tolower(AccountName)));
let TargetObjIds = toscalar(ResolvedIdentity | summarize make_set(tolower(AccountObjectId)));
let HighRiskCloudActions = dynamic([
    "New-InboxRule", "Set-InboxRule", "Set-Mailbox", "Add-MailboxPermission",
    "Consent to application", "Add app role assignment to service principal",
    "Add delegated permission grant", "Update user", "Reset user password",
    "User registered security info", "User deleted security info",
    "FileDownloaded", "FileSyncDownloadedFull", "MailItemsAccessed"
]);
let SuspiciousProcs = dynamic([
    "powershell.exe", "pwsh.exe", "cmd.exe", "mshta.exe", "wscript.exe",
    "cscript.exe", "certutil.exe", "rundll32.exe", "regsvr32.exe",
    "bitsadmin.exe", "rclone.exe", "curl.exe"
]);
union
(
    DeviceLogonEvents
    | where Timestamp > ago(Lookback)
    | where tolower(AccountName) in (TargetSams)
        or AccountName =~ TargetUser
        or AccountName =~ tostring(split(TargetUser, "@")[0])
    | project Timestamp, Source = "EndpointLogon",
              Category = iff(ActionType == "LogonSuccess", "Device Logon Success", "Device Logon Failure"),
              DeviceOrApp = DeviceName,
              Detail = strcat(ActionType, " | Type: ", LogonType, " | RemoteIP: ", RemoteIP)
),
(
    DeviceProcessEvents
    | where Timestamp > ago(Lookback)
    | where FileName in~ (SuspiciousProcs)
    | where tolower(AccountName) in (TargetSams)
        or AccountName =~ TargetUser
        or AccountName =~ tostring(split(TargetUser, "@")[0])
    | project Timestamp, Source = "EndpointProcess",
              Category = "Suspicious Process / LOLBin",
              DeviceOrApp = DeviceName,
              Detail = strcat(FileName, " (Parent: ", InitiatingProcessFileName, ") | Cmd: ", substring(ProcessCommandLine, 0, 180))
),
(
    CloudAppEvents
    | where Timestamp > ago(Lookback)
    | where ActionType in~ (HighRiskCloudActions)
    | where tolower(AccountId) in (TargetUpns)
        or tolower(AccountObjectId) in (TargetObjIds)
        or AccountDisplayName has TargetUser
        or AccountId =~ TargetUser
    | project Timestamp, Source = "CloudApp",
              Category = strcat("M365 Action: ", ActionType),
              DeviceOrApp = Application,
              Detail = strcat(ActionType, " | IP: ", IPAddress, " (", CountryCode, ") | Object: ", ObjectName)
),
(
    UrlClickEvents
    | where Timestamp > ago(Lookback)
    | where tolower(AccountUpn) in (TargetUpns) or AccountUpn =~ TargetUser
    | project Timestamp, Source = "UrlClick",
              Category = strcat("URL Click (", ActionType, ")"),
              DeviceOrApp = "Defender for Office 365",
              Detail = strcat(ActionType, " | Threat: ", ThreatTypes, " | URL: ", Url)
),
(
    AlertEvidence
    | where Timestamp > ago(Lookback)
    | where tolower(AccountUpn) in (TargetUpns)
        or tolower(AccountName) in (TargetSams)
        or tolower(AccountObjectId) in (TargetObjIds)
        or AccountUpn =~ TargetUser
    | summarize by AlertId
    | join kind=inner (
        AlertInfo | where Timestamp > ago(Lookback)
    ) on AlertId
    | project Timestamp, Source = "DefenderAlert",
              Category = strcat("Alert (", Severity, ")"),
              DeviceOrApp = ServiceSource,
              Detail = strcat(Title, " | Status: ", Status, " | AlertId: ", AlertId)
)
| summarize
    TotalEvents = count(),
    DefenderAlerts = countif(Source == "DefenderAlert"),
    SuspiciousProcesses = countif(Source == "EndpointProcess"),
    HighRiskCloudActions = countif(Source == "CloudApp"),
    UrlClicks = countif(Source == "UrlClick"),
    DeviceLogonSuccess = countif(Category == "Device Logon Success"),
    DeviceLogonFailures = countif(Category == "Device Logon Failure"),
    DevicesTouched = make_set_if(DeviceOrApp, Source in ("EndpointLogon", "EndpointProcess"), 20),
    CloudAppsTouched = make_set_if(DeviceOrApp, Source == "CloudApp", 15),
    AlertTitles = make_set_if(Detail, Source == "DefenderAlert", 15),
    RecentHighlights = make_set_if(strcat(tostring(Timestamp), " | ", Category, " | ", Detail), Source != "EndpointLogon", 25),
    FirstActivity = min(Timestamp),
    LastActivity = max(Timestamp)
```

## Query 2 — Chronological Event Timeline (Step-by-Step Reconstruction)

```kql
// Chronological cross-domain timeline for the same user (last 7 days)
let Lookback = 7d;
let TargetUser = "jane.smith@company.co.nz"; // <-- Display Name, UPN, or ObjectId
let TargetSam = tostring(split(TargetUser, "@")[0]);
union
(
    AADSignInEventsBeta
    | where Timestamp > ago(Lookback)
    | where AccountDisplayName has TargetUser or AccountUpn =~ TargetUser or AccountObjectId =~ TargetUser
    | project Timestamp, Pillar = "EntraSignIn", Action = iff(ErrorCode == 0, "SignIn Success", strcat("SignIn Fail (", ErrorCode, ")")),
              Target = Application, Context = strcat(IPAddress, " (", Country, "/", City, ") | ", ISP)
),
(
    CloudAppEvents
    | where Timestamp > ago(Lookback)
    | where AccountDisplayName has TargetUser or AccountId =~ TargetUser or AccountObjectId =~ TargetUser
    | project Timestamp, Pillar = "CloudApp", Action = ActionType,
              Target = Application, Context = strcat(IPAddress, " (", CountryCode, ") | ", ObjectName)
),
(
    UrlClickEvents
    | where Timestamp > ago(Lookback)
    | where AccountUpn =~ TargetUser
    | project Timestamp, Pillar = "UrlClick", Action = ActionType,
              Target = ThreatTypes, Context = Url
),
(
    DeviceLogonEvents
    | where Timestamp > ago(Lookback)
    | where AccountName =~ TargetSam or AccountName =~ TargetUser
    | project Timestamp, Pillar = "DeviceLogon", Action = ActionType,
              Target = DeviceName, Context = strcat(LogonType, " | RemoteIP: ", RemoteIP)
)
| order by Timestamp desc
| take 250
```
