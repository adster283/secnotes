---
title: "User Sign-In Summary, Failures, Locations & MFA Triage (Entra ID / AD)"
date: 2026-12-17
queryType: "template"
category: "User Investigation"
templatePattern: "User Investigation Summary"
lookback: "30d"
summary: "Plug in a user's Display Name, UPN/email, SamAccountName, or Entra Object ID to summarize login successes vs. failures, countries/cities/IPs, ISPs, apps, human-readable Entra error codes, and suspicious sign-in timeline."
platform: ["Defender XDR", "Sentinel"]
tables: ["AADSignInEventsBeta", "IdentityLogonEvents", "IdentityInfo", "SigninLogs"]
severity: "high"
cve: ["User-Investigation"]
mitre: ["T1078", "T1110", "T1528"]
tags: ["kql", "hunting-template", "user-investigation", "entra-id", "sign-in", "mfa", "impossible-travel", "locations"]
---

Plug in **any identifier** for the user — **Display Name** (e.g. `"Jane Smith"`), **UPN / Email** (`"jane.smith@company.co.nz"`), **SamAccountName** (`"jsmith"`), or **Entra Object ID** — into `TargetUser` at the top.

You immediately get:
1. **Executive Sign-In Summary** — total successes vs. failures, distinct countries, cities, IPs, ISPs, apps, device OS/browsers, and decoded Entra failure reasons.
2. **Location & IP Breakdown** — grouped by Country / City / IP / ISP so unfamiliar logins or impossible travel jump out instantly.
3. **Microsoft Sentinel (`SigninLogs`) equivalent** right below.

## Query 1 — Defender XDR Sign-In & Location Summary (`AADSignInEventsBeta`)

```kql
// Name: User-SignIn-Failures-Locations-Summary-XDR
// Purpose: Plug in a user Display Name, UPN/Email, SamAccountName, or Entra ObjectId
//   to summarize login successes, failures, countries/cities/IPs, apps, MFA/CA errors,
//   and recent failed or foreign sign-ins.
// Sources: IdentityInfo, AADSignInEventsBeta, IdentityLogonEvents.
// Lookback: 30 days. Run in Defender XDR Advanced Hunting.
// **********************
let Lookback = 30d;
let TargetUser = "jane.smith@company.co.nz"; // <-- Paste Display Name, UPN, SamAccountName, OR Entra ObjectId
let TargetIdentity = IdentityInfo
    | where Timestamp > ago(Lookback)
    | summarize arg_max(Timestamp, *) by AccountObjectId
    | where AccountDisplayName has TargetUser
        or AccountUpn =~ TargetUser
        or AccountName =~ TargetUser
        or AccountObjectId =~ TargetUser
    | project AccountObjectId, AccountUpn, AccountDisplayName, AccountName, Department, JobTitle, IsAccountEnabled;
let TargetUpns = toscalar(TargetIdentity | summarize make_set(tolower(AccountUpn)));
let TargetObjIds = toscalar(TargetIdentity | summarize make_set(tolower(AccountObjectId)));
let UserSignIns = AADSignInEventsBeta
    | where Timestamp > ago(Lookback)
    | where AccountDisplayName has TargetUser
        or AccountUpn =~ TargetUser
        or AccountObjectId =~ TargetUser
        or tolower(AccountUpn) in (TargetUpns)
        or tolower(AccountObjectId) in (TargetObjIds)
    | extend SignInStatus = iff(ErrorCode == 0, "Success", "Failure")
    | extend ErrorReason = case(
        ErrorCode == 0, "Success",
        ErrorCode == 50126, "50126 - Invalid username or password",
        ErrorCode == 50074, "50074 - Strong auth (MFA) required",
        ErrorCode == 50076, "50076 - MFA required due to config/location change",
        ErrorCode == 50053, "50053 - Account locked (Smart Lockout / brute force)",
        ErrorCode == 50055, "50055 - Password expired",
        ErrorCode == 50057, "50057 - User account disabled",
        ErrorCode == 53003, "53003 - Blocked by Conditional Access",
        ErrorCode == 50158, "50158 - External security challenge not satisfied",
        ErrorCode == 50140, "50140 - Keep Me Signed In interrupt",
        strcat(tostring(ErrorCode), " - Other failure")
    )
    | extend GeoLocation = strcat(coalesce(Country, "Unknown"), " / ", coalesce(City, "Unknown"));
UserSignIns
| summarize
    SuccessLogins = countif(ErrorCode == 0),
    FailedLogins = countif(ErrorCode != 0),
    FailureRatePct = round(100.0 * countif(ErrorCode != 0) / count(), 1),
    DistinctCountries = dcount(Country),
    Countries = make_set(Country, 20),
    Locations = make_set(GeoLocation, 25),
    DistinctIPs = dcount(IPAddress),
    SourceIPs = make_set(IPAddress, 25),
    ISPs = make_set(ISP, 15),
    Applications = make_set(Application, 20),
    FailureReasons = make_set_if(ErrorReason, ErrorCode != 0, 15),
    UserAgents = make_set(UserAgent, 10),
    FirstSeen = min(Timestamp),
    LastSeen = max(Timestamp)
  by AccountDisplayName, AccountUpn, AccountObjectId
| join kind=leftouter (TargetIdentity) on AccountObjectId
| project AccountDisplayName, AccountUpn, AccountObjectId, Department, JobTitle,
          IsAccountEnabled, SuccessLogins, FailedLogins, FailureRatePct,
          DistinctCountries, Countries, Locations, DistinctIPs, SourceIPs,
          ISPs, Applications, FailureReasons, UserAgents, FirstSeen, LastSeen
```

## Query 2 — Per-Location & IP Breakdown (Spot Impossible Travel & Brute Force)

```kql
// Break down the same user's logins by Country, City, IP, ISP, and App
let Lookback = 30d;
let TargetUser = "jane.smith@company.co.nz"; // <-- Display Name, UPN, or ObjectId
AADSignInEventsBeta
| where Timestamp > ago(Lookback)
| where AccountDisplayName has TargetUser
    or AccountUpn =~ TargetUser
    or AccountObjectId =~ TargetUser
| summarize
    SuccessCount = countif(ErrorCode == 0),
    FailCount = countif(ErrorCode != 0),
    Apps = make_set(Application, 10),
    ErrorCodes = make_set_if(ErrorCode, ErrorCode != 0, 10),
    Devices = make_set(DeviceName, 10),
    FirstSeen = min(Timestamp),
    LastSeen = max(Timestamp)
  by AccountUpn, Country, City, IPAddress, ISP, IsManaged, IsCompliant
| order by LastSeen desc
```

## Query 3 — Microsoft Sentinel Equivalent (`SigninLogs`)

```kql
// Name: User-SignIn-Failures-Locations-Summary-Sentinel
// Run in Microsoft Sentinel (Log Analytics)
let Lookback = 30d;
let TargetUser = "jane.smith@company.co.nz"; // <-- Display Name, UPN, or UserId
SigninLogs
| where TimeGenerated > ago(Lookback)
| where UserDisplayName has TargetUser
    or UserPrincipalName =~ TargetUser
    or UserId =~ TargetUser
| extend Country = tostring(LocationDetails.countryOrRegion),
         City = tostring(LocationDetails.city)
| summarize
    SuccessLogins = countif(ResultType == "0"),
    FailedLogins = countif(ResultType != "0"),
    DistinctCountries = dcount(Country),
    Countries = make_set(Country, 20),
    Locations = make_set(strcat(Country, "/", City), 25),
    SourceIPs = make_set(IPAddress, 25),
    Apps = make_set(AppDisplayName, 20),
    RiskLevels = make_set(RiskLevelDuringSignIn, 10),
    ConditionalAccess = make_set(ConditionalAccessStatus, 10),
    FailureReasons = make_set_if(strcat(ResultType, ": ", ResultDescription), ResultType != "0", 15),
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated)
  by UserDisplayName, UserPrincipalName, UserId
```
