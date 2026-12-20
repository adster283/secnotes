---
title: "User BEC & Mailbox Takeover Investigation (Entra ID + Defender for Office 365)"
date: 2026-12-17
queryType: "template"
category: "User Investigation"
templatePattern: "User Investigation Summary"
lookback: "14d"
summary: "Purpose-built Business Email Compromise (BEC) investigation template — plug in Display Name, UPN, or Object ID to correlate foreign/unfamiliar sign-ins, inbox forwarding/delete rules, MFA/OAuth changes, and outbound phishing waves."
platform: ["Defender XDR", "Sentinel"]
tables: ["IdentityInfo", "AADSignInEventsBeta", "CloudAppEvents", "EmailEvents", "UrlClickEvents"]
severity: "critical"
cve: ["BEC-Investigation"]
mitre: ["T1114.003", "T1564.008", "T1098.005", "T1528"]
tags: ["kql", "hunting-template", "user-investigation", "bec", "m365", "inbox-rules", "phishing", "oauth", "entra-id"]
---

Purpose-built **Business Email Compromise (BEC) & Mailbox Takeover** investigation query. Drop in the suspected user's **Display Name**, **UPN/Email**, or **Entra Object ID** to immediately see:
1. **Persistence & Defense Evasion:** Inbox forwarding/delete/RSS rules (`New-InboxRule`, `Set-InboxRule`, `Set-Mailbox`), MFA device additions (`User registered security info`), and rogue OAuth app consents.
2. **Initial Access:** Unfamiliar sign-in countries/IPs and phishing links clicked (`UrlClickEvents`).
3. **Internal/External Blast Radius:** Outbound email volume spikes sent **FROM** the user's mailbox (attacker using the compromised mailbox to phish colleagues or customers).

## Query — User-BEC-and-Mailbox-Takeover-Investigation

```kql
// Name: User-BEC-and-Mailbox-Takeover-Investigation
// Purpose: Rapidly confirm or rule out Business Email Compromise (BEC) for a
//   single user by correlating sign-in locations, inbox rule/forwarding changes,
//   MFA/OAuth modifications, clicked phishing links, and outbound email spikes.
// Sources: IdentityInfo, AADSignInEventsBeta, CloudAppEvents, EmailEvents, UrlClickEvents.
// Lookback: 14 days. Run in Defender XDR Advanced Hunting.
// **********************
let Lookback = 14d;
let TargetUser = "jane.smith@company.co.nz"; // <-- Paste Display Name, UPN/Email, OR Entra ObjectId
let TargetIdentity = IdentityInfo
    | where Timestamp > ago(30d)
    | summarize arg_max(Timestamp, *) by AccountObjectId
    | where AccountDisplayName has TargetUser
        or AccountUpn =~ TargetUser
        or AccountName =~ TargetUser
        or AccountObjectId =~ TargetUser;
let TargetUpns = toscalar(TargetIdentity | summarize make_set(tolower(AccountUpn)));
let TargetObjIds = toscalar(TargetIdentity | summarize make_set(tolower(AccountObjectId)));
let BecCloudActions = dynamic([
    "New-InboxRule", "Set-InboxRule", "Enable-InboxRule", "Set-Mailbox",
    "Add-MailboxPermission", "Add-RecipientPermission", "New-TransportRule",
    "UpdateInboxRules", "User registered security info", "User deleted security info",
    "Admin registered security info", "Consent to application",
    "Add delegated permission grant", "Add app role assignment to service principal"
]);
union
(
    CloudAppEvents
    | where Timestamp > ago(Lookback)
    | where ActionType in~ (BecCloudActions)
    | where tolower(AccountId) in (TargetUpns)
        or tolower(AccountObjectId) in (TargetObjIds)
        or AccountDisplayName has TargetUser
        or AccountId =~ TargetUser
    | project Timestamp,
              Stage = case(
                  ActionType has_any ("InboxRule", "Mailbox", "TransportRule"), "1 - BEC Persistence (Inbox/Forwarding Rule)",
                  ActionType has "security info", "1 - BEC Persistence (MFA / Security Info Change)",
                  "1 - BEC Persistence (OAuth / App Consent)"
              ),
              Indicator = strcat(ActionType, " | ", IPAddress, " (", CountryCode, ")"),
              Detail = strcat("App: ", Application, " | Object: ", ObjectName, " | Raw: ", substring(tostring(RawEventData), 0, 260))
),
(
    AADSignInEventsBeta
    | where Timestamp > ago(Lookback)
    | where ErrorCode == 0
    | where tolower(AccountUpn) in (TargetUpns)
        or tolower(AccountObjectId) in (TargetObjIds)
        or AccountDisplayName has TargetUser
        or AccountUpn =~ TargetUser
    | summarize SignInCount = count(), Apps = make_set(Application, 6), FirstSeen = min(Timestamp), LastSeen = max(Timestamp)
      by IPAddress, Country, City, ISP
    | project Timestamp = LastSeen,
              Stage = "2 - Successful Sign-In Location",
              Indicator = strcat(Country, "/", City, " — ", IPAddress, " (", SignInCount, "x)"),
              Detail = strcat("ISP: ", ISP, " | Apps: ", tostring(Apps), " | First: ", tostring(FirstSeen))
),
(
    UrlClickEvents
    | where Timestamp > ago(Lookback)
    | where tolower(AccountUpn) in (TargetUpns) or AccountUpn =~ TargetUser
    | where ActionType != "ClickBlocked" or isnotempty(ThreatTypes)
    | project Timestamp,
              Stage = "3 - Suspicious Link Clicked (Possible Initial Access)",
              Indicator = strcat(ActionType, " | Threat: ", coalesce(ThreatTypes, "None")),
              Detail = Url
),
(
    EmailEvents
    | where Timestamp > ago(Lookback)
    | where EmailDirection == "Outbound"
    | where tolower(SenderFromAddress) in (TargetUpns) or SenderFromAddress =~ TargetUser
    | summarize RecipientCount = dcount(RecipientEmailAddress),
                SampleRecipients = make_set(RecipientEmailAddress, 8),
                FirstSent = min(Timestamp),
                LastSent = max(Timestamp)
      by Subject
    | where RecipientCount >= 5
    | project Timestamp = LastSent,
              Stage = "4 - High-Volume Outbound Mail (Possible Phish Wave)",
              Indicator = strcat(RecipientCount, " recipients | ", Subject),
              Detail = strcat("First: ", tostring(FirstSent), " | Sample recipients: ", tostring(SampleRecipients))
)
| order by Stage asc, Timestamp desc
```
