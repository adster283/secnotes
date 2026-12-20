---
title: "Email URL Clicks & Phishing Campaign Blast Radius Investigation"
date: 2026-12-18
queryType: "template"
category: "Email Investigation"
templatePattern: "Email & Phishing Investigation"
lookback: "14d"
summary: "Plug in a phishing URL, domain, or sender to trace every delivered message (EmailEvents + EmailUrlInfo), every user click (UrlClickEvents), post-delivery ZAP actions, and follow-on endpoint network visits or Entra sign-ins."
platform: ["Defender XDR", "Sentinel"]
tables: ["UrlClickEvents", "EmailUrlInfo", "EmailEvents", "EmailPostDeliveryEvents", "DeviceNetworkEvents", "AADSignInEventsBeta"]
severity: "high"
cve: ["Phishing-URL-Investigation"]
mitre: ["T1566.002", "T1204.001"]
tags: ["kql", "hunting-template", "email", "email-investigation", "phishing", "url-click", "urlclickevents", "safelinks", "defender-xdr"]
---

Plug in a suspicious **URL or domain** (and optional sender domain/address) to immediately answer: *who received the email, who clicked the link, was it blocked or allowed, and did anyone hit the domain from their endpoint or sign in right after?*

## Query — Email-URL-Clicks-and-Phishing-Blast-Radius

```kql
// Name: Email-URL-Clicks-and-Phishing-Blast-Radius
// Purpose: Trace email delivery, SafeLinks URL clicks, ZAP remediation, and
//   endpoint network follow-on for a phishing URL or domain.
// Lookback: 14 days. Run in Defender XDR Advanced Hunting.
// **********************
let Lookback = 14d;
let TargetUrlOrDomain = "evil-login-example.com"; // <-- Replace with URL, domain, or path
let TargetSender = "";                             // <-- Optional: sender email or domain
let MatchedMessages = EmailUrlInfo
    | where Timestamp > ago(Lookback)
    | where Url has TargetUrlOrDomain or UrlDomain has TargetUrlOrDomain
    | distinct NetworkMessageId;
union
(
    UrlClickEvents
    | where Timestamp > ago(Lookback)
    | where Url has TargetUrlOrDomain or UrlChain has TargetUrlOrDomain
    | project Timestamp, Stage = "1 - USER CLICKED URL",
              UserOrDevice = AccountUpn,
              Action = ActionType,
              Target = Url,
              Detail = strcat("ClickAllowed: ", IsClickedThrough, " | IP: ", IPAddress, " | ThreatTypes: ", ThreatTypes, " | NetworkMsgId: ", NetworkMessageId)
),
(
    EmailEvents
    | where Timestamp > ago(Lookback)
    | where NetworkMessageId in (MatchedMessages)
         or (isnotempty(TargetSender) and (SenderFromAddress has TargetSender or SenderFromDomain has TargetSender))
    | project Timestamp, Stage = "2 - EMAIL DELIVERED",
              UserOrDevice = RecipientEmailAddress,
              Action = strcat(DeliveryAction, " (", DeliveryLocation, ")"),
              Target = Subject,
              Detail = strcat("From: ", SenderFromAddress, " | SenderIP: ", SenderIPv4, " | ThreatTypes: ", ThreatTypes, " | MsgId: ", NetworkMessageId)
),
(
    EmailPostDeliveryEvents
    | where Timestamp > ago(Lookback)
    | where NetworkMessageId in (MatchedMessages)
    | project Timestamp, Stage = "3 - POST-DELIVERY / ZAP",
              UserOrDevice = RecipientEmailAddress,
              Action = strcat(ActionType, " (", ActionResult, ")"),
              Target = ActionTrigger,
              Detail = strcat("MsgId: ", NetworkMessageId)
),
(
    DeviceNetworkEvents
    | where Timestamp > ago(Lookback)
    | where RemoteUrl has TargetUrlOrDomain
    | project Timestamp, Stage = "4 - ENDPOINT NETWORK HIT",
              UserOrDevice = DeviceName,
              Action = ActionType,
              Target = RemoteUrl,
              Detail = strcat("Proc: ", InitiatingProcessFileName, " | RemoteIP: ", RemoteIP, ":", tostring(RemotePort), " | User: ", InitiatingProcessAccountName)
)
| order by Stage asc, Timestamp desc
```
