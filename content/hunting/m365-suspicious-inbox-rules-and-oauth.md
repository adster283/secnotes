---
title: "M365 Post-Compromise Persistence: Suspicious Inbox Rules & OAuth Apps"
date: 2026-12-12
summary: "Hunt for Business Email Compromise (BEC) persistence mechanisms including stealthy auto-delete/forward inbox rules and newly consented OAuth applications."
platform: ["Defender XDR", "Sentinel"]
tables: ["CloudAppEvents", "OfficeActivity"]
severity: "high"
mitre: ["T1564.008", "T1098.003"]
tags: ["kql", "m365", "bec", "sentinel", "defender", "persistence"]
---

After credential phishing or AitM token theft, attackers routinely create inbox rules to hide security alerts/replies or consent to malicious OAuth apps for persistent mailbox access.

## 1. Defender XDR — Suspicious Inbox Rules (`CloudAppEvents`)

Flags rules that delete, move to RSS/Archive/Junk, mark as read, or redirect mail.

```kql
CloudAppEvents
| where Timestamp > ago(14d)
| where ActionType in~ ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules")
| extend Raw = parse_json(RawEventData)
| extend Params = tostring(Raw.Parameters)
| where Params has_any (
    "DeleteMessage", "MoveToFolder", "MarkAsRead",
    "ForwardTo", "RedirectTo", "ForwardAsAttachmentTo",
    "RSS", "Conversation History", "Junk", "Deleted Items"
)
| project
    Timestamp,
    AccountDisplayName,
    AccountId,
    IPAddress,
    CountryCode,
    ActionType,
    Params
| sort by Timestamp desc
```

## 2. Microsoft Sentinel — Suspicious Inbox Rules (`OfficeActivity`)

Equivalent query for **Microsoft Sentinel** workspaces ingesting M365 Unified Audit Logs.

```kql
OfficeActivity
| where TimeGenerated > ago(14d)
| where Operation in~ ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules")
| where Parameters has_any (
    "DeleteMessage", "MoveToFolder", "MarkAsRead",
    "ForwardTo", "RedirectTo", "ForwardAsAttachmentTo"
)
| project
    TimeGenerated,
    UserId,
    ClientIP,
    Operation,
    Parameters
| sort by TimeGenerated desc
```
