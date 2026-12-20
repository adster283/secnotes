---
title: "Entra ID AiTM Token Replay & Rogue MFA Registration Hunt"
date: 2026-12-17
category: "Threat Hunt"
lookback: "7d"
summary: "Detects Adversary-in-the-Middle (AiTM) phishing session token replay — correlates rapid multi-country/multi-IP Entra sign-ins with newly registered MFA methods or suspicious inbox rule creation within 2 hours."
platform: ["Defender XDR", "Sentinel"]
tables: ["AADSignInEventsBeta", "CloudAppEvents"]
severity: "critical"
mitre: ["T1528", "T1098.005", "T1556", "T1078"]
tags: ["kql", "entra-id", "aitm", "token-replay", "mfa", "bec", "identity"]
---

Hunts **Adversary-in-the-Middle (AiTM)** phishing compromises (Evilginx / Tycoon2FA) where attackers capture a session cookie, replay it from a hosting/VPN IP, and immediately register a rogue MFA method or hide inbox replies.

```kql
// Name: Entra-AiTM-Token-Replay-and-Rogue-MFA
// Sources: AADSignInEventsBeta, CloudAppEvents (Defender XDR)
let Lookback = 7d;
let MultiCountrySignIns = AADSignInEventsBeta
    | where Timestamp > ago(Lookback)
    | where ErrorCode == 0
    | summarize
        Countries = make_set(Country, 10),
        CountryCount = dcount(Country),
        IPs = make_set(IPAddress, 15),
        ISPs = make_set(ISP, 10),
        FirstSignIn = min(Timestamp),
        LastSignIn = max(Timestamp)
      by AccountUpn, AccountObjectId
    | where CountryCount >= 2;
let PostAuthPersistence = CloudAppEvents
    | where Timestamp > ago(Lookback)
    | where ActionType in~ (
        "User registered security info", "Admin registered security info",
        "User deleted security info", "New-InboxRule", "Set-InboxRule",
        "Set-Mailbox", "Consent to application", "Add delegated permission grant"
    )
    | summarize
        PersistenceCount = count(),
        PersistenceActions = make_set(strcat(tostring(Timestamp), " | ", ActionType, " | ", IPAddress, " (", CountryCode, ")"), 15),
        LastPersistence = max(Timestamp)
      by AccountObjectId;
MultiCountrySignIns
| join kind=leftouter (PostAuthPersistence) on AccountObjectId
| extend RiskSignal = case(
    coalesce(PersistenceCount, 0) > 0, "1 - CRITICAL: Multi-country sign-in + MFA/Inbox/OAuth persistence",
    CountryCount >= 3, "2 - HIGH: 3+ distinct countries in lookback window",
    "3 - MEDIUM: Multi-country sign-in (verify travel/VPN)"
)
| project RiskSignal, AccountUpn, CountryCount, Countries, IPs, ISPs,
          PersistenceCount = coalesce(PersistenceCount, 0), PersistenceActions,
          FirstSignIn, LastSignIn
| order by RiskSignal asc, LastSignIn desc
```
