---
title: "Email Attachment Hash & Malicious File Blast Radius Investigation"
date: 2026-12-18
queryType: "template"
category: "Email Investigation"
templatePattern: "Email & Phishing Investigation"
lookback: "14d"
summary: "Plug in a suspicious attachment filename or SHA-256 hash to trace every mailbox recipient (EmailAttachmentInfo + EmailEvents) and check if any endpoint saved or executed the file (DeviceFileEvents + DeviceProcessEvents)."
platform: ["Defender XDR", "Sentinel"]
tables: ["EmailAttachmentInfo", "EmailEvents", "DeviceFileEvents", "DeviceProcessEvents"]
severity: "high"
cve: ["Email-Attachment-Investigation"]
mitre: ["T1566.001", "T1204.002"]
tags: ["kql", "hunting-template", "email", "email-investigation", "attachment", "sha256", "phishing", "malware", "defender-xdr"]
---

Plug in an **attachment filename** (e.g. `Invoice_2026.zip`, `.iso`, `.lnk`) and/or **SHA-256 hash** to see every user who received it and whether any workstation wrote or executed the payload.

## Query — Email-Attachment-Blast-Radius

```kql
// Name: Email-Attachment-Blast-Radius
// Purpose: Correlate malicious email attachments with endpoint file writes & execution.
// Lookback: 14 days. Run in Defender XDR Advanced Hunting.
// **********************
let Lookback = 14d;
let TargetFileName = "Invoice_2026.zip"; // <-- Replace with filename or partial name (or leave blank)
let TargetSha256 = "";                   // <-- Optional: exact SHA-256 hash
let MatchedAttachments = EmailAttachmentInfo
    | where Timestamp > ago(Lookback)
    | where (isnotempty(TargetSha256) and SHA256 =~ TargetSha256)
         or (isnotempty(TargetFileName) and FileName has TargetFileName)
    | project AttachTime = Timestamp, NetworkMessageId, RecipientEmailAddress, SenderFromAddress, FileName, FileType, FileSize, SHA256;
let DiscoveredHashes = materialize(MatchedAttachments | where isnotempty(SHA256) | distinct SHA256);
union
(
    MatchedAttachments
    | join kind=leftouter (
        EmailEvents | where Timestamp > ago(Lookback) | project NetworkMessageId, Subject, DeliveryAction, DeliveryLocation, ThreatTypes
    ) on NetworkMessageId
    | project Timestamp = AttachTime, Stage = "1 - EMAIL ATTACHMENT",
              Entity = RecipientEmailAddress,
              FileName, SHA256,
              Detail = strcat("From: ", SenderFromAddress, " | Delivery: ", DeliveryAction, " (", DeliveryLocation, ") | Subj: ", Subject)
),
(
    DeviceFileEvents
    | where Timestamp > ago(Lookback)
    | where (isnotempty(TargetSha256) and SHA256 =~ TargetSha256)
         or SHA256 in~ (DiscoveredHashes)
         or (isnotempty(TargetFileName) and FileName has TargetFileName)
    | project Timestamp, Stage = "2 - ENDPOINT FILE WRITTEN",
              Entity = DeviceName,
              FileName, SHA256,
              Detail = strcat("Action: ", ActionType, " | Path: ", FolderPath, " | Proc: ", InitiatingProcessFileName, " | User: ", InitiatingProcessAccountName)
),
(
    DeviceProcessEvents
    | where Timestamp > ago(Lookback)
    | where (isnotempty(TargetSha256) and SHA256 =~ TargetSha256)
         or SHA256 in~ (DiscoveredHashes)
         or (isnotempty(TargetFileName) and (FileName has TargetFileName or ProcessCommandLine has TargetFileName))
    | project Timestamp, Stage = "3 - ENDPOINT EXECUTED",
              Entity = DeviceName,
              FileName, SHA256,
              Detail = strcat("Parent: ", InitiatingProcessFileName, " | User: ", AccountName, " | Cmd: ", substring(ProcessCommandLine, 0, 220))
)
| order by Stage asc, Timestamp desc
```
