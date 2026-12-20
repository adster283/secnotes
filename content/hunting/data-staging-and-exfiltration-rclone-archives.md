---
title: "Data Staging & Exfiltration Hunt (Rclone, WinSCP, Mega, AzCopy & Archive Staging)"
date: 2026-12-17
category: "Threat Hunt"
lookback: "14d"
summary: "Detects double-extortion ransomware and insider data exfiltration — Rclone/Mega/WinSCP/AzCopy execution (including renamed binaries), outbound uploads to file-sharing domains, and suspicious multi-part archive staging."
platform: ["Defender XDR", "Sentinel"]
tables: ["DeviceProcessEvents", "DeviceNetworkEvents"]
severity: "high"
mitre: ["T1560.001", "T1567.002", "T1048"]
tags: ["kql", "exfiltration", "rclone", "mega", "winscp", "azcopy", "staging", "ransomware"]
---

Double-extortion groups routinely exfiltrate gigabytes of data using **Rclone**, **MEGAcmd**, **WinSCP**, **FileZilla**, or **AzCopy** hours or days before deploying ransomware. This query catches both standard and renamed exfil tooling plus suspicious staging archives.

```kql
// Name: Data-Staging-and-Exfiltration-Rclone-Archives
// Sources: DeviceProcessEvents, DeviceNetworkEvents
let Lookback = 14d;
let ExfilTools = dynamic([
    "rclone.exe", "rclone", "megacmd.exe", "mega-put.exe", "megasync.exe",
    "winscp.exe", "winscp.com", "filezilla.exe", "azcopy.exe", "restic.exe",
    "s3browser.exe", "cyberduck.exe"
]);
let ExfilDomains = dynamic([
    "mega.nz", "mega.io", "mega.co.nz", "transfer.sh", "file.io", "gofile.io",
    "anonfiles.com", "pixeldrain.com", "sendspace.com", "wetransfer.com",
    "backblazeb2.com", "wasabisys.com", "s3.amazonaws.com", "blob.core.windows.net"
]);
union
(
    DeviceProcessEvents
    | where Timestamp > ago(Lookback)
    | where FileName in~ (ExfilTools)
        or ProcessVersionInfoOriginalFileName in~ (ExfilTools)
        or ProcessCommandLine has_any ("rclone ", " copy ", " sync ", "megacmd", "--transfers", "--contimeout", "sftp://") and ProcessCommandLine has_any ("mega", "s3:", "b2:", "wasabi", "ftp:", "sftp:", "onedrive:", "gdrive:")
        or (FileName in~ ("7z.exe", "7za.exe", "rar.exe", "winrar.exe", "tar.exe") and ProcessCommandLine has_any ("-p", "-v", "\\\\") and ProcessCommandLine has_any ("\\users\\public", "\\programdata", "\\temp", "\\finance", "\\hr", "\\shares"))
    | project Timestamp, DeviceName, AccountName,
              Signal = case(
                  FileName in~ ("7z.exe", "7za.exe", "rar.exe", "winrar.exe", "tar.exe"), "T1560.001 - Suspicious Encrypted/Split Archive Staging",
                  FileName !in~ (ExfilTools) and ProcessVersionInfoOriginalFileName in~ (ExfilTools), strcat("T1567.002 - Renamed Exfil Binary (", ProcessVersionInfoOriginalFileName, ")"),
                  "T1567.002 - Cloud/SFTP Exfiltration Tool Executed"
              ),
              Artifact = FileName,
              Detail = strcat("Parent: ", InitiatingProcessFileName, " | Cmd: ", substring(ProcessCommandLine, 0, 260))
),
(
    DeviceNetworkEvents
    | where Timestamp > ago(Lookback)
    | where ActionType == "ConnectionSuccess"
    | where RemoteUrl has_any (ExfilDomains)
    | where InitiatingProcessFileName !in~ ("msedge.exe", "chrome.exe", "firefox.exe", "OneDrive.exe")
        or RemoteUrl has_any ("mega.nz", "mega.io", "transfer.sh", "file.io", "gofile.io", "pixeldrain.com")
    | summarize ConnCount = count(), SampleUrls = make_set(RemoteUrl, 5)
      by DeviceName, InitiatingProcessFileName, InitiatingProcessAccountName, bin(Timestamp, 1h)
    | where ConnCount >= 3
    | project Timestamp, DeviceName, AccountName = InitiatingProcessAccountName,
              Signal = strcat("T1567.002 - Outbound File-Sharing / Cloud Storage Burst (", ConnCount, "x)"),
              Artifact = InitiatingProcessFileName,
              Detail = strcat("Destinations: ", tostring(SampleUrls))
)
| order by Timestamp desc
```
