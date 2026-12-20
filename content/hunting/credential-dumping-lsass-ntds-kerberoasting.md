---
title: "Credential Dumping (LSASS, NTDS.dit & Kerberoasting) Hunt"
date: 2026-12-17
category: "Threat Hunt"
lookback: "14d"
summary: "Hunts OS credential dumping across endpoints and domain controllers — LSASS memory dumps (comsvcs.dll, procdump, nanodump), NTDS.dit / SAM hive extraction (ntdsutil, reg save), and Kerberoasting spikes."
platform: ["Defender XDR", "Sentinel"]
tables: ["DeviceProcessEvents", "DeviceEvents", "IdentityQueryEvents"]
severity: "critical"
mitre: ["T1003.001", "T1003.002", "T1003.003", "T1558.003"]
tags: ["kql", "credential-access", "lsass", "ntds", "kerberoasting", "mimikatz", "active-directory"]
---

Correlates classic post-compromise credential theft techniques across endpoints and Active Directory in one query.

```kql
// Name: Credential-Dumping-LSASS-NTDS-Kerberoasting
// Sources: DeviceProcessEvents, DeviceEvents, IdentityQueryEvents
let Lookback = 14d;
union
(
    DeviceProcessEvents
    | where Timestamp > ago(Lookback)
    | where (ProcessCommandLine has_all ("comsvcs", "minidump")
          or ProcessCommandLine has_any ("procdump", "nanodump", "sekurlsa", "lsadump", "pypykatz", "dcsync")
          or (FileName =~ "ntdsutil.exe" and ProcessCommandLine has_any ("ifm", "create full", "ac i ntds"))
          or (FileName =~ "reg.exe" and ProcessCommandLine has "save" and ProcessCommandLine has_any ("hklm\\sam", "hklm\\system", "hklm\\security"))
          or (FileName in~ ("powershell.exe", "pwsh.exe") and ProcessCommandLine has_any ("Kerberoast", "Request-SPNTicket", "Rubeus", "Invoke-Mimikatz")))
    | project Timestamp, DeviceName, AccountName,
              Technique = case(
                  ProcessCommandLine has_any ("ntdsutil", "ifm"), "T1003.003 - NTDS.dit Extraction",
                  ProcessCommandLine has_any ("hklm\\sam", "hklm\\system", "hklm\\security"), "T1003.002 - SAM/SYSTEM Registry Dump",
                  ProcessCommandLine has_any ("Kerberoast", "Rubeus", "SPNTicket"), "T1558.003 - Kerberoasting Tooling",
                  "T1003.001 - LSASS Memory Dump"
              ),
              Process = FileName,
              Detail = strcat("Parent: ", InitiatingProcessFileName, " | Cmd: ", substring(ProcessCommandLine, 0, 260))
),
(
    DeviceEvents
    | where Timestamp > ago(Lookback)
    | where ActionType in ("OpenProcessApiCall", "ReadProcessMemoryApiCall")
        and FileName =~ "lsass.exe"
        and InitiatingProcessFileName !in~ ("MsMpEng.exe", "SenseIR.exe", "svchost.exe", "csrss.exe", "wininit.exe", "services.exe", "wmiprvse.exe", "taskmgr.exe")
    | project Timestamp, DeviceName, AccountName = InitiatingProcessAccountName,
              Technique = "T1003.001 - Suspicious LSASS Handle/Read",
              Process = InitiatingProcessFileName,
              Detail = strcat("Action: ", ActionType, " | Cmd: ", substring(InitiatingProcessCommandLine, 0, 220))
),
(
    IdentityQueryEvents
    | where Timestamp > ago(Lookback)
    | where QueryType == "AllObjects" or QueryTarget has "servicePrincipalName"
    | summarize QueryCount = count(), Targets = make_set(QueryTarget, 5) by DeviceName, AccountName, bin(Timestamp, 1h)
    | where QueryCount >= 15
    | project Timestamp, DeviceName, AccountName,
              Technique = "T1558.003 - SPN Enumeration Burst (Kerberoasting)",
              Process = "LDAP/AD Query",
              Detail = strcat("Queries in 1h: ", QueryCount, " | Samples: ", tostring(Targets))
)
| order by Timestamp desc
```
