---
title: "Device Network Connections & Public Beaconing Investigation"
date: 2026-12-18
queryType: "template"
category: "Device Investigation"
templatePattern: "Device Forensics & Timeline"
lookback: "7d"
summary: "Plug in a DeviceName and timeframe to summarize outbound public connections, inbound NAT/remote traffic, non-standard ports, RemoteUrls, and initiating processes from DeviceNetworkEvents."
platform: ["Defender XDR", "Sentinel"]
tables: ["DeviceNetworkEvents"]
severity: "high"
cve: ["Device-Network-Investigation"]
mitre: ["T1071", "T1095", "T1041"]
tags: ["kql", "hunting-template", "device", "device-investigation", "devicenetworkevents", "network", "c2", "beaconing", "dfir", "defender-xdr"]
---

Plug in a **`DeviceName`** and timeframe to inspect all external/public and suspicious internal network connections from `DeviceNetworkEvents`, grouped cleanly by destination IP/URL, port, and initiating process.

## Query — Device-Network-and-Beaconing-Investigation

```kql
// Name: Device-Network-and-Beaconing-Investigation
// Purpose: Summarize outbound/inbound connections, URLs, ports & initiating processes for a device.
// Lookback: 7 days. Run in Defender XDR Advanced Hunting.
// **********************
let TargetDevice = "WKSTN-001"; // <-- Replace with full or partial DeviceName
let Lookback = 7d;
DeviceNetworkEvents
| where Timestamp > ago(Lookback)
| where DeviceName has TargetDevice
| where RemoteIPType == "Public" or RemotePort in (22, 135, 445, 1433, 3389, 4444, 5985, 5986, 8080, 8443)
| summarize
    FirstSeen = min(Timestamp),
    LastSeen = max(Timestamp),
    ConnectionCount = count(),
    ActionTypes = make_set(ActionType, 6),
    SampleUrls = make_set_if(RemoteUrl, isnotempty(RemoteUrl), 8),
    SampleCmd = take_any(InitiatingProcessCommandLine)
  by DeviceName, RemoteIP, RemoteIPType, RemotePort, InitiatingProcessFileName, InitiatingProcessAccountName
| extend RiskFlag = case(
    ActionTypes has "InboundConnectionAccepted" and RemoteIPType == "Public", "1 - Public Inbound Connection",
    RemotePort in (4444, 1337, 8443, 8080, 22, 3389) and RemoteIPType == "Public", "2 - Public Non-Standard / Mgmt Port",
    InitiatingProcessFileName in~ ("powershell.exe", "pwsh.exe", "cmd.exe", "rundll32.exe", "regsvr32.exe", "mshta.exe", "certutil.exe", "curl.exe", "wscript.exe"), "3 - LOLBin / Script Network Activity",
    "4 - Standard External / Internal Traffic"
)
| project RiskFlag, FirstSeen, LastSeen, ConnectionCount, DeviceName, RemoteIP, RemoteIPType, RemotePort, InitiatingProcessFileName, InitiatingProcessAccountName, SampleUrls, ActionTypes, SampleCmd
| order by RiskFlag asc, ConnectionCount desc
```
