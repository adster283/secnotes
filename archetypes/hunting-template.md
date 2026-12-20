---
title: "{{ replace .File.ContentBaseName "-" " " | title }}"
date: {{ .Date | time.Format "2006-01-02" }}
queryType: "template"
templatePattern: "Exposure & Triage Priority Report"
lookback: "30d"
summary: "Per-device Defender XDR report correlating software inventory, loaded libraries, CLI/process execution, network activity, and alerts into ranked TriagePriority and PatchWave outputs."
platform: ["Defender XDR", "Sentinel"]
tables: ["DeviceTvmSoftwareInventory", "DeviceImageLoadEvents", "DeviceProcessEvents", "DeviceNetworkEvents", "AlertInfo", "AlertEvidence", "DeviceInfo"]
severity: "high" # critical | high | medium | info
cve: []          # e.g. ["CVE-2026-XXXXX"]
mitre: ["T1190"]
tags: ["kql", "hunting-template", "triage-priority", "defender-xdr", "exposure-report"]
---

## Overview

Describe the target software/CVE and what exposure/activity signals this query correlates.

## Triage Priority & Patch Wave Logic

| Priority | Condition | Patch Wave |
|---|---|---|
| **1 - Investigate immediately** | Related Defender alerts or suspicious child processes | Investigate / Wave 1 |
| **2 - High priority** | Active software/library on internet-facing host | Wave 1 |
| **3 - Elevated** | Active software/library on High exposure device | Wave 2 |
| **4 - Review** | Active/loaded library without TVM inventory entry (bundled/embedded) | Wave 3 |
| **5 - Review** | CLI / binary execution observed | Wave 3 |
| **6 - Audit/harden** | Installed on internet-facing host | Wave 1 |
| **7 - Inventory review** | Installed, no recent active execution | Wave 4 |

## KQL Query

```kql
// Paste Exposure & Triage Priority KQL query here
```
