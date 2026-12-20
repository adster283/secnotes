---
title: "{{ replace .File.ContentBaseName "-" " " | title }}"
date: {{ .Date | time.Format "2006-01-02" }}
summary: "Short description of what this KQL query hunts for."
platform: ["Defender XDR", "Sentinel"]
tables: ["DeviceTvmSoftwareVulnerabilities"]
severity: "high" # critical | high | medium | info
cve: []          # e.g. ["CVE-2026-XXXXX"]
mitre: []        # e.g. ["T1190"]
tags: ["kql", "defender"]
---

Brief context on the vulnerability or threat behavior.

## Query

```kql
// Paste KQL query here
```
