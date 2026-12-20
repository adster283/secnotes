---
title: "KQL Queries, Defender XDR & Sentinel"
shortTitle: "KQL & Defender"
icon: "⌘"
weight: 3
description: "Vetted KQL query repositories, AI KQL translators & search engines (Detections.ai, Uncoder.ai, KQL Search), community GitHub rulebooks, Sigma converters, and living-off-the-land references."
groups:
  - name: "Vetted KQL Search Engines, Hubs & AI Workspaces"
    items:
      - name: "Detections.ai"
        url: "https://detections.ai/"
        desc: "Community-driven repository where security researchers and analysts publish, share, and search vetted KQL detection rules and threat-hunting queries for Microsoft Sentinel and Defender."
        tags: ["free", "kql", "ai"]
        star: true
      - name: "Uncoder.ai (by SOC Prime)"
        url: "https://uncoder.ai/"
        desc: "AI-powered detection engineering IDE and universal translator where defenders build, validate, optimize, and convert Sigma rules, IOCs, and queries directly into Microsoft Sentinel & Defender XDR KQL."
        tags: ["free", "kql", "ai"]
        star: true
      - name: "KQL Search (+ KQL Search AI)"
        url: "https://www.kqlsearch.com/"
        desc: "Dedicated community KQL search engine indexing thousands of vetted hunting queries from top GitHub repos, paired with an AI KQL query generator and analyzer."
        tags: ["free", "kql", "ai"]
        star: true
      - name: "KQLQuery.com"
        url: "https://kqlquery.com/"
        desc: "Deep-dive Defender XDR, Microsoft Sentinel, and Security Exposure Management KQL hunting write-ups and copy-paste detection rules by Bert-Jan Pals."
        tags: ["free", "kql"]
        star: true
      - name: "KQL Cafe"
        url: "https://kqlcafe.com/"
        desc: "Community KQL hub featuring curated Defender XDR / Sentinel hunting examples, query patterns, and practical analyst walkthroughs."
        tags: ["free", "kql"]
  - name: "Vetted Open-Source KQL GitHub Repositories"
    items:
      - name: "Microsoft Defender Threat Hunting (Official GitHub)"
        url: "https://github.com/microsoft/Microsoft-365-Defender-Hunting-Queries"
        desc: "Official Microsoft repo of Advanced Hunting KQL queries spanning endpoints, email, identity, TVM vulnerability management, and cloud apps."
        tags: ["free", "oss", "kql"]
        star: true
      - name: "Azure Sentinel Official GitHub"
        url: "https://github.com/Azure/Azure-Sentinel"
        desc: "Microsoft's official Sentinel repository with production Analytics Rules, Hunting Queries, ASIM parsers, Workbooks, and SOAR Playbooks."
        tags: ["free", "oss", "kql"]
        star: true
      - name: "Bert-JanP — Hunting-Queries-Detection-Rules"
        url: "https://github.com/Bert-JanP/Hunting-Queries-Detection-Rules"
        desc: "200+ actively maintained, MITRE ATT&CK-mapped KQL hunting queries and custom detections for Defender XDR and Microsoft Sentinel."
        tags: ["free", "oss", "kql"]
        star: true
      - name: "Matt Zorich (reprise99) — Sentinel-Queries"
        url: "https://github.com/reprise99/Sentinel-Queries"
        desc: "Highly respected real-world KQL collection covering Defender Advanced Hunting, Entra ID, M365, and Microsoft Sentinel investigations."
        tags: ["free", "oss", "kql"]
        star: true
      - name: "Alex Verboon — Hunting-Queries-Detection-Rules"
        url: "https://github.com/alexverboon/Hunting-Queries-Detection-Rules"
        desc: "Structured Defender XDR, Sentinel, and Security Exposure Management (Exposure Graph) KQL queries organized by risk and data source."
        tags: ["free", "oss", "kql"]
        star: true
      - name: "FalconForce — FalconFriday"
        url: "https://github.com/FalconForceTeam/FalconFriday"
        desc: "Purple-team-tested, high-fidelity KQL detection rules engineered against real offensive techniques and adversary simulations."
        tags: ["free", "oss", "kql"]
        star: true
      - name: "Cyb3rMiK3 — KQL Threat Hunting Queries"
        url: "https://github.com/cyb3rmik3/KQL-threat-hunting-queries"
        desc: "Community-curated collection of threat hunting KQL queries tailored for Microsoft Defender XDR and Sentinel."
        tags: ["free", "oss", "kql"]
      - name: "Awesome KQL & Sentinel (reprise99)"
        url: "https://github.com/reprise99/awesome-kql-sentinel"
        desc: "Curated meta-index of KQL blogs, cheat sheets, training resources, and community GitHub repositories."
        tags: ["free", "oss", "kql"]
  - name: "KQL Learning, Detection Frameworks & Event IDs"
    items:
      - name: "SigmaHQ Detection Rules"
        url: "https://github.com/SigmaHQ/sigma"
        desc: "Industry-standard generic SIEM/EDR detection signatures easily converted to Defender/Sentinel KQL via Uncoder.ai."
        tags: ["free", "oss", "detection"]
        star: true
      - name: "Must Learn KQL (Rod Trent)"
        url: "https://github.com/rod-trent/MustLearnKQL"
        desc: "Structured zero-to-hero series for learning Kusto Query Language specifically for security operations."
        tags: ["free", "oss", "kql"]
      - name: "Microsoft KQL Quick Reference"
        url: "https://learn.microsoft.com/en-us/kusto/query/kql-quick-reference"
        desc: "Official Microsoft syntax cheat sheet for operators, joins, summarize aggregations, and dynamic arrays."
        tags: ["free", "docs", "kql"]
      - name: "MITRE ATT&CK & Navigator"
        url: "https://attack.mitre.org/"
        desc: "Global knowledge base of adversary tactics, techniques, procedures (TTPs), and detection telemetry data sources."
        tags: ["free", "oss", "framework"]
        star: true
      - name: "Ultimate Windows Security — Event ID Encyclopedia"
        url: "https://www.ultimatewindowssecurity.com/securitylog/encyclopedia/"
        desc: "Clear reference for Windows Security, Sysmon, and Active Directory Event IDs."
        tags: ["free", "windows"]
  - name: "Living-off-the-Land & Persistence References"
    items:
      - name: "LOLBAS Project"
        url: "https://lolbas-project.github.io/"
        desc: "Catalog of legitimate Windows binaries, scripts, and DLLs abused by attackers for execution, download, and bypass."
        tags: ["free", "oss", "windows"]
        star: true
      - name: "GTFOBins"
        url: "https://gtfobins.github.io/"
        desc: "Curated list of Unix/Linux binaries that can be leveraged to bypass local security restrictions and escalate privileges."
        tags: ["free", "oss", "linux"]
        star: true
      - name: "LOLDrivers"
        url: "https://www.loldrivers.io/"
        desc: "Database of vulnerable and malicious Windows kernel drivers abused in BYOVD attacks, with hashes and feeds."
        tags: ["free", "oss", "api"]
        star: true
      - name: "HijackLibs"
        url: "https://hijacklibs.net/"
        desc: "Comprehensive catalog of DLL hijacking opportunities with ready-to-use Sigma/KQL hunting patterns."
        tags: ["free", "oss", "windows"]
      - name: "LOTS Project (Living Off Trusted Sites)"
        url: "https://lots-project.com/"
        desc: "Tracks legitimate cloud/SaaS domains abused for phishing, payload hosting, and C2 egress."
        tags: ["free", "oss", "phishing"]
---
