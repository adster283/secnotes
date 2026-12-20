---
title: "DFIR & Incident Response"
shortTitle: "DFIR & Forensics"
icon: "⌕"
weight: 5
description: "Endpoint triage collectors, Windows artifact parsers, memory forensics frameworks, rapid EVTX Sigma scanners, and IR playbooks."
groups:
  - name: "Live Triage & Artifact Collection"
    items:
      - name: "Velociraptor"
        url: "https://docs.velociraptor.app/"
        desc: "Blazing-fast open-source endpoint visibility, live VQL hunting, and DFIR collection platform for Windows/Linux/macOS."
        tags: ["free", "oss", "self-hosted"]
        star: true
      - name: "Eric Zimmerman's Tools (EZ Tools)"
        url: "https://ericzimmerman.github.io/"
        desc: "Essential Windows DFIR parsers (MFTECmd, PECmd, EvtxECmd, AmcacheParser, Registry Explorer, Timeline Explorer)."
        tags: ["free", "windows", "dfir"]
        star: true
      - name: "KAPE (Kroll Artifact Parser and Extractor)"
        url: "https://www.kroll.com/en/services/cyber-risk/incident-response-litigation-support/kroll-artifact-parser-extractor-kape"
        desc: "High-speed Windows forensic artifact collector and modular parser for rapid triage."
        tags: ["free", "windows", "dfir"]
      - name: "Hayabusa"
        url: "https://github.com/Yamato-Security/hayabusa"
        desc: "Rust-based ultra-fast Windows EVTX timeline generator and Sigma threat hunting engine."
        tags: ["free", "oss", "cli"]
        star: true
      - name: "Chainsaw"
        url: "https://github.com/WithSecureLabs/chainsaw"
        desc: "Rapidly search and hunt through Windows event logs, MFT, and Shimcache using Sigma rules and built-in detections."
        tags: ["free", "oss", "cli"]
  - name: "Memory, Disk & Network Forensics"
    items:
      - name: "Volatility 3"
        url: "https://github.com/volatilityfoundation/volatility3"
        desc: "Leading open-source memory forensics framework for extracting injected code, processes, and credentials from RAM dumps."
        tags: ["free", "oss", "dfir"]
        star: true
      - name: "Wireshark"
        url: "https://www.wireshark.org/"
        desc: "Gold-standard packet analyzer for PCAP forensics, TLS/DNS inspection, and extracting carved HTTP payloads."
        tags: ["free", "oss", "network"]
        star: true
      - name: "Autopsy & The Sleuth Kit"
        url: "https://www.autopsy.com/"
        desc: "Open-source GUI digital forensics suite for disk image timeline analysis, file carving, and browser artifact recovery."
        tags: ["free", "oss", "dfir"]
      - name: "Plaso (log2timeline)"
        url: "https://plaso.readthedocs.io/"
        desc: "Super-timeline generator aggregating timestamps from disks, logs, registries, and browser histories."
        tags: ["free", "oss", "cli"]
  - name: "Real-World IR Reports & Playbooks"
    items:
      - name: "The DFIR Report"
        url: "https://thedfirreport.com/"
        desc: "Deep, real-world intrusion case studies detailing attacker timelines from initial access to ransomware — packed with Sigma/IOCs."
        tags: ["free", "reports"]
        star: true
      - name: "SANS DFIR Posters & Cheat Sheets"
        url: "https://www.sans.org/posters/"
        desc: "Free downloadable reference posters covering Windows Forensics, Hunt Evil, Memory Forensics, and Cloud IR."
        tags: ["free", "cheatsheet"]
        star: true
      - name: "CISA Cybersecurity Incident & Vulnerability Playbooks"
        url: "https://www.cisa.gov/resources-tools/resources/cybersecurity-incident-and-vulnerability-response-playbooks"
        desc: "Structured incident response and vulnerability remediation runbooks usable as SOC SOP templates."
        tags: ["free", "playbooks"]
---
