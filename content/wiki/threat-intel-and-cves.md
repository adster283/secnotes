---
title: "Threat Intel, CVEs & OSINT"
shortTitle: "Threat Intel & CVEs"
icon: "◎"
weight: 1
description: "Vulnerability trackers, EPSS scoring, live ransomware & breach monitors, IOC enrichment engines, and internet-wide asset scanners."
groups:
  - name: "Vulnerability, KEV & EPSS Trackers"
    items:
      - name: "CISA Known Exploited Vulnerabilities (KEV)"
        url: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
        desc: "Authoritative catalog of vulnerabilities confirmed to be actively exploited in the wild, with JSON/CSV feeds."
        tags: ["free", "api", "cve"]
        star: true
      - name: "FIRST EPSS (Exploit Prediction Scoring System)"
        url: "https://www.first.org/epss/"
        desc: "Daily probability score (0–100%) predicting whether a CVE will be exploited in the next 30 days, with free public API."
        tags: ["free", "api", "cve"]
        star: true
      - name: "NVD — National Vulnerability Database"
        url: "https://nvd.nist.gov/"
        desc: "NIST's official CVE repository with CVSS v3/v4 metrics, CWE mappings, CPE configurations, and REST API 2.0."
        tags: ["free", "api", "cve"]
      - name: "GitHub Advisory Database (GHSA)"
        url: "https://github.com/advisories"
        desc: "Fast, real-time CVE and ecosystem vulnerability advisories with CVSS scores and public REST/GraphQL APIs."
        tags: ["free", "api", "cve"]
        star: true
      - name: "OpenCVE"
        url: "https://www.opencve.io/"
        desc: "Vendor/product CVE alerting and search platform you can use online or self-host for your exact software stack."
        tags: ["free", "oss", "self-hosted"]
      - name: "CVE Details"
        url: "https://www.cvedetails.com/"
        desc: "Fast web UI for browsing CVEs by vendor, product, CVSS score, EPSS, and CISA KEV status."
        tags: ["free", "cve"]
      - name: "Exploit-DB"
        url: "https://www.exploit-db.com/"
        desc: "Public archive of proof-of-concept exploits, shellcode, and Google Hacking Database (GHDB) dorks."
        tags: ["free", "poc"]
  - name: "IOC Enrichment & Threat Feeds"
    items:
      - name: "VirusTotal"
        url: "https://www.virustotal.com/"
        desc: "Multi-engine file, hash, domain, IP, and URL analyzer with passive DNS, relations graph, and community comments."
        tags: ["free", "api", "osint"]
        star: true
      - name: "abuse.ch (MalwareBazaar, URLhaus, ThreatFox, Feodo)"
        url: "https://abuse.ch/"
        desc: "Gold-standard community threat intel platforms for live malware samples, C2 IPs, malicious URLs, and IOCs."
        tags: ["free", "api", "ioc"]
        star: true
      - name: "GreyNoise Visualizer"
        url: "https://viz.greynoise.io/"
        desc: "Instantly distinguish mass internet background scanners from targeted attacks against your perimeter."
        tags: ["free", "api", "ip"]
        star: true
      - name: "AbuseIPDB"
        url: "https://www.abuseipdb.com/"
        desc: "Crowdsourced IP reputation database for checking SSH/RDP brute-forcers, web scanners, and malicious relays."
        tags: ["free", "api", "ip"]
      - name: "AlienVault OTX"
        url: "https://otx.alienvault.com/"
        desc: "Open threat exchange pulses combining IPs, domains, hashes, YARA rules, and threat actor context."
        tags: ["free", "api", "ioc"]
      - name: "Pulsedive"
        url: "https://pulsedive.com/"
        desc: "Fast community threat intelligence lookup for domains, IPs, and URLs with risk scoring and passive scans."
        tags: ["free", "api", "ioc"]
      - name: "MISP Project"
        url: "https://www.misp-project.org/"
        desc: "Open-source threat intelligence sharing platform for storing, correlating, and distributing structured IOCs."
        tags: ["free", "oss", "self-hosted"]
  - name: "Attack Surface & Breach Trackers"
    items:
      - name: "Shodan"
        url: "https://www.shodan.io/"
        desc: "Search engine for internet-connected devices, exposed admin panels, TLS certs, and vulnerable services."
        tags: ["free", "api", "osint"]
        star: true
      - name: "Censys Search"
        url: "https://search.censys.io/"
        desc: "Deep internet host and certificate search engine ideal for tracking C2 infrastructure and exposed assets."
        tags: ["free", "api", "osint"]
      - name: "Ransomware.live"
        url: "https://www.ransomware.live/"
        desc: "Real-time tracker of ransomware groups, dark web leak-site victim claims, and extortion campaigns with public API."
        tags: ["free", "api", "oss"]
        star: true
      - name: "Have I Been Pwned (HIBP)"
        url: "https://haveibeenpwned.com/"
        desc: "Check compromised email addresses, domains, and exposed credential breaches with domain-wide alerting."
        tags: ["free", "api", "breach"]
---
