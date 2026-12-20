---
title: "Site Docs & Quick-Start Guide"
description: "Everything included in secnotes and how to use each feature — Threat Radar, Verified CVE Suppression, Interactive KQL Builder, Grouped & Dedicated Templates, Unified IOC & File Hash Triage, Privacy-First SOC Tools, and Security Hardening."
---

Welcome to **secnotes** — an open-source, static, privacy-friendly threat intelligence radar and SOC workbench. **We collect zero analytics, accounts, or personal information**, and wherever possible everything executes 100% locally in your browser.

---

## 1. Quick Map — What's Inside

| Section | URL | What It's For |
| --- | --- | --- |
| **Threat Radar (Home)** | [`/`](/) | Live CISA KEVs (48h fresh), NCSC NZ advisories, Critical CVEs (CVSS 9.5+), EPSS scores, priority infra tints, 1-hour New CVE toasts, breach news & ransomware leaks |
| **Live CVE Deep-Dive** | [`/cve/`](/cve/) | Look up **any CVE** live → affected products & fixed versions, CVSS vector breakdown, EPSS, KEV/SSVC, IOCs, PoCs, KQL & **Mark Not Vulnerable / Verified** suppression |
| **Interactive KQL Builder** | [`/hunting/builder/`](/hunting/builder/) | Build tailored Defender XDR or Sentinel KQL for **CVEs** (auto-resolves affected tech/versions + IOCs), **Software/Tech** presets, or **IOCs** — with Single/Multi-Tenant & Quick/Summary/Full output levels |
| **Hunting & KQL Templates** | [`/hunting/templates/`](/hunting/templates/) | 34+ ready-to-paste grouped + dedicated Exposure Reports & User Investigation Templates — each with an optional inline **⚙ Customize Output & Tenancy** bar |
| **Analyst Tools** | [`/tools/`](/tools/) | 7 everyday SOC utilities (4 **100% local in-browser**, 3 **live lookups** with explicit data & caching disclosure) |
| **Technical Guides** | [`/guides/`](/guides/) | Deep field guides (*Everything Email* & *Malware Analysis*) with Mermaid diagrams and Focus Mode |
| **Useful Resources** | [`/wiki/`](/wiki/) | Searchable, starred directory of free & open-source threat intel, KQL repos, sandboxes, DFIR & NZ cyber links |
| **CISA KEV & NCSC NZ** | [`/kev/`](/kev/) | Full searchable/filterable KEV + NCSC NZ table with EPSS ≥ 10%, Ransomware, and Priority Infra filters |

---

## 2. Command Palette (`⌘K` / `Ctrl+K` / `/`)

Press **`Ctrl+K`** (Windows/Linux), **`⌘K`** (macOS), or **`/`** from anywhere on the site to open the Command Palette.

- **Instant search:** Search across all Tools, Guides, KQL Templates, User Investigations, Wiki resources, and live KEVs — including CVEs you marked as verified/hidden!
- **Smart SOC actions (auto-detected as you type):**
  - **Single or Multiple CVEs** (`CVE-2026-22719`) → instant jump to **🔎 Live CVE Deep-Dive** or **⚡ Bulk KQL Builder**
  - **MD5 / SHA-1 / SHA-256 File Hash** → instant jump to **🔑 Unified IOC & File Hash Triage**
  - **IPv4 address** (raw or defanged `1[.]2[.]3[.]4`) → instant jump to **🔍 Unified IOC Triage**
  - **Domain name** → instant jumps to **🔍 Domain Triage**, **🛡 Email DNS Audit**, and **🔐 Cert & Lookalike Recon**

---

## 3. Threat Radar, Suppression & TV Auto-Refresh

- **30-Minute Freshness & Auto-Refresh:** The backend refreshes feeds every 30 minutes, and the homepage auto-refreshes live radar data every 30 minutes for always-up SOC TVs (pause/resume via `Auto-refresh` in the status bar).
- **New CVE Toast (`<1H`):** Non-blocking bottom-right pop-up for CVEs released within the last hour — auto-dismisses after 30 seconds for unattended screens and includes a manual close button.
- **Hide Verified / Non-Applicable CVEs:** Inside any [`/cve/?id=...`](/cve/) overview, click **`✓ Mark Not Vulnerable`** (with a reason like *Not in our stack* or *Patched*) to hide that CVE from your live homepage radar. Hidden CVEs remain 100% searchable via `⌘K`, and you can restore/export/import them anytime via the subtle **`✓ N verified hidden · Manage`** pill on the homepage. *(Stored only in local browser cache — clearing cache or switching devices resets local state.)*

---

## 4. Interactive KQL Builder & Template Customizer

### Interactive KQL Builder ([`/hunting/builder/`](/hunting/builder/))
1. **Pick a Target:**
   - **⚡ CVE(s) / Advisory:** Enter 1 CVE, a comma list, or paste an entire vendor advisory (up to 15 CVEs). Automatically resolves **affected vendor/product/runtime families + fixed versions** from CVE.org/NVD/GHSA and injects them directly into `DeviceTvmSoftwareInventory` checks alongside `DeviceTvmSoftwareVulnerabilities` and live IOCs.
   - **💻 Software / Tech:** Pick grouped all-in-one stacks (*All Web Hosting*, *All Web Runtimes*, *All VPN & Remote Access*) or dedicated tech (*IIS*, *Apache*, *Nginx*, *Python*, *Node.js*, *Next.js*, *.NET*, *PHP*, *Fortinet*, *Cisco*, *Palo Alto*, *Adobe*, *VMware*, *Veeam*, *RMM*, etc.) — or type any custom software/binary.
   - **🎯 IOCs Only:** Paste raw/defanged IPs, domains, URLs, or hashes for a pure post-exploitation sweep.
2. **Choose Platform, Tenancy & Output Detail:**
   - **Platform:** `Defender XDR` (`Timestamp`) or `Microsoft Sentinel` (`TimeGenerated`)
   - **Tenancy:** `Single-Tenant` or `Multi-Tenant` (`TenantName` / `TenantId`)
   - **Output Detail:**
     - **Quick List** — minimal `DeviceName`, Tenancy, matched CVEs/versions for fast scoping
     - **Triage Summary** — `TriagePriority`, dynamically built plain-English **`TriageSummary`** reason string (e.g., *`Urgent patch: internet exposed, outdated OS, 14 critical/high device CVEs`*), `InstalledVersions`, and **Top 15 Defender CVEs** per device
     - **Full Dump** — full investigation output including alerts, IOC hits, activity examples, and optional 7-day `DeviceNetworkEvents` NAT/inbound exposure & notable open ports.

### Dead-Simple Templates with Inline Customizer ([`/hunting/templates/`](/hunting/templates/))
Every pre-made template remains **1-click ready to copy** out of the box, with an optional collapsed **`⚙ Customize Query Output, Tenancy or Platform`** bar right above the query to switch Defender/Sentinel, Single/Multi-Tenant, Quick/Summary/Full output, or add optional 7-day inbound network/port exposure on the fly.

---

## 5. Analyst Tools Workbench ([`/tools/`](/tools/))

Every tool includes an explicit **Data & Privacy Disclosure** banner stating what stays on-device vs what leaves the browser and whether anything is cached:

| Tool | Processing | What It Does |
| --- | --- | --- |
| **[Email Header & `.eml` Analyzer](/tools/email-analyzer/)** | **🔒 100% In-Browser** | Drop `.eml` (local SHA-256) or paste headers → risk verdict, hop timeline, SPF/DKIM/DMARC/ARC, M365 `SCL`/`SFV`/`CAT`/`compauth` decoder, MIME checks, Markdown report & KQL |
| **[IOC Extractor & Defanger](/tools/ioc-extractor/)** | **🔒 100% In-Browser** | Paste raw logs/tickets/emails → auto-extracts & deduplicates public/private IPs, domains, URLs, emails, MD5/SHA1/SHA256 & CVEs, 1-click defang/refang & bulk KQL sweep |
| **[SecChef (CyberChef-Lite)](/tools/secchef/)** | **🔒 100% In-Browser** | Chainable decoder: Base64, PowerShell `-enc`, SafeLinks/Proofpoint/Mimecast unwrap, Entra JWT decode, hashes, Epoch/FILETIME → UTC & NZ time |
| **[Regex & KQL Tester](/tools/regex/)** | **🔒 100% In-Browser** | Live multi-line highlighting, capture groups, SOC presets & 1-click KQL `matches regex` export |
| **[Unified IOC & File Hash Triage](/tools/ip-domain/)** | **🌐 Live (IOC/Hash Only · Files Stay Local)** | Drag-and-drop local file hasher (0 bytes uploaded) + IP/Domain/URL/Hash triage across VirusTotal, AbuseIPDB, IPinfo (+ automatic `ipwho.is` backup), OPSWAT MetaDefender, MalwareBazaar, OTX, ThreatFox, URLhaus, URLScan, Shodan, GreyNoise & RDAP — with shared edge cache freshness, 429 fallback cards, sandbox pivots & KQL sweep |
| **[Email DNS Auditor](/tools/email-dns/)** | **🌐 Live (1.1.1.1 DoH)** | Domain-only DoH audit for MX, SPF lookup count, DKIM, DMARC, MTA-STS, TLS-RPT & BIMI (grade A–F) |
| **[Cert & Lookalike Recon](/tools/cert-recon/)** | **🌐 Live (Worker + crt.sh + DoH)** | Certificate Transparency subdomains, HTTPS security headers & live resolving lookalike/typosquatting domains |

---

## 6. Security, Privacy & Fail-Safe Design

- **Zero API keys in browser storage:** All third-party threat-intel tokens live strictly as encrypted Cloudflare Worker / GitHub Actions secrets. Browser `localStorage` stores only non-secret UI preferences (theme, verified CVEs, recent lookup cache).
- **Hardened frontend & Worker:** Strict Content Security Policy (CSP), Subresource Integrity (SRI) on self-hosted assets, `Referrer-Policy: no-referrer`, strict Worker CORS allowlist, and per-IP sliding-window rate limiting.
- **Tiered multi-API fallbacks (fail-safe, never fail-closed):**
  - If any upstream API hits HTTP `429` or isn't configured yet, backup feeds (e.g., `ipwho.is` for IPinfo, OPSWAT MetaDefender + MalwareBazaar for VirusTotal) still run, and every rate-limited source renders a 1-click pre-filled external triage link.
  - Shared Cloudflare edge caching (6h for IPs/domains, 24h for immutable hashes) protects free-tier quotas across the team and always displays a freshness timestamp with manual refresh.

---

## 7. Quick Shortcuts Cheat Sheet

- **`⌘K` / `Ctrl+K` / `/`** — Open Command Palette from any page
- **`ESC`** — Close any open modal
- **`⇔ Focus Mode`** — Hide sidebars inside Guides or Docs for wide reading
- **Copy KQL** — Every query block has a 1-click Copy button
