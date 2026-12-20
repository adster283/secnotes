---
title: "Everything Email — Security & DNS Knowledge Base"
date: 2026-12-01
weight: 1
summary: "A concise, practical reference for security and cloud engineers covering how email routing, authentication, transport encryption, Microsoft 365 filtering, and manual phishing fo..."
---

A concise, practical reference for security and cloud engineers covering how email routing, authentication, transport encryption, Microsoft 365 filtering, and manual phishing forensics work.

## Contents

| # | Guide | What It Covers |
| --- | --- | --- |
| 01 | [How Email & DNS Work](/guides/everything-email/01-how-email-and-dns-work/) | SMTP flow diagram, P1 vs. P2 `From` addresses, MX, PTR/FCrDNS, DNS cheat sheet |
| 02 | [Email Authentication (SPF, DKIM, DMARC)](/guides/everything-email/02-email-authentication-spf-dkim-dmarc/) | SPF mechanisms & limits, DKIM/ARC/DKIM2, DMARC alignment & rollout, parked-domain lockdown |
| 03 | [Transport Security (TLS, MTA-STS, DANE)](/guides/everything-email/03-transport-security-tls-mta-sts-dane/) | STARTTLS downgrade risk, MTA-STS, TLS-RPT, DANE/DNSSEC, BIMI |
| 04 | [Microsoft 365 & Defender Deep Dive](/guides/everything-email/04-microsoft-365-and-defender-deep-dive/) | `compauth` & reason codes, `X-Forefront-Antispam-Report` (`SCL`/`SFV`/`CAT`), M365 quirks |
| 05 | [Troubleshooting & Runbook](/guides/everything-email/05-troubleshooting-and-runbook/) | 4-step triage, web tools (MHA/MXToolbox), PowerShell & `dig` cheat sheet, Symptom → Fix table, RBL remediation |
| 06 | [Manual Email Forensics (Raw .eml)](/guides/everything-email/06-manual-email-forensics-raw-eml/) | Pulling `.eml` apart in Notepad, spotting compromised M365 tenants, HTML/CSS obfuscation, offline Windows Sandbox & Browserling |

## Quick Jump
- **Learning from scratch?** Start at [01 - How Email & DNS Work](/guides/everything-email/01-how-email-and-dns-work/) and follow the **Next** links.
- **Triaging a bounce or spoofing issue?** Jump to [05 - Troubleshooting & Runbook](/guides/everything-email/05-troubleshooting-and-runbook/).
- **Investigating a sneaky phishing email?** Jump to [06 - Manual Email Forensics (Raw .eml)](/guides/everything-email/06-manual-email-forensics-raw-eml/).
