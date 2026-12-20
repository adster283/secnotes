---
title: "05 - Troubleshooting & Runbook"
date: 2026-12-01
weight: 6
summary: "1. Grab the raw email headers → Paste into Microsoft Message Header Analyzer."
---

## 4-Step Triage Order

1. **Grab the raw email headers** → Paste into Microsoft Message Header Analyzer.
2. **Check the auth verdict** → Look at `Authentication-Results` (`spf`, `dkim`, `dmarc`, `compauth`) and `X-Forefront-Antispam-Report` (`SCL`, `CAT`, `SFV`).
3. **Inspect live DNS** → Verify SPF, DKIM, DMARC, MX, and PTR records.
4. **Check reputation / blacklists** → Check the sending IP (`CIP`) and domain against RBLs.

---

## Essential Web Tools

- **Header Analyzer**: [Microsoft Message Header Analyzer (MHA)](https://mha.azurewebsites.net/pages/mha.html) — parses hops, delays, TLS, and EOP headers.
- **Full Domain DNS Check**: [Domain Checkup](https://www.domaincheckup.org/) — quick posture check for SPF/DKIM/DMARC/MTA-STS.
- **Blacklist / RBL Check**: [MXToolbox SuperTool](https://mxtoolbox.com/SuperTool.aspx) — checks IPs and domains against major RBLs.

---

## Reading Email Headers in 60 Seconds

- **`Received:` lines**: Read **bottom-to-top** (oldest hop at the bottom, final delivery at the top). Check timestamps for routing delays and look for `TLSv1.2`/`TLSv1.3` to confirm encryption.
- **`Return-Path:`**: Shows the Envelope From (P1) used for SPF.
- **`From:`**: Shows the Header From (P2) that DMARC aligns against.
- **`Authentication-Results:`**: The receiving server's verdict (`spf=pass`, `dkim=pass`, `dmarc=pass`, `compauth=pass reason=100`).
- **`X-Forefront-Antispam-Report:`**: M365's spam/phish verdict (`SCL`, `CAT`, `SFV`, `CIP`).

---

## CLI DNS Lookup Cheat Sheet

### PowerShell (Windows)
```powershell
# MX records
Resolve-DnsName -Type MX domain.com

# SPF record
Resolve-DnsName -Type TXT domain.com | Where-Object Strings -like "v=spf1*"

# DMARC record
Resolve-DnsName -Type TXT _dmarc.domain.com

# DKIM record (replace selector1 with google, s1, etc.)
Resolve-DnsName -Type TXT selector1._domainkey.domain.com

# MTA-STS & TLS-RPT
Resolve-DnsName -Type TXT _mta-sts.domain.com
Resolve-DnsName -Type TXT _smtp._tls.domain.com

# Reverse DNS (PTR)
Resolve-DnsName -Type PTR 203.0.113.10
```

### `dig` (Linux / macOS)
```bash
dig +short MX domain.com
dig +short TXT domain.com
dig +short TXT _dmarc.domain.com
dig +short TXT selector1._domainkey.domain.com
dig +short TXT _mta-sts.domain.com
dig +short -x 203.0.113.10
```

---

## Common Issues → Cause → Fix

| Symptom | Likely Cause | Fix |
| --- | --- | --- |
| `spf=permerror` | **Duplicate SPF records** or **>10 DNS lookups** | Merge into one `v=spf1` record; remove unused `include:`s or flatten SPF |
| `spf=pass`, `dmarc=fail` | **Misalignment** (3rd-party SaaS sending with its own Envelope From) | Configure custom DKIM signing for that SaaS, or delegate a subdomain (e.g., `mail.domain.com`) |
| `dkim=fail` (body hash mismatch) | Content altered in transit (external banner, disclaimer, link rewriter) | Exempt signed flows from body modification or sign *after* disclaimer injection |
| `dkim=none` despite DNS record | DKIM **pending activation** in provider portal | Enable DKIM signing in M365 / Google / SaaS admin console |
| Forwarded mail fails SPF/DMARC | Forwarding breaks SPF; no ARC trust | Ensure DKIM is enabled on origin; add intermediary to **Trusted ARC Sealers** in M365 |
| `compauth=fail reason=601` | 3rd-party sender misalignment | Add sender to SPF + enable aligned DKIM for that service |
| Spoofed emails from `sub.domain.com` | Missing `sp=` tag in DMARC | Add `sp=reject;` to `_dmarc.domain.com` |
| Mail bouncing with `550` / RBL error | Sending IP or domain is blacklisted | Follow blacklist remediation below |

---

## Blacklist (RBL) Remediation Checklist

**Never request delisting until you fix the root cause**, or you'll be relisted immediately.

1. **Identify what's listed**: Is it your **domain** or a **sending IP** (and is that IP dedicated or shared by a SaaS/ISP)?
2. **Stop the bleed**:
   - Check M365/mail logs for compromised mailboxes, rogue inbox rules, or bulk outbound spikes.
   - Verify no open relays or misconfigured web forms/printers are blasting spam.
   - Confirm SPF, DKIM, DMARC, and PTR/FCrDNS are all passing.
3. **Request delisting**: Use the specific RBL's delisting portal (e.g., Spamhaus, Barracuda, Microsoft SNDS/delist portal) and document the fix.

---

**Next**: [06 - Manual Email Forensics (Raw .eml)](/guides/everything-email/06-manual-email-forensics-raw-eml/)
