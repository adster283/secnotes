---
title: "03 - Transport Security (TLS, MTA-STS, DANE)"
date: 2026-11-26
weight: 4
summary: "SPF, DKIM, and DMARC prove who sent the email. Transport security encrypts the connection between mail servers so traffic can't be intercepted or downgraded in transit."
---

SPF, DKIM, and DMARC prove **who sent the email**. Transport security encrypts **the connection between mail servers** so traffic can't be intercepted or downgraded in transit.

## At a Glance

| Standard | How It Works | Protects Against Downgrade? | Requires DNSSEC? |
| --- | --- | --- | --- |
| **STARTTLS** | Opportunistic TLS upgrade during SMTP | **No** (attacker can strip it) | No |
| **MTA-STS** | DNS TXT record + HTTPS policy file | **Yes** | No |
| **DANE** | `TLSA` DNS records signed by DNSSEC | **Yes** | **Yes** |

---

## STARTTLS (Baseline, Opportunistic)

- Both servers negotiate TLS during the SMTP handshake.
- **Weakness**: If an attacker intercepts the connection and strips the `STARTTLS` command, mail silently falls back to **plaintext**.
- **Takeaway**: Necessary baseline, but not enough on its own.

---

## MTA-STS (Mail Transfer Agent Strict Transport Security)

Forces sending servers to use valid TLS (TLS 1.2+) when delivering mail to your MX servers, or refuse to deliver.

Requires **two** components:

### 1. DNS TXT Record (`_mta-sts.yourdomain.com`)
Signals that MTA-STS exists. Change `id=` whenever you update the policy file so senders refresh their cache.
```text
v=STSv1; id=2026112601
```

### 2. HTTPS Policy File (`https://mta-sts.yourdomain.com/.well-known/mta-sts.txt`)
Must be served over valid HTTPS (commonly hosted via Cloudflare Workers, Azure Static Web Apps, or S3/CloudFront).
```text
version: STSv1
mode: enforce
mx: *.mail.protection.outlook.com
max_age: 604800
```
- `mode: testing` — Log failures via TLS-RPT without blocking mail (start here).
- `mode: enforce` — Require valid TLS matching listed `mx:` patterns or fail delivery.
- `max_age` — Cache duration in seconds (`86400` = 1 day for testing; `604800`+ once stable).

---

## TLS-RPT (SMTP TLS Reporting)

Pairs with MTA-STS and DANE to send daily JSON reports on TLS negotiation failures.

- **DNS TXT Record (`_smtp._tls.yourdomain.com`)**:
```text
v=TLSRPTv1; rua=mailto:tls-reports@yourdomain.com
```

---

## DANE & DNSSEC

- **DNSSEC** cryptographically signs your DNS records so attackers can't spoof MX lookups.
- **DANE** publishes `TLSA` records pinning the expected TLS certificate for your MX server.
- **Why it matters**: Microsoft 365 now supports both outbound and inbound DANE (for Exchange Online domains with DNSSEC enabled). Strongest transport guarantee, but requires DNSSEC-capable DNS hosting.

---

## BIMI (Brand Indicators for Message Identification) *(Optional)*

Displays your verified company logo next to emails in supported inboxes (Gmail, Apple Mail, Yahoo).
- **Prerequisites**: DMARC at `p=quarantine` or `p=reject` (`pct=100`), an SVG Tiny P/S logo, and (for Gmail/Apple) a **VMC** (Verified Mark Certificate, requires a registered trademark) or **CMC**.
- **DNS Record**: `default._bimi.yourdomain.com` (`TXT`).

---

**Next**: [04 - Microsoft 365 & Defender Deep Dive](/guides/everything-email/04-microsoft-365-and-defender-deep-dive/)
