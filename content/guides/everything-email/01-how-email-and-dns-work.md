---
title: "01 - How Email & DNS Work"
date: 2026-11-26
weight: 2
summary: "Email (SMTP) was built with zero built-in security—anyone can claim to be any sender. DNS is how we bolt on routing, identity, and encryption rules."
---

Email (SMTP) was built with zero built-in security—anyone can claim to be any sender. DNS is how we bolt on routing, identity, and encryption rules.

## How an Email Travels

```mermaid
flowchart LR
    A["Sending Server"] -->|"1. Look up MX"| B["Recipient DNS"]
    A -->|"2. SMTP + TLS"| C["Receiving Server"]
    C -->|"3. Check SPF, DKIM, DMARC, PTR"| D["Sender DNS"]
    D -->|"4. Pass / Fail / Policy"| C
    C -->|"5. Deliver / Junk / Reject"| E["Mailbox"]
```

1. **Routing**: Sender looks up the recipient's `MX` record to find where to deliver the mail.
2. **Transport**: Servers connect over SMTP (ideally encrypted via TLS).
3. **Authentication**: Receiver queries the **sender's DNS** (`SPF`, `DKIM`, `DMARC`, `PTR`) to verify the sender is legit.
4. **Verdict**: Receiver delivers to Inbox, sends to Junk/Quarantine, or rejects it.

---

## The Two "From" Addresses (Crucial Concept)

Every email has **two** sender addresses. Confusing them is the #1 reason people struggle with DMARC.

| Name | Also Called | Where It Lives | Visible to User? | Checked By |
| --- | --- | --- | --- | --- |
| **Envelope From** | `P1`, `RFC 5321.MailFrom`, `Return-Path` | SMTP handshake (bounce address) | No (headers only) | **SPF** |
| **Header From** | `P2`, `RFC 5322.From` | Inside the email message | **Yes** (Outlook/Gmail) | **DMARC** (must align with SPF or DKIM) |

> **Example**: HubSpot sends mail for you.
> - **Envelope From (P1)**: `bounces@hubspot.net` → SPF checks `hubspot.net`
> - **Header From (P2)**: `sales@yourdomain.com` → User sees `yourdomain.com`
> - If you haven't set up custom DKIM/return-path, SPF passes for `hubspot.net`, **not** `yourdomain.com` → **DMARC fails**.

---

## Email DNS Records Cheat Sheet

| Record | Purpose | Example |
| --- | --- | --- |
| **MX** | Tells the internet which servers accept email for your domain | `yourdomain.com → 0 yourdomain-com.mail.protection.outlook.com` |
| **PTR** | Maps a sending IP *back* to a hostname (Reverse DNS) | `203.0.113.10 → mail.yourdomain.com` |
| **TXT (SPF)** | Lists IPs/services allowed to send email for your domain | `v=spf1 include:spf.protection.outlook.com -all` |
| **TXT / CNAME (DKIM)** | Publishes the public key to verify email signatures | `selector1._domainkey.yourdomain.com` |
| **TXT (DMARC)** | Sets policy (`none`/`quarantine`/`reject`) & reporting address | `_dmarc.yourdomain.com` |
| **TXT (MTA-STS / TLS-RPT)** | Enforces TLS encryption and reports TLS failures | `_mta-sts.yourdomain.com` / `_smtp._tls.yourdomain.com` |

---

## MX Records

- **Priority (Preference)**: Lower number = tried first (`0` before `10`). If the primary server is down, senders automatically fail over to higher-numbered MX records.
- **Null MX (`0 .`)**: Explicitly declares *"this domain does not receive email."* Use on parked/web-only domains.

## Reverse DNS (PTR) & FCrDNS

- **PTR Record**: Owned by whoever controls the IP block (your ISP, Azure/AWS, or mail provider). Maps `IP → hostname`.
- **FCrDNS (Forward-Confirmed Reverse DNS)**: The `IP → hostname` (PTR) matches `hostname → IP` (A record).
- **Why it matters**: Major providers (Microsoft, Google) treat missing or mismatched PTR records as a strong spam signal and will throttle or reject mail.

---

**Next**: [02 - Email Authentication (SPF, DKIM, DMARC)](/guides/everything-email/02-email-authentication-spf-dkim-dmarc/)
