---
title: "02 - Email Authentication (SPF, DKIM, DMARC)"
date: 2026-11-26
weight: 3
summary: "A DNS TXT record listing every server/service allowed to send email for your domain."
---

## At a Glance

| Protocol  | DNS Location                                           | What It Proves                                                 | Breaks On Forwarding?                |
| --------- | ------------------------------------------------------ | -------------------------------------------------------------- | ------------------------------------ |
| **SPF**   | `yourdomain.com` (`TXT`)                               | Sending server IP is authorized by the domain                  | **Yes** (sending IP changes)         |
| **DKIM**  | `<selector>._domainkey.yourdomain.com` (`TXT`/`CNAME`) | Message wasn't tampered with & came from domain                | Only if content/headers are modified |
| **DMARC** | `_dmarc.yourdomain.com` (`TXT`)                        | Ties SPF/DKIM to the visible `From` address + sets enforcement | Handled via DKIM or ARC              |

---

## SPF (Sender Policy Framework)

A DNS `TXT` record listing every server/service allowed to send email for your domain.

```text
v=spf1 include:spf.protection.outlook.com include:_spf.google.com ~all
```

### Common Mechanisms
| Mechanism | Meaning |
| --- | --- |
| `ip4:` / `ip6:` | Authorize specific IP or CIDR block (0 DNS lookups) |
| `include:` | Pull in another domain's SPF record (counts toward lookup limit) |
| `a` / `mx` | Authorize the domain's A or MX record IPs (avoid if possible; wastes lookups) |
| `redirect=` | Hand off entire SPF evaluation to another domain |

### End Modifiers (What to Do on Fail)
| Modifier | Name | Effect on Unlisted Senders |
| --- | --- | --- |
| `-all` | Hard Fail | Reject outright (recommended once all senders are mapped) |
| `~all` | Soft Fail | Mark/flag, usually delivered (common with DMARC `p=reject`) |
| `?all` | Neutral | No enforcement (avoid) |
| `+all` | Pass All | **Anyone on the internet can spoof you (never use)** |

### Hard Limits & Common Pitfalls
- **One SPF record per domain**: Two `v=spf1` TXT records = automatic **`PermError`** (fail). Always merge into one record.
- **10 DNS lookup limit**: Every `include:`, `a`, `mx`, `ptr`, `exists`, and `redirect` (including nested includes) counts. >10 lookups = **`PermError`**.
  - *Fix*: Remove unused services, use `ip4:` where static, or use **SPF flattening** (automated tool preferred over manual IP copying, since SaaS IPs change).
- **2 void lookup limit**: >2 lookups returning `NXDOMAIN`/empty = `PermError`.
- **255-character DNS limit**: Long TXT records must be split into quoted chunks (`"v=spf1..." " include:..."`); most DNS panels handle this automatically.
- **Forwarding**: SPF breaks when mail is forwarded unless the forwarder uses **SRS (Sender Rewriting Scheme)** to rewrite the Envelope From.

---

## DKIM (DomainKeys Identified Mail)

Adds a cryptographic signature (`DKIM-Signature` header) signed with the sender's **private key**. Receivers verify it using the **public key** in DNS.

- **Selector**: Identifies which key to look up: `<selector>._domainkey.yourdomain.com`. Multiple selectors let you run multiple sending services (e.g., Google uses `google`; M365 uses `selector1` & `selector2`).
- **TXT vs. CNAME delegation**: Some providers give you a raw `TXT` public key; cloud platforms like M365 use `CNAME` records so they can rotate keys automatically.
- **Pending Activation**: The DNS record exists, but the provider hasn't enabled signing yet—turn it on in the provider portal.
- **Key Hygiene**: Use **2048-bit RSA** keys (avoid 1024-bit) and rotate periodically.

### Why DKIM Breaks (and ARC / DKIM2)
- **Content modification**: External warning banners, legal disclaimers, or mailing list footers alter the signed body/headers and invalidate the signature.
- **Forwarding & ARC**: **Authenticated Received Chain (ARC, RFC 8617)** lets an intermediary verify and cryptographically seal the original auth result so receivers (like M365) can trust forwarded mail (`compauth=pass reason=130`).
- **Where it's heading (DKIM2)**: An April 2026 IETF DMARC WG draft (`draft-ietf-dmarc-arc-to-historic-00`) proposed moving ARC to historic status (not yet a finalized RFC; ARC remains active). Its lessons are rolling into **DKIM2** (`draft-ietf-dkim-dkim2-spec-02`, May 2026), which records changes and appends signatures at each hop to solve both forwarding breaks and DKIM replay attacks.

---

## DMARC (Domain-based Message Authentication, Reporting & Conformance)

Sits on top of SPF and DKIM. Published as a `TXT` record at `_dmarc.yourdomain.com`.

```text
v=DMARC1; p=reject; sp=reject; adkim=r; aspf=r; rua=mailto:dmarc@yourdomain.com
```

### The Alignment Rule (How DMARC Actually Passes)
DMARC passes if **EITHER** SPF **OR** DKIM both **passes** AND **aligns** with the visible Header `From` domain:
- **Relaxed (`r`, default)**: Subdomains match (`mail.yourdomain.com` aligns with `yourdomain.com`).
- **Strict (`s`)**: Exact domain match required.

### Policies (`p=` and `sp=`)
| Policy | Effect on Failing Mail |
| --- | --- |
| `p=none` | Monitor only—deliver normally, send reports |
| `p=quarantine` | Send to Spam / Junk / Quarantine |
| `p=reject` | Reject outright at the door |

### Key Tags
| Tag | Purpose |
| --- | --- |
| `p=` | Policy for the root domain |
| `sp=` | Policy for **subdomains** (critical—without it, subdomains inherit `p=`, or if `p=none`, stay unprotected) |
| `pct=` | % of failing mail to apply policy to (e.g., `pct=25` during staged rollout; defaults to `100`) |
| `adkim=` / `aspf=` | Alignment mode: `r` (relaxed) or `s` (strict) |
| `rua=` | Address for **aggregate XML reports** (daily summary of all senders & spoofing attempts) |
| `ruf=` | Address for forensic failure reports (rarely sent by major receivers due to privacy) |

---

## Standard Recipes

### Safe DMARC Rollout Path
1. Start at `p=none` with `rua=` pointed to a DMARC analyzer.
2. Review reports for 2–4 weeks; identify all legitimate senders (M365, Xero, HubSpot, printers, etc.).
3. Fix SPF/DKIM alignment for every legitimate sender (prefer DKIM + dedicated subdomains for bulk/3rd-party senders).
4. Move to `p=quarantine` (optionally ramp `pct=25` → `100`), monitor, then enforce `p=reject; sp=reject;`.

### Parked / Non-Sending Domains (Lock Down Immediately)
Domains that never send email are prime spoofing targets. Publish these three records:
```text
yourdomain.com         MX   0 .
yourdomain.com         TXT  "v=spf1 -all"
_dmarc.yourdomain.com  TXT  "v=DMARC1; p=reject; sp=reject;"
```

---

**Next**: [03 - Transport Security (TLS, MTA-STS, DANE)](/guides/everything-email/03-transport-security-tls-mta-sts-dane/)
