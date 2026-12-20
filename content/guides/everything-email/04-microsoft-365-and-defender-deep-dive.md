---
title: "04 - Microsoft 365 & Defender Deep Dive"
date: 2026-11-26
weight: 5
summary: "Exchange Online Protection (EOP) and Microsoft Defender for Office 365 don't rely on raw SPF/DKIM/DMARC alone—they add proprietary scoring headers you'll see in every M365 inves..."
---

Exchange Online Protection (EOP) and Microsoft Defender for Office 365 don't rely on raw SPF/DKIM/DMARC alone—they add proprietary scoring headers you'll see in every M365 investigation.

---

## Composite Authentication (`compauth`)

Microsoft's hybrid verdict combining explicit auth (SPF, DKIM, DMARC, ARC) with implicit signals (sender reputation, interaction history, spoof intelligence). Found in the `Authentication-Results` header.

| Result | Meaning |
| --- | --- |
| `compauth=pass` | Passed explicit auth and/or implicit safety checks |
| `compauth=fail` | Failed composite checks—flagged as highly suspicious / spoofed |
| `compauth=softpass` | Weak/missing explicit auth, but passed on reputation/implicit signals |
| `compauth=none` | No composite evaluation performed |

### `compauth` Reason Codes
Always check the 3-digit `reason=` code right after `compauth=`:

| Code | Result | Meaning |
| --- | --- | --- |
| `000` | `fail` | Failed DMARC with `p=reject` or `p=quarantine` enforced |
| `001` | `fail` | Failed implicit auth (missing records, `p=none`, SPF `~all`, or severe misalignment) |
| `002` | `softpass` | Passed mainly via implicit/reputation signals, not explicit auth |
| `010` | `fail` | Failed Microsoft's automated spoof intelligence |
| `100` | `pass` | Passed explicit auth (SPF, DKIM, and DMARC all passed and aligned) |
| `109` | `pass` | Passed via SPF or DKIM alignment with visible `From` address |
| `130` | `pass` | Passed via **ARC override** (trusted ARC sealer vouched for forwarded mail) |
| `201` | `pass` | Internal or structurally trusted Microsoft 365 sender |
| `601` | `fail` | Third-party sender domain misalignment (visible `From` doesn't match SPF/DKIM) |

---

## `X-Forefront-Antispam-Report` Header

Stamped by EOP on every inbound message. Semicolon-separated key-value pairs explaining the spam/phish verdict.

### Key Fields to Look For
| Field | Meaning | Common Values |
| --- | --- | --- |
| `SCL` | Spam Confidence Level (`-1` to `9`) | See table below |
| `SFV` | Spam Filtering Verdict | `NSPM` (Not Spam), `SPM` (Spam), `SKP` (Skipped/Bypassed), `BLK` (Blocked) |
| `CAT` | Threat Category | `NONE`, `SPM` (Spam), `HSPM` (High Conf. Spam), `PHSH` (Phish), `HPHSH` (High Conf. Phish), `BULK` |
| `CIP` | Connecting IP | Useful for checking SPF/blacklists |
| `CTRY` | Source Country | 2-letter ISO code |

### SCL (Spam Confidence Level) Scale
| SCL | Meaning | Default Action |
| --- | --- | --- |
| `-1` | Filtering bypassed (mail flow rule, IP allow list, or safe sender) | Deliver to Inbox |
| `0` or `1` | Clean / Not spam | Deliver to Inbox |
| `5` or `6` | Spam (`CAT:SPM`) | Junk folder or Quarantine (per anti-spam policy) |
| `7` to `9` | High Confidence Spam/Phish (`CAT:HSPM` / `CAT:HPHSH`) | Quarantine |

> **Note**: In modern M365, `CAT` + your Defender Anti-Spam/Anti-Phish policies drive the final action—not raw `SCL` alone. `SCL` is still heavily used in Exchange transport (mail flow) rules.

---

## M365 Quirks Engineers Hit

- **DKIM uses CNAMEs**: M365 publishes `selector1._domainkey` and `selector2._domainkey` as `CNAME` records pointing to `*.onmicrosoft.com`. You must still click **Enable** in Defender Portal (otherwise it stays "Pending Activation").
- **How M365 treats `p=reject`**: By default, EOP honors `p=reject` (rejects at SMTP) and `p=quarantine` (marks as spam/quarantine). You can override how EOP handles DMARC failures in **Anti-phishing policies → Spoof intelligence / Honor DMARC record policy**.
- **Trusted ARC Sealers**: If your org uses a third-party mail gateway/relay in front of M365 (e.g., Mimecast, Proofpoint, Cloudflare), add its ARC sealing domain under **Defender Portal → Email authentication settings → ARC** so forwarded/relayed mail doesn't fail DMARC.

---

**Next**: [05 - Troubleshooting & Runbook](/guides/everything-email/05-troubleshooting-and-runbook/)
