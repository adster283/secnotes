---
title: "06 - Manual Email Forensics (Raw .eml)"
date: 2026-11-26
weight: 7
summary: "When a phishing email passes SPF/DKIM/DMARC (e.g., sent from a compromised M365 tenant) or uses HTML obfuscation to evade Defender, automated verdicts aren't enough. Pull the ra..."
---

When a phishing email passes SPF/DKIM/DMARC (e.g., sent from a **compromised M365 tenant**) or uses HTML obfuscation to evade Defender, automated verdicts aren't enough. Pull the raw `.eml` file apart in **Notepad** (or Notepad++ / VS Code).

> **Safety rule**: Never double-click an `.eml` or `.html` attachment to inspect it. Always **right-click → Open with Notepad** (plain text only—nothing executes).

---

## 1. Getting the Raw `.eml`

- **Outlook / New Outlook / OWA**: `...` → **Download** (or **View → View message source**).
- **Defender Portal**: Explorer / Quarantine → select message → **Download message** (`.eml`).
- **Classic Outlook**: If you only have a `.msg` file, drag it into OWA/New Outlook or use Defender to grab the `.eml` (`.msg` is binary; `.eml` is plain text).

---

## 2. Anatomy of a Raw `.eml` File

Every `.eml` has two parts separated by a **single blank line**:

```text
Headers (routing, auth, tenant IDs, metadata)   ← Top of file
                                                ← Blank line
MIME Body (text/plain, text/html, attachments)  ← Everything below
```

Look for `boundary="..."` in the `Content-Type: multipart/...` header. Each section of the email starts with `--<boundary>`.

---

## 3. Spotting a Compromised M365 Tenant & Domain Mismatches

An attacker who compromises another company's M365 tenant gets valid Microsoft IPs and valid SPF/DKIM for *that* tenant. **SPF/DKIM will say `pass`, even though the sender is fake.**

Search (`Ctrl+F`) the **top half (headers)** for these exact fields:

| Header to `Ctrl+F` | What It Reveals | Red Flag |
| --- | --- | --- |
| `From:` vs `Reply-To:` | Who they claim to be vs. where replies actually go | `Reply-To:` points to a different domain or free webmail |
| `Return-Path:` | Actual Envelope From (P1) checked by SPF | Domain doesn't match the `From:` domain |
| `Authentication-Results:` | Look at `smtp.mailfrom=` and `header.d=` | `spf=pass` for `*.onmicrosoft.com` or an unrelated company domain, not the brand they impersonate |
| `X-MS-Exchange-CrossTenant-Id:` | **Exact Entra/M365 Tenant GUID** of the sending tenant | Reveals which compromised M365 tenant sent the mail (look up via `https://login.microsoftonline.com/<GUID>/.well-known/openid-configuration` or tenant lookup tools) |
| `X-Originating-IP:` / `Received:` | First hop (read bottom-to-top) | Unexpected country/ISP or random M365 tenant host (`*.PROD.OUTLOOK.COM`) |
| `Message-ID:` | Server that generated the email | Domain doesn't match sender's real mail infrastructure |

> **Key check**: Never stop at `spf=pass`. Always check **which domain** passed (`smtp.mailfrom=...`) and **which tenant** sent it (`X-MS-Exchange-CrossTenant-Id`).

---

## 4. Finding & Decoding the Email Body

Search (`Ctrl+F`) for `Content-Type: text/html` (and compare it with `Content-Type: text/plain`).

Check the `Content-Transfer-Encoding:` line right below it:

| Encoding | What It Looks Like in Notepad | How to Decode Safely |
| --- | --- | --- |
| `7bit` / `8bit` | Plain readable HTML | Read directly |
| `quoted-printable` | `=3D` (means `=`), `=20` (space), `=` at end of lines | Replace `=3D` → `=` and remove trailing `=` line breaks, or paste into CyberChef (**From Quoted Printable**) |
| `base64` | Big solid block of letters/numbers ending in `=` or `==` | Decode offline in PowerShell or CyberChef (**From Base64**) |

### Offline Base64 Decode (PowerShell)
```powershell
[System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String("PASTE_BASE64_HERE"))
```

---

## 5. Spotting HTML / CSS / JS Obfuscation

### Why an Email Renders in New Outlook but Not Classic Outlook
- **Classic Outlook** uses Microsoft Word's legacy HTML engine (ignores modern CSS, SVGs, flexbox, and anything inside `<!--[if !mso]>`).
- **New Outlook / OWA** uses **Chromium** (full modern browser rendering).
- Attackers abuse this difference so Defender's static parser or Classic Outlook sees a blank/harmless email while New Outlook renders the phish.

### What to `Ctrl+F` For in the HTML Body

| Search Term (`Ctrl+F`) | Technique / Why Attackers Use It |
| --- | --- |
| `<!--[if !mso]>` | **Targets New Outlook / OWA only**—hides malicious HTML from Classic Outlook |
| `display:none` / `opacity:0` / `font-size:0` / `visibility:hidden` | Hides decoy text (to fool spam filters) or splits up phishing words |
| `&#` / `&zwnj;` / `&#8203;` | **HTML entities or zero-width spaces** breaking up keywords (e.g., `M&#8203;icrosoft`) or hiding URLs |
| `data:text/html` / `data:image` | Embedded base64 payloads, fake login pages, or embedded QR codes |
| `<svg` / `<style>` | SVG smuggling or CSS tricks to draw/reveal text only in modern renderers |
| `href=` | Check every link—look for mismatched display text, open redirects, or random domains |
| `<script` / `atob(` / `eval(` / `onerror=` | JavaScript obfuscation (usually inside `.html`/`.svg` attachments, as mail clients strip `<script>` from bodies) |
| `<table` (tiny 1–3px cells) | **HTML/CSS-drawn QR codes** (no image file for Defender to scan) |

### Quick Sanity Checks
- **Compare `text/plain` vs. `text/html`**: If `text/plain` looks totally different (or says "Please view in HTML") while `text/html` is heavily encoded, treat as suspicious.
- **Check attachments at the bottom**: Search `Content-Disposition: attachment` for `.html`, `.htm`, `.svg`, `.eml`, or `.zip` files—these often carry the actual JS/HTML obfuscation payload.

---

## 6. Safely Opening Suspicious Emails in Windows Sandbox

If you need to render the HTML, open an attachment, or inspect a payload beyond Notepad, use **Windows Sandbox**—a built-in, disposable Windows VM that wipes itself completely when closed.

### One-Time Setup (Windows 10/11 Pro or Enterprise)
Requires hardware virtualization enabled in BIOS. Run in an elevated PowerShell and reboot:
```powershell
Enable-WindowsOptionalFeature -FeatureName "Containers-DisposableClientVM" -All -Online
```

### Safe Inspection Workflow
1. **Download the `.eml`** from Defender or Outlook to a temporary folder on your host (do **not** double-click it).
2. **Launch Windows Sandbox** (for maximum safety, use the offline `.wsb` config below so tracking pixels and remote scripts can't phone home).
3. **Copy-paste the `.eml`** into the sandbox desktop (or use a read-only mapped folder).
4. **Inspect inside the sandbox**: Open in Notepad, or rename the decoded HTML body to `.html` and open in Edge inside the sandbox to see how Chromium (New Outlook) renders it.
5. **Close the sandbox** → everything is permanently destroyed.

### Recommended Offline Sandbox Config (`EmailSandbox.wsb`)
Run this once in PowerShell to create `C:\Temp\SuspectEmails` and an offline `EmailSandbox.wsb` launcher on your Desktop (network disabled, folder mapped read-only):

```powershell
New-Item -ItemType Directory -Force -Path "C:\Temp\SuspectEmails" | Out-Null
@'
<Configuration>
  <Networking>Disable</Networking>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>C:\Temp\SuspectEmails</HostFolder>
      <SandboxFolder>C:\Users\WDAGUtilityAccount\Desktop\Emails</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
  </MappedFolders>
</Configuration>
'@ | Set-Content -Path "$HOME\Desktop\EmailSandbox.wsb" -Encoding UTF8
```

Double-click `EmailSandbox.wsb` on your Desktop to launch.

> **Tip — Need to detonate a phishing link?** Don't use your corporate network even from Windows Sandbox (it shares your outbound IP). Open the link in **[Browserling](https://www.browserling.com/)** instead (or run a passive scan on **[urlscan.io](https://urlscan.io/)** first).
