---
title: "Email Security, DNS & Phishing"
shortTitle: "Email & Phishing"
icon: "✉"
weight: 4
description: "Header analyzers, SPF/DKIM/DMARC/MTA-STS validators, URL detonation scanners, and disposable browser sandboxes for safe phishing triage."
groups:
  - name: "Email Headers & Authentication (SPF / DKIM / DMARC)"
    items:
      - name: "MXToolbox SuperTool"
        url: "https://mxtoolbox.com/SuperTool.aspx"
        desc: "All-in-one MX, SPF, DKIM, DMARC, blacklist (RBL), SMTP TLS, and raw email header analyzer."
        tags: ["free", "dns", "email"]
        star: true
      - name: "Google Admin Toolbox — Messageheader"
        url: "https://toolbox.googleapps.com/apps/messageheader/"
        desc: "Clean visual timeline of SMTP hops, delivery delays, and SPF/DKIM/DMARC pass/fail results."
        tags: ["free", "email"]
        star: true
      - name: "Microsoft Remote Connectivity Analyzer"
        url: "https://testconnectivity.microsoft.com/tests/o365"
        desc: "Official Microsoft tool for analyzing M365 message headers (X-Forefront-Antispam-Report / SCL / BCL) and Exchange TLS."
        tags: ["free", "email", "m365"]
        star: true
      - name: "Hardenize"
        url: "https://www.hardenize.com/"
        desc: "Comprehensive domain check covering DNSSEC, DANE, MTA-STS, TLS-RPT, SPF, DMARC, and TLS ciphers."
        tags: ["free", "dns", "tls"]
      - name: "dmarcian Domain Checker"
        url: "https://dmarcian.com/domain-checker/"
        desc: "Inspects SPF lookup limits (10-lookup cap), DMARC alignment, and policy readiness."
        tags: ["free", "email"]
      - name: "Mail-Tester"
        url: "https://www.mail-tester.com/"
        desc: "Send a test email to get an instant deliverability, DKIM signature, SPF, and SpamAssassin breakdown."
        tags: ["free", "email"]
      - name: "DNSChecker"
        url: "https://dnschecker.org/"
        desc: "Global multi-resolver DNS propagation checker for TXT, MX, CNAME, CAA, and A/AAAA records."
        tags: ["free", "dns"]
  - name: "Phishing URL & Attachment Triage"
    items:
      - name: "urlscan.io"
        url: "https://urlscan.io/"
        desc: "Safe headless browser detonation of suspicious URLs showing screenshots, DOM, redirect chains, certs, and ASN links."
        tags: ["free", "api", "phishing"]
        star: true
      - name: "CheckPhish (Bolster)"
        url: "https://checkphish.ai/"
        desc: "Fast AI-assisted phishing and brand-impersonation URL scanner with full-page screenshots."
        tags: ["free", "phishing"]
      - name: "Browserling"
        url: "https://www.browserling.com/"
        desc: "Disposable live cloud browser sessions for safely inspecting suspicious phishing pages without touching your host."
        tags: ["free", "sandbox"]
      - name: "PhishTool"
        url: "https://www.phishtool.com/"
        desc: "Dedicated `.eml` / `.msg` forensics analyzer extracting headers, attachments, URLs, and auth verdicts."
        tags: ["free", "email"]
      - name: "Sublime Security Detection Rules"
        url: "https://github.com/sublime-security/sublime-rules"
        desc: "Open-source MQL email detection rules for BEC, AiTM credential harvesting, QR-code phishing, and payload lures."
        tags: ["free", "oss", "email"]
        star: true
---
