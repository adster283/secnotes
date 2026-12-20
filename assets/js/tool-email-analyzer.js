(() => {
  const $ = (id) => document.getElementById(id);
  if (!$("tool-email-analyzer")) return;

  const esc = (s) =>
    String(s || "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  const escKql = (s) => String(s || "").replace(/\\/g, "\\\\").replace(/"/g, '\\"');
  const uniq = (arr) => Array.from(new Set((arr || []).filter(Boolean)));
  const defang = (s) =>
    String(s || "")
      .replace(/^https?:\/\//i, (m) => (m.toLowerCase().startsWith("https") ? "hxxps://" : "hxxp://"))
      .replace(/\./g, "[.]");

  const SAMPLE_HEADER = `Return-Path: <bounce-9841@xn--microsft-login-8kb.xyz>
Delivered-To: analyst@company.co.nz
Received: from SY4PR01MB8122.ausprd01.prod.outlook.com (10.255.12.14) by mx1.company.co.nz with ESMTPS (TLS1.3); Thu, 17 Dec 2026 17:14:22 +0000
Received: from relay-04.cheapvps-host.ru ([185.220.101.45]) by SY4PR01MB8122.ausprd01.prod.outlook.com with SMTP; Thu, 17 Dec 2026 17:06:10 +0000
Authentication-Results: spf=softfail (sender IP is 185.220.101.45) smtp.mailfrom=xn--microsft-login-8kb.xyz;
    dkim=fail (signature did not verify) header.d=microsoft.com;
    dmarc=fail action=quarantine header.from=microsoft.com;
    compauth=fail reason=001
X-Forefront-Antispam-Report: CIP:185.220.101.45;CTRY:RU;LANG:en;SCL:5;SRV:;IPV:NLI;SFV:SPM;H:relay-04.cheapvps-host.ru;PTR:unknown;CAT:PHSH;SFS:(13230040);DIR:INB;
X-Microsoft-Antispam: BCL:2;ARA:13230040;
X-MS-Exchange-CrossTenant-Id: 72f988bf-86f1-41af-91ab-2d7cd011db47
From: "=?UTF-8?B?TWljcm9zb2Z0IDM2NSBTZWN1cml0eQ==?=" <security-alerts@microsoft.com>
Reply-To: urgent-verify@support-desk-auth.top
To: analyst@company.co.nz
Subject: =?UTF-8?B?VXJnZW50OiBQYXNzd29yZCBFeHBpcnkgTm90aWNlIOKAlCBBY3Rpb24gUmVxdWlyZWQ=?=
Date: Thu, 17 Dec 2026 17:05:55 +0000
Message-ID: <20261217170555.9841@cheapvps-host.ru>
X-Originating-IP: [185.220.101.45]
X-Mailer: PHPMailer 6.5.0
Content-Type: multipart/mixed; boundary="BOUNDARY123"

--BOUNDARY123
Content-Type: text/html; charset="utf-8"

<p>Please verify your account immediately:</p>
<a href="https://nam12.safelinks.protection.outlook.com/?url=https%3A%2F%2Flogin-verify-m365.top%2Fauth%3Fuser%3Danalyst&data=05">Verify Now</a>
<div style="display:none">benign text padding</div>

--BOUNDARY123
Content-Type: text/html; name="VoiceMail_Secure_Login.html"
Content-Disposition: attachment; filename="VoiceMail_Secure_Login.html"

<svg onload="eval(atob('YWxlcnQoMSk='))"></svg>
--BOUNDARY123--`;

  const HIGH_RISK_EXT_RE = /\.(?:html?|svg|iso|img|vhd|vhdx|lnk|zip|rar|7z|cab|js|jse|vbs|vbe|wsf|ps1|bat|cmd|exe|dll|scr|msi|hta|xlsm|xlsb|docm|pptm|one|jar|chm)$/i;

  const SFV_MAP = {
    SPM: "Marked as Spam by EOP filter",
    NSPM: "Not Spam (passed filter)",
    SKS: "Marked Spam prior to processing (transport rule)",
    SKB: "Blocked by tenant block list",
    SFE: "Allowed by Safe Senders list",
    SKA: "Allowed by tenant allow list (bypassed filter)",
    SKN: "Marked non-spam prior to processing (transport rule)"
  };

  const CAT_MAP = {
    HPHSH: "High-Confidence Phishing",
    PHSH: "Phishing",
    MALW: "Malware",
    SPM: "Spam",
    HSPM: "High-Confidence Spam",
    BULK: "Bulk Mail",
    SPOOF: "Spoofing",
    NONE: "None (Clean)"
  };

  const COMPAUTH_REASONS = {
    "000": "Failed implicit/explicit email auth (high spoof risk)",
    "001": "Explicit DMARC/SPF/DKIM failure",
    "100": "Passed implicit/explicit auth",
    "109": "Passed via ARC / trusted forwarding",
    "130": "Passed via intra-org / trusted relay",
    "601": "Softpass (failed explicit auth, weak heuristics)",
    "700": "Softpass (unauthenticated sender)"
  };

  let lastKql = "";
  let lastDefangedText = "";
  let lastMarkdownReport = "";
  let lastFileMeta = "";
  let allParsedHeaders = [];

  // RFC 2047 decoder (=?UTF-8?B?...?= and =?UTF-8?Q?...?=)
  const decodeRfc2047 = (str) => {
    if (!str || !/=\?[^?]+\?[BQ]\?/i.test(str)) return str;
    return String(str).replace(/=\?([^?]+)\?([BQ])\?([^?]*)\?=/gi, (full, charset, enc, data) => {
      try {
        let bytes;
        if (enc.toUpperCase() === "B") {
          const bin = atob(data.replace(/\s+/g, ""));
          bytes = new Uint8Array(bin.length);
          for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
        } else {
          const q = data.replace(/_/g, " ");
          const arr = [];
          for (let i = 0; i < q.length; i++) {
            if (q[i] === "=" && /^[0-9A-Fa-f]{2}$/.test(q.slice(i + 1, i + 3))) {
              arr.push(parseInt(q.slice(i + 1, i + 3), 16));
              i += 2;
            } else {
              arr.push(q.charCodeAt(i));
            }
          }
          bytes = new Uint8Array(arr);
        }
        return new TextDecoder(charset.toLowerCase(), { fatal: false }).decode(bytes);
      } catch (_) {
        return full;
      }
    });
  };

  const extractEmail = (val) => {
    const m = String(val || "").match(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,63}/i);
    return m ? m[0].toLowerCase() : "";
  };
  const domainOf = (email) => (email && email.includes("@") ? email.split("@")[1].toLowerCase() : "");

  const unwrapSafeLink = (u) => {
    try {
      if (/safelinks\.protection\.outlook\.com/i.test(u)) {
        const target = new URL(u).searchParams.get("url");
        if (target) return decodeURIComponent(target);
      }
      const pp3 = u.match(/urldefense(?:\.proofpoint)?\.com\/v3\/__(.+?)__;/i);
      if (pp3) return pp3[1];
    } catch (_) {}
    return u;
  };

  const parseHeaders = (rawText) => {
    const norm = String(rawText || "").replace(/\r\n/g, "\n");
    const splitIdx = norm.indexOf("\n\n");
    const headerPart = splitIdx !== -1 ? norm.slice(0, splitIdx) : norm;
    const bodyPart = splitIdx !== -1 ? norm.slice(splitIdx + 2) : "";

    const unfoldedLines = [];
    for (const line of headerPart.split("\n")) {
      if (/^[ \t]+/.test(line) && unfoldedLines.length > 0) {
        unfoldedLines[unfoldedLines.length - 1] += " " + line.trim();
      } else if (line.includes(":")) {
        unfoldedLines.push(line);
      }
    }

    const headers = [];
    const byName = {};
    for (const line of unfoldedLines) {
      const idx = line.indexOf(":");
      if (idx === -1) continue;
      const name = line.slice(0, idx).trim();
      const key = name.toLowerCase();
      const val = line.slice(idx + 1).trim();
      headers.push({ name, key, val });
      if (!byName[key]) byName[key] = [];
      byName[key].push(val);
    }

    return { headers, byName, headerPart, bodyPart };
  };

  const parseAuthVerdict = (authHeader, proto) => {
    const re = new RegExp(`\\b${proto}\\s*=\\s*(pass|fail|softfail|softpass|neutral|none|temperror|permerror|bestguesspass)`, "i");
    const m = String(authHeader || "").match(re);
    return m ? m[1].toLowerCase() : "missing";
  };

  const parseM365Headers = (byName, authJoined) => {
    const forefront = (byName["x-forefront-antispam-report"] || []).join(";");
    const msAntispam = (byName["x-microsoft-antispam"] || []).join(";");
    const tenantId = (byName["x-ms-exchange-crosstenant-id"] || [])[0] || "";
    const compMatch = authJoined.match(/\bcompauth\s*=\s*(pass|fail|softpass|none)(?:\s+reason=(\d+))?/i);

    if (!forefront && !msAntispam && !tenantId && !compMatch) return null;

    const kv = {};
    `${forefront};${msAntispam}`.split(";").forEach((pair) => {
      const idx = pair.indexOf(":");
      if (idx > 0) {
        const k = pair.slice(0, idx).trim().toUpperCase();
        const v = pair.slice(idx + 1).trim();
        if (k && v) kv[k] = v;
      }
    });

    return {
      scl: kv.SCL ?? "",
      bcl: kv.BCL ?? "",
      sfv: kv.SFV ?? "",
      cat: kv.CAT ?? "",
      cip: kv.CIP ?? "",
      ctry: kv.CTRY ?? "",
      ptr: kv.PTR ?? "",
      helo: kv.H ?? "",
      compauth: compMatch ? compMatch[1].toLowerCase() : "",
      compReason: compMatch && compMatch[2] ? compMatch[2] : "",
      tenantId
    };
  };

  const scanMimeAndBody = (bodyPart) => {
    if (!bodyPart) return { attachments: [], signals: [] };
    const attachments = [];
    const seen = new Set();
    const fnRe = /(?:filename|name)\s*=\s*(?:"([^"]+)"|([^\s;]+))/gi;
    let m;
    while ((m = fnRe.exec(bodyPart)) !== null) {
      const fn = decodeRfc2047((m[1] || m[2] || "").trim());
      if (fn && !seen.has(fn.toLowerCase())) {
        seen.add(fn.toLowerCase());
        attachments.push({ name: fn, highRisk: HIGH_RISK_EXT_RE.test(fn) });
      }
    }

    const signals = [];
    if (/<svg\b/i.test(bodyPart)) signals.push("Embedded <svg> markup detected (common in HTML/SVG smuggling)");
    if (/\b(?:eval|atob|fromCharCode|document\.write)\s*\(/i.test(bodyPart)) signals.push("JavaScript obfuscation primitives (eval/atob/fromCharCode) detected in body/attachment");
    if (/display\s*:\s*none|font-size\s*:\s*0|opacity\s*:\s*0/i.test(bodyPart)) signals.push("Hidden CSS text (display:none / font-size:0) detected — often used to poison spam filters");
    if (/data:text\/html;base64|data:image\/svg\+xml;base64/i.test(bodyPart)) signals.push("Base64 data URI (HTML/SVG smuggling indicator) detected");

    return { attachments, signals };
  };

  const parseHops = (receivedList) => {
    const hops = (receivedList || []).slice().reverse().map((raw) => {
      const fromMatch = raw.match(/\bfrom\s+([^\s;()]+(?:\s*\([^)]*\))?)/i);
      const byMatch = raw.match(/\bby\s+([^\s;()]+)/i);
      const withMatch = raw.match(/\bwith\s+([A-Z0-9_-]+(?:\s*\([^)]*\))?)/i);
      const semiIdx = raw.lastIndexOf(";");
      const dateStr = semiIdx !== -1 ? raw.slice(semiIdx + 1).trim() : "";
      const ts = dateStr ? Date.parse(dateStr.replace(/\s*\([^)]*\)\s*$/, "")) : NaN;
      const hasTls = /\b(ESMTPS|SMTPS|TLS|STARTTLS)\b/i.test(raw);
      return {
        raw,
        from: fromMatch ? fromMatch[1] : "—",
        by: byMatch ? byMatch[1] : "—",
        proto: withMatch ? withMatch[1] : "—",
        hasTls,
        ts: Number.isNaN(ts) ? null : ts
      };
    });

    for (let i = 0; i < hops.length; i++) {
      if (i === 0 || !hops[i].ts || !hops[i - 1].ts) {
        hops[i].delaySec = null;
      } else {
        hops[i].delaySec = Math.round((hops[i].ts - hops[i - 1].ts) / 1000);
      }
    }
    return hops;
  };

  const formatDelay = (sec) => {
    if (sec === null) return "Origin";
    if (sec < 0) return `${sec}s (clock skew)`;
    if (sec < 60) return `+${sec}s`;
    if (sec < 3600) return `+${Math.floor(sec / 60)}m ${sec % 60}s`;
    return `+${Math.floor(sec / 3600)}h ${Math.floor((sec % 3600) / 60)}m`;
  };

  const renderRawHeadersTable = (filterText = "") => {
    const tbody = $("ea-raw-tbody");
    if (!tbody) return;
    const q = filterText.trim().toLowerCase();
    const rows = q
      ? allParsedHeaders.filter((h) => h.key.includes(q) || h.val.toLowerCase().includes(q))
      : allParsedHeaders;
    const { el, replace } = window.SecDOM;
    replace(tbody, ...(rows.length
      ? rows.map((h) => el("tr", null,
          el("td", { class: "mono", style: "font-size:0.76rem; color:var(--cyan);" }, h.name),
          el("td", { class: "mono", style: "font-size:0.75rem; word-break:break-word;" }, h.val)
        ))
      : [el("tr", null, el("td", { colspan: "2", class: "metric-dim" }, `No headers match "${filterText}".`))]));
  };

  const analyze = () => {
    const raw = $("ea-input").value.trim();
    if (!raw) return;

    const { headers, byName, bodyPart } = parseHeaders(raw);
    allParsedHeaders = headers;
    $("ea-hdr-count").textContent = String(headers.length);
    renderRawHeadersTable($("ea-hdr-filter") ? $("ea-hdr-filter").value : "");

    const get1 = (k) => (byName[k] && byName[k][0]) || "";
    const fromRaw = get1("from");
    const fromDecoded = decodeRfc2047(fromRaw);
    const replyRaw = get1("reply-to");
    const rpRaw = get1("return-path");
    const toRaw = get1("to");
    const subjectRaw = get1("subject");
    const subject = decodeRfc2047(subjectRaw);
    const dateHdr = get1("date");
    const msgId = get1("message-id");
    const xMailer = get1("x-mailer") || get1("user-agent");
    const xOrigIp = get1("x-originating-ip");
    const authJoined = [...(byName["authentication-results"] || []), ...(byName["arc-authentication-results"] || []), ...(byName["received-spf"] || [])].join(" ; ");

    const fromEmail = extractEmail(fromDecoded || fromRaw);
    const replyEmail = extractEmail(replyRaw);
    const rpEmail = extractEmail(rpRaw);
    const fromDom = domainOf(fromEmail);
    const replyDom = domainOf(replyEmail);
    const rpDom = domainOf(rpEmail);

    const spf = parseAuthVerdict(authJoined, "spf");
    const dkim = parseAuthVerdict(authJoined, "dkim");
    const dmarc = parseAuthVerdict(authJoined, "dmarc");
    const arc = parseAuthVerdict(authJoined, "arc");

    const m365 = parseM365Headers(byName, authJoined);
    const mime = scanMimeAndBody(bodyPart);
    const hops = parseHops(byName["received"] || []);

    const allIps = uniq(raw.match(/\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g) || [])
      .filter((ip) => !/^(10\.|127\.|0\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip));
    const rawUrls = uniq((raw.match(/https?:\/\/[^\s"'<>)\]]+/gi) || []).map(unwrapSafeLink));
    const urlDomains = rawUrls.map((u) => { try { return new URL(u).hostname.toLowerCase(); } catch (_) { return ""; } }).filter(Boolean);
    const domains = uniq([fromDom, replyDom, rpDom, ...urlDomains]);
    const origIp = (m365 && m365.cip) || (xOrigIp.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/) || [])[0] || allIps[allIps.length - 1] || allIps[0] || "";

    // Risk scoring & forensic hints
    let riskPoints = 0;
    const hints = [];
    const addHint = (level, title, detail, pts = 0) => {
      riskPoints += pts;
      hints.push({ level, title, detail });
    };

    if (dmarc === "fail") addHint("danger", "DMARC Failed", "Message failed DMARC alignment/enforcement — strong spoofing or unauthorized sender indicator.", 30);
    else if (dmarc === "pass") addHint("ok", "DMARC Passed", "Visible From domain aligned with passing SPF or DKIM.", 0);
    else addHint("warn", "No DMARC Verdict Found", "Authentication-Results did not include a DMARC result.", 10);

    if (spf === "fail" || spf === "softfail") addHint("danger", `SPF ${spf.toUpperCase()}`, "Sending IP is not authorized by the Return-Path domain's SPF record.", 20);
    else if (spf === "pass") addHint("ok", "SPF Passed", "Sending IP authorized by envelope domain's SPF.", 0);

    if (dkim === "fail") addHint("danger", "DKIM Signature Failed", "Signature failed verification — message may have been altered or forged.", 20);
    else if (dkim === "missing" || dkim === "none") addHint("warn", "No Passing DKIM Signature", "Unsigned emails carry higher impersonation risk.", 8);

    if (m365) {
      const sclNum = parseInt(m365.scl, 10);
      if (m365.cat === "HPHSH" || m365.cat === "PHSH" || m365.cat === "MALW") {
        addHint("danger", `Microsoft 365 Flagged: ${CAT_MAP[m365.cat] || m365.cat} (SCL ${m365.scl || "?"})`, `Defender/EOP classified this message as ${CAT_MAP[m365.cat] || m365.cat}.`, 30);
      } else if (!Number.isNaN(sclNum) && sclNum >= 5) {
        addHint("warn", `Elevated M365 Spam Confidence (SCL ${sclNum})`, "EOP assigned a spam/high-confidence spam score.", 15);
      }
      if (m365.compauth === "fail") {
        addHint("danger", `M365 Composite Auth Failed (reason=${m365.compReason || "?"})`, COMPAUTH_REASONS[m365.compReason] || "Composite authentication failed in Exchange Online.", 20);
      }
      if (m365.sfv === "SKA" || m365.sfv === "SFE") {
        addHint("warn", `Filter Bypass Observed (SFV:${m365.sfv})`, `${SFV_MAP[m365.sfv]} — verify this wasn't an overly broad allow rule.`, 10);
      }
    }

    if (fromDom && rpDom && fromDom !== rpDom) {
      addHint("warn", `From vs Return-Path Mismatch (${fromDom} ≠ ${rpDom})`, "Envelope sender differs from visible From domain.", 12);
    }
    if (fromDom && replyDom && fromDom !== replyDom) {
      addHint("danger", `Reply-To Hijack / Mismatch (${fromDom} → ${replyDom})`, "Replies redirect to an external domain — classic BEC / credential phishing indicator.", 25);
    }
    if (/xn--/i.test(`${fromDom} ${rpDom} ${replyDom} ${rawUrls.join(" ")}`)) {
      addHint("danger", "Punycode (IDN Homoglyph) Domain Detected", "Contains an 'xn--' internationalized domain that may visually spoof a legitimate brand.", 25);
    }
    if (/=\?[^?]+\?[BQ]\?/i.test(fromRaw)) {
      addHint("warn", "RFC 2047 Encoded From Display Name", `Decoded as: ${fromDecoded}`, 8);
    }
    const riskyAtts = mime.attachments.filter((a) => a.highRisk);
    if (riskyAtts.length > 0) {
      addHint("danger", `High-Risk Attachment(s): ${riskyAtts.map((a) => a.name).join(", ")}`, "HTML/SVG/archive/script attachment extensions are frequently used for phishing smuggling or payload delivery.", 25);
    }
    if (mime.signals.length > 0) {
      addHint("danger", `Suspicious Body Markup (${mime.signals.length} indicator${mime.signals.length === 1 ? "" : "s"})`, mime.signals.join(" · "), 15);
    }
    if (hops.some((h) => h.delaySec !== null && h.delaySec > 300)) {
      addHint("warn", "Unusual Relay Delay (> 5 min)", "At least one hop exceeded 5 minutes — check the routing timeline for queueing or suspicious relays.", 5);
    }
    if (hops.some((h) => !h.hasTls && h.proto !== "—")) {
      addHint("warn", "Unencrypted SMTP Hop Observed", "At least one Received hop did not report ESMTPS/TLS encryption.", 5);
    }
    if (xMailer && /(phpmailer|python|curl|king phisher|gophish|swaks)/i.test(xMailer)) {
      addHint("danger", `Scripted / Bulk Mailer (${xMailer})`, "Commonly associated with automated phishing kits.", 15);
    }

    // Render Executive Verdict Card
    const dangerCount = hints.filter((h) => h.level === "danger").length;
    const warnCount = hints.filter((h) => h.level === "warn").length;
    let verdictText = "LOW RISK";
    let verdictCls = "verdict-low";
    let verdictHeadline = "Authentication aligned with no high-risk spoofing indicators";
    if (riskPoints >= 45 || dangerCount >= 2) {
      verdictText = "HIGH RISK";
      verdictCls = "verdict-high";
      verdictHeadline = `${dangerCount} critical indicator(s) & ${warnCount} warning(s) — likely spoofing or phishing`;
    } else if (riskPoints >= 18 || dangerCount === 1 || warnCount >= 2) {
      verdictText = "SUSPICIOUS";
      verdictCls = "verdict-med";
      verdictHeadline = `${dangerCount} critical indicator(s) & ${warnCount} warning(s) — manual verification recommended`;
    }
    $("ea-verdict-pill").textContent = verdictText;
    $("ea-verdict-pill").className = `ea-verdict-badge ${verdictCls}`;
    $("ea-verdict-title").textContent = verdictHeadline;
    $("ea-verdict-sub").textContent = `From: ${fromEmail || "unknown"} · Subject: ${subject ? subject.slice(0, 80) : "(no subject)"} · ${hops.length} hops · ${allIps.length} public IPs · ${rawUrls.length} URLs`;

    const { el, replace } = window.SecDOM;
    // Auth Badges
    const verdictBadgeEl = (label, v) => {
      const cls = v === "pass" ? "badge-accent" : (v === "fail" || v === "softfail") ? "badge-danger" : "badge-warn";
      return el("span", { class: `badge ${cls}` }, `${label}: ${v.toUpperCase()}`);
    };
    replace($("ea-auth-badges"),
      verdictBadgeEl("SPF", spf),
      verdictBadgeEl("DKIM", dkim),
      verdictBadgeEl("DMARC", dmarc),
      arc !== "missing" ? verdictBadgeEl("ARC", arc) : null,
      el("span", { class: "badge badge-muted" }, `${hops.length} Hops`),
      el("span", { class: "badge badge-muted" }, `${mime.attachments.length} Attachments`),
      el("span", { class: "badge badge-muted" }, `${allIps.length} Public IPs`),
      el("span", { class: "badge badge-muted" }, `${rawUrls.length} URLs`)
    );

    // Opt-in Live Lookup Pivots
    const pivotNodes = [];
    if (fromDom) {
      pivotNodes.push(el("a", { class: "mini-tab", href: `/tools/email-dns/?domain=${encodeURIComponent(fromDom)}`, title: "Opt-in live lookup: sends domain to 1.1.1.1" }, `🌐 Audit DNS: ${fromDom} ↗`));
    }
    if (origIp) {
      pivotNodes.push(el("a", { class: "mini-tab", href: `/tools/ip-domain/?q=${encodeURIComponent(origIp)}`, title: "Opt-in live lookup: sends IP to server" }, `🌐 Triage IP: ${origIp} ↗`));
    }
    replace($("ea-pivots"), ...pivotNodes);

    // Core Envelope KV grid
    const kv = [
      ["From (Decoded)", fromDecoded || "—"],
      ["Return-Path", rpRaw || "—"],
      ["Reply-To", replyRaw || "—"],
      ["To", toRaw || "—"],
      ["Subject", subject || "—"],
      ["Date", dateHdr || "—"],
      ["Message-ID", msgId || "—"],
      ["Originating IP", origIp || "—"],
      ["Mailer", xMailer || "—"]
    ];
    replace($("ea-summary-grid"), ...kv.map(([k, v]) =>
      el("div", { class: "tool-kv-row" },
        el("span", { class: "tool-kv-key" }, k),
        el("span", { class: "tool-kv-val mono" }, v)
      )
    ));

    // M365 Decoder Card
    const m365Card = $("ea-m365-card");
    if (m365) {
      m365Card.classList.remove("is-hidden");
      const mBadgeNodes = [];
      if (m365.scl !== "") {
        const s = parseInt(m365.scl, 10);
        mBadgeNodes.push(el("span", { class: `badge ${s >= 5 ? "badge-danger" : s <= 1 ? "badge-accent" : "badge-warn"}` }, `SCL: ${m365.scl}`));
      }
      if (m365.cat) mBadgeNodes.push(el("span", { class: `badge ${/PHSH|MALW|SPOOF/i.test(m365.cat) ? "badge-danger" : m365.cat === "NONE" ? "badge-accent" : "badge-warn"}` }, `CAT: ${m365.cat} (${CAT_MAP[m365.cat] || m365.cat})`));
      if (m365.sfv) mBadgeNodes.push(el("span", { class: "badge badge-cyan" }, `SFV: ${m365.sfv}`));
      if (m365.bcl !== "") mBadgeNodes.push(el("span", { class: "badge badge-muted" }, `BCL: ${m365.bcl}`));
      if (m365.compauth) mBadgeNodes.push(el("span", { class: `badge ${m365.compauth === "pass" ? "badge-accent" : m365.compauth === "fail" ? "badge-danger" : "badge-warn"}` }, `compauth: ${m365.compauth}${m365.compReason ? ` (${m365.compReason})` : ""}`));
      if (m365.ctry) mBadgeNodes.push(el("span", { class: "badge badge-cyan" }, `Country: ${m365.ctry}`));
      replace($("ea-m365-badges"), ...mBadgeNodes);

      const mRows = [
        ["Connecting IP (CIP)", m365.cip || "—"],
        ["Country (CTRY)", m365.ctry || "—"],
        ["Filter Verdict (SFV)", m365.sfv ? `${m365.sfv} — ${SFV_MAP[m365.sfv] || "See M365 docs"}` : "—"],
        ["Category (CAT)", m365.cat ? `${m365.cat} — ${CAT_MAP[m365.cat] || m365.cat}` : "—"],
        ["compauth Reason", m365.compReason ? `${m365.compReason} — ${COMPAUTH_REASONS[m365.compReason] || "See M365 Guide Ch. 04"}` : "—"],
        ["HELO / PTR", [m365.helo, m365.ptr].filter(Boolean).join(" · ") || "—"],
        ["Sending Entra Tenant ID", m365.tenantId || "—"]
      ].filter(([, v]) => v && v !== "—");
      replace($("ea-m365-grid"), ...mRows.map(([k, v]) =>
        el("div", { class: "tool-kv-row" },
          el("span", { class: "tool-kv-key" }, k),
          el("span", { class: "tool-kv-val mono" }, v)
        )
      ));
    } else {
      m365Card.classList.add("is-hidden");
    }

    // Hints
    replace($("ea-hints"), ...hints.map((h) => {
      const icon = h.level === "danger" ? "🔴" : h.level === "warn" ? "⚠" : "✓";
      return el("div", { class: `hint-item hint-${h.level}` },
        el("strong", null, `${icon} ${h.title}`),
        el("span", null, h.detail)
      );
    }));

    // MIME Attachments & Body Signals
    const mimeCard = $("ea-mime-card");
    if (mime.attachments.length > 0 || mime.signals.length > 0) {
      mimeCard.classList.remove("is-hidden");
      const parts = [];
      if (mime.attachments.length > 0) {
        parts.push(el("div", { class: "triage-tag-strip", style: "margin-bottom:0.6rem;" },
          ...mime.attachments.map((a) => el("span", { class: `badge ${a.highRisk ? "badge-danger" : "badge-muted"}` }, `${a.highRisk ? "⚠ " : "📎 "}${a.name}`))
        ));
      }
      if (mime.signals.length > 0) {
        parts.push(el("div", { class: "hint-list" },
          ...mime.signals.map((s) => el("div", { class: "hint-item hint-warn" }, el("strong", null, "⚠ Body Signal"), el("span", null, s)))
        ));
      }
      replace($("ea-mime-body"), ...parts);
    } else {
      mimeCard.classList.add("is-hidden");
    }

    // Hops Table
    replace($("ea-hops-body"), ...(hops.length
      ? hops.map((h, i) => el("tr", null,
          el("td", { class: "mono" }, String(i + 1)),
          el("td", { class: `mono${h.delaySec > 300 ? " text-danger" : ""}` }, formatDelay(h.delaySec)),
          el("td", { class: "mono", style: "font-size:0.76rem;" }, h.from, el("br"), el("span", { class: "metric-dim" }, `→ ${h.by}`)),
          el("td", null, el("span", { class: `badge ${h.hasTls ? "badge-accent" : "badge-warn"}` }, h.proto)),
          el("td", { class: "mono", style: "font-size:0.75rem;" }, h.ts ? new Date(h.ts).toISOString().replace("T", " ").slice(0, 19) + "Z" : "—")
        ))
      : [el("tr", null, el("td", { colspan: "5", class: "metric-dim" }, "No Received: headers found."))]));

    // Defanged IOCs
    const defIps = allIps.map(defang);
    const defDoms = domains.map(defang);
    const defUrls = rawUrls.map(defang);
    lastDefangedText = [
      defIps.length ? `IPs:\n${defIps.join("\n")}` : "",
      defDoms.length ? `Domains:\n${defDoms.join("\n")}` : "",
      defUrls.length ? `URLs:\n${defUrls.join("\n")}` : ""
    ].filter(Boolean).join("\n\n");

    const iocCol = (title, items) => el("div", { class: "tool-ioc-col" },
      el("h4", null, `${title} (${items.length})`),
      items.length ? el("pre", { class: "tool-mini-pre" }, items.join("\n")) : el("div", { class: "metric-dim mono" }, "None detected")
    );
    replace($("ea-iocs"),
      iocCol("Public IPs", defIps),
      iocCol("Domains", defDoms),
      iocCol("URLs (SafeLinks unwrapped)", defUrls)
    );

    // Ticket-ready Markdown Triage Report
    lastMarkdownReport = [
      `## Email Forensics Triage Summary — ${verdictText}`,
      lastFileMeta ? `- **File:** ${lastFileMeta}` : "",
      `- **From:** \`${fromDecoded || "—"}\``,
      `- **Return-Path:** \`${rpRaw || "—"}\``,
      replyRaw ? `- **Reply-To:** \`${replyRaw}\`` : "",
      `- **Subject:** ${subject || "—"}`,
      `- **Originating IP:** \`${origIp ? defang(origIp) : "—"}\``,
      `- **Auth:** SPF=\`${spf.toUpperCase()}\` | DKIM=\`${dkim.toUpperCase()}\` | DMARC=\`${dmarc.toUpperCase()}\`${m365 ? ` | M365 SCL=\`${m365.scl || "—"}\` CAT=\`${m365.cat || "—"}\` compauth=\`${m365.compauth || "—"}\`` : ""}`,
      mime.attachments.length ? `- **Attachments:** ${mime.attachments.map((a) => `\`${a.name}\`${a.highRisk ? " (HIGH RISK)" : ""}`).join(", ")}` : "",
      ``,
      `### Key Findings`,
      ...hints.filter((h) => h.level !== "ok").map((h) => `- **[${h.level.toUpperCase()}]** ${h.title}: ${h.detail}`),
      ``,
      lastDefangedText ? `### Defanged IOCs\n\`\`\`text\n${lastDefangedText}\n\`\`\`` : ""
    ].filter(Boolean).join("\n");

    // Defender XDR EmailEvents + UrlClickEvents KQL
    const conds = [];
    if (fromEmail) conds.push(`SenderFromAddress =~ "${escKql(fromEmail)}"`);
    if (rpDom && rpDom !== fromDom) conds.push(`SenderMailFromDomain =~ "${escKql(rpDom)}"`);
    if (origIp) conds.push(`SenderIPv4 == "${escKql(origIp)}"`);
    if (subject) conds.push(`Subject contains "${escKql(subject.slice(0, 60))}"`);
    if (msgId) conds.push(`InternetMessageId =~ "${escKql(msgId)}"`);
    if (conds.length === 0) conds.push(`DeliveryAction != "Blocked"`);

    const kqlLines = [
      `// Defender XDR Email, Attachment & Click Hunt (generated locally in-browser)`,
      `let Lookback = 14d;`,
      `let TargetEmails = EmailEvents`,
      `    | where Timestamp > ago(Lookback)`,
      `    | where ${conds.join("\n        or ")}`,
      `    | project Timestamp, NetworkMessageId, InternetMessageId, SenderFromAddress, SenderMailFromDomain, SenderIPv4, RecipientEmailAddress, Subject, DeliveryAction, DeliveryLocation, ThreatTypes;`,
      `TargetEmails`,
      `| join kind=leftouter (`,
      `    UrlClickEvents`,
      `    | where Timestamp > ago(Lookback)`,
      `    | project ClickTime = Timestamp, NetworkMessageId, ClickedUrl = Url, ClickAction = ActionType, AccountUpn`,
      `) on NetworkMessageId`,
      `| order by Timestamp desc`
    ];
    if (rawUrls.length > 0) {
      kqlLines.push(``);
      kqlLines.push(`// Optional: Direct URL click sweep across all users`);
      kqlLines.push(`// UrlClickEvents | where Timestamp > ago(Lookback) | where Url has_any (${rawUrls.slice(0, 8).map((u) => `"${escKql(u)}"`).join(", ")})`);
    }
    if (mime.attachments.length > 0) {
      kqlLines.push(`// Optional: Attachment sweep`);
      kqlLines.push(`// EmailAttachmentInfo | where Timestamp > ago(Lookback) | where FileName has_any (${mime.attachments.slice(0, 6).map((a) => `"${escKql(a.name)}"`).join(", ")})`);
    }
    lastKql = kqlLines.join("\n");
    $("ea-kql").textContent = lastKql;
    $("ea-results").classList.remove("is-hidden");
  };

  // Drag-and-drop & file loader (strictly local FileReader + Web Crypto SHA-256)
  const loadLocalFile = async (file) => {
    if (!file) return;
    const buf = await file.arrayBuffer();
    const text = new TextDecoder("utf-8", { fatal: false }).decode(buf);
    let sha256 = "";
    try {
      const digest = await crypto.subtle.digest("SHA-256", buf);
      sha256 = Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("");
    } catch (_) {}
    lastFileMeta = `${file.name} (${(file.size / 1024).toFixed(1)} KB)${sha256 ? ` · SHA256: ${sha256}` : ""}`;
    $("ea-file-meta").textContent = lastFileMeta;
    $("ea-input").value = text;
    analyze();
  };

  const dz = $("ea-dropzone");
  const fileInput = $("ea-file-input");
  $("ea-file-btn").addEventListener("click", () => fileInput.click());
  fileInput.addEventListener("change", () => { if (fileInput.files[0]) loadLocalFile(fileInput.files[0]); });
  dz.addEventListener("dragover", (e) => { e.preventDefault(); dz.classList.add("is-dragover"); });
  dz.addEventListener("dragleave", () => dz.classList.remove("is-dragover"));
  dz.addEventListener("drop", (e) => {
    e.preventDefault();
    dz.classList.remove("is-dragover");
    if (e.dataTransfer.files[0]) loadLocalFile(e.dataTransfer.files[0]);
  });

  if ($("ea-hdr-filter")) {
    $("ea-hdr-filter").addEventListener("input", (e) => renderRawHeadersTable(e.target.value));
  }

  $("ea-run").addEventListener("click", analyze);
  $("ea-sample").addEventListener("click", () => {
    $("ea-input").value = SAMPLE_HEADER;
    lastFileMeta = "Sample M365 Phish .eml (local demo)";
    $("ea-file-meta").textContent = lastFileMeta;
    analyze();
  });
  $("ea-clear").addEventListener("click", () => {
    $("ea-input").value = "";
    lastFileMeta = "";
    $("ea-file-meta").textContent = "";
    $("ea-results").classList.add("is-hidden");
  });

  const wireCopy = (id, getText) => {
    const btn = $(id);
    if (!btn) return;
    btn.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(getText());
        const orig = btn.textContent;
        btn.textContent = "✓ Copied!";
        setTimeout(() => { btn.textContent = orig; }, 1600);
      } catch (_) {}
    });
  };
  wireCopy("ea-copy-kql", () => lastKql);
  wireCopy("ea-copy-iocs", () => lastDefangedText || "None");
  wireCopy("ea-copy-report", () => lastMarkdownReport);
})();
