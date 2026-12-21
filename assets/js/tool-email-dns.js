(() => {
  const $ = (id) => document.getElementById(id);
  if (!$("tool-email-dns")) return;

  const COMMON_DKIM_SELECTORS = [
    "selector1", "selector2", "google", "default",
    "k1", "k2", "s1", "s2", "dkim", "mail",
    "protonmail", "protonmail2", "protonmail3",
    "smtp", "sendgrid", "mandrill", "mailgun",
    "zendesk1", "fm1", "cm"
  ];

  const DNS_TYPE_CODES = {
    A: 1, NS: 2, CNAME: 5, MX: 15, TXT: 16, AAAA: 28, DS: 43, TLSA: 52, CAA: 257
  };

  // Open-resolver refusal codes returned by DNSBLs when queried via public resolvers like 1.1.1.1
  const RBL_REFUSAL_CODES = new Set([
    "127.255.255.254",
    "127.255.255.255",
    "127.0.1.255",
    "127.0.0.255"
  ]);

  const DMARC_REPORT_PROVIDERS = [
    ["dmarcian.com", "dmarcian"],
    ["agari.com", "Agari (Fortra)"],
    ["valimail.com", "Valimail"],
    ["proofpoint.com", "Proofpoint"],
    ["mimecast.com", "Mimecast"],
    ["easydmarc.us", "EasyDMARC"],
    ["easydmarc.com", "EasyDMARC"],
    ["powerdmarc.com", "PowerDMARC"],
    ["postmarkapp.com", "Postmark DMARC"],
    ["uriports.com", "URIports"],
    ["cloudflare.com", "Cloudflare DMARC"],
    ["redsift.io", "Red Sift OnDMARC"],
    ["ondmarc.com", "Red Sift OnDMARC"],
    ["dmarcly.com", "DMARCly"],
    ["sendmarc.com", "Sendmarc"],
    ["mxtoolbox.com", "MXToolbox"],
    ["barracuda.com", "Barracuda"],
    ["google.com", "Google"],
    ["microsoft.com", "Microsoft"]
  ];

  const detectDmarcProvider = (targetDomain, selfDomain) => {
    const d = String(targetDomain || "").toLowerCase().replace(/\.$/, "");
    if (!d) return "Unknown";
    if (d === selfDomain || d.endsWith(`.${selfDomain}`)) return "Internal / Self-Hosted";
    for (const [suffix, name] of DMARC_REPORT_PROVIDERS) {
      if (d === suffix || d.endsWith(`.${suffix}`)) return name;
    }
    return "External / Third-Party";
  };

  const parseDmarcUriList = (rawVal, selfDomain) => {
    if (!rawVal) return [];
    return String(rawVal)
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean)
      .map((raw) => {
        const [uriPart, sizeLimit = ""] = raw.split("!");
        const cleanUri = uriPart.trim();
        const m = /^mailto:([^@,\s]+@([a-z0-9.-]+))$/i.exec(cleanUri);
        if (!m) {
          return { raw, address: cleanUri, targetDomain: "", sizeLimit: sizeLimit.trim(), validMailto: false, isExternal: false, provider: "Invalid URI" };
        }
        const address = m[1];
        const targetDomain = m[2].toLowerCase().replace(/\.$/, "");
        const isExternal = Boolean(targetDomain && targetDomain !== selfDomain && !targetDomain.endsWith(`.${selfDomain}`));
        return {
          raw,
          address,
          targetDomain,
          sizeLimit: sizeLimit.trim(),
          validMailto: true,
          isExternal,
          provider: detectDmarcProvider(targetDomain, selfDomain)
        };
      });
  };

  const formatInterval = (sec) => {
    const n = Number(sec);
    if (!Number.isFinite(n) || n <= 0) return "24h (86400s default)";
    if (n % 86400 === 0) return `${n / 86400}d (${n}s)`;
    if (n % 3600 === 0) return `${n / 3600}h (${n}s)`;
    if (n % 60 === 0) return `${n / 60}m (${n}s)`;
    return `${n}s`;
  };

  const decodeDmarcFo = (foRaw) => {
    const fo = String(foRaw || "0").toLowerCase();
    const parts = fo.split(":").map((s) => s.trim()).filter(Boolean);
    const map = {
      "0": "0 (both SPF & DKIM fail — default)",
      "1": "1 (either SPF or DKIM fails)",
      "d": "d (DKIM evaluation fails)",
      "s": "s (SPF evaluation fails)"
    };
    return parts.length ? parts.map((p) => map[p] || p).join(" · ") : map["0"];
  };

  const parseDmarcReporting = (dmarc, selfDomain) => {
    const ruaRaw = (dmarc.match(/\brua\s*=\s*([^;]+)/i) || [])[1]?.trim() || "";
    const rufRaw = (dmarc.match(/\bruf\s*=\s*([^;]+)/i) || [])[1]?.trim() || "";
    const riRaw = (dmarc.match(/\bri\s*=\s*(\d+)/i) || [])[1] || "";
    const foRaw = (dmarc.match(/\bfo\s*=\s*([^;\s]+)/i) || [])[1] || "";
    const rfRaw = (dmarc.match(/\brf\s*=\s*([^;\s]+)/i) || [])[1] || "afrf";
    const rua = parseDmarcUriList(ruaRaw, selfDomain);
    const ruf = parseDmarcUriList(rufRaw, selfDomain);
    const riSec = riRaw ? Number(riRaw) : 86400;
    return {
      ruaRaw,
      rufRaw,
      rua,
      ruf,
      riSec,
      riHuman: formatInterval(riSec),
      fo: foRaw,
      foHuman: decodeDmarcFo(foRaw),
      rf: rfRaw,
      enabled: rua.some((r) => r.validMailto) || ruf.some((r) => r.validMailto)
    };
  };

  const RECORD_GUIDES = {
    mx: {
      title: "MX Records (Mail Exchanger)",
      summary: "Tells sending servers where to deliver email for your domain (lower priority number = tried first).",
      options: [
        "Null MX (`0 .`): explicitly declares the domain does NOT accept email.",
        "Redundant MX: self-hosted mail should publish at least 2 MX servers for failover; cloud gateways (M365/Google/Proofpoint) balance internally."
      ],
      pitfalls: [
        "Missing MX on a non-sending domain leaves room for spoofing unless paired with `v=spf1 -all` and `p=reject`.",
        "Single self-hosted MX risks bounced or delayed mail during maintenance."
      ],
      guideUrl: "/guides/everything-email/01-how-email-and-dns-work/",
      guideLabel: "01 - How Email & DNS Work ↗"
    },
    spf: {
      title: "SPF (Sender Policy Framework)",
      summary: "DNS TXT record at the root domain listing every server/service allowed to send email on your behalf.",
      options: [
        "`ip4:` / `ip6:` — authorize static IPs/CIDRs (0 DNS lookups).",
        "`include:` — delegate to a provider's SPF record (counts toward the 10-lookup cap).",
        "`-all` (Hard Fail, recommended) · `~all` (SoftFail, common with DMARC) · `?all` (Neutral, avoid) · `+all` (Pass All — NEVER use)."
      ],
      pitfalls: [
        "Two `v=spf1` TXT records = automatic `PermError` (merge into one).",
        ">10 recursive DNS lookups or >2 void lookups (`NXDOMAIN`) = `PermError`.",
        "Avoid deprecated `ptr`, overly broad CIDRs (e.g. `/0`–`/15`), and dead terms placed after `all`.",
        "Forwarding breaks SPF unless the forwarder uses SRS — enable DKIM + ARC."
      ],
      guideUrl: "/guides/everything-email/02-email-authentication-spf-dkim-dmarc/",
      guideLabel: "02 - SPF, DKIM & DMARC Guide ↗"
    },
    dmarc: {
      title: "DMARC (_dmarc TXT)",
      summary: "Ties SPF and DKIM to the visible `From:` address and tells receivers what to do with unauthenticated mail.",
      options: [
        "Pass rule: passes if EITHER SPF OR DKIM both passes AND aligns with the visible `From:` domain (does NOT require both).",
        "`p=` / `sp=` — `none` (monitor), `quarantine` (junk), `reject` (block). `sp=` protects subdomains separately.",
        "`adkim=` / `aspf=` — `r` (Relaxed, subdomains match; default) or `s` (Strict, exact domain match only).",
        "`pct=` — % of failing mail enforced during rollout (default 100).",
        "`rua=` — aggregate XML report destination; external domains must authorize via `<dom>._report._dmarc.<ext>`."
      ],
      pitfalls: [
        "Duplicate `_dmarc` TXT records invalidate DMARC evaluation.",
        "Strict alignment (`aspf=s` / `adkim=s`) can break 3rd-party SaaS or subdomain mail.",
        "`p=reject` without DKIM breaks forwarded mail (because forwarding breaks SPF).",
        "Missing `sp=` leaves subdomains inheriting `p=` (or unprotected if `p=none`)."
      ],
      guideUrl: "/guides/everything-email/02-email-authentication-spf-dkim-dmarc/",
      guideLabel: "02 - SPF, DKIM & DMARC Guide ↗"
    },
    dkim: {
      title: "DKIM (DomainKeys Identified Mail)",
      summary: "Cryptographically signs outgoing emails; receivers verify the signature using `<selector>._domainkey.<domain>`.",
      options: [
        "Selectors allow multiple senders (e.g. M365 uses `selector1`/`selector2`; Google uses `google`).",
        "CNAME delegation lets cloud providers rotate keys automatically; raw TXT stores a static public key.",
        "Key hygiene: prefer 2048-bit RSA keys; empty `p=` marks a revoked key; `t=y` is testing mode."
      ],
      pitfalls: [
        "Pending activation: DNS record exists, but signing isn't turned on in the provider admin portal (`dkim=none`).",
        "Body modifications (external warning banners, disclaimers, link rewriters) break DKIM signatures.",
        "1024-bit RSA keys are legacy — migrate to 2048-bit where supported."
      ],
      guideUrl: "/guides/everything-email/02-email-authentication-spf-dkim-dmarc/",
      guideLabel: "02 - SPF, DKIM & DMARC Guide ↗"
    },
    mtasts: {
      title: "MTA-STS & TLS-RPT",
      summary: "Protects inbound SMTP from STARTTLS downgrade and MITM attacks, with daily TLS failure reports.",
      options: [
        "`_mta-sts.<domain>` TXT (`v=STSv1; id=...`) signals an HTTPS policy at `https://mta-sts.<domain>/.well-known/mta-sts.txt`.",
        "Policy modes: `testing` (log failures only) or `enforce` (require valid TLS matching `mx:` patterns).",
        "`_smtp._tls.<domain>` TXT (`v=TLSRPTv1; rua=mailto:...`) receives daily JSON TLS failure reports."
      ],
      pitfalls: [
        "Bump `id=` in `_mta-sts` whenever you edit the HTTPS policy file so senders refresh cache.",
        "Enable TLS-RPT before switching MTA-STS from `testing` to `enforce` so you see real failures."
      ],
      guideUrl: "/guides/everything-email/03-transport-security-tls-mta-sts-dane/",
      guideLabel: "03 - Transport Security Guide ↗"
    },
    dane: {
      title: "DANE, DNSSEC & NS",
      summary: "DNSSEC signs DNS responses against spoofing; DANE publishes `TLSA` records pinning the MX server's TLS certificate.",
      options: [
        "DNSSEC (`DS` record at parent + `AD` flag from resolver) is required for DANE.",
        "`_25._tcp.<mx-host>` `TLSA` (type 52) cryptographically pins the SMTP TLS cert/CA.",
        "Publish at least 2 authoritative `NS` servers for DNS resilience."
      ],
      pitfalls: [
        "Mismatched or expired `TLSA` records during cert rotation can block inbound mail — automate rollovers.",
        "M365 supports both outbound and inbound DANE once DNSSEC is enabled on the domain."
      ],
      guideUrl: "/guides/everything-email/03-transport-security-tls-mta-sts-dane/",
      guideLabel: "03 - Transport Security Guide ↗"
    },
    bimi: {
      title: "BIMI & CAA",
      summary: "BIMI displays your verified logo in supported inboxes; CAA restricts which Certificate Authorities can issue TLS certs.",
      options: [
        "BIMI (`default._bimi.<domain>`): requires DMARC `p=quarantine` or `p=reject` (`pct=100`), SVG Tiny P/S logo, and VMC/CMC for Gmail/Apple.",
        "CAA: specifies authorized CAs (e.g. `0 issue \"letsencrypt.org\"`)."
      ],
      pitfalls: [
        "BIMI is ignored if DMARC is `p=none` or `pct<100`."
      ],
      guideUrl: "/guides/everything-email/03-transport-security-tls-mta-sts-dane/",
      guideLabel: "03 - Transport Security Guide ↗"
    },
    rbl: {
      title: "Blocklists (DNSBL / RBL) & Reputation",
      summary: "Checks permissive DNSBL zones via DoH for your domain and MX/A IPs, plus on-demand threat-feed verification.",
      options: [
        "Major blocklists (e.g. Spamhaus, SpamCop) intentionally reject queries from public resolvers like 1.1.1.1 (`127.255.255.254`).",
        "Use the on-demand Threat Feeds button or direct MXToolbox / Spamhaus / Talos links for authoritative checks."
      ],
      pitfalls: [
        "Never request delisting before fixing the root cause (compromised mailbox, open relay, bad auth) or you'll be relisted immediately."
      ],
      guideUrl: "/guides/everything-email/05-troubleshooting-and-runbook/",
      guideLabel: "05 - Troubleshooting & RBL Runbook ↗"
    }
  };

  const dohFull = async (name, type = "TXT") => {
    const controller = typeof AbortController !== "undefined" ? new AbortController() : null;
    const timer = controller ? setTimeout(() => controller.abort(), 5000) : null;
    try {
      const res = await fetch(
        `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`,
        { headers: { Accept: "application/dns-json" }, signal: controller ? controller.signal : undefined }
      );
      if (!res.ok) return { answers: [], status: -1, ad: false };
      const json = await res.json();
      const status = typeof json?.Status === "number" ? json.Status : -1;
      const ad = Boolean(json?.AD);
      if (!json || !Array.isArray(json.Answer)) return { answers: [], status, ad };
      const wantCode = DNS_TYPE_CODES[type] || 0;
      const answers = json.Answer
        .filter((a) => !type || type === "ANY" || !wantCode || a.type === wantCode)
        .map((a) => String(a.data || "").replace(/^"|"$/g, "").replace(/"\s*"/g, "").trim())
        .filter(Boolean);
      return { answers, status, ad };
    } catch (_) {
      return { answers: [], status: -1, ad: false };
    } finally {
      if (timer) clearTimeout(timer);
    }
  };

  const doh = async (name, type = "TXT") => (await dohFull(name, type)).answers;

  const isPublicIpv4 = (ip) => {
    const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(String(ip || "").trim());
    if (!m) return false;
    const [a, b] = [Number(m[1]), Number(m[2])];
    if (a > 255 || b > 255 || Number(m[3]) > 255 || Number(m[4]) > 255) return false;
    if (a === 10 || a === 127 || a === 0) return false;
    if (a === 172 && b >= 16 && b <= 31) return false;
    if (a === 192 && b === 168) return false;
    if (a === 169 && b === 254) return false;
    if (a === 100 && b >= 64 && b <= 127) return false;
    return a < 224;
  };

  // Recursive SPF DNS lookup & void lookup counter (RFC 7208 limits: 10 lookups, 2 void lookups)
  const countSpfLookups = async (spfRecord, depth = 0, seen = new Set()) => {
    if (!spfRecord || depth > 4) {
      return { count: 0, voidCount: 0, includes: [], hasPtr: false, broadCidrs: [], deadAfterAll: false, hasRedirectWithAll: false, usesAOrMx: false };
    }
    const tokens = spfRecord.trim().split(/\s+/);
    let count = 0;
    let voidCount = 0;
    let hasPtr = false;
    let usesAOrMx = false;
    let seenAllIdx = -1;
    let hasRedirect = false;
    const broadCidrs = [];
    const subLookups = [];
    const includes = [];
    const voidTargets = [];

    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i];
      const clean = tok.replace(/^[+\-~?]/, "");
      if (/^all$/i.test(clean)) {
        if (seenAllIdx === -1) seenAllIdx = i;
        continue;
      }
      const ip4m = /^ip4:([^/]+)\/(\d+)$/i.exec(clean);
      if (ip4m) {
        const prefix = Number(ip4m[2]);
        if (prefix <= 15) broadCidrs.push(clean);
      }
      if (/^include:/i.test(clean)) {
        count++;
        const dom = clean.slice(8).toLowerCase();
        includes.push(dom);
        if (dom && !seen.has(dom)) {
          seen.add(dom);
          subLookups.push({ kind: "spf", dom });
        }
      } else if (/^redirect=/i.test(clean)) {
        hasRedirect = true;
        count++;
        const dom = clean.slice(9).toLowerCase();
        includes.push(dom);
        if (dom && !seen.has(dom)) {
          seen.add(dom);
          subLookups.push({ kind: "spf", dom });
        }
      } else if (/^ptr(:|$)/i.test(clean)) {
        hasPtr = true;
        count++;
      } else if (/^exists:/i.test(clean)) {
        count++;
        const dom = clean.slice(7).toLowerCase();
        if (dom && !dom.includes("%{")) voidTargets.push({ dom, type: "A" });
      } else if (/^(a|mx)(:|\/|$)/i.test(clean)) {
        usesAOrMx = true;
        count++;
      }
    }

    const deadAfterAll = seenAllIdx !== -1 && seenAllIdx < tokens.length - 1;
    const hasRedirectWithAll = hasRedirect && seenAllIdx !== -1;

    if (depth < 3 && subLookups.length > 0) {
      const nested = await Promise.all(
        subLookups.slice(0, 12).map(async (item) => {
          const r = await dohFull(item.dom, "TXT");
          const rec = r.answers.find((t) => /^v=spf1\b/i.test(t));
          if (r.status === 3 || (!rec && r.status === 0)) {
            return { count: 0, voidCount: 1, includes: [], hasPtr: false, broadCidrs: [], usesAOrMx: false };
          }
          return rec
            ? countSpfLookups(rec, depth + 1, seen)
            : { count: 0, voidCount: 0, includes: [], hasPtr: false, broadCidrs: [], usesAOrMx: false };
        })
      );
      nested.forEach((n) => {
        count += n.count;
        voidCount += n.voidCount;
        includes.push(...n.includes);
        if (n.hasPtr) hasPtr = true;
        if (n.usesAOrMx) usesAOrMx = true;
        broadCidrs.push(...(n.broadCidrs || []));
      });
    }

    if (depth === 0 && voidTargets.length > 0) {
      const checks = await Promise.all(voidTargets.slice(0, 4).map((t) => dohFull(t.dom, t.type)));
      checks.forEach((r) => {
        if (r.status === 3 || (r.status === 0 && r.answers.length === 0)) voidCount++;
      });
    }

    return {
      count,
      voidCount,
      includes: Array.from(new Set(includes)),
      hasPtr,
      broadCidrs: Array.from(new Set(broadCidrs)),
      deadAfterAll,
      hasRedirectWithAll,
      usesAOrMx
    };
  };

  const estimateDkimBits = (record) => {
    const pMatch = /\bp=([A-Za-z0-9+/=]+)/.exec(record || "");
    if (!pMatch) {
      if (/\bp=\s*(?:;|$)/.test(record || "")) return { bits: 0, revoked: true };
      return { bits: null, revoked: false };
    }
    try {
      const binLen = atob(pMatch[1]).length;
      if (binLen >= 480) return { bits: 4096, revoked: false };
      if (binLen >= 250) return { bits: 2048, revoked: false };
      if (binLen >= 130) return { bits: 1024, revoked: false };
      if (binLen >= 60) return { bits: 512, revoked: false };
      return { bits: binLen * 8, revoked: false };
    } catch (_) {
      return { bits: null, revoked: false };
    }
  };

  const detectMailProvider = (mxList, isNullMx) => {
    if (isNullMx) return "Null MX (Explicit Non-Sending Domain)";
    const joined = mxList.join(" ").toLowerCase();
    if (/mail\.protection\.outlook\.com|eo\.outlook\.com/.test(joined)) return "Microsoft 365 / Exchange Online";
    if (/google\.com|googlemail\.com|aspmx\.l\.google/.test(joined)) return "Google Workspace";
    if (/pphosted\.com|ppe-hosted\.com/.test(joined)) return "Proofpoint";
    if (/mimecast\.com/.test(joined)) return "Mimecast";
    if (/mx\.cloudflare\.net/.test(joined)) return "Cloudflare Email Routing";
    if (/protonmail\.ch/.test(joined)) return "Proton Mail";
    if (/messagingengine\.com/.test(joined)) return "Fastmail";
    if (/barracudanetworks\.com/.test(joined)) return "Barracuda";
    if (/messagelabs\.com/.test(joined)) return "Broadcom / Symantec Email";
    if (/amazonses\.com/.test(joined)) return "Amazon SES";
    return mxList.length ? "Custom / Self-Hosted MX" : "No MX (Non-Mail Domain)";
  };

  const isCloudBalancedProvider = (provider) => /Microsoft 365|Google Workspace|Proofpoint|Mimecast|Cloudflare Email|Proton Mail|Fastmail|Barracuda|Broadcom|Amazon SES/.test(provider);

  const checkDnsbl = async (queryName, label, target) => {
    const res = await dohFull(queryName, "A");
    if (res.status === 3 || (res.status === 0 && res.answers.length === 0)) {
      return { label, target, zone: queryName, state: "clean", detail: "Not listed" };
    }
    if (res.answers.length > 0) {
      if (res.answers.some((ip) => RBL_REFUSAL_CODES.has(ip))) {
        return { label, target, zone: queryName, state: "blocked", detail: "Resolver blocked (public DoH)" };
      }
      const listed = res.answers.find((ip) => /^127\./.test(ip));
      if (listed) {
        return { label, target, zone: queryName, state: "listed", detail: `Listed (${listed})` };
      }
    }
    return { label, target, zone: queryName, state: "unknown", detail: "Timeout / unavailable" };
  };

  const cleanDomainInput = (raw) => {
    let s = String(raw || "").trim().toLowerCase();
    if (s.includes("@")) s = s.split("@").pop();
    s = s.replace(/^https?:\/\//i, "").replace(/\[\.\]/g, ".").split("/")[0].replace(/\.$/, "");
    return s;
  };

  const buildInfoButtonAndDrawer = (guideKey) => {
    const { el } = window.SecDOM;
    const g = RECORD_GUIDES[guideKey];
    if (!g) return { btn: null, drawer: null };
    const drawer = el("div", { class: "dns-info-drawer is-hidden" },
      el("div", null, el("strong", null, g.title), " — ", g.summary),
      el("div", null,
        el("span", { class: "mono metric-dim", style: "font-size:0.7rem;" }, "OPTIONS:"),
        el("ul", null, ...g.options.map((o) => el("li", null, o)))
      ),
      el("div", null,
        el("span", { class: "mono metric-dim", style: "font-size:0.7rem;" }, "COMMON PITFALLS:"),
        el("ul", null, ...g.pitfalls.map((p) => el("li", null, p)))
      ),
      el("a", { class: "mini-tab", style: "align-self:flex-start;", href: g.guideUrl }, g.guideLabel)
    );
    const btn = el("button", {
      type: "button",
      class: "dns-info-btn",
      title: `Explain ${g.title}`,
      "aria-label": `Explain ${g.title}`,
      "aria-expanded": "false"
    }, "i");
    btn.addEventListener("click", () => {
      const open = drawer.classList.contains("is-hidden");
      drawer.classList.toggle("is-hidden", !open);
      btn.setAttribute("aria-expanded", open ? "true" : "false");
    });
    return { btn, drawer };
  };

  const makeCard = (title, badge, bodyNode, guideKey, extraNode = null) => {
    const { el } = window.SecDOM;
    const { btn, drawer } = buildInfoButtonAndDrawer(guideKey);
    return el("div", { class: "tool-section-card" },
      el("div", { class: "tool-section-head" },
        el("div", { class: "dns-card-head-left" },
          el("h4", { style: "margin:0;" }, title),
          btn
        ),
        el("span", { class: `badge ${badge.cls}` }, badge.text)
      ),
      drawer,
      typeof bodyNode === "string" ? el("pre", { class: "tool-mini-pre" }, bodyNode || "Not published") : bodyNode,
      extraNode
    );
  };

  const auditDomain = async (rawDomain) => {
    const domain = cleanDomainInput(rawDomain);
    const customSel = ($("ed-selector").value || "").trim().toLowerCase().replace(/[^a-z0-9._-]/g, "");
    const statusEl = $("ed-status");

    if (!/^(?=.{3,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i.test(domain)) {
      statusEl.textContent = "Enter a valid domain name (e.g. ncsc.govt.nz or microsoft.com).";
      return;
    }

    $("ed-domain").value = domain;
    try {
      const u = new URL(window.location.href);
      u.searchParams.set("domain", domain);
      window.history.replaceState({}, "", u.toString());
    } catch (_) {}

    const btn = $("ed-run");
    btn.textContent = "⏳ Querying 1.1.1.1...";
    statusEl.textContent = `Querying MX, SPF, DMARC, DKIM, MTA-STS, TLS-RPT, DANE/DNSSEC, BIMI & RBLs for ${domain}...`;

    try {
      const selectors = Array.from(new Set(customSel ? [customSel, ...COMMON_DKIM_SELECTORS] : COMMON_DKIM_SELECTORS));

      const [
        mxRes, aRes, nsRes, dsRes, rootTxt, dmarcTxt,
        mtaStsTxt, tlsRptTxt, bimiTxt, caa, ...dkimResults
      ] = await Promise.all([
        dohFull(domain, "MX"),
        doh(domain, "A"),
        doh(domain, "NS"),
        dohFull(domain, "DS"),
        doh(domain, "TXT"),
        doh(`_dmarc.${domain}`, "TXT"),
        doh(`_mta-sts.${domain}`, "TXT"),
        doh(`_smtp._tls.${domain}`, "TXT"),
        doh(`default._bimi.${domain}`, "TXT"),
        doh(domain, "CAA"),
        ...selectors.map(async (sel) => {
          const vals = await doh(`${sel}._domainkey.${domain}`, "TXT");
          const rec = vals.find((v) => /v=DKIM1|p=/i.test(v));
          if (rec) {
            const keyInfo = estimateDkimBits(rec);
            return { selector: sel, kind: "TXT", record: rec, bits: keyInfo.bits, revoked: keyInfo.revoked, testing: /\bt=y\b/i.test(rec) };
          }
          const cn = await doh(`${sel}._domainkey.${domain}`, "CNAME");
          if (cn.length > 0) return { selector: sel, kind: "CNAME", record: `CNAME → ${cn[0]}`, bits: null, revoked: false, testing: false };
          return null;
        })
      ]);

      const mx = mxRes.answers;
      const isNullMx = mx.length === 1 && /^0\s+\.?$/.test(mx[0].trim());
      const primaryMxHost = (!isNullMx && mx.length > 0)
        ? mx.map((m) => {
            const p = m.trim().split(/\s+/);
            return { prio: Number(p[0]) || 999, host: (p[1] || "").replace(/\.$/, "") };
          }).sort((x, y) => x.prio - y.prio)[0].host
        : "";

      const spfRecords = rootTxt.filter((t) => /^v=spf1\b/i.test(t));
      const spf = spfRecords[0] || "";
      const dmarcRecords = dmarcTxt.filter((t) => /^v=DMARC1\b/i.test(t));
      const dmarc = dmarcRecords[0] || "";
      const mtaSts = mtaStsTxt.find((t) => /^v=STSv1\b/i.test(t)) || "";
      const tlsRpt = tlsRptTxt.find((t) => /^v=TLSRPTv1\b/i.test(t)) || "";
      const bimi = bimiTxt.find((t) => /^v=BIMI1\b/i.test(t)) || "";
      const dkimFound = dkimResults.filter(Boolean);
      const provider = detectMailProvider(mx, isNullMx);

      // Parse DMARC tags
      const dmarcP = (dmarc.match(/\bp\s*=\s*(none|quarantine|reject)/i) || [])[1]?.toLowerCase() || "";
      const dmarcSp = (dmarc.match(/\bsp\s*=\s*(none|quarantine|reject)/i) || [])[1]?.toLowerCase() || "";
      const dmarcAdkim = (dmarc.match(/\badkim\s*=\s*([rs])/i) || [])[1]?.toLowerCase() || "r";
      const dmarcAspf = (dmarc.match(/\baspf\s*=\s*([rs])/i) || [])[1]?.toLowerCase() || "r";
      const dmarcPctRaw = (dmarc.match(/\bpct\s*=\s*(\d+)/i) || [])[1];
      const dmarcPct = dmarcPctRaw !== undefined ? Number(dmarcPctRaw) : 100;
      const dmarcRua = (dmarc.match(/\brua\s*=\s*([^;]+)/i) || [])[1]?.trim() || "";
      const dmarcRuf = (dmarc.match(/\bruf\s*=\s*([^;]+)/i) || [])[1]?.trim() || "";
      const dmarcFo = (dmarc.match(/\bfo\s*=\s*([^;\s]+)/i) || [])[1] || "";
      const dmarcRi = (dmarc.match(/\bri\s*=\s*(\d+)/i) || [])[1] || "";
      const dmarcReporting = parseDmarcReporting(dmarc, domain);

      // Secondary checks: SPF recursion, external rua/ruf auth, DANE TLSA, MX IP resolution & permissive RBLs
      const extReportDomains = Array.from(new Set(
        [...dmarcReporting.rua, ...dmarcReporting.ruf]
          .filter((r) => r.validMailto && r.isExternal && r.targetDomain)
          .map((r) => r.targetDomain)
      )).slice(0, 6);

      const [spfAnalysis, tlsaRecs, mxIps, extRuaAuth] = await Promise.all([
        spf ? countSpfLookups(spf) : Promise.resolve({ count: 0, voidCount: 0, includes: [], hasPtr: false, broadCidrs: [], deadAfterAll: false, hasRedirectWithAll: false, usesAOrMx: false }),
        primaryMxHost ? doh(`_25._tcp.${primaryMxHost}`, "TLSA") : Promise.resolve([]),
        primaryMxHost ? doh(primaryMxHost, "A") : Promise.resolve([]),
        Promise.all(extReportDomains.map(async (ext) => {
          const txts = await doh(`${domain}._report._dmarc.${ext}`, "TXT");
          return { ext, authorized: txts.some((t) => /^v=DMARC1\b/i.test(t)) };
        }))
      ]);
      const extAuthMap = new Map(extRuaAuth.map((x) => [x.ext, x.authorized]));

      const rblIps = Array.from(new Set([...mxIps, ...aRes].filter(isPublicIpv4))).slice(0, 3);
      const rblTasks = [
        checkDnsbl(`${domain}.uribl.spameatingmonkey.net`, "SEM-URIBL", domain),
        checkDnsbl(`${domain}.dbl.nordspam.com`, "Nordspam DBL", domain)
      ];
      for (const ip of rblIps) {
        const rev = ip.split(".").reverse().join(".");
        rblTasks.push(checkDnsbl(`${rev}.dnsbl.dronebl.org`, "DroneBL", ip));
        rblTasks.push(checkDnsbl(`${rev}.bl.spameatingmonkey.net`, "SEM-IP", ip));
        rblTasks.push(checkDnsbl(`${rev}.psbl.surriel.com`, "PSBL", ip));
        rblTasks.push(checkDnsbl(`${rev}.bl.nordspam.com`, "Nordspam IP", ip));
      }
      const rblResults = await Promise.all(rblTasks);
      const rblListed = rblResults.filter((r) => r.state === "listed");

      const isParkedLockedDown = (isNullMx || mx.length === 0) && /v=spf1\s+-all\b/i.test(spf) && dmarcP === "reject";
      const dnssecSigned = dsRes.answers.length > 0 || mxRes.ad || dsRes.ad;

      // Scoring & Hints
      let score = 0;
      const hints = [];
      const addHint = (level, title, detail) => hints.push({ level, title, detail });

      if (isParkedLockedDown) {
        score = 95;
        if (dnssecSigned) score = 100;
        addHint("ok", "Locked-Down Non-Sending / Parked Domain", "This domain explicitly denies mail sending (Null/no MX, SPF `-all`, DMARC `p=reject`). Missing DKIM/MTA-STS is expected and NOT penalized.");
      } else {
        // SPF scoring (30 pts)
        if (spfRecords.length > 1) {
          score += 5;
          addHint("danger", `Multiple SPF Records (${spfRecords.length})`, "RFC 7208 forbids multiple v=spf1 TXT records — causes PermError and breaks SPF authentication. Merge them into one record.");
        } else if (!spf) {
          addHint("danger", "Missing SPF Record", `No v=spf1 record published. Add a TXT record (or "v=spf1 -all" if this domain does not send email).`);
        } else {
          if (/\+all\b/i.test(spf)) {
            addHint("danger", "Dangerous SPF (+all)", "+all allows ANY server on the internet to spoof email from this domain! Change to ~all or -all immediately.");
          } else if (/-all\b/i.test(spf)) {
            score += 30;
            addHint("ok", "SPF Hard Fail (-all)", `Strict SPF enforcement active (${spfAnalysis.count}/10 DNS lookups, ${spfAnalysis.voidCount}/2 void lookups).`);
          } else if (/~all\b/i.test(spf)) {
            score += 24;
            addHint("ok", "SPF SoftFail (~all)", `Good SPF baseline (${spfAnalysis.count}/10 DNS lookups, ${spfAnalysis.voidCount}/2 void lookups). Pair with DMARC p=quarantine/reject.`);
          } else {
            score += 12;
            addHint("warn", "Weak SPF Qualifier", "SPF does not end in -all or ~all (uses ?all or no qualifier).");
          }
          if (spfAnalysis.count > 10) {
            score -= 15;
            addHint("danger", `SPF Exceeds 10 DNS Lookup Limit (${spfAnalysis.count}/10)`, "Exceeding 10 recursive lookups causes SPF PermError failures at receivers. Flatten or prune unused include: mechanisms.");
          } else if (spfAnalysis.count >= 8) {
            addHint("warn", `SPF Approaching Lookup Limit (${spfAnalysis.count}/10)`, "Close to the RFC 7208 cap of 10 DNS lookups — watch before adding more SaaS senders.");
          }
          if (spfAnalysis.voidCount > 2) {
            score -= 10;
            addHint("danger", `SPF Exceeds 2 Void Lookup Limit (${spfAnalysis.voidCount}/2)`, "Too many NXDOMAIN/empty DNS lookups trigger SPF PermError (RFC 7208 §4.6.4). Remove dead include:/exists: targets.");
          } else if (spfAnalysis.voidCount >= 1) {
            addHint("warn", `SPF Void Lookup Detected (${spfAnalysis.voidCount}/2)`, "An included or checked SPF host returned NXDOMAIN/empty — prune stale DNS references before hitting the 2-void limit.");
          }
          if (spfAnalysis.hasPtr) {
            addHint("warn", "Deprecated SPF `ptr` Mechanism", "RFC 7208 strongly discourages `ptr` — it is slow, unreliable, and wastes lookups.");
          }
          if (spfAnalysis.broadCidrs.length > 0) {
            addHint("danger", `Overly Broad SPF CIDR (${spfAnalysis.broadCidrs.join(", ")})`, "Authorizing a massive IP range (/15 or wider) lets unrelated hosts pass SPF for your domain.");
          }
          if (spfAnalysis.deadAfterAll) {
            addHint("warn", "Dead Tokens After SPF `all`", "Mechanisms placed after `-all`/`~all` are never evaluated and should be cleaned up.");
          }
          if (spfAnalysis.hasRedirectWithAll) {
            addHint("warn", "SPF `redirect=` Combined with `all`", "Per RFC 7208, `redirect=` is ignored when an `all` mechanism is present.");
          }
          if (spfAnalysis.usesAOrMx && spfAnalysis.count >= 6) {
            addHint("warn", "SPF Uses `a` / `mx` Lookup Mechanisms", "Consider replacing `a`/`mx` with explicit `ip4:`/`ip6:` ranges if you need headroom under the 10-lookup cap.");
          }
        }

        // DMARC scoring (40 pts)
        if (dmarcRecords.length > 1) {
          score += 5;
          addHint("danger", `Multiple DMARC Records (${dmarcRecords.length})`, "Multiple `v=DMARC1` TXT records at `_dmarc` invalidate DMARC evaluation. Keep only one record.");
        } else if (!dmarc) {
          addHint("danger", "Missing DMARC Record (_dmarc)", `Anyone can spoof From: @${domain} without DMARC enforcement. Start with: v=DMARC1; p=quarantine; rua=mailto:dmarc@${domain}`);
        } else if (dmarcP === "reject") {
          score += 40;
          addHint("ok", "DMARC Enforced (p=reject)", `Strongest anti-spoofing posture (pct=${dmarcPct}%).${dmarcRua ? ` Aggregate reports sent to ${dmarcRua}.` : ""}`);
        } else if (dmarcP === "quarantine") {
          score += 30;
          addHint("ok", "DMARC Quarantine (p=quarantine)", `Unauthorized mail is quarantined (pct=${dmarcPct}%). Consider graduating to p=reject once reports are clean.`);
        } else {
          score += 12;
          addHint("warn", "DMARC Monitoring Only (p=none)", "p=none collects reports but does NOT block spoofed emails. Move to p=quarantine or p=reject.");
        }
        if (dmarc && dmarcPct < 100) {
          addHint("warn", `DMARC Partial Rollout (pct=${dmarcPct}%)`, `Only ${dmarcPct}% of failing mail is subject to p=${dmarcP}; increase to 100 once legitimate senders are aligned.`);
        }
        if (dmarc && dmarcSp === "none" && dmarcP !== "none") {
          addHint("warn", "Subdomain DMARC Weakened (sp=none)", "Subdomains inherit sp=none instead of enforcement.");
        } else if (dmarc && !dmarcSp && dmarcP === "none") {
          addHint("warn", "No Subdomain Policy (`sp=` Missing)", "Explicitly set `sp=reject;` (if subdomains shouldn't send mail) to prevent subdomain spoofing.");
        }
        if (dmarc && (dmarcAspf === "s" || dmarcAdkim === "s")) {
          addHint("warn", `Strict DMARC Alignment (${dmarcAspf === "s" ? "aspf=s " : ""}${dmarcAdkim === "s" ? "adkim=s" : ""})`, "Strict alignment requires an exact domain match — verify subdomains and 3rd-party SaaS senders don't fail alignment.");
        }
        if (dmarc && !dmarcReporting.rua.some((r) => r.validMailto)) {
          addHint("warn", "DMARC Aggregate Reporting Disabled (`rua=` Missing/Invalid)", "Without a valid `rua=mailto:...` target, you have zero visibility into legitimate senders or spoofing attempts.");
        } else if (dmarc) {
          const ruaDesc = dmarcReporting.rua.filter((r) => r.validMailto).map((r) => `${r.address} (${r.provider})`).join(", ");
          addHint("ok", `DMARC Reporting Enabled (${dmarcReporting.rua.filter((r) => r.validMailto).length} aggregate target${dmarcReporting.rua.filter((r) => r.validMailto).length === 1 ? "" : "s"})`, `Reports sent every ${dmarcReporting.riHuman} to: ${ruaDesc}.`);
        }
        const invalidUris = [...dmarcReporting.rua, ...dmarcReporting.ruf].filter((r) => !r.validMailto);
        if (invalidUris.length > 0) {
          addHint("warn", `Invalid DMARC Reporting URI (${invalidUris.length})`, `Non-mailto or malformed reporting URI(s): ${invalidUris.map((r) => r.raw).join(", ")}.`);
        }
        for (const ext of extRuaAuth) {
          if (!ext.authorized) {
            addHint("warn", `External DMARC Report Target Unverified (${ext.ext})`, `No authorization TXT record found at ${domain}._report._dmarc.${ext.ext} — receivers may discard aggregate/forensic reports.`);
          }
        }
        if (dmarc && (dmarcP === "quarantine" || dmarcP === "reject") && dkimFound.length === 0) {
          addHint("warn", "DMARC Enforced Without Detected Common DKIM", "Forwarded mail breaks SPF, so aligned DKIM (or ARC) is critical to prevent false rejects on forwarded messages.");
        }

        // DKIM scoring (15 pts)
        if (dkimFound.length > 0) {
          score += 15;
          addHint("ok", `DKIM Selectors Found (${dkimFound.map((d) => d.selector).join(", ")})`, "Published DKIM records detected (note: verify signing is also enabled in your mail provider portal).");
          for (const d of dkimFound) {
            if (d.revoked) addHint("warn", `DKIM Selector Revoked (${d.selector})`, "Empty `p=` means this selector key is revoked.");
            if (d.testing) addHint("warn", `DKIM Testing Mode (${d.selector})`, "Selector specifies `t=y` (testing mode); receivers may ignore failures.");
            if (d.bits && d.bits < 2048) addHint("warn", `Legacy ${d.bits}-bit DKIM Key (${d.selector})`, "Recommend rotating to a 2048-bit RSA DKIM key for stronger cryptographic assurance.");
          }
        } else {
          addHint("warn", "No Common DKIM Selectors Detected", "None of the standard selectors matched. Enter a custom selector above if your provider uses a non-standard selector.");
        }

        // Transport security (MTA-STS + TLS-RPT = 15 pts)
        if (mtaSts) {
          score += 10;
          addHint("ok", "MTA-STS Published", "Protects inbound SMTP from TLS downgrade & MITM attacks.");
          if (!tlsRpt) addHint("warn", "MTA-STS Without TLS-RPT", "Publish `_smtp._tls` (TLS-RPT) so you receive daily JSON reports on TLS negotiation failures.");
        } else {
          addHint("warn", "No MTA-STS (_mta-sts)", "Consider publishing MTA-STS + TLS-RPT to enforce TLS for inbound mail delivery.");
        }
        if (tlsRpt) score += 5;

        // MX redundancy
        if (mx.length === 1 && !isCloudBalancedProvider(provider)) {
          addHint("warn", "Single Self-Hosted MX Record", "Only 1 MX record detected — consider adding a secondary MX for delivery resilience.");
        }
      }

      // BIMI / DNSSEC / NS / RBL cross-checks
      if (bimi && (dmarcP === "none" || !dmarcP || dmarcPct < 100)) {
        addHint("warn", "BIMI Prerequisites Not Met", "BIMI requires DMARC at `p=quarantine` or `p=reject` with `pct=100` to render in supporting inboxes.");
      }
      if (nsRes.length > 0 && nsRes.length < 2) {
        addHint("warn", `Only ${nsRes.length} Authoritative NS Record`, "Publish at least 2 diverse authoritative nameservers for DNS availability.");
      }
      if (dnssecSigned) {
        addHint("ok", "DNSSEC Signed", tlsaRecs.length ? `DNSSEC active with ${tlsaRecs.length} DANE TLSA record(s) on ${primaryMxHost}.` : "DNSSEC is active — domain is ready for inbound DANE (TLSA) if supported by your mail host.");
      }
      if (rblListed.length > 0) {
        score = Math.max(0, score - 15);
        addHint("danger", `Blocklist Hit (${rblListed.length})`, `Listed on: ${rblListed.map((r) => `${r.label} [${r.target}]`).join(", ")}. Fix the root cause (compromised mailbox/open relay/auth) before requesting delisting.`);
      }

      score = Math.max(0, Math.min(100, score));
      const grade = score >= 90 ? "A+" : score >= 80 ? "A" : score >= 68 ? "B" : score >= 52 ? "C" : score >= 35 ? "D" : "F";
      const gradeCls = score >= 80 ? "grade-a" : score >= 60 ? "grade-b" : score >= 40 ? "grade-c" : "grade-f";

      $("ed-grade").textContent = grade;
      $("ed-grade").className = `dns-grade-badge ${gradeCls}`;
      $("ed-domain-title").textContent = domain;
      $("ed-pivot-intel").href = `/tools/ip-domain/?q=${encodeURIComponent(domain)}`;

      const { el, replace } = window.SecDOM;
      replace($("ed-summary-tags"),
        el("span", { class: "badge badge-cyan" }, `📬 ${provider}`),
        el("span", { class: `badge ${spf && spfAnalysis.count <= 10 && spfAnalysis.voidCount <= 2 ? "badge-accent" : "badge-danger"}` }, `SPF: ${spf ? `${spfAnalysis.count}/10` : "Missing"}`),
        el("span", { class: `badge ${dmarcP === "reject" || dmarcP === "quarantine" ? "badge-accent" : dmarc ? "badge-warn" : "badge-danger"}` }, `DMARC: ${dmarcP ? `p=${dmarcP}` : "Missing"}`),
        dmarc ? el("span", { class: `badge ${dmarcReporting.enabled ? "badge-accent" : "badge-warn"}` }, dmarcReporting.enabled ? `Reports: Enabled (${dmarcReporting.rua.filter((r) => r.validMailto).length + dmarcReporting.ruf.filter((r) => r.validMailto).length})` : "Reports: Disabled") : null,
        el("span", { class: `badge ${dkimFound.length ? "badge-accent" : isParkedLockedDown ? "badge-muted" : "badge-muted"}` }, `DKIM: ${dkimFound.length ? `${dkimFound.length} selector(s)` : isParkedLockedDown ? "N/A (parked)" : "Not found"}`),
        el("span", { class: `badge ${mtaSts ? "badge-accent" : "badge-muted"}` }, `MTA-STS: ${mtaSts ? "Yes" : "No"}`),
        el("span", { class: `badge ${dnssecSigned ? "badge-accent" : "badge-muted"}` }, `DNSSEC: ${dnssecSigned ? "Signed" : "Unsigned"}`),
        bimi ? el("span", { class: "badge badge-cyan" }, "BIMI: Yes") : null,
        rblListed.length > 0 ? el("span", { class: "badge badge-danger" }, `RBL: ${rblListed.length} hit(s)`) : null
      );

      // DMARC Alignment & Pass Logic summary box
      const alignBox = el("div", { class: "dns-alignment-box" },
        el("div", { style: "margin-bottom:0.25rem;" },
          el("strong", null, "How DMARC evaluates this domain: "),
          "DMARC passes if ",
          el("strong", null, "EITHER SPF OR DKIM"),
          " passes ",
          el("em", null, "and"),
          " aligns with the visible Header ",
          el("code", null, "From:"),
          " domain — it does ",
          el("strong", null, "not"),
          " require both to pass."
        ),
        dmarc
          ? el("div", { class: "mono metric-dim", style: "font-size:0.74rem;" },
              `Active modes: p=${dmarcP || "?"} · sp=${dmarcSp || `inherits (${dmarcP || "?"})`} · pct=${dmarcPct}% · adkim=${dmarcAdkim} (${dmarcAdkim === "s" ? "Strict exact match" : "Relaxed subdomains OK"}) · aspf=${dmarcAspf} (${dmarcAspf === "s" ? "Strict exact match" : "Relaxed subdomains OK"})${dmarcFo ? ` · fo=${dmarcFo}` : ""}${dmarcRi ? ` · ri=${dmarcRi}s` : ""}`
            )
          : el("div", { class: "mono metric-dim", style: "font-size:0.74rem;" }, "No DMARC record published — receivers cannot enforce SPF/DKIM alignment.")
      );

      replace($("ed-hints"), alignBox, ...hints.map((h) => {
        const icon = h.level === "danger" ? "🔴" : h.level === "warn" ? "⚠" : "✓";
        return el("div", { class: `hint-item hint-${h.level}` },
          el("strong", null, `${icon} ${h.title}`),
          el("span", null, h.detail)
        );
      }));

      // Build Blocklist / RBL card with on-demand /api/intel check
      const intelOut = el("div", { class: "dns-intel-results is-hidden" });
      const intelBtn = el("button", {
        type: "button",
        class: "mini-tab",
        title: "Opt-in: queries same-origin /api/intel for URLhaus, ThreatFox, VirusTotal, OTX & URLScan"
      }, "🔎 Check Threat Feeds (/api/intel)");
      intelBtn.addEventListener("click", async () => {
        intelBtn.disabled = true;
        intelBtn.textContent = "⏳ Checking...";
        intelOut.classList.remove("is-hidden");
        replace(intelOut, el("div", { class: "metric-dim mono" }, `Querying /api/intel?q=${domain}...`));
        try {
          const r = await fetch(`/api/intel?q=${encodeURIComponent(domain)}`, { headers: { Accept: "application/json" } });
          if (!r.ok) {
            replace(intelOut, el("div", { class: "metric-dim mono" }, `Threat feed proxy returned HTTP ${r.status}. Use the direct links below.`));
            return;
          }
          const d = await r.json();
          const tags = Array.isArray(d.tags) ? d.tags : [];
          const srcs = Array.isArray(d.sources) ? d.sources : [];
          const deg = Array.isArray(d.degraded) ? d.degraded : [];
          replace(intelOut,
            el("div", { style: "display:flex; flex-wrap:wrap; gap:0.35rem; margin-bottom:0.35rem;" },
              ...(tags.length
                ? tags.map((t) => el("span", { class: `badge ${t.tone === "danger" ? "badge-danger" : t.tone === "warn" ? "badge-warn" : t.tone === "ok" ? "badge-accent" : "badge-cyan"}` }, t.label))
                : [el("span", { class: "badge badge-accent" }, "No threat-feed alerts reported")])
            ),
            el("div", { class: "metric-dim mono", style: "font-size:0.72rem;" },
              `Sources: ${srcs.join(", ") || "None"}${deg.length ? ` · Unavailable: ${deg.join(", ")}` : ""}`
            )
          );
        } catch (_) {
          replace(intelOut, el("div", { class: "metric-dim mono" }, "Could not reach /api/intel. Use the direct links below."));
        } finally {
          intelBtn.disabled = false;
          intelBtn.textContent = "🔎 Check Threat Feeds (/api/intel)";
        }
      });

      const dEnc = encodeURIComponent(domain);
      const rblBody = el("div", null,
        el("div", { class: "metric-dim", style: "font-size:0.74rem; margin-bottom:0.35rem;" },
          "Live DNSBL checks run via public DoH (1.1.1.1). Open-resolver refusal codes (e.g. 127.255.255.254) are shown cleanly — never as false listings."
        ),
        el("div", { class: "dns-rbl-grid" }, ...rblResults.map((r) => {
          const bCls = r.state === "listed" ? "badge-danger" : r.state === "clean" ? "badge-accent" : "badge-muted";
          const bTxt = r.state === "listed" ? r.detail : r.state === "clean" ? "Clean" : r.detail;
          return el("div", { class: "dns-rbl-row" },
            el("span", { class: "mono" }, el("strong", null, r.label), " ", el("span", { class: "metric-dim" }, `(${r.target})`)),
            el("span", { class: `badge ${bCls}` }, bTxt)
          );
        })),
        el("div", { style: "display:flex; flex-wrap:wrap; gap:0.4rem; margin-top:0.65rem; align-items:center;" },
          intelBtn,
          el("a", { class: "mini-tab", href: `https://mxtoolbox.com/SuperTool.aspx?action=blacklist%3a${dEnc}&run=toolpage`, target: "_blank", rel: "noopener noreferrer" }, "MXToolbox Blacklists ↗"),
          el("a", { class: "mini-tab", href: `https://check.spamhaus.org/listed/?searchterm=${dEnc}`, target: "_blank", rel: "noopener noreferrer" }, "Spamhaus ↗"),
          el("a", { class: "mini-tab", href: `https://talosintelligence.com/reputation_center/lookup?search=${dEnc}`, target: "_blank", rel: "noopener noreferrer" }, "Cisco Talos ↗")
        ),
        intelOut
      );

      const dkimText = dkimFound.map((d) => {
        const metaBits = [d.kind];
        if (d.bits) metaBits.push(`~${d.bits}-bit RSA`);
        if (d.revoked) metaBits.push("REVOKED");
        if (d.testing) metaBits.push("t=y TESTING");
        return `[${d.selector}._domainkey · ${metaBits.join(" · ")}]\n${d.record}`;
      }).join("\n\n");

      const spfText = spfRecords.join("\n\n") +
        (spfAnalysis.includes.length ? `\n\nIncludes: ${spfAnalysis.includes.join(", ")}` : "") +
        (spf ? `\nVoid lookups: ${spfAnalysis.voidCount}/2` : "");

      const dmarcMeta = dmarc
        ? `${dmarc}\n\nAlignment: adkim=${dmarcAdkim} (${dmarcAdkim === "s" ? "Strict" : "Relaxed"}) · aspf=${dmarcAspf} (${dmarcAspf === "s" ? "Strict" : "Relaxed"}) · pct=${dmarcPct}%`
        : "";

      const renderReportTargets = (items) => {
        if (!items.length) return el("div", { class: "metric-dim mono", style: "font-size:0.74rem;" }, "None configured");
        return el("div", { class: "dns-rbl-grid" }, ...items.map((r) => {
          const authState = !r.validMailto
            ? { cls: "badge-danger", txt: "Invalid URI" }
            : !r.isExternal
              ? { cls: "badge-cyan", txt: "Internal" }
              : extAuthMap.get(r.targetDomain)
                ? { cls: "badge-accent", txt: "✓ Authorized" }
                : { cls: "badge-warn", txt: "⚠ Missing _report._dmarc" };
          return el("div", { class: "dns-rbl-row" },
            el("span", { class: "mono", style: "word-break:break-all;" },
              el("strong", null, r.address),
              r.sizeLimit ? el("span", { class: "metric-dim" }, ` (max ${r.sizeLimit})`) : null
            ),
            el("span", { style: "display:inline-flex; gap:0.3rem; flex-wrap:wrap; align-items:center;" },
              el("span", { class: "badge badge-muted" }, r.provider),
              el("span", { class: `badge ${authState.cls}` }, authState.txt)
            )
          );
        }));
      };

      const dmarcReportingPanel = dmarc
        ? el("div", { class: "dns-dmarc-reporting" },
            el("div", { style: "display:flex; align-items:center; justify-content:space-between; gap:0.4rem; flex-wrap:wrap; margin-bottom:0.4rem;" },
              el("strong", { style: "font-size:0.8rem;" }, "DMARC Reporting Configuration"),
              el("span", { class: `badge ${dmarcReporting.enabled ? "badge-accent" : "badge-warn"}` }, dmarcReporting.enabled ? "Reporting Enabled" : "Reporting Disabled")
            ),
            el("div", { class: "dns-report-group" },
              el("div", { class: "mono metric-dim", style: "font-size:0.71rem;" }, `AGGREGATE REPORTS (rua=) · Interval: ${dmarcReporting.riHuman}`),
              renderReportTargets(dmarcReporting.rua)
            ),
            el("div", { class: "dns-report-group", style: "margin-top:0.5rem;" },
              el("div", { class: "mono metric-dim", style: "font-size:0.71rem;" }, `FORENSIC REPORTS (ruf=) · Trigger: ${dmarcReporting.foHuman} · Format: ${dmarcReporting.rf}`),
              renderReportTargets(dmarcReporting.ruf),
              dmarcReporting.ruf.length > 0
                ? el("div", { class: "metric-dim", style: "font-size:0.71rem; margin-top:0.25rem;" }, "Note: Major receivers (Gmail, Microsoft, Yahoo) rarely send forensic failure reports due to privacy.")
                : null
            )
          )
        : null;

      const rblBadge = rblListed.length > 0
        ? { text: `${rblListed.length} listed`, cls: "badge-danger" }
        : { text: `${rblResults.filter((r) => r.state === "clean").length}/${rblResults.length} clean`, cls: "badge-accent" };

      replace($("ed-records"),
        makeCard("MX Records", { text: isNullMx ? "Null MX (0 .)" : `${mx.length} record(s)`, cls: mx.length ? "badge-cyan" : "badge-muted" }, mx.join("\n"), "mx"),
        makeCard("SPF (TXT)", { text: spf ? `${spfAnalysis.count}/10 · ${spfAnalysis.voidCount}/2 void` : "Missing", cls: spf && spfAnalysis.count <= 10 && spfAnalysis.voidCount <= 2 ? "badge-accent" : "badge-danger" }, spfText, "spf"),
        makeCard("DMARC (_dmarc)", { text: dmarcP ? `p=${dmarcP}` : "Missing", cls: dmarcP === "reject" || dmarcP === "quarantine" ? "badge-accent" : dmarc ? "badge-warn" : "badge-danger" }, dmarcMeta, "dmarc", dmarcReportingPanel),
        makeCard("DKIM Selectors", { text: dkimFound.length ? `${dkimFound.length} found` : "None matched", cls: dkimFound.length ? "badge-accent" : "badge-muted" }, dkimText, "dkim"),
        makeCard("MTA-STS & TLS-RPT", { text: mtaSts ? "Configured" : "Not set", cls: mtaSts ? "badge-accent" : "badge-muted" }, [mtaSts ? `_mta-sts: ${mtaSts}` : "_mta-sts: (not set)", tlsRpt ? `_smtp._tls: ${tlsRpt}` : "_smtp._tls: (not set)"].join("\n"), "mtasts"),
        makeCard("DANE, DNSSEC & NS", { text: dnssecSigned ? (tlsaRecs.length ? "DNSSEC + DANE" : "DNSSEC Signed") : "Unsigned", cls: dnssecSigned ? "badge-accent" : "badge-muted" }, [
          `DNSSEC: ${dnssecSigned ? "Signed (DS/AD verified)" : "Not signed"}`,
          primaryMxHost ? `TLSA (_25._tcp.${primaryMxHost}): ${tlsaRecs.length ? tlsaRecs.join(" | ") : "Not published"}` : "TLSA: (no active MX)",
          `NS (${nsRes.length}): ${nsRes.join(", ") || "None"}`
        ].join("\n"), "dane"),
        makeCard("BIMI & CAA", { text: bimi || caa.length ? "Present" : "Not set", cls: bimi || caa.length ? "badge-cyan" : "badge-muted" }, [bimi ? `BIMI: ${bimi}` : "BIMI: (not set)", caa.length ? `CAA:\n${caa.join("\n")}` : "CAA: (not set)"].join("\n\n"), "bimi"),
        makeCard("Blocklists (RBL) & Reputation", rblBadge, rblBody, "rbl")
      );

      statusEl.textContent = `Completed deep DNS & RBL audit for ${domain} via Cloudflare 1.1.1.1 DoH.`;
      $("ed-results").classList.remove("is-hidden");
    } finally {
      btn.textContent = "🛡 Audit Domain";
    }
  };

  $("ed-run").addEventListener("click", () => auditDomain($("ed-domain").value));
  $("ed-domain").addEventListener("keydown", (e) => { if (e.key === "Enter") auditDomain($("ed-domain").value); });
  $("ed-selector").addEventListener("keydown", (e) => { if (e.key === "Enter") auditDomain($("ed-domain").value); });
  document.querySelectorAll("[data-demo-domain]").forEach((b) => {
    b.addEventListener("click", () => auditDomain(b.dataset.demoDomain));
  });
  $("ed-share").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(window.location.href);
      const b = $("ed-share");
      const orig = b.textContent;
      b.textContent = "✓ Copied!";
      setTimeout(() => { b.textContent = orig; }, 1600);
    } catch (_) {}
  });

  const params = new URLSearchParams(window.location.search);
  if (params.get("domain")) {
    auditDomain(params.get("domain"));
  }
})();
