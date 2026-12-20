(() => {
  const $ = (id) => document.getElementById(id);
  const shell = $("tool-ip-domain");
  if (!shell) return;

  const PROXY_BASE = "/api";
  const CACHE_KEY = "secnotes-intel-cache-v2";
  const CACHE_MAX_ENTRIES = 20;

  const esc = (s) =>
    String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const safeHref = (u) => {
    const s = String(u || "").trim();
    return /^(https?:\/\/|\/)/i.test(s) ? s : "#";
  };
  const escKql = (s) => String(s || "").replace(/\\/g, "\\\\").replace(/"/g, '\\"');

  let lastResult = null;
  let kqlPlatform = "xdr";
  let kqlTenant = "single";
  let lastKql = "";

  // ============================================================================
  // Compact Pure-JS MD5 (RFC 1321) + Web Crypto SHA-1 / SHA-256 (100% Local)
  // ============================================================================
  const md5Bytes = (bytes) => {
    const len = bytes.length;
    const words = [];
    for (let i = 0; i < len; i++) {
      words[i >> 2] = (words[i >> 2] || 0) | (bytes[i] << ((i % 4) * 8));
    }
    words[len >> 2] = (words[len >> 2] || 0) | (0x80 << ((len % 4) * 8));
    const totalWords = (((len + 8) >>> 6) + 1) * 16;
    while (words.length < totalWords) words.push(0);
    const bitLen = len * 8;
    words[totalWords - 2] = bitLen >>> 0;
    words[totalWords - 1] = Math.floor(bitLen / 0x100000000) >>> 0;

    const add = (x, y) => (x + y) >>> 0;
    const rol = (v, s) => ((v << s) | (v >>> (32 - s))) >>> 0;
    const S = [
      7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
      5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
      4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
      6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21
    ];
    const K = new Uint32Array(64);
    for (let i = 0; i < 64; i++) K[i] = Math.floor(Math.abs(Math.sin(i + 1)) * 0x100000000) >>> 0;

    let a0 = 0x67452301, b0 = 0xefcdab89, c0 = 0x98badcfe, d0 = 0x10325476;
    for (let off = 0; off < words.length; off += 16) {
      let A = a0, B = b0, C = c0, D = d0;
      for (let i = 0; i < 64; i++) {
        let F, g;
        if (i < 16) { F = (B & C) | (~B & D); g = i; }
        else if (i < 32) { F = (D & B) | (~D & C); g = (5 * i + 1) % 16; }
        else if (i < 48) { F = B ^ C ^ D; g = (3 * i + 5) % 16; }
        else { F = C ^ (B | ~D); g = (7 * i) % 16; }
        const tmp = D;
        D = C;
        C = B;
        B = add(B, rol(add(add(A, F >>> 0), add(K[i], words[off + g] || 0)), S[i]));
        A = tmp;
      }
      a0 = add(a0, A); b0 = add(b0, B); c0 = add(c0, C); d0 = add(d0, D);
    }
    const toHexLE = (n) => {
      let s = "";
      for (let i = 0; i < 4; i++) s += ((n >>> (i * 8)) & 0xff).toString(16).padStart(2, "0");
      return s;
    };
    return toHexLE(a0) + toHexLE(b0) + toHexLE(c0) + toHexLE(d0);
  };

  const toHex = (buf) => Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, "0")).join("");

  const formatBytes = (n) => {
    if (typeof n !== "number" || Number.isNaN(n)) return "";
    if (n < 1024) return `${n} B`;
    if (n < 1048576) return `${(n / 1024).toFixed(1)} KB`;
    return `${(n / 1048576).toFixed(2)} MB`;
  };

  const formatAge = (iso) => {
    if (!iso) return "";
    const ms = Date.now() - Date.parse(iso);
    if (Number.isNaN(ms) || ms < 0) return "just now";
    const mins = Math.floor(ms / 60000);
    if (mins < 1) return "just now";
    if (mins < 60) return `${mins}m ago`;
    const hrs = Math.floor(mins / 60);
    if (hrs < 24) return `${hrs}h ${mins % 60}m ago`;
    return `${Math.floor(hrs / 24)}d ago`;
  };

  // ============================================================================
  // Non-Secret Local Metadata Cache (clears on browser reset)
  // ============================================================================
  const readLocalCache = () => {
    try {
      const parsed = JSON.parse(localStorage.getItem(CACHE_KEY) || "{}");
      return parsed && typeof parsed === "object" ? parsed : {};
    } catch (_) {
      return {};
    }
  };

  const writeLocalCache = (key, data) => {
    try {
      const store = readLocalCache();
      store[key] = { savedAt: new Date().toISOString(), data };
      const entries = Object.entries(store).sort((a, b) => Date.parse(b[1].savedAt || 0) - Date.parse(a[1].savedAt || 0));
      const trimmed = Object.fromEntries(entries.slice(0, CACHE_MAX_ENTRIES));
      localStorage.setItem(CACHE_KEY, JSON.stringify(trimmed));
      renderRecentChips();
    } catch (_) {}
  };

  const renderRecentChips = () => {
    const wrap = $("id-recent-wrap");
    if (!wrap) return;
    const store = readLocalCache();
    const entries = Object.entries(store)
      .sort((a, b) => Date.parse(b[1].savedAt || 0) - Date.parse(a[1].savedAt || 0))
      .slice(0, 6);
    if (!entries.length) {
      wrap.classList.add("is-hidden");
      return;
    }
    const { el, replace } = window.SecDOM;
    wrap.classList.remove("is-hidden");
    const clr = el("button", {
      type: "button",
      id: "id-clear-cache",
      class: "mini-tab",
      title: "Clear local lookup cache",
      onClick: () => {
        try { localStorage.removeItem(CACHE_KEY); } catch (_) {}
        renderRecentChips();
      }
    }, "✕ Clear");
    replace(wrap,
      el("span", { class: "metric-dim mono" }, "Recent:"),
      ...entries.map(([k, v]) => {
        const label = k.length > 26 ? `${k.slice(0, 14)}…${k.slice(-8)}` : k;
        return el("button", {
          type: "button",
          class: "mini-tab",
          title: `Cached ${formatAge(v.savedAt)}`,
          onClick: () => runLookup(k, false)
        }, label);
      }),
      clr
    );
  };

  const fetchJsonTimeout = async (url, ms = 11000) => {
    const controller = typeof AbortController !== "undefined" ? new AbortController() : null;
    const timer = controller ? setTimeout(() => controller.abort(), ms) : null;
    try {
      const res = await fetch(url, { signal: controller ? controller.signal : undefined });
      const data = await res.json().catch(() => null);
      return { ok: res.ok, status: res.status, data };
    } catch (_) {
      return { ok: false, status: 0, data: null };
    } finally {
      if (timer) clearTimeout(timer);
    }
  };

  // Fail-safe browser fallback if Cloudflare Worker is ever unreachable
  const fallbackClientLookup = async (raw) => {
    const trimmed = String(raw || "").trim()
      .replace(/^hxxps:\/\//i, "https://")
      .replace(/^hxxp:\/\//i, "http://")
      .replace(/\[\.\]/g, ".")
      .replace(/\(\.\)/g, ".");

    const hexOnly = trimmed.replace(/\s+/g, "").toLowerCase();
    if (/^[a-f0-9]{64}$|^[a-f0-9]{40}$|^[a-f0-9]{32}$/.test(hexOnly)) {
      const algo = hexOnly.length === 64 ? "SHA-256" : hexOnly.length === 40 ? "SHA-1" : "MD5";
      const enc = encodeURIComponent(hexOnly);
      const algoPrefix = algo.toLowerCase().replace("-", "");
      const mbQ = encodeURIComponent(`${algoPrefix}:${hexOnly}`);
      return {
        query: hexOnly,
        type: "hash",
        hashAlgo: algo,
        cachedAt: new Date().toISOString(),
        cacheHit: false,
        tags: [
          { label: `🔑 ${algo} Hash`, tone: "cyan", detail: "Local fallback mode" },
          { label: "⚠ Worker Unreachable — Use External Links", tone: "warn", detail: "Cloudflare Worker offline; external sandbox/AV links & KQL sweep remain available." }
        ],
        sources: [],
        degraded: ["Live Worker Proxy"],
        sourceStatus: {
          virustotal: { name: "VirusTotal", status: "degraded", note: "Worker offline — open directly on VirusTotal.", fallbackUrl: `https://www.virustotal.com/gui/file/${enc}` },
          malwarebazaar: { name: "MalwareBazaar", status: "degraded", note: "Worker offline — open directly on MalwareBazaar.", fallbackUrl: `https://bazaar.abuse.ch/browse.php?search=${mbQ}` }
        },
        externalLinks: [
          { id: "virustotal", name: "VirusTotal", url: `https://www.virustotal.com/gui/file/${enc}`, kind: "Multi-AV" },
          { id: "malwarebazaar", name: "MalwareBazaar", url: `https://bazaar.abuse.ch/browse.php?search=${mbQ}`, kind: "Samples" },
          { id: "metadefender", name: "MetaDefender", url: `https://metadefender.opswat.com/results/file/${enc}/hash/overview`, kind: "Multi-AV" },
          { id: "joesandbox", name: "Joe Sandbox", url: `https://www.joesandbox.com/search?q=${enc}`, kind: "Sandbox" },
          { id: "hybridanalysis", name: "Hybrid Analysis", url: `https://www.hybrid-analysis.com/search?query=${enc}`, kind: "Sandbox" },
          { id: "anyrun", name: "ANY.RUN", url: `https://app.any.run/submissions/?query=${encodeURIComponent(`#filehash:${hexOnly}`)}`, kind: "Sandbox" }
        ]
      };
    }

    const cleaned = trimmed.replace(/^https?:\/\//i, "").split("/")[0].replace(/:\d+$/, "").replace(/\.$/, "").toLowerCase();
    const isIp = /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/.test(cleaned);
    const doh = async (name, type) => {
      const r = await fetchJsonTimeout(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}`, 4500);
      return r.ok && r.data && Array.isArray(r.data.Answer) ? r.data.Answer.map((a) => String(a.data || "").trim()) : [];
    };
    const [aRecs, mxRecs, rdapRes] = await Promise.all([
      isIp ? Promise.resolve([]) : doh(cleaned, "A"),
      isIp ? Promise.resolve([]) : doh(cleaned, "MX"),
      fetchJsonTimeout(isIp ? `https://rdap.org/ip/${encodeURIComponent(cleaned)}` : `https://rdap.org/domain/${encodeURIComponent(cleaned)}`, 5000)
    ]);
    const rdapData = rdapRes.ok ? rdapRes.data : null;
    const regEv = rdapData && Array.isArray(rdapData.events)
      ? rdapData.events.find((e) => String(e.eventAction || "").toLowerCase() === "registration")
      : null;
    const created = regEv ? regEv.eventDate : "";
    const ageDays = created ? Math.max(0, Math.floor((Date.now() - Date.parse(created)) / 86400000)) : null;
    const tags = [{ label: "⚠ Fallback Mode (Worker Offline)", tone: "warn", detail: "Showing direct DoH + RDAP + KQL sweep" }];
    if (ageDays !== null) {
      tags.push({
        label: ageDays < 30 ? `🍼 Newly Registered (${ageDays}d old)` : ageDays < 90 ? `⚠ Young Domain (${ageDays}d old)` : `🏛 Established (${(ageDays / 365.25).toFixed(1)} yrs)`,
        tone: ageDays < 30 ? "danger" : ageDays < 90 ? "warn" : "cyan",
        detail: `Created ${created.slice(0, 10)}`
      });
    }
    if (rdapData?.country) tags.push({ label: `🌍 ${rdapData.country}`, tone: "cyan", detail: "RDAP country" });
    const enc = encodeURIComponent(cleaned);
    const isUrlInput = /^https?:\/\//i.test(trimmed);
    let vtDomUrl = `https://www.virustotal.com/gui/domain/${enc}`;
    if (isUrlInput && typeof crypto !== "undefined" && crypto.subtle) {
      try {
        const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(trimmed));
        vtDomUrl = `https://www.virustotal.com/gui/url/${toHex(digest)}`;
      } catch (_) {}
    }
    return {
      query: cleaned,
      type: isIp ? "ip" : "domain",
      hostname: cleaned,
      cachedAt: new Date().toISOString(),
      cacheHit: false,
      tags,
      sources: ["Cloudflare DoH", rdapData ? "RDAP" : ""].filter(Boolean),
      degraded: ["Live Worker Proxy"],
      sourceStatus: {},
      externalLinks: isIp
        ? [
            { id: "ipinfo", name: "IPinfo", url: `https://ipinfo.io/${enc}`, kind: "Geo / ASN" },
            { id: "abuseipdb", name: "AbuseIPDB", url: `https://www.abuseipdb.com/check/${enc}`, kind: "Reputation" },
            { id: "virustotal", name: "VirusTotal", url: `https://www.virustotal.com/gui/ip-address/${enc}`, kind: "Multi-Engine" },
            { id: "greynoise", name: "GreyNoise", url: `https://viz.greynoise.io/ip/${enc}`, kind: "Scanner" },
            { id: "shodan", name: "Shodan", url: `https://www.shodan.io/host/${enc}`, kind: "Ports" },
            { id: "otx", name: "AlienVault OTX", url: `https://otx.alienvault.com/indicator/${cleaned.includes(":") ? "IPv6" : "IPv4"}/${enc}`, kind: "Threat Intel" }
          ]
        : [
            { id: "virustotal", name: "VirusTotal", url: vtDomUrl, kind: "Multi-Engine" },
            { id: "urlscan", name: "URLScan.io", url: `https://urlscan.io/search/#domain:${enc}`, kind: "Screenshots" },
            { id: "otx", name: "AlienVault OTX", url: `https://otx.alienvault.com/indicator/domain/${enc}`, kind: "Threat Intel" },
            { id: "shodan", name: "Shodan", url: `https://www.shodan.io/search?query=${encodeURIComponent(`hostname:${cleaned}`)}`, kind: "Exposed Hosts" },
            { id: "crtsh", name: "crt.sh CT", url: `https://crt.sh/?q=${enc}`, kind: "Certificates" }
          ],
      dns: { a: aRecs, aaaa: [], mx: mxRecs, ptr: [] },
      rdap: rdapData ? { name: rdapData.name || "", country: rdapData.country || "", created, ageDays, handle: rdapData.handle || "" } : null
    };
  };

  // ============================================================================
  // Defender XDR / Sentinel Sweep KQL (Single or Multi-Tenant)
  // ============================================================================
  const buildSweepKql = (data, platform, tenantMode) => {
    if (!data || !data.query) return "";
    const ts = platform === "sentinel" ? "TimeGenerated" : "Timestamp";
    const tenantCol = tenantMode === "multi"
      ? (platform === "sentinel" ? "TenantId, " : "TenantName = column_ifexists(\"TenantName\", column_ifexists(\"TenantId\", \"\")), ")
      : "";
    const q = escKql(data.query);
    const platLabel = `${platform === "sentinel" ? "Microsoft Sentinel" : "Defender XDR"}${tenantMode === "multi" ? " (Multi-Tenant)" : ""}`;

    if (data.type === "hash") {
      const col = data.hashAlgo === "MD5" ? "MD5" : data.hashAlgo === "SHA-1" ? "SHA1" : "SHA256";
      const initCol = `InitiatingProcess${col}`;
      return [
        `// ${platLabel} File Hash Sweep (${data.hashAlgo}) for ${data.query}`,
        `let Lookback = 30d;`,
        `let TargetHash = "${q}";`,
        `union`,
        `(\n    DeviceProcessEvents\n    | where ${ts} > ago(Lookback)\n    | where ${col} =~ TargetHash or ${initCol} =~ TargetHash\n    | project EventTime = ${ts}, ${tenantCol}Source = "DeviceProcessEvents", Entity = DeviceName, Detail = strcat(FileName, " | Parent: ", InitiatingProcessFileName, " | Cmd: ", substring(ProcessCommandLine, 0, 180))\n),`,
        `(\n    DeviceFileEvents\n    | where ${ts} > ago(Lookback)\n    | where ${col} =~ TargetHash\n    | project EventTime = ${ts}, ${tenantCol}Source = "DeviceFileEvents", Entity = DeviceName, Detail = strcat(ActionType, " | ", FolderPath, "\\\\", FileName)\n),`,
        `(\n    DeviceImageLoadEvents\n    | where ${ts} > ago(Lookback)\n    | where ${col} =~ TargetHash\n    | project EventTime = ${ts}, ${tenantCol}Source = "DeviceImageLoadEvents", Entity = DeviceName, Detail = strcat("Loaded: ", FileName, " into ", InitiatingProcessFileName)\n),`,
        `(\n    EmailAttachmentInfo\n    | where ${ts} > ago(Lookback)\n    | where SHA256 =~ TargetHash\n    | project EventTime = ${ts}, ${tenantCol}Source = "EmailAttachmentInfo", Entity = RecipientEmailAddress, Detail = strcat("Attachment: ", FileName, " | From: ", SenderFromAddress)\n)`,
        `| order by EventTime desc`
      ].join("\n");
    }

    if (data.type === "ip") {
      return [
        `// ${platLabel} IP Sweep for ${data.query}`,
        `let Lookback = 30d;`,
        `let TargetIP = "${q}";`,
        `union`,
        `(\n    DeviceNetworkEvents\n    | where ${ts} > ago(Lookback)\n    | where RemoteIP == TargetIP\n    | project EventTime = ${ts}, ${tenantCol}Source = "DeviceNetworkEvents", Entity = DeviceName, Detail = strcat(InitiatingProcessFileName, " -> ", RemoteIP, ":", RemotePort, " ", RemoteUrl)\n),`,
        `(\n    EmailEvents\n    | where ${ts} > ago(Lookback)\n    | where SenderIPv4 == TargetIP\n    | project EventTime = ${ts}, ${tenantCol}Source = "EmailEvents", Entity = RecipientEmailAddress, Detail = strcat("From: ", SenderFromAddress, " | Subj: ", Subject)\n),`,
        `(\n    AADSignInEventsBeta\n    | where ${ts} > ago(Lookback)\n    | where IPAddress == TargetIP\n    | project EventTime = ${ts}, ${tenantCol}Source = "EntraSignIn", Entity = AccountUpn, Detail = strcat("App: ", Application, " | ErrorCode: ", ErrorCode)\n)`,
        `| order by EventTime desc`
      ].join("\n");
    }

    const dom = escKql(data.hostname || data.query);
    const extraIps = (data.dns && Array.isArray(data.dns.a) ? data.dns.a : []).slice(0, 6);
    return [
      `// ${platLabel} ${data.type === "url" ? "URL / Domain" : "Domain"} Sweep for ${data.query}`,
      `let Lookback = 30d;`,
      `let TargetDomain = "${dom}";`,
      data.type === "url" ? `let TargetUrl = "${q}";` : "",
      extraIps.length ? `let ResolvedIPs = dynamic([${extraIps.map((i) => `"${escKql(i)}"`).join(", ")}]);` : "",
      `union`,
      `(\n    DeviceNetworkEvents\n    | where ${ts} > ago(Lookback)\n    | where RemoteUrl has TargetDomain${data.type === "url" ? " or RemoteUrl has TargetUrl" : ""}${extraIps.length ? " or RemoteIP in (ResolvedIPs)" : ""}\n    | project EventTime = ${ts}, ${tenantCol}Source = "DeviceNetworkEvents", Entity = DeviceName, Detail = strcat(InitiatingProcessFileName, " -> ", RemoteUrl, " (", RemoteIP, ")")\n),`,
      `(\n    UrlClickEvents\n    | where ${ts} > ago(Lookback)\n    | where Url has TargetDomain${data.type === "url" ? " or Url has TargetUrl" : ""}\n    | project EventTime = ${ts}, ${tenantCol}Source = "UrlClickEvents", Entity = AccountUpn, Detail = strcat(ActionType, " -> ", Url)\n),`,
      `(\n    EmailEvents\n    | where ${ts} > ago(Lookback)\n    | where SenderFromDomain =~ TargetDomain or SenderMailFromDomain =~ TargetDomain\n    | project EventTime = ${ts}, ${tenantCol}Source = "EmailEvents", Entity = RecipientEmailAddress, Detail = strcat("From: ", SenderFromAddress, " | Subj: ", Subject)\n)`,
      `| order by EventTime desc`
    ].filter(Boolean).join("\n");
  };

  const renderKql = () => {
    lastKql = buildSweepKql(lastResult, kqlPlatform, kqlTenant);
    $("id-kql").textContent = lastKql;
  };

  // ============================================================================
  // Render Unified Triage Results
  // ============================================================================
  const renderResult = (data) => {
    lastResult = data;
    const typeLabel = data.type === "hash"
      ? `${data.hashAlgo || "FILE"} HASH`
      : data.type === "url"
        ? "URL"
        : data.type === "ip"
          ? "IP ADDRESS"
          : "DOMAIN";
    $("id-type-badge").textContent = typeLabel;
    $("id-title").textContent = data.query;

    // Freshness badge
    const freshEl = $("id-freshness-badge");
    if (freshEl) {
      if (data.cachedAt) {
        const age = formatAge(data.cachedAt);
        const ttlHrs = data.cacheTtlSec ? Math.round(data.cacheTtlSec / 3600) : 0;
        freshEl.textContent = data.cacheHit
          ? `⚡ Cached ${age}${ttlHrs ? ` (${ttlHrs}h shared TTL)` : ""}`
          : `🟢 Freshly fetched (${age})`;
        freshEl.title = `Timestamp: ${data.cachedAt}`;
      } else {
        freshEl.textContent = "Live";
      }
    }

    // Triage tags
    const toneClass = (t) =>
      t === "danger" ? "badge-danger" :
      t === "warn" ? "badge-warn" :
      t === "ok" ? "badge-accent" :
      t === "cyan" ? "badge-cyan" : "badge-muted";

    const { el, clear, replace, safeUrl } = window.SecDOM;
    const kvRow = (k, valNode, valCls = "tool-kv-val mono") =>
      el("div", { class: "tool-kv-row" }, el("span", { class: "tool-kv-key" }, k), el("span", { class: valCls }, valNode));
    replace($("id-tags"), ...(data.tags || []).map((t) =>
      el("span", { class: `badge triage-pill ${toneClass(t.tone)}`, title: t.detail || "" }, t.label)
    ));

    const srcStr = (data.sources || []).length ? `Active sources: ${data.sources.join(", ")}` : "Local validation / fallback links";
    const degStr = (data.degraded || []).length ? ` · Degraded / Limited: ${data.degraded.join(", ")}` : "";
    $("id-sources-line").textContent = srcStr + degStr;

    const hostEnc = encodeURIComponent(data.hostname || data.query);
    const pivotNodes = [];
    if (data.type === "domain" || data.type === "url") {
      pivotNodes.push(el("a", { class: "mini-tab", href: `/tools/email-dns/?domain=${hostEnc}` }, "🛡 Email DNS ↗"));
      pivotNodes.push(el("a", { class: "mini-tab", href: `/tools/cert-recon/?domain=${hostEnc}` }, "🔐 Cert Recon ↗"));
    }
    for (const l of data.externalLinks || []) {
      pivotNodes.push(el("a", { class: "mini-tab", href: safeUrl(l.url), target: "_blank", rel: "noopener noreferrer", title: l.kind || "External Triage" },
        `${l.name} `, el("span", { class: "metric-dim", style: "font-size:0.68rem;" }, l.kind || ""), " ↗"
      ));
    }
    replace($("id-pivots"), ...pivotNodes);

    const fbWrap = $("id-fallbacks");
    const statuses = data.sourceStatus && typeof data.sourceStatus === "object" ? Object.values(data.sourceStatus) : [];
    const fallbackItems = statuses.filter((s) =>
      s && (s.status === "rate_limited" || s.status === "unconfigured" || s.status === "fallback_used")
    );
    if (fallbackItems.length > 0) {
      fbWrap.classList.remove("is-hidden");
      replace(fbWrap, el("div", { class: "tool-section-card fallback-notice-card" },
        el("div", { class: "tool-section-head", style: "margin-bottom:0.5rem;" },
          el("h4", { style: "margin:0;" }, "⚡ Source Quotas, Fallbacks & Direct Triage Links"),
          el("span", { class: "badge badge-muted" }, "Fail-Safe Mode")
        ),
        el("div", { class: "fallback-rows" }, ...fallbackItems.map((s) => {
          const badge = s.status === "rate_limited"
            ? el("span", { class: "badge badge-warn" }, "429 RATE LIMITED")
            : s.status === "fallback_used"
              ? el("span", { class: "badge badge-cyan" }, "AUTO BACKUP ACTIVE")
              : el("span", { class: "badge badge-muted" }, "KEY OPTIONAL");
          return el("div", { class: "fallback-row" },
            el("div", { class: "fallback-row-info" },
              badge,
              el("strong", null, s.name),
              el("span", { class: "metric-dim", style: "font-size:0.8rem;" }, s.note || "")
            ),
            s.fallbackUrl ? el("a", { class: "btn-outline", style: "padding:0.22rem 0.6rem; font-size:0.75rem; white-space:nowrap;", href: safeUrl(s.fallbackUrl), target: "_blank", rel: "noopener noreferrer" }, `Open on ${s.name} ↗`) : null
          );
        }))
      ));
    } else {
      fbWrap.classList.add("is-hidden");
      clear(fbWrap);
    }

    const cards = [];

    if (data.virustotal) {
      const vt = data.virustotal;
      const ratioTone = vt.malicious >= 3 ? "badge-danger" : (vt.malicious > 0 || vt.suspicious > 0) ? "badge-warn" : "badge-accent";
      const rows = [
        ["Detections", `${vt.malicious} malicious · ${vt.suspicious} suspicious / ${vt.totalEngines} engines`],
        ["Threat Label", vt.popularLabel || "—"],
        ["File Name", vt.meaningfulName || (vt.names || [])[0] || "—"],
        ["File Type / Size", [vt.fileType, formatBytes(vt.fileSize)].filter(Boolean).join(" · ") || "—"],
        ["Signer", vt.signer || "—"],
        ["ASN / Owner", [vt.asn, vt.asOwner].filter(Boolean).join(" ") || "—"],
        ["Reputation", vt.reputation !== null && vt.reputation !== undefined ? String(vt.reputation) : "—"],
        ["Categories", (vt.categories || []).join(", ") || "—"],
        ["First / Last Seen", [vt.firstSeen, vt.lastAnalysis].filter(Boolean).join(" → ") || "—"]
      ].filter(([, v]) => v && v !== "—");
      const engList = (vt.flaggedEngines || []).map((e) => `${e.engine}: ${e.result}`).join("\n");
      cards.push(el("div", { class: "tool-section-card" },
        el("div", { class: "tool-section-head" }, el("h4", null, "VirusTotal Verdict"), el("span", { class: `badge ${ratioTone}` }, `${vt.malicious}/${vt.totalEngines}`)),
        el("div", { class: "tool-kv-grid" }, ...rows.map(([k, v]) => kvRow(k, v))),
        engList ? el("pre", { class: "tool-mini-pre", style: "margin-top:0.65rem;" }, engList) : null
      ));
    }

    if (data.metadefender) {
      const md = data.metadefender;
      const mdTone = md.detected >= 3 ? "badge-danger" : md.detected > 0 ? "badge-warn" : "badge-accent";
      cards.push(el("div", { class: "tool-section-card" },
        el("div", { class: "tool-section-head" }, el("h4", null, "OPSWAT MetaDefender (Multi-AV)"), el("span", { class: `badge ${mdTone}` }, `${md.detected}/${md.totalAvs}`)),
        el("div", { class: "tool-kv-grid" },
          md.threatName ? kvRow("Threat Name", md.threatName) : null,
          md.displayName ? kvRow("File Name", md.displayName) : null,
          md.fileType ? kvRow("File Type", md.fileType) : null,
          md.scanTime ? kvRow("Scan Date", md.scanTime) : null
        )
      ));
    }

    if (data.malwarebazaar) {
      const mb = data.malwarebazaar;
      const rows = [
        ["Malware Family", mb.signature || "Unclassified"],
        ["File Name", mb.fileName || "—"],
        ["MIME / Size", [mb.fileType, formatBytes(mb.fileSize)].filter(Boolean).join(" · ") || "—"],
        ["Delivery", mb.deliveryMethod || "—"],
        ["First Seen", mb.firstSeen || "—"],
        ["Tags", (mb.tags || []).join(", ") || "—"],
        ["YARA Matches", (mb.yaraRules || []).join(", ") || "—"],
        ["SHA-256", mb.sha256 || "—"],
        ["MD5", mb.md5 || "—"]
      ].filter(([, v]) => v && v !== "—");
      cards.push(el("div", { class: "tool-section-card" },
        el("div", { class: "tool-section-head" }, el("h4", null, "abuse.ch MalwareBazaar"), el("a", { class: "badge badge-danger", href: safeUrl(mb.guiUrl), target: "_blank", rel: "noopener noreferrer" }, "Sample ↗")),
        el("div", { class: "tool-kv-grid" }, ...rows.map(([k, v]) => el("div", { class: "tool-kv-row" }, el("span", { class: "tool-kv-key" }, k), el("span", { class: "tool-kv-val mono", style: "word-break:break-all;" }, v))))
      ));
    }

    if (data.abuseipdb) {
      const ab = data.abuseipdb;
      const abTone = ab.confidenceScore >= 50 ? "badge-danger" : ab.confidenceScore >= 10 ? "badge-warn" : "badge-accent";
      cards.push(el("div", { class: "tool-section-card" },
        el("div", { class: "tool-section-head" }, el("h4", null, "AbuseIPDB Reputation"), el("span", { class: `badge ${abTone}` }, `${ab.confidenceScore}% Confidence`)),
        el("div", { class: "tool-kv-grid" },
          kvRow("Reports (90d)", `${ab.totalReports} reports from ${ab.numDistinctUsers} users`),
          kvRow("Usage Type", ab.usageType || "—"),
          kvRow("ISP / Domain", [ab.isp, ab.domain].filter(Boolean).join(" · ") || "—"),
          ab.categories?.length ? kvRow("Top Categories", ab.categories.join(", ")) : null,
          ab.lastReportedAt ? kvRow("Last Reported", String(ab.lastReportedAt).slice(0, 10)) : null
        )
      ));
    }

    if (data.ipinfo) {
      const g = data.ipinfo;
      const privFlags = [];
      if (g.privacy) {
        if (g.privacy.vpn) privFlags.push(`VPN${g.privacy.service ? ` (${g.privacy.service})` : ""}`);
        if (g.privacy.proxy) privFlags.push("Proxy");
        if (g.privacy.tor) privFlags.push("Tor");
        if (g.privacy.relay) privFlags.push("Relay");
        if (g.privacy.hosting) privFlags.push("Hosting/DC");
      }
      const loc = [g.city, g.region, g.countryName || g.country].filter(Boolean).join(", ");
      cards.push(el("div", { class: "tool-section-card" },
        el("div", { class: "tool-section-head" }, el("h4", null, "Geolocation, ASN & Network"), el("span", { class: "badge badge-cyan" }, g.provider || "IPinfo")),
        el("div", { class: "tool-kv-grid" },
          kvRow("Location", loc || "—"),
          kvRow("ASN / Org", [g.asn, g.org].filter(Boolean).join(" ") || "—"),
          g.hostname ? kvRow("Hostname", g.hostname) : null,
          privFlags.length ? kvRow("Privacy / Anon", privFlags.join(" · ")) : null,
          g.anycast ? kvRow("Routing", "Anycast") : null
        )
      ));
    }

    if (data.rdap || data.hostRdap) {
      const r = data.rdap || data.hostRdap;
      const rows = [
        ["Org / Name", r.name || "—"],
        ["Registrar", r.registrar || "—"],
        ["Country", r.country || data.otx?.country || "—"],
        ["CIDR / Range", r.cidr || data.hostRdap?.cidr || "—"],
        ["Registered", r.created ? `${r.created.slice(0, 10)}${r.ageDays !== null ? ` (${r.ageDays} days old)` : ""}` : "—"],
        ["Expires", r.expires ? r.expires.slice(0, 10) : "—"],
        ["Abuse Email", r.abuseEmail || "—"]
      ].filter(([, v]) => v && v !== "—");
      if (rows.length) {
        cards.push(el("div", { class: "tool-section-card" },
          el("h4", null, "Ownership & RDAP Metadata"),
          el("div", { class: "tool-kv-grid" }, ...rows.map(([k, v]) => kvRow(k, v)))
        ));
      }
    }

    if (data.dns && ((data.dns.a || []).length || (data.dns.aaaa || []).length || (data.dns.ptr || []).length || (data.dns.mx || []).length)) {
      const aBtns = (data.dns.a || []).map((ip) =>
        el("button", { type: "button", class: "mini-tab", onClick: () => runLookup(ip, false) }, `${ip} 🔍`)
      );
      cards.push(el("div", { class: "tool-section-card" },
        el("h4", null, "DNS & Resolution"),
        el("div", { class: "tool-kv-grid" },
          aBtns.length ? kvRow("IPv4 (A)", aBtns, "tool-kv-val") : null,
          (data.dns.aaaa || []).length ? kvRow("IPv6 (AAAA)", data.dns.aaaa.join(", ")) : null,
          (data.dns.ptr || []).length ? kvRow("Reverse PTR", data.dns.ptr.join(", ")) : null,
          (data.dns.mx || []).length ? kvRow("MX", data.dns.mx.join(", ")) : null
        )
      ));
    }

    const threatLines = [];
    if (data.greynoise) threatLines.push(`GreyNoise: ${data.greynoise.classification.toUpperCase()} | RIOT=${data.greynoise.riot} | Noise=${data.greynoise.noise}${data.greynoise.name ? ` (${data.greynoise.name})` : ""}`);
    if (data.otx) {
      threatLines.push(`AlienVault OTX: ${data.otx.pulseCount} pulse(s)${data.otx.validations?.length ? ` · Validations: ${data.otx.validations.join(", ")}` : ""}`);
      (data.otx.pulses || []).slice(0, 4).forEach((p) => threatLines.push(`  • ${p.name}`));
    }
    if ((data.threatfox || []).length > 0) {
      threatLines.push(`ThreatFox: ${data.threatfox.length} active IOC match(es)`);
      data.threatfox.slice(0, 4).forEach((t) => threatLines.push(`  • ${t.malware} (${t.threatType}) [${t.confidence}%] ${t.ioc}`));
    }
    if (data.urlhaus && data.urlhaus.urlCount > 0) {
      threatLines.push(`URLhaus: ${data.urlhaus.urlCount} malicious URL(s)`);
      (data.urlhaus.recentUrls || []).slice(0, 3).forEach((u) => threatLines.push(`  • [${u.status}] ${u.threat}: ${u.url.replace(/^https?:\/\//i, "hxxp://").replace(/\./g, "[.]")}`));
    }
    if (data.urlscan && data.urlscan.total > 0) {
      threatLines.push(`URLScan.io: ${data.urlscan.total} public scan(s) (${data.urlscan.maliciousCount} flagged malicious)`);
      (data.urlscan.recentScans || []).slice(0, 3).forEach((s) => threatLines.push(`  • [${s.time}] ${s.malicious ? "MALICIOUS" : "clean"} · ${s.title || s.domain || s.ip}`));
    }
    cards.push(el("div", { class: "tool-section-card" },
      el("h4", null, "Threat Intel Feeds (OTX · abuse.ch · GreyNoise · URLScan)"),
      el("pre", { class: "tool-mini-pre" }, threatLines.length ? threatLines.join("\n") : "No threat intel hits reported across these feeds.")
    ));

    if (data.shodan) {
      const cveNodes = (data.shodan.vulns || []).map((c) =>
        el("a", { class: "badge badge-danger", href: `/cve/?id=${encodeURIComponent(c)}`, title: "Open Live CVE Deep-Dive" }, `${c} 🔎`)
      );
      cards.push(el("div", { class: "tool-section-card" },
        el("h4", null, `Exposure (Shodan InternetDB · ${data.shodan.ip})`),
        el("div", { class: "tool-kv-grid" },
          kvRow("Open Ports", (data.shodan.ports || []).join(", ") || "None indexed"),
          kvRow("Tags", (data.shodan.tags || []).join(", ") || "—"),
          kvRow("Hostnames", (data.shodan.hostnames || []).join(", ") || "—"),
          cveNodes.length ? el("div", { class: "tool-kv-row" }, el("span", { class: "tool-kv-key" }, "Exposed CVEs"), el("span", { class: "tool-kv-val", style: "display:flex; flex-wrap:wrap; gap:0.3rem;" }, cveNodes)) : null
        )
      ));
    }

    replace($("id-cards"), ...cards);

    renderKql();
    $("id-results").classList.remove("is-hidden");
  };

  // ============================================================================
  // Lookup Runner (Worker + Shared Cache + Fail-Safe Fallback)
  // ============================================================================
  const runLookup = async (raw, forceFresh = false) => {
    const q = String(raw || "").trim();
    if (!q) return;
    $("id-input").value = q;
    const btn = $("id-run");
    const statusEl = $("id-status");
    btn.textContent = "⏳ Triaging...";
    statusEl.textContent = forceFresh
      ? `Bypassing cache — pulling fresh live intel for ${q}...`
      : `Querying unified threat intel for ${q}...`;

    try {
      const u = new URL(window.location.href);
      u.searchParams.set("q", q);
      window.history.replaceState({}, "", u.toString());
    } catch (_) {}

    try {
      let result = null;
      if (PROXY_BASE) {
        const qs = `q=${encodeURIComponent(q)}${forceFresh ? "&fresh=1" : ""}`;
        const res = await fetchJsonTimeout(`${PROXY_BASE}/intel?${qs}`, 12000);
        if (res.status === 400 && res.data?.error) {
          statusEl.textContent = res.data.error;
          return;
        }
        if (res.status === 429 && res.data?.error) {
          statusEl.textContent = `${res.data.error} (showing cached / fallback data if available)`;
        }
        if (res.ok && res.data && res.data.query) {
          result = res.data;
        }
      }
      if (!result) {
        // Check local browser cache first before falling back
        const local = readLocalCache()[q.toLowerCase()];
        if (local && local.data && !forceFresh) {
          result = { ...local.data, cacheHit: true, cachedAt: local.savedAt };
        } else {
          result = await fallbackClientLookup(q);
        }
      }
      if (result && result.query && !result.private) {
        writeLocalCache(result.query.toLowerCase(), result);
      }
      statusEl.textContent = `Triage complete for ${result.query}.`;
      renderResult(result);
    } finally {
      btn.textContent = "🔍 Triage";
    }
  };

  // ============================================================================
  // Local Drag-and-Drop File Hasher (Zero Uploads)
  // ============================================================================
  const hashLocalFile = async (file) => {
    const out = $("id-file-hashes");
    if (!file || !out) return;
    const { el, replace } = window.SecDOM;
    if (file.size > 120 * 1024 * 1024) {
      out.classList.remove("is-hidden");
      replace(out, el("div", { class: "metric-dim mono" }, "File exceeds 120 MB in-browser hashing safety cap. Compute SHA-256 locally via ", el("code", null, "Get-FileHash"), " or ", el("code", null, "sha256sum"), " and paste above."));
      return;
    }
    out.classList.remove("is-hidden");
    replace(out, el("div", { class: "metric-dim mono" }, "⏳ Hashing ", el("strong", null, file.name), ` (${formatBytes(file.size)}) locally in browser — 0 bytes uploaded...`));

    try {
      const buf = await file.arrayBuffer();
      const [sha256Buf, sha1Buf] = await Promise.all([
        crypto.subtle.digest("SHA-256", buf),
        crypto.subtle.digest("SHA-1", buf)
      ]);
      const sha256 = toHex(sha256Buf);
      const sha1 = toHex(sha1Buf);
      const md5 = md5Bytes(new Uint8Array(buf));

      const hashRow = (label, val) => {
        const cpBtn = el("button", {
          type: "button",
          class: "mini-tab",
          onClick: async () => {
            try {
              await navigator.clipboard.writeText(val);
              const orig = cpBtn.textContent;
              cpBtn.textContent = "✓";
              setTimeout(() => { cpBtn.textContent = orig; }, 1200);
            } catch (_) {}
          }
        }, "Copy");
        return el("div", { class: "tool-kv-row" },
          el("span", { class: "tool-kv-key" }, label),
          el("span", { class: "tool-kv-val mono", style: "word-break:break-all;" }, val, " ", cpBtn)
        );
      };

      replace(out,
        el("div", { class: "file-hash-meta" },
          el("span", null, el("strong", null, file.name), ` · ${formatBytes(file.size)} · `, el("span", { class: "badge badge-accent" }, "🔒 Hashed Locally")),
          el("button", { type: "button", id: "id-hash-triage-btn", class: "btn-solid", style: "padding:0.3rem 0.72rem; font-size:0.78rem;", onClick: () => runLookup(sha256, false) }, "🔍 Triage SHA-256 Hash")
        ),
        el("div", { class: "tool-kv-grid", style: "margin-top:0.5rem;" },
          hashRow("SHA-256", sha256),
          hashRow("SHA-1", sha1),
          hashRow("MD5", md5)
        )
      );
    } catch (_) {
      replace(out, el("div", { class: "metric-dim mono" }, "Could not read file in browser. Paste a SHA-256 / SHA-1 / MD5 hash directly above."));
    }
  };

  const dropZone = $("id-file-drop");
  const fileInput = $("id-file-input");
  const pickBtn = $("id-file-pick");
  if (dropZone && fileInput) {
    if (pickBtn) pickBtn.addEventListener("click", (e) => { e.stopPropagation(); fileInput.click(); });
    dropZone.addEventListener("click", (e) => {
      if (e.target.closest("button")) return;
      fileInput.click();
    });
    dropZone.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") { e.preventDefault(); fileInput.click(); }
    });
    fileInput.addEventListener("change", () => {
      if (fileInput.files && fileInput.files[0]) hashLocalFile(fileInput.files[0]);
    });
    ["dragenter", "dragover"].forEach((ev) => {
      dropZone.addEventListener(ev, (e) => { e.preventDefault(); dropZone.classList.add("is-dragover"); });
    });
    ["dragleave", "drop"].forEach((ev) => {
      dropZone.addEventListener(ev, (e) => { e.preventDefault(); dropZone.classList.remove("is-dragover"); });
    });
    dropZone.addEventListener("drop", (e) => {
      const f = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
      if (f) hashLocalFile(f);
    });
  }

  // ============================================================================
  // Event Wiring
  // ============================================================================
  $("id-run").addEventListener("click", () => runLookup($("id-input").value, false));
  $("id-input").addEventListener("keydown", (e) => { if (e.key === "Enter") runLookup($("id-input").value, false); });
  document.querySelectorAll("[data-demo-q]").forEach((b) => {
    b.addEventListener("click", () => runLookup(b.dataset.demoQ, false));
  });
  if ($("id-refresh")) {
    $("id-refresh").addEventListener("click", () => {
      if (lastResult && lastResult.query) runLookup(lastResult.query, true);
    });
  }
  if ($("id-share")) {
    $("id-share").addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(window.location.href);
        const b = $("id-share");
        const orig = b.textContent;
        b.textContent = "✓ Copied!";
        setTimeout(() => { b.textContent = orig; }, 1500);
      } catch (_) {}
    });
  }
  document.querySelectorAll("[data-id-plat]").forEach((b) => {
    b.addEventListener("click", () => {
      document.querySelectorAll("[data-id-plat]").forEach((x) => x.classList.remove("active"));
      b.classList.add("active");
      kqlPlatform = b.dataset.idPlat;
      renderKql();
    });
  });
  document.querySelectorAll("[data-id-tenant]").forEach((b) => {
    b.addEventListener("click", () => {
      document.querySelectorAll("[data-id-tenant]").forEach((x) => x.classList.remove("active"));
      b.classList.add("active");
      kqlTenant = b.dataset.idTenant;
      renderKql();
    });
  });
  $("id-copy-kql").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(lastKql);
      const b = $("id-copy-kql");
      const orig = b.textContent;
      b.textContent = "✓ Copied!";
      setTimeout(() => { b.textContent = orig; }, 1600);
    } catch (_) {}
  });

  renderRecentChips();
  const params = new URLSearchParams(window.location.search);
  if (params.get("q")) {
    runLookup(params.get("q"), false);
  }
})();
