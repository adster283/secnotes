(() => {
  const $ = (id) => document.getElementById(id);
  const shell = $("tool-cert-recon");
  if (!shell) return;

  const PROXY_BASE = "/api";
  const esc = (s) =>
    String(s || "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const escKql = (s) => String(s || "").replace(/\\/g, "\\\\").replace(/"/g, '\\"');

  let lastKql = "";
  let lastSubs = [];

  const fetchJsonTimeout = async (url, ms = 12000) => {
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

  // Fail-safe browser fallback if Worker is unreachable (still checks live lookalikes via 1.1.1.1 DoH)
  const fallbackLookalikeCheck = async (domain) => {
    const parts = domain.toLowerCase().split(".");
    const label = parts[0] || "";
    const tld = parts.slice(1).join(".");
    const candidates = [];
    for (const kw of ["login", "secure", "verify", "portal", "mail", "support"]) {
      candidates.push({ domain: `${label}-${kw}.${tld}`, kind: "Phish keyword" });
      candidates.push({ domain: `${kw}-${label}.${tld}`, kind: "Phish keyword" });
    }
    for (const alt of ["com", "net", "org", "co", "xyz", "top", "co.nz"]) {
      if (alt !== tld) candidates.push({ domain: `${label}.${alt}`, kind: "Alt TLD" });
    }
    const doh = async (name, type) => {
      const r = await fetchJsonTimeout(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}`, 4000);
      return r.ok && r.data && Array.isArray(r.data.Answer) ? r.data.Answer.map((a) => String(a.data || "").trim()) : [];
    };
    const results = await Promise.all(
      candidates.map(async (c) => {
        const [a, mx] = await Promise.all([doh(c.domain, "A"), doh(c.domain, "MX")]);
        if (!a.length && !mx.length) return null;
        return { domain: c.domain, kind: c.kind, ips: a.slice(0, 4), hasMx: mx.length > 0, mx: mx.slice(0, 2) };
      })
    );
    return {
      domain,
      rootDomain: domain,
      sources: ["Cloudflare DoH (Fallback)"],
      degraded: ["Worker / crt.sh offline"],
      ct: { totalCerts: 0, subdomains: [], issuers: [], recentCerts: [] },
      securityHeaders: null,
      lookalikes: { checkedCount: candidates.length, live: results.filter(Boolean) }
    };
  };

  const render = (data) => {
    $("cr-title").textContent = data.domain;
    const liveLa = (data.lookalikes && Array.isArray(data.lookalikes.live)) ? data.lookalikes.live : [];
    const mxLa = liveLa.filter((x) => x.hasMx);
    const subs = (data.ct && Array.isArray(data.ct.subdomains)) ? data.ct.subdomains : [];
    lastSubs = subs;

    // Summary tags
    const { el, replace } = window.SecDOM;
    const secChecks = data.securityHeaders?.checks || [];
    const secPresent = secChecks.filter((c) => c.present).length;
    replace($("cr-summary-tags"),
      el("span", { class: `badge ${mxLa.length > 0 ? "badge-danger" : liveLa.length > 0 ? "badge-warn" : "badge-accent"}` }, `${liveLa.length} Live Lookalikes (${mxLa.length} with MX)`),
      el("span", { class: "badge badge-cyan" }, `${subs.length} Subdomains (CT)`),
      data.ct?.totalCerts ? el("span", { class: "badge badge-muted" }, `${data.ct.totalCerts} Historical Certs`) : null,
      secChecks.length ? el("span", { class: `badge ${secPresent >= 4 ? "badge-accent" : secPresent >= 2 ? "badge-warn" : "badge-danger"}` }, `Security Headers: ${secPresent}/${secChecks.length}`) : null,
      data.securityHeaders?.server ? el("span", { class: "badge badge-muted" }, `Server: ${data.securityHeaders.server}`) : null
    );

    const src = (data.sources || []).join(", ");
    const deg = (data.degraded || []).length ? ` · Unavailable: ${data.degraded.join(", ")}` : "";
    $("cr-sources").textContent = `Sources: ${src || "None"}${deg}`;

    const dEnc = encodeURIComponent(data.rootDomain || data.domain);
    const shareBtn = el("button", { type: "button", id: "cr-share", class: "btn-outline", style: "padding:0.25rem 0.6rem; font-size:0.75rem;" }, "🔗 Share");
    shareBtn.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(window.location.href);
        const orig = shareBtn.textContent;
        shareBtn.textContent = "✓ Copied!";
        setTimeout(() => { shareBtn.textContent = orig; }, 1500);
      } catch (_) {}
    });
    replace($("cr-pivots"),
      el("a", { class: "mini-tab", href: `/tools/ip-domain/?q=${dEnc}` }, "🔍 Threat Triage ↗"),
      el("a", { class: "mini-tab", href: `/tools/email-dns/?domain=${dEnc}` }, "🛡 Email DNS ↗"),
      el("a", { class: "mini-tab", href: `https://crt.sh/?q=${dEnc}`, target: "_blank", rel: "noopener noreferrer" }, "crt.sh ↗"),
      shareBtn
    );

    // Live Lookalike Domains Table
    $("cr-la-count").textContent = `${liveLa.length} live of ${data.lookalikes?.checkedCount || 0} checked`;
    $("cr-la-count").className = `badge ${mxLa.length > 0 ? "badge-danger" : liveLa.length > 0 ? "badge-warn" : "badge-accent"}`;
    replace($("cr-lookalikes-body"), ...(liveLa.length
      ? liveLa.map((row) => el("tr", null,
          el("td", { class: "mono" }, row.domain),
          el("td", null, el("span", { class: "badge badge-muted" }, row.kind)),
          el("td", null, row.hasMx ? el("span", { class: "badge badge-danger" }, "🔴 Active MX (Phish Risk)") : el("span", { class: "badge badge-muted" }, "No MX")),
          el("td", { class: "mono", style: "font-size:0.76rem;" }, (row.ips || []).join(", ") || "—"),
          el("td", null,
            el("a", { class: "mini-tab", href: `/tools/ip-domain/?q=${encodeURIComponent(row.domain)}` }, "🔍 Triage"),
            " ",
            el("a", { class: "mini-tab", href: `/tools/email-dns/?domain=${encodeURIComponent(row.domain)}` }, "🛡 DNS")
          )
        ))
      : [el("tr", null, el("td", { colspan: "5", class: "metric-dim" }, `None of the ${data.lookalikes?.checkedCount || 0} generated lookalike variants resolved in DNS.`))]));

    // Subdomains
    $("cr-sub-count").textContent = String(subs.length);
    replace($("cr-subs-list"), ...(subs.length
      ? subs.map((s) => el("a", { class: "badge badge-muted", href: `/tools/ip-domain/?q=${encodeURIComponent(s)}`, title: `Triage ${s}` }, s))
      : [el("div", { class: "metric-dim mono" }, "No subdomains returned (crt.sh may be rate-limited — try the crt.sh ↗ button above).")]));

    // Security Headers
    if (data.securityHeaders && secChecks.length) {
      $("cr-hdr-badge").textContent = `HTTP ${data.securityHeaders.status} · ${secPresent}/${secChecks.length}`;
      $("cr-hdr-badge").className = `badge ${secPresent >= 4 ? "badge-accent" : secPresent >= 2 ? "badge-warn" : "badge-danger"}`;
      replace($("cr-headers-body"), ...secChecks.map((c) => el("div", { class: `hint-item ${c.present ? "hint-ok" : "hint-warn"}` },
        el("strong", null, `${c.present ? "✓" : "⚠"} ${c.name}`),
        el("span", { class: "mono" }, c.present ? c.value : "Not set")
      )));
    } else {
      $("cr-hdr-badge").textContent = "Unavailable";
      $("cr-hdr-badge").className = "badge badge-muted";
      replace($("cr-headers-body"), el("div", { class: "metric-dim mono" }, "Could not probe HTTPS headers (domain may not serve HTTPS on port 443)."));
    }

    // Recent Certificates
    const certs = (data.ct && Array.isArray(data.ct.recentCerts)) ? data.ct.recentCerts : [];
    replace($("cr-certs-body"), ...(certs.length
      ? certs.map((c) => el("tr", null,
          el("td", { class: "mono", style: "font-size:0.78rem;" }, c.commonName),
          el("td", { style: "font-size:0.8rem;" }, c.issuer),
          el("td", { class: "mono", style: "font-size:0.76rem;" }, c.notBefore),
          el("td", { class: "mono", style: "font-size:0.76rem;" }, c.notAfter)
        ))
      : [el("tr", null, el("td", { colspan: "4", class: "metric-dim" }, "No CT log entries returned on this run (try crt.sh ↗ directly if rate-limited)."))]));

    // Defender XDR Lookalike Hunt KQL
    const huntDomains = liveLa.length ? liveLa.map((x) => x.domain) : [`login-${data.rootDomain}`, `${(data.rootDomain || data.domain).split(".")[0]}-verify.com`];
    const dyn = `dynamic([${huntDomains.slice(0, 25).map((d) => `"${escKql(d)}"`).join(", ")}])`;
    lastKql = [
      `// Defender XDR Lookalike & Typosquatting Domain Hunt for ${data.rootDomain || data.domain}`,
      `let Lookback = 30d;`,
      `let LookalikeDomains = ${dyn};`,
      `union`,
      `(\n    EmailEvents\n    | where Timestamp > ago(Lookback)\n    | where SenderFromDomain in~ (LookalikeDomains) or SenderMailFromDomain in~ (LookalikeDomains)\n    | project EventTime = Timestamp, Source = "EmailEvents", Entity = RecipientEmailAddress, Detail = strcat("From: ", SenderFromAddress, " | Subj: ", Subject, " | Action: ", DeliveryAction)\n),`,
      `(\n    UrlClickEvents\n    | where Timestamp > ago(Lookback)\n    | where Url has_any (LookalikeDomains)\n    | project EventTime = Timestamp, Source = "UrlClickEvents", Entity = AccountUpn, Detail = strcat(ActionType, " -> ", Url)\n),`,
      `(\n    DeviceNetworkEvents\n    | where Timestamp > ago(Lookback)\n    | where RemoteUrl has_any (LookalikeDomains)\n    | project EventTime = Timestamp, Source = "DeviceNetworkEvents", Entity = DeviceName, Detail = strcat(InitiatingProcessFileName, " -> ", RemoteUrl, " (", RemoteIP, ")")\n)`,
      `| order by EventTime desc`
    ].join("\n");
    $("cr-kql").textContent = lastKql;
    $("cr-results").classList.remove("is-hidden");
  };

  const runRecon = async (raw) => {
    const domain = String(raw || "")
      .trim()
      .replace(/^https?:\/\//i, "")
      .replace(/\[\.\]/g, ".")
      .split("/")[0]
      .replace(/\.$/, "")
      .toLowerCase();
    const statusEl = $("cr-status");
    if (!/^(?=.{3,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i.test(domain)) {
      statusEl.textContent = "Enter a valid domain name (e.g. ncsc.govt.nz or xero.com).";
      return;
    }
    $("cr-domain").value = domain;
    try {
      const u = new URL(window.location.href);
      u.searchParams.set("domain", domain);
      window.history.replaceState({}, "", u.toString());
    } catch (_) {}

    const btn = $("cr-run");
    btn.textContent = "⏳ Scanning...";
    statusEl.textContent = `Querying crt.sh CT logs, HTTPS security headers & checking ~26 lookalike domains for ${domain}...`;

    try {
      let data = null;
      if (PROXY_BASE) {
        const res = await fetchJsonTimeout(`${PROXY_BASE}/certs?domain=${encodeURIComponent(domain)}`, 14000);
        if (res.ok && res.data && res.data.domain) data = res.data;
      }
      if (!data) {
        data = await fallbackLookalikeCheck(domain);
      }
      statusEl.textContent = `Recon complete for ${data.domain}.`;
      render(data);
    } finally {
      btn.textContent = "🔐 Run Recon";
    }
  };

  $("cr-run").addEventListener("click", () => runRecon($("cr-domain").value));
  $("cr-domain").addEventListener("keydown", (e) => { if (e.key === "Enter") runRecon($("cr-domain").value); });
  document.querySelectorAll("[data-cr-demo]").forEach((b) => {
    b.addEventListener("click", () => runRecon(b.dataset.crDemo));
  });
  $("cr-copy-kql").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(lastKql);
      const b = $("cr-copy-kql");
      const orig = b.textContent;
      b.textContent = "✓ Copied!";
      setTimeout(() => { b.textContent = orig; }, 1500);
    } catch (_) {}
  });
  $("cr-copy-subs").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(lastSubs.join("\n") || "None");
      const b = $("cr-copy-subs");
      const orig = b.textContent;
      b.textContent = "✓ Copied!";
      setTimeout(() => { b.textContent = orig; }, 1500);
    } catch (_) {}
  });

  const params = new URLSearchParams(window.location.search);
  if (params.get("domain")) runRecon(params.get("domain"));
})();
