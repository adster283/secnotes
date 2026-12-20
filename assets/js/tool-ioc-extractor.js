(() => {
  const $ = (id) => document.getElementById(id);
  const root = $("tool-ioc-extractor");
  if (!root) return;

  const esc = (s) =>
    String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const escKql = (s) => String(s || "").replace(/\\/g, "\\\\").replace(/"/g, '\\"');

  const isPrivateIp = (ip) =>
    /^(10\.|127\.|0\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)/.test(ip);

  const refangText = (raw) =>
    String(raw || "")
      .replace(/hxxps:\/\//gi, "https://")
      .replace(/hxxp:\/\//gi, "http://")
      .replace(/hXXps:\/\//g, "https://")
      .replace(/hXXp:\/\//g, "http://")
      .replace(/\[\.\]/g, ".")
      .replace(/\(\.\)/g, ".")
      .replace(/\{\.\}/g, ".")
      .replace(/\[dot\]/gi, ".")
      .replace(/\[:\]/g, ":")
      .replace(/\[@\]/g, "@")
      .replace(/\[at\]/gi, "@");

  const defangVal = (val, kind) => {
    if (kind === "url") return val.replace(/^https:\/\//i, "hxxps://").replace(/^http:\/\//i, "hxxp://").replace(/\./g, "[.]");
    if (kind === "email") return val.replace(/@/g, "[@]").replace(/\./g, "[.]");
    if (kind === "ip" || kind === "domain") return val.replace(/\./g, "[.]");
    return val;
  };

  const defangTextBlock = (raw) =>
    refangText(raw)
      .replace(/\bhttps:\/\//gi, "hxxps://")
      .replace(/\bhttp:\/\//gi, "hxxp://")
      .replace(/\b((?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d))\b/g, (m) => m.replace(/\./g, "[.]"))
      .replace(/\b([a-z0-9][a-z0-9.-]*\.[a-z]{2,14})\b/gi, (m) => m.replace(/\./g, "[.]"));

  let lastExtracted = null;
  let plat = "xdr";
  let tenant = "single";
  let lastKql = "";

  const extractAll = (raw) => {
    const clean = refangText(raw);
    const urls = new Set();
    const emails = new Set();
    const pubIps = new Set();
    const privIps = new Set();
    const domains = new Set();
    const sha256 = new Set();
    const sha1 = new Set();
    const md5 = new Set();
    const cves = new Set();

    // 1. CVEs
    for (const m of clean.matchAll(/\bCVE-\d{4}-\d{4,7}\b/gi)) cves.add(m[0].toUpperCase());

    // 2. Hashes (longest first so substrings aren't double-counted)
    let stripped = clean;
    for (const m of stripped.matchAll(/\b[a-f0-9]{64}\b/gi)) sha256.add(m[0].toLowerCase());
    stripped = stripped.replace(/\b[a-f0-9]{64}\b/gi, " ");
    for (const m of stripped.matchAll(/\b[a-f0-9]{40}\b/gi)) sha1.add(m[0].toLowerCase());
    stripped = stripped.replace(/\b[a-f0-9]{40}\b/gi, " ");
    for (const m of stripped.matchAll(/\b[a-f0-9]{32}\b/gi)) md5.add(m[0].toLowerCase());

    // 3. URLs
    for (const m of clean.matchAll(/\bhttps?:\/\/[^\s"'<>)\]]+/gi)) {
      const u = m[0].replace(/[.,;!?]+$/, "");
      urls.add(u);
      try {
        const host = new URL(u).hostname.toLowerCase();
        if (/^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/.test(host)) {
          (isPrivateIp(host) ? privIps : pubIps).add(host);
        } else if (host.includes(".")) {
          domains.add(host);
        }
      } catch (_) {}
    }

    // 4. Emails
    for (const m of clean.matchAll(/\b[a-z0-9._%+-]+@([a-z0-9.-]+\.[a-z]{2,24})\b/gi)) {
      emails.add(m[0].toLowerCase());
      domains.add(m[1].toLowerCase());
    }

    // 5. IPv4s
    for (const m of clean.matchAll(/\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g)) {
      (isPrivateIp(m[0]) ? privIps : pubIps).add(m[0]);
    }

    // 6. Domains (filter out common file extensions that look like TLDs)
    const fileExts = new Set(["exe", "dll", "ps1", "bat", "cmd", "sh", "py", "js", "vbs", "pdf", "doc", "docx", "xls", "xlsx", "zip", "rar", "7z", "tar", "gz", "txt", "log", "csv", "json", "xml", "yml", "yaml", "ini", "cfg", "png", "jpg", "jpeg", "gif", "svg", "msi", "apk", "iso", "img", "elf", "bin", "tmp", "bak"]);
    for (const m of clean.matchAll(/\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,24})\b/gi)) {
      const dom = m[0].toLowerCase();
      const tld = m[1].toLowerCase();
      if (fileExts.has(tld)) continue;
      if (/^\d+\.\d+/.test(dom)) continue;
      domains.add(dom);
    }

    return {
      pubIps: Array.from(pubIps),
      privIps: Array.from(privIps),
      domains: Array.from(domains),
      urls: Array.from(urls),
      emails: Array.from(emails),
      sha256: Array.from(sha256),
      sha1: Array.from(sha1),
      md5: Array.from(md5),
      cves: Array.from(cves)
    };
  };

  const buildBulkKql = (ex) => {
    if (!ex) return "";
    const ts = plat === "sentinel" ? "TimeGenerated" : "Timestamp";
    const tCol = tenant === "multi"
      ? (plat === "sentinel" ? "TenantId, " : "TenantName = column_ifexists(\"TenantName\", column_ifexists(\"TenantId\", \"\")), ")
      : "";
    const blocks = [];
    const lets = [
      `// ${plat === "sentinel" ? "Microsoft Sentinel" : "Defender XDR"}${tenant === "multi" ? " (Multi-Tenant)" : ""} Bulk Extracted IOC Sweep`,
      `let Lookback = 30d;`
    ];
    if (ex.pubIps.length) {
      lets.push(`let TargetIPs = dynamic([${ex.pubIps.slice(0, 60).map((x) => `"${escKql(x)}"`).join(", ")}]);`);
      blocks.push(`(\n    DeviceNetworkEvents\n    | where ${ts} > ago(Lookback) and RemoteIP in (TargetIPs)\n    | project EventTime = ${ts}, ${tCol}Source = "DeviceNetworkEvents (IP)", Entity = DeviceName, Indicator = RemoteIP, Detail = strcat(InitiatingProcessFileName, " -> ", RemoteIP, ":", RemotePort, " ", RemoteUrl)\n)`);
      blocks.push(`(\n    AADSignInEventsBeta\n    | where ${ts} > ago(Lookback) and IPAddress in (TargetIPs)\n    | project EventTime = ${ts}, ${tCol}Source = "EntraSignIn (IP)", Entity = AccountUpn, Indicator = IPAddress, Detail = strcat("App: ", Application, " | ErrorCode: ", ErrorCode)\n)`);
    }
    if (ex.domains.length) {
      lets.push(`let TargetDomains = dynamic([${ex.domains.slice(0, 60).map((x) => `"${escKql(x)}"`).join(", ")}]);`);
      blocks.push(`(\n    DeviceNetworkEvents\n    | where ${ts} > ago(Lookback) and RemoteUrl has_any (TargetDomains)\n    | project EventTime = ${ts}, ${tCol}Source = "DeviceNetworkEvents (Domain)", Entity = DeviceName, Indicator = RemoteUrl, Detail = strcat(InitiatingProcessFileName, " -> ", RemoteIP)\n)`);
      blocks.push(`(\n    UrlClickEvents\n    | where ${ts} > ago(Lookback) and Url has_any (TargetDomains)\n    | project EventTime = ${ts}, ${tCol}Source = "UrlClickEvents", Entity = AccountUpn, Indicator = Url, Detail = ActionType\n)`);
    }
    if (ex.sha256.length || ex.sha1.length || ex.md5.length) {
      const conds = [];
      if (ex.sha256.length) { lets.push(`let TargetSHA256 = dynamic([${ex.sha256.slice(0, 40).map((x) => `"${escKql(x)}"`).join(", ")}]);`); conds.push("SHA256 in~ (TargetSHA256)"); }
      if (ex.sha1.length) { lets.push(`let TargetSHA1 = dynamic([${ex.sha1.slice(0, 40).map((x) => `"${escKql(x)}"`).join(", ")}]);`); conds.push("SHA1 in~ (TargetSHA1)"); }
      if (ex.md5.length) { lets.push(`let TargetMD5 = dynamic([${ex.md5.slice(0, 40).map((x) => `"${escKql(x)}"`).join(", ")}]);`); conds.push("MD5 in~ (TargetMD5)"); }
      const expr = conds.join(" or ");
      blocks.push(`(\n    DeviceProcessEvents\n    | where ${ts} > ago(Lookback) and (${expr})\n    | project EventTime = ${ts}, ${tCol}Source = "DeviceProcessEvents (Hash)", Entity = DeviceName, Indicator = coalesce(SHA256, SHA1, MD5), Detail = strcat(FileName, " | ", substring(ProcessCommandLine, 0, 160))\n)`);
      blocks.push(`(\n    DeviceFileEvents\n    | where ${ts} > ago(Lookback) and (${expr})\n    | project EventTime = ${ts}, ${tCol}Source = "DeviceFileEvents (Hash)", Entity = DeviceName, Indicator = coalesce(SHA256, SHA1, MD5), Detail = strcat(ActionType, " | ", FolderPath, "\\\\", FileName)\n)`);
    }
    if (ex.emails.length) {
      lets.push(`let TargetEmails = dynamic([${ex.emails.slice(0, 40).map((x) => `"${escKql(x)}"`).join(", ")}]);`);
      blocks.push(`(\n    EmailEvents\n    | where ${ts} > ago(Lookback) and (SenderFromAddress in~ (TargetEmails) or RecipientEmailAddress in~ (TargetEmails))\n    | project EventTime = ${ts}, ${tCol}Source = "EmailEvents", Entity = RecipientEmailAddress, Indicator = SenderFromAddress, Detail = Subject\n)`);
    }
    if (!blocks.length) {
      return "// No public IPs, domains, hashes, or emails extracted yet to build an IOC sweep.";
    }
    return [...lets, "union", blocks.join(",\n"), "| order by EventTime desc"].join("\n");
  };

  const render = () => {
    if (!lastExtracted) return;
    const ex = lastExtracted;
    const doDefang = $("ie-output-defang").checked;
    const total = ex.pubIps.length + ex.privIps.length + ex.domains.length + ex.urls.length + ex.emails.length + ex.sha256.length + ex.sha1.length + ex.md5.length + ex.cves.length;
    $("ie-summary").textContent = `Extracted ${total} unique indicator(s) locally (0 bytes sent).`;
    $("ie-results").classList.remove("is-hidden");

    const sections = [
      { key: "pubIps", title: "Public IPv4", kind: "ip", list: ex.pubIps, pivot: (v) => `/tools/ip-domain/?q=${encodeURIComponent(v)}` },
      { key: "domains", title: "Domains", kind: "domain", list: ex.domains, pivot: (v) => `/tools/ip-domain/?q=${encodeURIComponent(v)}` },
      { key: "urls", title: "URLs", kind: "url", list: ex.urls, pivot: (v) => `/tools/ip-domain/?q=${encodeURIComponent(v)}` },
      { key: "sha256", title: "SHA-256 Hashes", kind: "hash", list: ex.sha256, pivot: (v) => `/tools/ip-domain/?q=${encodeURIComponent(v)}` },
      { key: "sha1", title: "SHA-1 Hashes", kind: "hash", list: ex.sha1, pivot: (v) => `/tools/ip-domain/?q=${encodeURIComponent(v)}` },
      { key: "md5", title: "MD5 Hashes", kind: "hash", list: ex.md5, pivot: (v) => `/tools/ip-domain/?q=${encodeURIComponent(v)}` },
      { key: "cves", title: "CVE IDs", kind: "cve", list: ex.cves, pivot: (v) => `/cve/?id=${encodeURIComponent(v)}` },
      { key: "emails", title: "Email Addresses", kind: "email", list: ex.emails, pivot: null },
      { key: "privIps", title: "Private / RFC1918 IPs", kind: "ip", list: ex.privIps, pivot: null }
    ];

    const { el, replace } = window.SecDOM;
    const activeSections = sections.filter((s) => s.list.length > 0);
    replace($("ie-counts"), ...(activeSections.length
      ? activeSections.map((s) => el("span", { class: `badge ${s.key === "cves" ? "badge-danger" : s.key === "privIps" ? "badge-muted" : "badge-cyan"}` }, `${s.title}: ${s.list.length}`))
      : [el("span", { class: "badge badge-muted" }, "No indicators detected")]));

    replace($("ie-grid"), ...activeSections.map((s) => {
      const displayList = s.list.map((v) => (doDefang ? defangVal(v, s.kind) : v));
      const copyBtn = el("button", {
        type: "button",
        class: "mini-tab",
        onClick: async () => {
          const text = displayList.join("\n");
          try {
            await navigator.clipboard.writeText(text);
            const orig = copyBtn.textContent;
            copyBtn.textContent = "✓ Copied!";
            setTimeout(() => { copyBtn.textContent = orig; }, 1400);
          } catch (_) {}
        }
      }, "⎘ Copy List");

      return el("div", { class: "tool-section-card" },
        el("div", { class: "tool-section-head" },
          el("h4", null, s.title, " ", el("span", { class: "badge badge-muted" }, String(s.list.length))),
          el("div", { style: "display:flex; gap:0.35rem; flex-wrap:wrap;" },
            s.key === "cves" ? el("a", { class: "mini-tab", href: `/hunting/builder/?cve=${encodeURIComponent(s.list.slice(0, 15).join(","))}` }, "⚡ Open All in KQL Builder ↗") : null,
            copyBtn
          )
        ),
        el("div", { class: "ie-pill-list" },
          ...s.list.map((v, idx) => s.pivot
            ? el("a", { class: "ie-ioc-row mono", href: s.pivot(v), title: "Pivot into triage" }, displayList[idx], " ", el("span", { class: "metric-dim" }, "↗"))
            : el("span", { class: "ie-ioc-row mono" }, displayList[idx]))
        )
      );
    }));

    lastKql = buildBulkKql(ex);
    $("ie-kql").textContent = lastKql;
  };

  $("ie-extract").addEventListener("click", () => {
    lastExtracted = extractAll($("ie-input").value);
    render();
  });
  $("ie-output-defang").addEventListener("change", () => {
    if (lastExtracted) render();
  });
  $("ie-defang-raw").addEventListener("click", () => {
    $("ie-input").value = defangTextBlock($("ie-input").value);
  });
  $("ie-refang-raw").addEventListener("click", () => {
    $("ie-input").value = refangText($("ie-input").value);
  });
  $("ie-clear").addEventListener("click", () => {
    $("ie-input").value = "";
    lastExtracted = null;
    $("ie-results").classList.add("is-hidden");
    $("ie-summary").textContent = "Cleared.";
  });
  $("ie-sample").addEventListener("click", () => {
    $("ie-input").value = [
      "Incident Ticket #4821 — Suspected C2 & Phishing Follow-up",
      "Alert fired for CVE-2025-29927 and CVE-2024-1709 on web-prod-01 (10.20.4.18).",
      "Outbound beacon to hxxps://cdn-update[.]evil-c2-demo[.]com/payload.bin from 185[.]220[.]101[.]45",
      "Dropped binary SHA256: 275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
      "Legacy MD5 match: 44d88612fea8a8f36de82e1278abb02f",
      "Phishing sender: billing-alert[@]evil-c2-demo[.]com"
    ].join("\n");
    lastExtracted = extractAll($("ie-input").value);
    render();
  });

  document.querySelectorAll("[data-ie-plat]").forEach((b) => {
    b.addEventListener("click", () => {
      document.querySelectorAll("[data-ie-plat]").forEach((x) => x.classList.remove("active"));
      b.classList.add("active");
      plat = b.dataset.iePlat;
      if (lastExtracted) { lastKql = buildBulkKql(lastExtracted); $("ie-kql").textContent = lastKql; }
    });
  });
  document.querySelectorAll("[data-ie-tenant]").forEach((b) => {
    b.addEventListener("click", () => {
      document.querySelectorAll("[data-ie-tenant]").forEach((x) => x.classList.remove("active"));
      b.classList.add("active");
      tenant = b.dataset.ieTenant;
      if (lastExtracted) { lastKql = buildBulkKql(lastExtracted); $("ie-kql").textContent = lastKql; }
    });
  });
  $("ie-copy-kql").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(lastKql);
      const b = $("ie-copy-kql");
      const orig = b.textContent;
      b.textContent = "✓ Copied!";
      setTimeout(() => { b.textContent = orig; }, 1400);
    } catch (_) {}
  });
})();
