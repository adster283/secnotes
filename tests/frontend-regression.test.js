import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { describe, expect, it } from "vitest";

const ROOT = process.cwd();

function readFile(rel) {
  return fs.readFileSync(path.join(ROOT, rel), "utf8");
}

function createFakeElement(tag, id = "") {
  const classes = new Set();
  const listeners = new Map();
  const dataset = {};
  const attrs = new Map();
  const el = {
    tagName: String(tag || "DIV").toUpperCase(),
    id,
    nodeType: 1,
    textContent: "",
    value: "",
    checked: false,
    disabled: false,
    href: "",
    title: "",
    style: {},
    dataset,
    children: [],
    parentNode: null,
    scrollTop: 0,
    scrollHeight: 800,
    clientHeight: 300,
    classList: {
      add: (...cs) => cs.forEach((c) => classes.add(c)),
      remove: (...cs) => cs.forEach((c) => classes.delete(c)),
      toggle: (c, force) => {
        const next = force === undefined ? !classes.has(c) : Boolean(force);
        if (next) classes.add(c);
        else classes.delete(c);
        return next;
      },
      contains: (c) => classes.has(c),
    },
    get className() {
      return Array.from(classes).join(" ");
    },
    set className(val) {
      classes.clear();
      String(val || "")
        .split(/\s+/)
        .filter(Boolean)
        .forEach((c) => classes.add(c));
    },
    get firstChild() {
      return el.children[0] || null;
    },
    appendChild(child) {
      if (!child) return child;
      if (child.nodeType === 11) {
        child.children.forEach((c) => {
          c.parentNode = el;
          el.children.push(c);
        });
        child.children = [];
        return child;
      }
      child.parentNode = el;
      el.children.push(child);
      return child;
    },
    removeChild(child) {
      const idx = el.children.indexOf(child);
      if (idx >= 0) el.children.splice(idx, 1);
      child.parentNode = null;
      return child;
    },
    remove() {
      if (el.parentNode) el.parentNode.removeChild(el);
    },
    setAttribute(k, v) {
      attrs.set(k, String(v));
      if (k === "id") el.id = String(v);
      if (k === "class") el.className = String(v);
      if (k === "href") el.href = String(v);
    },
    getAttribute(k) {
      return attrs.get(k) || null;
    },
    removeAttribute(k) {
      attrs.delete(k);
    },
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push(fn);
    },
    dispatchEvent(evt) {
      const fns = listeners.get(evt.type) || [];
      fns.forEach((fn) => fn(evt));
    },
    click() {
      el.dispatchEvent({ type: "click", preventDefault() {}, target: el });
    },
    cloneNode() {
      const copy = createFakeElement(el.tagName, el.id);
      copy.className = el.className;
      copy.textContent = el.textContent;
      Object.assign(copy.dataset, el.dataset);
      return copy;
    },
    getBoundingClientRect() {
      return { top: 0, bottom: 100, left: 0, right: 100, width: 100, height: 100 };
    },
    querySelectorAll() {
      return [];
    },
    querySelector() {
      return null;
    },
    closest() {
      return null;
    },
  };
  return el;
}

function createFakeFragment() {
  const frag = {
    nodeType: 11,
    children: [],
    appendChild(child) {
      if (!child) return child;
      if (child.nodeType === 11) {
        frag.children.push(...child.children);
        child.children = [];
      } else {
        frag.children.push(child);
      }
      return child;
    },
  };
  return frag;
}

function collectText(node) {
  if (!node) return "";
  if (node.nodeType === 3) return String(node.textContent || "");
  return [String(node.textContent || ""), ...(node.children || []).map(collectText)].join(" ");
}

function makeSandbox(ids, fetchImpl) {
  const byId = new Map();
  ids.forEach((id) => byId.set(id, createFakeElement("div", id)));
  const docListeners = new Map();
  const winListeners = new Map();
  const body = createFakeElement("body");
  const document = {
    body,
    title: "",
    readyState: "complete",
    documentElement: createFakeElement("html"),
    fullscreenElement: null,
    getElementById: (id) => byId.get(id) || null,
    querySelector: () => null,
    querySelectorAll: () => [],
    createElement: (tag) => createFakeElement(tag),
    createTextNode: (t) => ({ nodeType: 3, textContent: String(t) }),
    createDocumentFragment: () => createFakeFragment(),
    addEventListener(type, fn) {
      if (!docListeners.has(type)) docListeners.set(type, []);
      docListeners.get(type).push(fn);
    },
    dispatchEvent(evt) {
      (docListeners.get(evt.type) || []).forEach((fn) => fn(evt));
    },
  };
  const win = {
    document,
    location: {
      href: "http://localhost:8080/cve/?id=CVE-2024-1709",
      origin: "http://localhost:8080",
      search: "?id=CVE-2024-1709",
      hash: "",
    },
    history: { replaceState() {} },
    navigator: { clipboard: { writeText: async () => {} } },
    localStorage: { getItem: () => null, setItem() {}, removeItem() {} },
    sessionStorage: { getItem: () => null, setItem() {}, removeItem() {} },
    requestAnimationFrame: (cb) => {
      cb(16);
      return 1;
    },
    cancelAnimationFrame() {},
    setTimeout,
    clearTimeout,
    setInterval: () => 1,
    clearInterval() {},
    performance: { now: () => 100 },
    URL,
    URLSearchParams,
    AbortController,
    CustomEvent: class CustomEvent {
      constructor(type, init = {}) {
        this.type = type;
        this.detail = init.detail;
      }
    },
    fetch: fetchImpl,
    addEventListener(type, fn) {
      if (!winListeners.has(type)) winListeners.set(type, []);
      winListeners.get(type).push(fn);
    },
    dispatchEvent(evt) {
      (winListeners.get(evt.type) || []).forEach((fn) => fn(evt));
    },
  };
  const ctx = vm.createContext({
    ...win,
    window: win,
    globalThis: win,
    document,
    fetch: fetchImpl,
    URL,
    URLSearchParams,
    AbortController,
    console,
    setTimeout,
    clearTimeout,
    setInterval: () => 1,
    clearInterval() {},
    performance: win.performance,
    requestAnimationFrame: win.requestAnimationFrame,
    cancelAnimationFrame: win.cancelAnimationFrame,
    navigator: win.navigator,
    localStorage: win.localStorage,
    sessionStorage: win.sessionStorage,
    history: win.history,
    location: win.location,
  });
  return { ctx, byId, win, document };
}

describe("Frontend Regression Checks (Script Order, CVE Lookup, KQL Builder, TV Mode)", () => {
  it("loads dom-safe.js in <head> before page scripts and includes cveawg.mitre.org in CSP", () => {
    const pages = ["public/index.html", "public/cve/index.html", "public/hunting/builder/index.html"];
    for (const p of pages) {
      const html = readFile(p);
      const domIdx = html.indexOf("dom-safe");
      expect(domIdx, `${p} should load dom-safe.js`).toBeGreaterThan(-1);
      expect(domIdx, `${p} should load dom-safe.js inside <head>`).toBeLessThan(html.indexOf("</head>"));
      expect(html).toContain("https://cveawg.mitre.org");
    }

    const cveHtml = readFile("public/cve/index.html");
    expect(cveHtml.indexOf("dom-safe")).toBeLessThan(cveHtml.indexOf("cve-lookup"));

    const builderHtml = readFile("public/hunting/builder/index.html");
    expect(builderHtml.indexOf("dom-safe")).toBeLessThan(builderHtml.indexOf("kql-builder"));

    const headers = readFile("static/_headers");
    expect(headers).toContain("https://cveawg.mitre.org");
  });

  it("cve-lookup.js completes live lookup without hanging on 'Fetching live...' and renders IOCs", async () => {
    const ids = [
      "cve-deep-shell", "cd-status-bar", "cd-cve-input", "cd-go-btn", "cd-page-h1",
      "cd-content", "cd-hero-card", "cd-overview-card", "cd-metrics-card",
      "cd-affected-card", "cd-related-card", "cd-template-banner", "cd-iocs-card",
      "cd-refs-card", "cd-kql-filename", "cd-kql-lines", "cd-kql-meta", "cd-kql-code",
      "cd-kql-builder-link", "cd-open-bulk", "cd-kql-copy", "cd-kql-download",
      "cd-extra-add", "cd-extra-raw", "cd-extra-status", "cd-extra-clear",
    ];
    const seenUrls = [];
    const { ctx, byId } = makeSandbox(ids, async (url) => {
      seenUrls.push(String(url));
      if (String(url).includes("/api/cve?id=CVE-2024-1709")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            cve: "CVE-2024-1709",
            found: true,
            title: "ScreenConnect Authentication Bypass",
            description: "ConnectWise ScreenConnect auth bypass flaw.",
            cvss: { version: "3.1", score: 10.0, severity: "CRITICAL", vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", source: "NVD" },
            epss: { score: 0.97, percentile: 0.99 },
            kev: { inKev: true, dateAdded: "2024-02-22", dueDate: "2024-02-29", requiredAction: "Patch immediately" },
            affected: [{ vendor: "ConnectWise", product: "ScreenConnect", versions: ["< 23.9.8"], fixed: ["23.9.8"], source: "CVE.org CNA" }],
            ips: ["203.0.113.10"],
            domains: ["evil-c2.example"],
            hashes: [],
            threatContext: { pulseCount: 2, pulses: [], adversaries: [], malware: ["LockBit"], attackIds: [] },
            sources: ["CVE.org CNA", "AlienVault OTX (Live)"],
            degraded: [],
          }),
        };
      }
      return { ok: false, status: 404, json: async () => ({}), text: async () => "" };
    });

    vm.runInContext(readFile("assets/js/dom-safe.js"), ctx);
    vm.runInContext(readFile("assets/js/cve-lookup.js"), ctx);
    await new Promise((r) => setTimeout(r, 30));

    expect(byId.get("cd-go-btn").textContent).toBe("🔎 Lookup CVE");
    expect(seenUrls.some((u) => u === "")).toBe(false);
    expect(seenUrls.some((u) => u.includes("/api/cve?id=CVE-2024-1709"))).toBe(true);
    expect(collectText(byId.get("cd-hero-card"))).toContain("CVE-2024-1709");
    expect(collectText(byId.get("cd-iocs-card"))).toContain("203.0.113.10");
    expect(collectText(byId.get("cd-iocs-card"))).toContain("evil-c2.example");
  });

  it("kql-builder.js fetches /api/cve IOCs and resolves affected tech without empty-URL fetches", async () => {
    const ids = [
      "cve-hunter", "kb-code-preview", "kb-filename", "kb-stat-lines", "kb-stat-platform",
      "kb-intel-card", "kb-pivots", "kb-cve-input", "kb-go-btn", "kb-panel-cve",
      "kb-panel-tech", "kb-panel-ioc", "kb-enhancements", "kb-extra-drawer",
      "kb-bulk-run", "kb-bulk-raw", "kb-bulk-status", "kb-bulk-drawer", "kb-bulk-clear",
      "kb-tech-preset", "kb-tech-names", "kb-tech-bins", "kb-tech-build",
      "kb-ioc-only-build", "kb-ioc-only-raw", "kb-ioc-only-status",
      "kb-opt-versions", "kb-opt-topcves", "kb-opt-iocs", "kb-opt-net",
      "kb-extra-add", "kb-extra-raw", "kb-extra-status", "kb-extra-clear",
      "kb-copy", "kb-download", "kb-share",
    ];
    const seenUrls = [];
    const { ctx, byId } = makeSandbox(ids, async (url) => {
      seenUrls.push(String(url));
      if (String(url).includes("/api/cve?id=CVE-2024-1709")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            cve: "CVE-2024-1709",
            found: true,
            title: "ScreenConnect Auth Bypass",
            description: "ConnectWise ScreenConnect",
            epss: { score: 0.97 },
            affected: [{ vendor: "ConnectWise", product: "ScreenConnect", versions: ["< 23.9.8"], fixed: ["23.9.8"] }],
            ips: ["203.0.113.55"],
            domains: ["c2.example"],
            hashes: ["a".repeat(64)],
            sources: ["CVE.org CNA", "ThreatFox (Live)"],
          }),
        };
      }
      return { ok: false, status: 404, json: async () => ({}), text: async () => "" };
    });
    ctx.location.search = "?cve=CVE-2024-1709";
    ctx.location.href = "http://localhost:8080/hunting/builder/?cve=CVE-2024-1709";
    ctx.window.location = ctx.location;

    vm.runInContext(readFile("assets/js/dom-safe.js"), ctx);
    vm.runInContext(readFile("assets/js/kql-engine.js"), ctx);
    vm.runInContext(readFile("assets/js/kql-builder.js"), ctx);
    await new Promise((r) => setTimeout(r, 30));

    expect(byId.get("kb-go-btn").textContent).toBe("⚡ Build KQL");
    expect(seenUrls.some((u) => u === "")).toBe(false);
    expect(collectText(byId.get("kb-intel-card"))).toContain("3 Live IOCs");
    expect(collectText(byId.get("kb-code-preview"))).toContain("203.0.113.55");
    expect(collectText(byId.get("kb-code-preview"))).toContain("c2.example");
  });

  it("main.js binds TV Mode, homepage filter tabs, and /kev/ search dynamically for radar hydration", () => {
    const mainSrc = readFile("assets/js/main.js");
    // Regression checks verifying startup gating on empty pre-hydration DOM was removed
    expect(mainSrc).not.toContain("if (kevModeBtns.length > 0 && kevHomeItems.length > 0)");
    expect(mainSrc).not.toContain("if (cvssFilterBtns.length > 0 && cvssHomeItems.length > 0)");
    expect(mainSrc).not.toContain("if (!tvHudBar || tvColumns.length === 0) return;");
    expect(mainSrc).not.toContain("if (bootTvShowcase && tvHudBar && tvColumns.length > 0)");
    expect(mainSrc).toContain("syncTvColumns()");
    expect(mainSrc).toContain("hydrateEpssScores();");
    expect(mainSrc).toContain("updateFreshnessPills();");
    expect(mainSrc).toContain("if (typeof applyKevPageFilters === \"function\") applyKevPageFilters();");
  });

  it("tools CSS prevents card/badge overflow and main.js supports granular Silence Pack selection + untagged pack", () => {
    const css = readFile("assets/css/main.css");
    expect(css).toContain("minmax(min(100%, 310px), 1fr)");
    expect(css).toMatch(/\.tool-card-top \.badge\s*\{[^}]*white-space:\s*normal/);
    expect(css).toContain(".silence-pack-card.is-expanded");
    expect(css).toContain(".silence-member-chip.is-kept");

    const mainSrc = readFile("assets/js/main.js");
    expect(mainSrc).toContain('id: "untagged"');
    expect(mainSrc).toContain('id: "redhat", label: "Red Hat (RHSA)"');
    expect(mainSrc).toContain("togglePackMember");
    expect(mainSrc).toContain("matchesActiveSilencePacksForText");

    const radarSrc = readFile("assets/js/radar-client.js");
    expect(radarSrc).toContain('untagged: (!vendor && !c.product) ? "true" : "false"');
  });

  it("homepage TV auto-refresh uses a single 30-minute loop synced with the backend", () => {
    const mainSrc = readFile("assets/js/main.js");
    expect(mainSrc).toContain("const REFRESH_MS = 30 * 60 * 1000;");
    expect(mainSrc).not.toContain("const REFRESH_MS = 60 * 60 * 1000;");
    expect(mainSrc).toContain("runTvRefresh");
    expect(mainSrc).toContain("tvHudRefreshEl");

    const radarSrc = readFile("assets/js/radar-client.js");
    expect(radarSrc).toContain('!document.getElementById("tv-refresh-toggle")');

    const docsSrc = readFile("content/docs/_index.md");
    expect(docsSrc).toContain("30-Minute Freshness & Auto-Refresh");
    expect(docsSrc).not.toContain("refreshes every 60 minutes");
  });

  it("removes the Projects section from nav, home, and index.json", () => {
    const hugoCfg = readFile("hugo.yaml");
    expect(hugoCfg).not.toContain("/projects/");
    expect(hugoCfg).not.toContain("name: Projects");

    const home = readFile("layouts/index.html");
    expect(home).not.toContain("$projectPages");
    expect(home).not.toContain("&amp; Projects");

    const idxJson = readFile("layouts/index.json");
    expect(idxJson).not.toContain('eq .Section "projects"');

    expect(fs.existsSync(path.join(ROOT, "content/projects"))).toBe(false);
    expect(fs.existsSync(path.join(ROOT, "layouts/projects"))).toBe(false);
    expect(fs.existsSync(path.join(ROOT, "archetypes/projects.md"))).toBe(false);
  });

  it("uses fixed external lookup URLs across Worker and frontend tools", () => {
    const workerIntel = readFile("worker/intel.js");
    expect(workerIntel).toContain("https://crt.sh/?q=${encHost}");
    expect(workerIntel).toContain("https://otx.alienvault.com/indicator/${otxType}/${enc}");
    expect(workerIntel).toContain("https://metadefender.opswat.com/results/file/${enc}/hash/overview");
    expect(workerIntel).toContain("https://bazaar.abuse.ch/browse.php?search=${mbQ}");
    expect(workerIntel).toContain("https://www.virustotal.com/gui/url/${urlHash}");
    expect(workerIntel).toContain("https://app.any.run/submissions/?query=");
    expect(workerIntel).not.toContain("https://otx.alienvault.com/indicator/ip/${enc}");

    const certJs = readFile("assets/js/tool-cert-recon.js");
    expect(certJs).toContain("https://crt.sh/?q=${dEnc}");
    expect(certJs).not.toContain("https://crt.sh/?q=%25.${dEnc}");

    const cveJs = readFile("assets/js/cve-lookup.js");
    expect(cveJs).toContain("https://viz.greynoise.io/query?gnql=");

    const ipJs = readFile("assets/js/tool-ip-domain.js");
    expect(ipJs).toContain("/results/file/${enc}/hash/overview");
    expect(ipJs).toContain("https://crt.sh/?q=${enc}");
  });

  it("bundles multi-version vendor advisories and upgrades Email DNS auditor with info drawers & RBL guard", () => {
    const radarSrc = readFile("assets/js/radar-client.js");
    expect(radarSrc).toContain("function getProductFamily(");
    expect(radarSrc).toContain("function buildAdvisoryBundleCard(");
    expect(radarSrc).toContain("radar-bundle-children");

    const dnsSrc = readFile("assets/js/tool-email-dns.js");
    expect(dnsSrc).toContain("127.255.255.254");
    expect(dnsSrc).toContain("Resolver blocked (public DoH)");
    expect(dnsSrc).toContain("EITHER SPF OR DKIM");
    expect(dnsSrc).toContain("buildInfoButtonAndDrawer");
    expect(dnsSrc).toContain("Check Threat Feeds (/api/intel)");
    expect(dnsSrc).toContain("RECORD_GUIDES");
    expect(dnsSrc).toContain("/guides/everything-email/02-email-authentication-spf-dkim-dmarc/");

    const maintDoc = readFile("SECURITY-MAINTENANCE.md");
    expect(maintDoc).toContain("Dependabot");
    expect(maintDoc).toContain("govulncheck");
  });

  it("lints all content/hunting/**/*.md KQL blocks for dynamic([expr]) and unprojected order-by columns", () => {
    const walk = (dir) => {
      let out = [];
      for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
        const p = path.join(dir, e.name);
        if (e.isDirectory()) out.push(...walk(p));
        else if (e.name.endsWith(".md")) out.push(p);
      }
      return out;
    };
    const errors = [];
    for (const file of walk(path.join(ROOT, "content/hunting"))) {
      const rel = path.relative(ROOT, file);
      const txt = fs.readFileSync(file, "utf8");
      const blocks = [...txt.matchAll(/```(?:kql|kusto)?\n([\s\S]*?)```/g)].map((m) => m[1]);
      blocks.forEach((kql, bi) => {
        if (/dynamic\(\[[^\]]*(strcat|iff|iif|tostring|column_ifexists|array_length)\s*\(/i.test(kql)) {
          errors.push(`${rel} block#${bi}: invalid dynamic([expr])`);
        }
        if (/\b(nullif|ifnull|nvl)\s*\(/i.test(kql)) {
          errors.push(`${rel} block#${bi}: invalid SQL function (nullif/ifnull/nvl)`);
        }
        if (/\bcontains_any\b/i.test(kql)) {
          errors.push(`${rel} block#${bi}: invalid KQL operator contains_any`);
        }
        if (/arg_max\([^)]+\)\./i.test(kql)) {
          errors.push(`${rel} block#${bi}: invalid arg_max(...).field access`);
        }
        if (/IsCompliant\s*==\s*true/i.test(kql)) {
          errors.push(`${rel} block#${bi}: invalid IsCompliant == true comparison (int vs bool)`);
        }
        if (/\bCvssScore\b/i.test(kql) && !/\bDeviceTvmSoftwareVulnerabilitiesKB\b/i.test(kql)) {
          errors.push(`${rel} block#${bi}: references CvssScore without DeviceTvmSoftwareVulnerabilitiesKB`);
        }
        const stages = kql.split(/\n\| /);
        for (let i = 0; i < stages.length - 1; i++) {
          const s1 = stages[i].trim();
          const s2 = stages[i + 1].trim();
          if (s1.startsWith("project ") && (s2.startsWith("order by ") || s2.startsWith("sort by "))) {
            const projStr = s1.slice("project ".length);
            const cols = [];
            let cur = "";
            let depth = 0;
            for (const ch of projStr) {
              if (ch === "(" || ch === "[") depth++;
              else if (ch === ")" || ch === "]") depth--;
              else if (ch === "," && depth === 0) {
                cols.push(cur);
                cur = "";
                continue;
              }
              cur += ch;
            }
            if (cur) cols.push(cur);
            const projSet = new Set(cols.map((c) => {
              const t = c.trim();
              const eq = t.indexOf("=");
              return (eq > 0 ? t.slice(0, eq) : t).trim();
            }));
            const ordLine = s2.split("\n")[0].replace(/^(order|sort) by\s+/, "");
            const ordCols = ordLine.split(",").map((c) => c.trim().split(/\s+/)[0]);
            const missing = ordCols.filter((c) => c && !projSet.has(c));
            if (missing.length) errors.push(`${rel} block#${bi}: order by unprojected ${missing.join(", ")}`);
          }
        }
      });
    }
    expect(errors).toEqual([]);
  });

  it("shared SecKqlEngine produces valid KQL across output modes, scopes, tenancy & platforms", () => {
    const engineCtx = { globalThis: null };
    engineCtx.globalThis = engineCtx;
    vm.createContext(engineCtx);
    vm.runInContext(readFile("assets/js/kql-engine.js"), engineCtx);
    const eng = engineCtx.SecKqlEngine;
    expect(eng).toBeDefined();

    for (const target of ["cve", "tech"]) {
      for (const detail of ["quick", "summary", "full"]) {
        for (const platform of ["xdr", "sentinel"]) {
          for (const tenant of ["single", "multi"]) {
            for (const deviceScope of ["all", "win-servers", "all-servers"]) {
              const kql = eng.buildUnifiedExposureQuery({
                target,
                detail,
                platform,
                tenant,
                lookback: "30d",
                deviceScope,
                includeVersions: true,
                includeTopCves: true,
                includeIocs: true,
                includeNetwork: true,
                cves: target === "cve" ? ["CVE-2025-29927"] : [],
                software: ["next.js", "node.js"],
                binaries: ["node.exe"],
                ips: ["203.0.113.10"],
                domains: ["evil.example"],
                hashes: ["a".repeat(64)],
                keywords: ["/exploit"],
                fixedSummary: ["Next.js >= 15.2.3"],
                label: "Test"
              });

              expect(kql).not.toMatch(/dynamic\(\[[^\]]*(strcat|iff|iif|tostring|column_ifexists|array_length)\s*\(/i);
              expect(kql).not.toMatch(/\b(nullif|ifnull|nvl)\s*\(/i);
              expect(kql).not.toMatch(/\bcontains_any\b/i);
              expect(kql).not.toMatch(/arg_max\([^)]+\)\./i);
              expect(kql).not.toMatch(/IsCompliant\s*==\s*true/i);
              if (/\bCvssScore\b/i.test(kql)) {
                expect(kql).toContain("DeviceTvmSoftwareVulnerabilitiesKB");
              }
              expect(kql).toContain("OSDisplay");
              expect(kql).toContain("RawOS");
              expect(kql).toContain("LegacyOS");

              if (deviceScope === "win-servers") {
                expect(kql).toContain('_OSCheck contains "WindowsServer"');
                expect(kql).toContain('_OSCheck contains "Windows Server"');
                expect(kql).toContain('DeviceType =~ "Server" and _OSCheck contains "Windows"');
                expect(kql).not.toContain('has_any ("WindowsServer"');
              } else if (deviceScope === "all-servers") {
                expect(kql).toContain('DeviceType =~ "Server"');
                expect(kql).toContain('_OSCheck contains "WindowsServer"');
              }

              // Validate | project -> | order by columns match
              const lines = kql.split("\n").map((l) => l.trim());
              const projLine = [...lines].reverse().find((l) => l.startsWith("| project "));
              const ordLine = [...lines].reverse().find((l) => l.startsWith("| order by "));
              expect(projLine).toBeDefined();
              expect(ordLine).toBeDefined();
              const projSet = new Set(projLine.slice("| project ".length).split(",").map((c) => c.trim().split("=")[0].trim()));
              const ordCols = ordLine.slice("| order by ".length).split(",").map((c) => c.trim().split(/\s+/)[0]);
              for (const col of ordCols) {
                expect(projSet.has(col)).toBe(true);
              }
              expect(projSet.has("ConfirmedCveHits")).toBe(true);

              if (detail === "summary") {
                expect(kql).toContain("pack_array(");
                expect(kql).toContain("DefenderStatus");
                expect(kql).toContain("scid-2010");
              } else if (detail === "full") {
                expect(kql).toContain("DefenderEnrolled");
                expect(kql).toContain("SensorStatus");
                expect(kql).toContain("AvStatus");
                expect(kql).toContain("LastCheckIn");
                expect(kql).toContain("LastAvScan");
                expect(kql).toContain("LastAvScanType");
              }
              if (platform === "sentinel") {
                expect(kql).toContain("TimeGenerated");
              }
            }
          }
        }
      }
    }

    // Confirm all 3 consumers delegate to SecKqlEngine and builder exposes Windows Servers scope button
    expect(readFile("assets/js/kql-builder.js")).toContain("window.SecKqlEngine.buildUnifiedExposureQuery");
    expect(readFile("assets/js/cve-lookup.js")).toContain("window.SecKqlEngine.buildUnifiedExposureQuery");
    const tcSrc = readFile("assets/js/template-customizer.js");
    expect(tcSrc).toContain("window.SecKqlEngine");
    expect(tcSrc).not.toMatch(/dynamic\(\[[^\]]*(strcat|iff|iif|tostring|column_ifexists|array_length)\s*\(/i);
    expect(tcSrc).not.toMatch(/\b(nullif|ifnull|nvl)\s*\(/i);
    expect(tcSrc).not.toMatch(/\bcontains_any\b/i);
    expect(tcSrc).not.toMatch(/arg_max\([^)]+\)\./i);
    expect(tcSrc).not.toMatch(/IsCompliant\s*==\s*true/i);
    expect(readFile("layouts/hunting/builder.html")).toContain('data-scope="win-servers"');
    expect(readFile("layouts/hunting/single.html")).toContain('data-tc-scope="win-servers"');
  });

  it("Email DNS auditor analyzes DMARC reporting configuration, providers & schedule", () => {
    const dnsSrc = readFile("assets/js/tool-email-dns.js");
    expect(dnsSrc).toContain("DMARC_REPORT_PROVIDERS");
    expect(dnsSrc).toContain("parseDmarcReporting");
    expect(dnsSrc).toContain("DMARC Reporting Configuration");
    expect(dnsSrc).toContain("Reporting Enabled");
    expect(dnsSrc).toContain("Reporting Disabled");
    expect(dnsSrc).toContain("AGGREGATE REPORTS (rua=)");
    expect(dnsSrc).toContain("FORENSIC REPORTS (ruf=)");
    expect(dnsSrc).toContain("dmarcian");
    expect(dnsSrc).toContain("valimail.com");
    expect(dnsSrc).toContain("decodeDmarcFo");
    expect(dnsSrc).toContain("formatInterval");
  });
});
