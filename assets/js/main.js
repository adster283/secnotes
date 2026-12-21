(() => {
  const escapeHtml = (s) =>
    String(s || "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  const parseUtcMs = (iso) => {
    const raw = String(iso || "").trim();
    if (!raw) return 0;
    const normalized = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/.test(raw) && !/(Z|[+-]\d{2}:?\d{2})$/i.test(raw)
      ? `${raw}Z`
      : raw;
    const ms = Date.parse(normalized);
    return Number.isNaN(ms) ? 0 : ms;
  };

  // 1. Theme toggle (dark default, persisted in localStorage)
  const root = document.documentElement;
  const toggleBtn = document.getElementById("theme-toggle");
  const makeSvgIcon = (children) => {
    const svgNS = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(svgNS, "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "2");
    children.forEach(([tag, attrs]) => {
      const node = document.createElementNS(svgNS, tag);
      Object.entries(attrs).forEach(([k, v]) => node.setAttribute(k, String(v)));
      svg.appendChild(node);
    });
    return svg;
  };
  const updateThemeIcon = (theme) => {
    if (!toggleBtn) return;
    toggleBtn.setAttribute("aria-label", theme === "light" ? "Switch to dark mode" : "Switch to light mode");
    const icon = theme === "light"
      ? makeSvgIcon([["path", { d: "M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z" }]])
      : makeSvgIcon([
          ["circle", { cx: 12, cy: 12, r: 5 }],
          ["line", { x1: 12, y1: 1, x2: 12, y2: 3 }],
          ["line", { x1: 12, y1: 21, x2: 12, y2: 23 }],
          ["line", { x1: 4.22, y1: 4.22, x2: 5.64, y2: 5.64 }],
          ["line", { x1: 18.36, y1: 18.36, x2: 19.78, y2: 19.78 }],
          ["line", { x1: 1, y1: 12, x2: 3, y2: 12 }],
          ["line", { x1: 21, y1: 12, x2: 23, y2: 12 }],
          ["line", { x1: 4.22, y1: 19.78, x2: 5.64, y2: 18.36 }],
          ["line", { x1: 18.36, y1: 5.64, x2: 19.78, y2: 4.22 }]
        ]);
    window.SecDOM.replace(toggleBtn, icon);
  };

  const currentTheme = root.getAttribute("data-theme") || "dark";
  updateThemeIcon(currentTheme);

  if (toggleBtn) {
    toggleBtn.addEventListener("click", () => {
      const next = (root.getAttribute("data-theme") || "dark") === "dark" ? "light" : "dark";
      root.setAttribute("data-theme", next);
      localStorage.setItem("secnotes-theme", next);
      updateThemeIcon(next);
      window.dispatchEvent(new CustomEvent("secnotes:themechange", { detail: { theme: next } }));
    });
  }

  // 1b. Mobile Navigation Drawer & Smart Collapsible Sidebars
  const navToggle = document.getElementById("nav-toggle");
  const mobileNav = document.getElementById("mobile-nav");
  if (navToggle && mobileNav) {
    const closeMobileNav = () => {
      mobileNav.classList.remove("open");
      navToggle.setAttribute("aria-expanded", "false");
    };
    navToggle.addEventListener("click", (e) => {
      e.stopPropagation();
      const open = mobileNav.classList.toggle("open");
      navToggle.setAttribute("aria-expanded", String(open));
    });
    document.addEventListener("click", (e) => {
      if (mobileNav.classList.contains("open") && !mobileNav.contains(e.target) && e.target !== navToggle) {
        closeMobileNav();
      }
    });
    window.addEventListener("resize", () => {
      if (window.innerWidth > 760) closeMobileNav();
    });
  }

  // Collapse guide/wiki sidebars by default on phones; keep open on desktop
  const syncDrawers = () => {
    const isMobile = window.innerWidth <= 820;
    document.querySelectorAll("details.mobile-drawer").forEach((el) => {
      if (isMobile) {
        if (!el.dataset.userToggled) el.removeAttribute("open");
      } else {
        el.setAttribute("open", "");
      }
    });
  };
  document.querySelectorAll("details.mobile-drawer").forEach((el) => {
    el.addEventListener("toggle", () => {
      if (window.innerWidth <= 820) el.dataset.userToggled = "true";
    });
  });
  syncDrawers();
  window.addEventListener("resize", syncDrawers);

  // 2. Guide Focus / Wide Reading Mode toggle
  const wideBtn = document.getElementById("wide-mode-toggle");
  if (wideBtn) {
    const applyWide = (enabled) => {
      document.body.classList.toggle("wide-reading", enabled);
      wideBtn.classList.toggle("active", enabled);
      wideBtn.textContent = enabled ? "⇥ Show Sidebars" : "⇔ Focus Mode";
    };
    const savedWide = localStorage.getItem("secnotes-wide") === "true";
    applyWide(savedWide);
    wideBtn.addEventListener("click", () => {
      const next = !document.body.classList.contains("wide-reading");
      localStorage.setItem("secnotes-wide", String(next));
      applyWide(next);
    });
  }

  // 3. Copy buttons on code blocks + Top-of-page Quick Copy KQL button
  document.querySelectorAll(".copy-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const wrap = btn.closest(".code-block-wrap");
      const codeEl = wrap && wrap.querySelector("pre code, pre");
      if (!codeEl) return;
      try {
        await navigator.clipboard.writeText(codeEl.innerText);
        const orig = btn.textContent;
        btn.textContent = "Copied!";
        btn.classList.add("copied");
        setTimeout(() => {
          btn.textContent = orig;
          btn.classList.remove("copied");
        }, 1600);
      } catch (_) {
        btn.textContent = "Failed";
      }
    });
  });

  const quickCopyBtn = document.getElementById("quick-copy-kql");
  if (quickCopyBtn) {
    quickCopyBtn.addEventListener("click", async () => {
      const firstCode = document.querySelector(".code-block-wrap pre code, .code-block-wrap pre");
      if (!firstCode) return;
      try {
        await navigator.clipboard.writeText(firstCode.innerText);
        const orig = quickCopyBtn.textContent;
        quickCopyBtn.textContent = "✓ KQL Copied!";
        setTimeout(() => { quickCopyBtn.textContent = orig; }, 1800);
      } catch (_) {
        quickCopyBtn.textContent = "Copy Failed";
      }
    });
  }

  // 3b. Home Flash Alert Notification Banner (cycles non-browser KEV / CVSS 9.5+ from last 8h, with graceful fallback)
  const BROWSER_SILENCE_RE = /(google chrome|chromium|microsoft edge|mozilla firefox|apple safari|opera browser|brave browser|vivaldi|webkit|blink in google|v8 in google|dawn in google)/i;
  const epssRegistry = {};
  const formatEpssClass = (val) => {
    if (val === null || val === undefined || Number.isNaN(val)) return "epss-na";
    if (val >= 0.5) return "epss-crit";
    if (val >= 0.1) return "epss-high";
    if (val >= 0.01) return "epss-med";
    return "epss-low";
  };
  const formatEpssPct = (val) => {
    if (val === null || val === undefined || Number.isNaN(val)) return "—";
    const pct = val * 100;
    return pct >= 10 ? `${pct.toFixed(1)}%` : `${pct.toFixed(2)}%`;
  };

  let refreshFlashBadges = null;
  const flashBanner = document.getElementById("flash-banner");
  if (flashBanner) {
    try {
      const rebuildFlashPool = () => {
        const rawItems = JSON.parse(flashBanner.dataset.items || "[]")
          .filter((it) => it && !BROWSER_SILENCE_RE.test(it.summary || ""));
        const byCve = new Map();
        rawItems.forEach((item) => {
          if (!item || !item.cveID) return;
          const prev = byCve.get(item.cveID);
          if (!prev) {
            byCve.set(item.cveID, { ...item });
          } else {
            byCve.set(item.cveID, {
              ...prev,
              inKev: prev.inKev || item.inKev,
              isAdvisory: prev.isAdvisory || item.isAdvisory,
              advisorySource: prev.advisorySource || item.advisorySource || "",
              advisoryKind: prev.advisoryKind || item.advisoryKind || "",
              vendor: prev.vendor || item.vendor || "",
              product: prev.product || item.product || "",
              score: Math.max(parseFloat(prev.score || 0), parseFloat(item.score || 0)) > 0
                ? String(Math.max(parseFloat(prev.score || 0), parseFloat(item.score || 0)).toFixed(1))
                : "",
              epss: prev.epss !== "" && prev.epss != null ? prev.epss : item.epss,
              epssPct: prev.epssPct || item.epssPct,
              kind: (prev.inKev || item.inKev) && (prev.score || item.score) ? "KEV + CVSS" : (prev.inKev || item.inKev ? "KEV" : prev.kind),
              publishedAt: (parseUtcMs(item.publishedAt) > parseUtcMs(prev.publishedAt)) ? item.publishedAt : prev.publishedAt
            });
          }
        });
        return Array.from(byCve.values())
          .map((it) => ({ ...it, ts: parseUtcMs(it.publishedAt) }))
          .sort((a, b) => b.ts - a.ts);
      };
      let allDeduped = rebuildFlashPool();
      window.__secnotesRebuildFlashPool = () => { allDeduped = rebuildFlashPool(); };

      const H3 = 3 * 3600 * 1000;
      const H48 = 48 * 3600 * 1000;

      const formatAge = (ts) => {
        if (!ts) return "";
        const diffMin = Math.max(1, Math.floor((Date.now() - ts) / 60000));
        if (diffMin < 60) return `${diffMin}m ago`;
        const diffHr = Math.floor(diffMin / 60);
        if (diffHr < 48) return `${diffHr}h ago`;
        return `${Math.floor(diffHr / 24)}d ago`;
      };

      const labelEl = document.getElementById("flash-window-label");
      const linkEl = document.getElementById("flash-link");
      const badgesEl = document.getElementById("flash-badges");
      const cveEl = document.getElementById("flash-cve");
      const textEl = document.getElementById("flash-text");
      const ageEl = document.getElementById("flash-age");
      const counterEl = document.getElementById("flash-counter");
      const progressBar = document.getElementById("flash-progress-bar");
      const prevBtn = document.getElementById("flash-prev");
      const nextBtn = document.getElementById("flash-next");
      const pauseBtn = document.getElementById("flash-pause");
      const closeBtn = document.getElementById("flash-close");

      let activeItems = [];
      let idx = 0;
      let paused = false;
      let hovered = false;
      let dismissed = false;
      const INTERVAL_MS = 5500;
      let elapsed = 0;
      let lastTick = performance.now();

      const buildFlashBadgeNodes = (it) => {
        const { el } = window.SecDOM;
        const nodes = [];
        if (it.isAdvisory) {
          const srcLbl = it.advisorySource || "Advisory";
          const icon = it.advisoryKind === "vendor" ? "📡" : "✦";
          nodes.push(el("span", { class: `badge ${it.advisoryKind === "vendor" ? "badge-accent" : "badge-cyan"}` }, `${icon} ${srcLbl}`));
        }
        if (it.score) {
          const sc = parseFloat(it.score);
          const cls = sc >= 9.8 ? "cvss-pill cvss-max" : "cvss-pill cvss-high";
          nodes.push(el("span", { class: cls }, `CVSS ${it.score}`));
        }
        if (it.inKev) {
          nodes.push(el("span", { class: "badge badge-danger" }, "KEV EXPLOITED"));
        }
        const live = epssRegistry[it.cveID];
        const epssVal = live ? live.epss : (it.epss !== "" && it.epss != null ? parseFloat(it.epss) : null);
        if (epssVal !== null && !Number.isNaN(epssVal)) {
          nodes.push(el("span", { class: `epss-pill ${formatEpssClass(epssVal)}` }, `EPSS ${formatEpssPct(epssVal)}`));
        }
        return nodes;
      };

      const renderSlide = (newIdx, animate = true) => {
        if (activeItems.length === 0) return;
        idx = (newIdx + activeItems.length) % activeItems.length;
        const it = activeItems[idx];
        const apply = () => {
          if (linkEl) {
            linkEl.href = window.SecDOM.safeUrl(it.url || "#");
            if (String(it.url || "").startsWith("/")) {
              linkEl.removeAttribute("target");
              linkEl.removeAttribute("rel");
            } else {
              linkEl.target = "_blank";
              linkEl.rel = "noopener noreferrer";
            }
          }
          if (badgesEl) window.SecDOM.replace(badgesEl, ...buildFlashBadgeNodes(it));
          if (cveEl) cveEl.textContent = it.cveID;
          if (textEl) textEl.textContent = it.summary;
          if (ageEl) ageEl.textContent = formatAge(it.ts);
          if (counterEl) counterEl.textContent = `${idx + 1} / ${activeItems.length}`;
          elapsed = 0;
          if (progressBar) progressBar.style.width = "0%";
        };

        if (animate && linkEl) {
          linkEl.classList.add("is-fading");
          setTimeout(() => {
            apply();
            linkEl.classList.remove("is-fading");
          }, 160);
        } else {
          apply();
        }
      };

      // Strictly high-signal filter: ONLY CVSS 10.0 in last 48h OR brand-new KEV/Advisory/CVE in last 3h. Hidden if empty!
      window.__secnotesRefreshFlash = (isSuppressedFn) => {
        if (dismissed) {
          flashBanner.classList.add("is-hidden");
          return;
        }
        const nowMs = Date.now();
        let hasCvss10 = false;
        let hasFresh3h = false;

        activeItems = allDeduped.filter((it) => {
          if (!it.ts) return false;
          const age = nowMs - it.ts;
          if (age < -3600000) return false; // ignore far-future clock skew
          const isCvss10 = parseFloat(it.score || "0") >= 10.0 && age <= H48;
          const isFresh3h = age <= H3;
          if (!isCvss10 && !isFresh3h) return false;
          if (typeof isSuppressedFn === "function" && isSuppressedFn(it)) return false;
          if (isCvss10) hasCvss10 = true;
          if (isFresh3h) hasFresh3h = true;
          return true;
        });

        if (activeItems.length === 0) {
          flashBanner.classList.add("is-hidden");
          return;
        }

        const windowLabel = (hasCvss10 && hasFresh3h)
          ? "🚨 BREAKING · <3H & CVSS 10"
          : (hasCvss10 ? "🚨 CVSS 10.0 · 48H" : "⚡ BREAKING · <3H");
        if (labelEl) labelEl.textContent = windowLabel;
        flashBanner.classList.remove("is-hidden");
        renderSlide(0, false);
      };

      refreshFlashBadges = () => {
        if (badgesEl && activeItems[idx]) {
          window.SecDOM.replace(badgesEl, ...buildFlashBadgeNodes(activeItems[idx]));
        }
      };

      const step = (now) => {
        const dt = now - lastTick;
        lastTick = now;
        if (!paused && !hovered && activeItems.length > 1 && !flashBanner.classList.contains("is-hidden")) {
          elapsed += dt;
          if (progressBar) {
            progressBar.style.width = `${Math.min(100, (elapsed / INTERVAL_MS) * 100)}%`;
          }
          if (elapsed >= INTERVAL_MS) {
            renderSlide(idx + 1, true);
          }
        }
        requestAnimationFrame(step);
      };
      requestAnimationFrame(step);

      flashBanner.addEventListener("mouseenter", () => { hovered = true; });
      flashBanner.addEventListener("mouseleave", () => { hovered = false; });

      if (prevBtn) prevBtn.addEventListener("click", () => renderSlide(idx - 1, true));
      if (nextBtn) nextBtn.addEventListener("click", () => renderSlide(idx + 1, true));
      if (pauseBtn) {
        pauseBtn.addEventListener("click", () => {
          paused = !paused;
          pauseBtn.textContent = paused ? "▶" : "⏸";
          pauseBtn.setAttribute("aria-label", paused ? "Resume cycling" : "Pause cycling");
        });
      }
      if (closeBtn) {
        closeBtn.addEventListener("click", () => {
          dismissed = true;
          flashBanner.classList.add("is-hidden");
        });
      }
    } catch (_) {
      flashBanner.classList.add("is-hidden");
    }
  }

  // 3c. Live FIRST.org EPSS Score Hydration (batches all CVEs on page into 1 CORS request, cached 15 min)
  const hydrateEpssScores = async () => {
    const pills = Array.from(document.querySelectorAll("[data-epss-cve]"));
    if (pills.length === 0) return;

    const cves = Array.from(new Set(
      pills.map((el) => el.dataset.epssCve).filter((id) => id && /^CVE-\d{4}-\d+$/i.test(id))
    ));
    if (cves.length === 0) return;

    const CACHE_KEY = "secnotes-epss-cache-v1";
    const CACHE_TTL = 15 * 60 * 1000;
    let cache = {};
    try {
      const parsed = JSON.parse(sessionStorage.getItem(CACHE_KEY) || "{}");
      if (parsed && parsed.ts && (Date.now() - parsed.ts) < CACHE_TTL && parsed.map) {
        cache = parsed.map;
      }
    } catch (_) {}

    const applyMap = (map) => {
      Object.assign(epssRegistry, map);
      pills.forEach((el) => {
        const id = el.dataset.epssCve;
        const entry = map[id];
        const compact = el.closest("td") !== null; // KEV table has its own EPSS column header
        el.classList.remove("epss-crit", "epss-high", "epss-med", "epss-low", "epss-na");
        if (entry && entry.epss !== null && !Number.isNaN(entry.epss)) {
          const cls = formatEpssClass(entry.epss);
          const pctStr = formatEpssPct(entry.epss);
          el.classList.add(cls);
          el.textContent = compact ? pctStr : `EPSS ${pctStr}`;
          const pctl = entry.percentile != null ? `${(entry.percentile * 100).toFixed(1)}th percentile` : "";
          el.title = `FIRST EPSS: ${pctStr} probability of exploitation in next 30 days${pctl ? ` (${pctl})` : ""}${entry.date ? ` · Updated ${entry.date}` : ""}`;
          const row = el.closest(".kev-row");
          if (row) row.dataset.epss = String(entry.epss);
        } else if (el.textContent.includes("…")) {
          el.classList.add("epss-na");
          el.textContent = compact ? "—" : "EPSS —";
          el.title = "Not yet scored by FIRST EPSS (brand-new CVE)";
        }
      });
      if (typeof refreshFlashBadges === "function") refreshFlashBadges();
    };

    const missing = cves.filter((id) => !(id in cache));
    if (Object.keys(cache).length > 0) applyMap(cache);
    if (missing.length === 0) return;

    // Fetch missing CVEs in chunks of 80 (FIRST API limit is 100 per call)
    const freshMap = { ...cache };
    for (let i = 0; i < missing.length; i += 80) {
      const chunk = missing.slice(i, i + 80);
      try {
        const res = await fetch(`https://api.first.org/data/v1/epss?cve=${encodeURIComponent(chunk.join(","))}`);
        if (!res.ok) continue;
        const json = await res.json();
        const foundSet = new Set();
        if (json && Array.isArray(json.data)) {
          json.data.forEach((d) => {
            if (!d.cve) return;
            foundSet.add(d.cve);
            freshMap[d.cve] = {
              epss: parseFloat(d.epss),
              percentile: d.percentile != null ? parseFloat(d.percentile) : null,
              date: d.date || ""
            };
          });
        }
        chunk.forEach((id) => {
          if (!foundSet.has(id)) freshMap[id] = { epss: null, percentile: null, date: "" };
        });
      } catch (_) {}
    }

    try {
      sessionStorage.setItem(CACHE_KEY, JSON.stringify({ ts: Date.now(), map: freshMap }));
    } catch (_) {}
    applyMap(freshMap);
  };
  hydrateEpssScores();

  // 3d. Granular Freshness Pills (NEW <1H / <2H / <4H / <12H / <48H) — live-updated every 60s for TV dashboards
  const updateFreshnessPills = () => {
    const pills = document.querySelectorAll(".age-pill[data-age-ts]");
    if (pills.length === 0) return;
    const now = Date.now();
    const AGE_CLASSES = ["age-1h", "age-2h", "age-4h", "age-12h", "age-48h"];

    const fmtRel = (ms) => {
      const mins = Math.max(1, Math.floor(ms / 60000));
      if (mins < 60) return `${mins}m ago`;
      const hrs = Math.floor(mins / 60);
      const rem = mins % 60;
      if (hrs < 48) return rem > 0 ? `${hrs}h ${rem}m ago` : `${hrs}h ago`;
      return `${Math.floor(hrs / 24)}d ago`;
    };

    pills.forEach((el) => {
      const ts = parseUtcMs(el.dataset.ageTs);
      const dateOnly = el.dataset.ageDateOnly === "true";
      const fallbackFresh = el.dataset.ageFallback === "true";
      el.classList.remove(...AGE_CLASSES, "is-hidden");

      if (!ts) {
        if (fallbackFresh) {
          el.classList.add("age-48h");
          el.textContent = "NEW <48H";
        } else {
          el.classList.add("is-hidden");
        }
        return;
      }

      const diffMs = Math.max(0, now - ts);
      const diffHours = diffMs / 3600000;

      if (dateOnly) {
        if (diffHours <= 48 || (fallbackFresh && diffHours <= 60)) {
          el.classList.add("age-48h");
          el.textContent = "NEW <48H";
          el.title = `Added ${(el.dataset.ageTs || "").slice(0, 10)} (CISA KEV date-only · within 48h window)`;
        } else {
          el.classList.add("is-hidden");
        }
        return;
      }

      if (diffHours > 48) {
        el.classList.add("is-hidden");
        return;
      }

      let cls = "age-48h";
      let label = "NEW <48H";
      if (diffHours <= 1) {
        cls = "age-1h";
        label = "NEW <1H";
      } else if (diffHours <= 2) {
        cls = "age-2h";
        label = "NEW <2H";
      } else if (diffHours <= 4) {
        cls = "age-4h";
        label = "NEW <4H";
      } else if (diffHours <= 12) {
        cls = "age-12h";
        label = "NEW <12H";
      }

      el.classList.add(cls);
      el.textContent = label;
      const d = new Date(ts);
      const utcStr = d.toISOString().slice(0, 16).replace("T", " ") + " UTC";
      let nzStr = "";
      try {
        nzStr = " · " + d.toLocaleString("en-NZ", { timeZone: "Pacific/Auckland", hour12: false }) + " NZT";
      } catch (_) {}
      el.title = `Published ${fmtRel(diffMs)} (${utcStr}${nzStr})`;
    });
  };
  updateFreshnessPills();
  if (document.querySelector(".age-pill[data-age-ts]")) {
    setInterval(updateFreshnessPills, 60000);
  }

  // 4 & 5. Home: KEV + Critical CVE filters + Cross-Panel Affected Vendor Radar Strip + Silence Packs & Exclusions
  const VERIFIED_CVES_KEY = "secnotes-verified-cves-v1";
  const HIDDEN_VENDORS_KEY = "secnotes-hidden-vendors-v1";
  const HIDDEN_PRODUCTS_KEY = "secnotes-hidden-products-v1";
  const SILENCE_PACKS_KEY = "secnotes-silence-packs-v1";

  const SILENCE_PACKS = [
    {
      id: "soho-routers",
      icon: "🌐",
      name: "Consumer / SOHO Routers & IoT",
      desc: "Tenda, TOTOLINK, D-Link, TP-Link, Netgear, Linksys, DrayTek, Wavlink, Hikvision, Dahua, IP Cameras",
      terms: ["tenda", "totolink", "toto-link", "d-link", "tp-link", "netgear", "linksys", "draytek", "wavlink", "trendnet", "lb-link", "cudy", "mercusys", "hikvision", "dahua", "asus router", "asuswrt", "belkin", "edimax", "reolink", "foscam", "ip camera", "smart home"],
      members: [
        { id: "tenda", label: "Tenda", terms: ["tenda"] },
        { id: "totolink", label: "TOTOLINK", terms: ["totolink", "toto-link"] },
        { id: "dlink", label: "D-Link", terms: ["d-link"] },
        { id: "tplink", label: "TP-Link", terms: ["tp-link", "mercusys"] },
        { id: "netgear", label: "Netgear", terms: ["netgear"] },
        { id: "linksys", label: "Linksys / Belkin", terms: ["linksys", "belkin"] },
        { id: "draytek", label: "DrayTek", terms: ["draytek"] },
        { id: "cameras", label: "Hikvision / Dahua / IP Cams", terms: ["hikvision", "dahua", "reolink", "foscam", "ip camera", "smart home"] },
        { id: "other-soho", label: "Wavlink / TRENDnet / ASUS", terms: ["wavlink", "trendnet", "lb-link", "cudy", "edimax", "asus router", "asuswrt"] }
      ]
    },
    {
      id: "cms-plugins",
      icon: "📝",
      name: "CMS, Blogs & Website Plugins",
      desc: "WordPress, Elementor, WooCommerce, Drupal, Joomla, Magento, PrestaShop, TYPO3, Moodle, OpenCart",
      terms: ["wordpress", "elementor", "woocommerce", "drupal", "joomla", "magento", "prestashop", "typo3", "craft cms", "moodle", "phpbb", "mediawiki", "wp-content", "wordpress plugin", "opencart", "ghost cms", "concrete cms", "strapi"],
      members: [
        { id: "wordpress", label: "WordPress / Plugins", terms: ["wordpress", "elementor", "woocommerce", "wp-content", "wordpress plugin"] },
        { id: "drupal", label: "Drupal", terms: ["drupal"] },
        { id: "joomla", label: "Joomla", terms: ["joomla"] },
        { id: "magento", label: "Magento", terms: ["magento"] },
        { id: "prestashop", label: "PrestaShop / OpenCart", terms: ["prestashop", "opencart"] },
        { id: "typo3", label: "TYPO3", terms: ["typo3"] },
        { id: "moodle", label: "Moodle", terms: ["moodle"] },
        { id: "other-cms", label: "Craft / Strapi / Ghost / Wiki", terms: ["craft cms", "strapi", "ghost cms", "concrete cms", "phpbb", "mediawiki"] }
      ]
    },
    {
      id: "niche-php",
      icon: "🧪",
      name: "Niche PHP / Hobby & Self-Hosted Apps",
      desc: "SourceCodester, Code-Projects, PHPGurukul, Campcodes, Kashipara, ThinkPHP, RuoYi, Dolibarr, GLPI, osTicket",
      terms: ["code-projects", "sourcecodester", "phpgurukul", "campcodes", "kashipara", "1000 projects", "oretnom23", "itsourcecode", "phpmaker", "thinkphp", "jeecg", "ruoyi", "yonyou", "weaver e-cology", "seeyon", "school management", "hospital management", "dolibarr", "glpi", "osticket", "liferay", "matomo", "owncloud", "nextcloud"],
      members: [
        { id: "student-php", label: "SourceCodester / Code-Projects", terms: ["code-projects", "sourcecodester", "phpgurukul", "campcodes", "kashipara", "1000 projects", "oretnom23", "itsourcecode", "phpmaker", "school management", "hospital management"] },
        { id: "cn-oa", label: "ThinkPHP / RuoYi / Yonyou", terms: ["thinkphp", "jeecg", "ruoyi", "yonyou", "weaver e-cology", "seeyon"] },
        { id: "dolibarr", label: "Dolibarr", terms: ["dolibarr"] },
        { id: "glpi", label: "GLPI", terms: ["glpi"] },
        { id: "osticket", label: "osTicket", terms: ["osticket"] },
        { id: "nextcloud", label: "Nextcloud / ownCloud", terms: ["nextcloud", "owncloud"] },
        { id: "liferay", label: "Liferay / Matomo", terms: ["liferay", "matomo"] }
      ]
    },
    {
      id: "browsers-mobile",
      icon: "📱",
      name: "Browsers & Consumer Mobile/OS",
      desc: "Chrome, Firefox, Edge, Safari, Android, iOS, iPadOS, macOS, Xiaomi, Qualcomm, MediaTek, Samsung",
      terms: ["google chrome", "chromium", "mozilla firefox", "microsoft edge", "apple safari", "webkit", "android", "ipados", "macos", "xiaomi", "qualcomm", "mediatek", "samsung mobile", "huawei", "opera browser", "brave browser"],
      members: [
        { id: "chrome", label: "Google Chrome / Chromium", terms: ["google chrome", "chromium"] },
        { id: "firefox", label: "Mozilla Firefox", terms: ["mozilla firefox"] },
        { id: "edge", label: "Microsoft Edge", terms: ["microsoft edge"] },
        { id: "safari", label: "Safari / WebKit", terms: ["apple safari", "webkit"] },
        { id: "android", label: "Android", terms: ["android"] },
        { id: "apple-os", label: "iPadOS / macOS", terms: ["ipados", "macos"] },
        { id: "mobile-hw", label: "Qualcomm / MediaTek / Xiaomi", terms: ["xiaomi", "qualcomm", "mediatek", "samsung mobile", "huawei", "opera browser", "brave browser"] }
      ]
    },
    {
      id: "ot-industrial",
      icon: "🏭",
      name: "Industrial / OT, CISA ICS & Healthcare",
      desc: "CISA ICS, Siemens, Schneider Electric, Rockwell, Honeywell, ABB, Mitsubishi, Delta, Yokogawa, Advantech, Moxa",
      terms: ["cisa ics", "icsa-", "icsma-", "scada", "siemens", "schneider electric", "rockwell automation", "allen-bradley", "honeywell", "mitsubishi electric", "yokogawa", "advantech", "moxa", "delta electronics", "hitachi energy", "omron", "emerson", "ge vernova", "beckhoff", "wago", "phoenix contact", "philips healthcare", "ge healthcare", "baxter", "medtronic"],
      members: [
        { id: "siemens", label: "Siemens", terms: ["siemens"] },
        { id: "schneider", label: "Schneider Electric", terms: ["schneider electric"] },
        { id: "rockwell", label: "Rockwell / Allen-Bradley", terms: ["rockwell automation", "allen-bradley"] },
        { id: "honeywell", label: "Honeywell", terms: ["honeywell"] },
        { id: "mitsubishi", label: "Mitsubishi / Yokogawa", terms: ["mitsubishi electric", "yokogawa"] },
        { id: "advantech", label: "Advantech / Moxa", terms: ["advantech", "moxa"] },
        { id: "healthcare", label: "Medical (ICSMA / Philips / GE)", terms: ["icsma-", "philips healthcare", "ge healthcare", "baxter", "medtronic"] },
        { id: "other-ics", label: "CISA ICS / Delta / Omron / SCADA", terms: ["cisa ics", "icsa-", "scada", "delta electronics", "hitachi energy", "omron", "emerson", "ge vernova", "beckhoff", "wago", "phoenix contact"] }
      ]
    },
    {
      id: "dev-packages",
      icon: "📦",
      name: "Open-Source Dev Packages (PyPI/npm/Rust/Go)",
      desc: "PYSEC, RustSec, npm, PyPI, Cargo, RubyGems, Packagist, Composer, NuGet, Go modules (non-infra dev libs)",
      terms: ["pysec-", "rustsec-", "pypi", "rubygems", "packagist", "crates.io", "cargo", "nuget", "npm package", "python package", "rustsec"],
      members: [
        { id: "pypi", label: "PyPI / Python", terms: ["pysec-", "pypi", "python package"] },
        { id: "npm", label: "npm", terms: ["npm package"] },
        { id: "rust", label: "Rust / Cargo", terms: ["rustsec-", "rustsec", "crates.io", "cargo"] },
        { id: "ruby", label: "RubyGems", terms: ["rubygems"] },
        { id: "packagist", label: "Packagist / Composer", terms: ["packagist"] },
        { id: "nuget", label: "NuGet", terms: ["nuget"] }
      ]
    },
    {
      id: "nas-printers",
      icon: "💾",
      name: "Consumer / SMB NAS & Office Printers",
      desc: "QNAP, Synology, Asustor, TerraMaster, WD My Cloud, HP/Canon/Brother/Xerox/Ricoh/Lexmark/Kyocera printers",
      terms: ["qnap", "synology", "asustor", "terramaster", "wd my cloud", "western digital", "buffalo nas", "hp printer", "laserjet", "canon printer", "brother printer", "xerox", "ricoh", "lexmark", "kyocera", "konica minolta", "epson"],
      members: [
        { id: "qnap", label: "QNAP", terms: ["qnap"] },
        { id: "synology", label: "Synology", terms: ["synology"] },
        { id: "other-nas", label: "Asustor / TerraMaster / WD", terms: ["asustor", "terramaster", "wd my cloud", "western digital", "buffalo nas"] },
        { id: "printers", label: "HP / Canon / Brother / Xerox / Ricoh", terms: ["hp printer", "laserjet", "canon printer", "brother printer", "xerox", "ricoh", "lexmark", "kyocera", "konica minolta", "epson"] }
      ]
    },
    {
      id: "linux-distros",
      icon: "🐧",
      name: "Linux Distro Advisories (Ubuntu/Debian/RHSA)",
      desc: "Ubuntu USN, Debian DSA, Red Hat RHSA, SUSE, Fedora, Alpine (expand to keep e.g. only Red Hat)",
      terms: ["ubuntu usn", "usn-", "debian dsa", "dsa-", "red hat rhsa", "rhsa-", "canonical", "suse linux", "fedora", "alpine linux"],
      members: [
        { id: "ubuntu", label: "Ubuntu / Canonical", terms: ["ubuntu usn", "usn-", "canonical"] },
        { id: "debian", label: "Debian (DSA)", terms: ["debian dsa", "dsa-"] },
        { id: "redhat", label: "Red Hat (RHSA)", terms: ["red hat rhsa", "rhsa-"] },
        { id: "suse", label: "SUSE Linux", terms: ["suse linux"] },
        { id: "fedora", label: "Fedora", terms: ["fedora"] },
        { id: "alpine", label: "Alpine Linux", terms: ["alpine linux"] }
      ]
    },
    {
      id: "untagged",
      icon: "❓",
      name: "Untagged / Unclassified Items",
      desc: "Hide CVEs or advisories without a detected vendor/product tag (off by default)",
      untaggedOnly: true,
      terms: [],
      members: []
    }
  ];

  const SILENCE_PRESETS = {
    "corp-soc": ["soho-routers", "cms-plugins", "niche-php", "browsers-mobile", "ot-industrial", "nas-printers", "dev-packages"],
    "cloud-devsecops": ["soho-routers", "niche-php", "browsers-mobile", "ot-industrial", "nas-printers"]
  };

  const VENDOR_CATALOG = {
    net: ["Cisco", "Fortinet", "Palo Alto Networks", "Juniper", "Ivanti", "Citrix", "F5", "SonicWall", "Ubiquiti", "Cloudflare", "Zscaler", "Netskope", "Check Point", "WatchGuard", "Barracuda", "Sophos", "HPE Networking", "Aruba", "MikroTik", "Zyxel", "OpenVPN"],
    infra: ["Microsoft", "VMware", "Dell", "HPE Servers", "Supermicro", "Lenovo", "Veeam", "Nutanix", "Proxmox", "NetApp", "Commvault", "Rubrik", "Cohesity"],
    apps: ["Okta", "Oracle", "SAP", "Atlassian", "GitLab", "Jenkins", "Adobe", "ServiceNow", "SolarWinds", "ManageEngine", "Progress", "CrowdStrike", "Splunk", "Tenable", "Salesforce", "IBM", "WordPress", "Apple"],
    cloud: ["AWS", "Google Cloud", "Azure", "Cloudflare", "Kubernetes", "Docker", "HashiCorp", "Grafana", "PostgreSQL", "MySQL", "MariaDB", "MongoDB", "Redis", "Elastic", "NGINX", "Apache", "PHP", "Node.js", "Python"],
    ot: ["Siemens", "Schneider Electric", "Rockwell Automation", "Honeywell", "ABB", "Mitsubishi Electric", "Delta Electronics", "Hitachi Energy", "QNAP", "Synology", "Ubuntu", "Debian", "Red Hat", "SUSE"]
  };

  const normSlug = (s) => String(s || "").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "");
  const readLocalObj = (k) => {
    try {
      const o = JSON.parse(localStorage.getItem(k) || "{}");
      return o && typeof o === "object" ? o : {};
    } catch (_) { return {}; }
  };
  const saveLocalObj = (k, m, notifyVault = true) => {
    try { localStorage.setItem(k, JSON.stringify(m)); } catch (_) {}
    if (
      notifyVault &&
      window.SecVaultSync &&
      typeof window.SecVaultSync.syncLegacySnapshotToLww === "function" &&
      (k === VERIFIED_CVES_KEY || k === HIDDEN_VENDORS_KEY || k === HIDDEN_PRODUCTS_KEY || k === SILENCE_PACKS_KEY)
    ) {
      window.SecVaultSync.syncLegacySnapshotToLww(
        readLocalObj(SILENCE_PACKS_KEY),
        readLocalObj(HIDDEN_VENDORS_KEY),
        readLocalObj(HIDDEN_PRODUCTS_KEY),
        readLocalObj(VERIFIED_CVES_KEY)
      );
    }
  };
  const saveAllSilenceBuckets = (packs, vendors, products, cves) => {
    saveLocalObj(SILENCE_PACKS_KEY, packs, false);
    saveLocalObj(HIDDEN_VENDORS_KEY, vendors, false);
    saveLocalObj(HIDDEN_PRODUCTS_KEY, products, false);
    saveLocalObj(VERIFIED_CVES_KEY, cves, false);
    if (window.SecVaultSync && typeof window.SecVaultSync.syncLegacySnapshotToLww === "function") {
      window.SecVaultSync.syncLegacySnapshotToLww(packs, vendors, products, cves);
    }
  };
  const getVerifiedCves = () => readLocalObj(VERIFIED_CVES_KEY);
  const saveVerifiedCves = (m) => saveLocalObj(VERIFIED_CVES_KEY, m);
  const getHiddenVendors = () => readLocalObj(HIDDEN_VENDORS_KEY);
  const saveHiddenVendors = (m) => saveLocalObj(HIDDEN_VENDORS_KEY, m);
  const getHiddenProducts = () => readLocalObj(HIDDEN_PRODUCTS_KEY);
  const saveHiddenProducts = (m) => saveLocalObj(HIDDEN_PRODUCTS_KEY, m);
  const getSilencePacks = () => readLocalObj(SILENCE_PACKS_KEY);
  const saveSilencePacks = (m) => saveLocalObj(SILENCE_PACKS_KEY, m);

  const getItemKeyId = (el) => {
    const dataId = (el.dataset.itemId || "").trim();
    if (dataId) return dataId.toUpperCase();
    const link = el.querySelector(".kev-cve");
    return link ? link.textContent.trim().toUpperCase() : "";
  };

  const getPackSelectionState = (pack, enabledMap = getSilencePacks()) => {
    const members = Array.isArray(pack.members) ? pack.members : [];
    const allOn = Boolean(enabledMap && enabledMap[pack.id]);
    if (members.length === 0) {
      return { allOn, activeMembers: [], inactiveMembers: [], activeCount: allOn ? 1 : 0, totalCount: 1 };
    }
    if (allOn) {
      return { allOn: true, activeMembers: [...members], inactiveMembers: [], activeCount: members.length, totalCount: members.length };
    }
    const activeMembers = [];
    const inactiveMembers = [];
    members.forEach((m) => {
      if (enabledMap && enabledMap[`${pack.id}:${m.id}`]) activeMembers.push(m);
      else inactiveMembers.push(m);
    });
    return { allOn: false, activeMembers, inactiveMembers, activeCount: activeMembers.length, totalCount: members.length };
  };

  const togglePackAll = (pack) => {
    const cur = getSilencePacks();
    const st = getPackSelectionState(pack, cur);
    const prefix = `${pack.id}:`;
    Object.keys(cur).forEach((k) => { if (k.startsWith(prefix)) delete cur[k]; });
    if (st.allOn) delete cur[pack.id];
    else cur[pack.id] = true;
    saveSilencePacks(cur);
  };

  const togglePackMember = (pack, memberId) => {
    const cur = getSilencePacks();
    const members = Array.isArray(pack.members) ? pack.members : [];
    if (!members.length) return;
    const prefix = `${pack.id}:`;
    if (cur[pack.id]) {
      // Expanding whole pack into individual members while keeping clicked member enabled (visible)
      delete cur[pack.id];
      members.forEach((m) => {
        if (m.id !== memberId) cur[`${prefix}${m.id}`] = true;
      });
    } else {
      const mKey = `${prefix}${memberId}`;
      if (cur[mKey]) delete cur[mKey];
      else cur[mKey] = true;
      const nowAll = members.every((m) => Boolean(cur[`${prefix}${m.id}`]));
      if (nowAll) {
        members.forEach((m) => delete cur[`${prefix}${m.id}`]);
        cur[pack.id] = true;
      }
    }
    saveSilencePacks(cur);
  };

  const clearPackSelection = (pack) => {
    const cur = getSilencePacks();
    delete cur[pack.id];
    const prefix = `${pack.id}:`;
    Object.keys(cur).forEach((k) => { if (k.startsWith(prefix)) delete cur[k]; });
    saveSilencePacks(cur);
  };

  const matchesSilencePack = (el, pack) => {
    if (pack.untaggedOnly) {
      return el.dataset.untagged === "true" || (!(el.dataset.vendorLabel || "").trim() && !(el.dataset.product || "").trim());
    }
    const txt = `${el.dataset.vendorLabel || ""} ${el.dataset.product || ""} ${el.textContent || ""}`.toLowerCase();
    return (pack.terms || []).some((term) => txt.includes(term));
  };

  const matchesActiveSilencePacksForText = (itemText, isUntagged, enabledMap) => {
    if (!enabledMap) return false;
    for (const pack of SILENCE_PACKS) {
      if (pack.untaggedOnly) {
        if (enabledMap[pack.id] && isUntagged) return true;
        continue;
      }
      if (enabledMap[pack.id]) {
        if ((pack.terms || []).some((term) => itemText.includes(term))) return true;
        continue;
      }
      const members = Array.isArray(pack.members) ? pack.members : [];
      for (const m of members) {
        if (enabledMap[`${pack.id}:${m.id}`] && (m.terms || []).some((term) => itemText.includes(term))) {
          return true;
        }
      }
    }
    return false;
  };

  const getActivePackRulesCount = (enabledMap = getSilencePacks()) => {
    let count = 0;
    SILENCE_PACKS.forEach((p) => {
      const st = getPackSelectionState(p, enabledMap);
      if (st.allOn || st.activeCount > 0) count += 1;
    });
    return count;
  };

  const isItemSuppressed = (el, verifiedCves, hiddenVendors, hiddenProducts, activePacks) => {
    const itemId = getItemKeyId(el);
    if (itemId && verifiedCves[itemId]) return true;
    const itemText = `${el.dataset.vendorLabel || ""} ${el.dataset.product || ""} ${el.textContent || ""}`.toLowerCase();
    const isUntagged = el.dataset.untagged === "true" || (!(el.dataset.vendorLabel || "").trim() && !(el.dataset.product || "").trim());

    // Check enabled 1-click Silence Packs & granular "<packId>:<memberId>" rules
    const enabledMap = Array.isArray(activePacks) ? getSilencePacks() : (activePacks || getSilencePacks());
    if (matchesActiveSilencePacksForText(itemText, isUntagged, enabledMap)) return true;

    const vKeys = Object.keys(hiddenVendors || {});
    if (vKeys.length > 0) {
      const itemVendorKey = normSlug(el.dataset.vendor || el.dataset.vendorLabel || "");
      for (const vk of vKeys) {
        const label = String(hiddenVendors[vk]?.label || vk).toLowerCase();
        if (itemVendorKey && (itemVendorKey === vk || itemVendorKey.includes(vk) || vk.includes(itemVendorKey))) return true;
        if (label.length >= 3 && itemText.includes(label)) return true;
      }
    }
    const pKeys = Object.keys(hiddenProducts || {});
    if (pKeys.length > 0) {
      const itemProdKey = normSlug(el.dataset.product || "");
      for (const pk of pKeys) {
        const label = String(hiddenProducts[pk]?.label || pk).toLowerCase();
        if (itemProdKey && (itemProdKey === pk || itemProdKey.includes(pk))) return true;
        if (label.length >= 3 && itemText.includes(label)) return true;
      }
    }
    return false;
  };

  const getActivePackObjs = () => {
    const enabled = getSilencePacks();
    return SILENCE_PACKS.filter((p) => {
      const st = getPackSelectionState(p, enabled);
      return st.allOn || st.activeCount > 0;
    });
  };

  const kevModeBtns = document.querySelectorAll("[data-kev-mode]");
  let kevHomeItems = Array.from(document.querySelectorAll(".kev-home-item"));
  const cvssFilterBtns = document.querySelectorAll("[data-cvss-filter]");
  const cvssNoBrowsersBtn = document.querySelector("[data-cvss-nobrowsers]");
  let cvssHomeItems = Array.from(document.querySelectorAll(".cvss-home-item"));
  const verifiedHiddenPill = document.getElementById("verified-hidden-pill");

  let activeKevMode = (document.querySelector("[data-kev-mode].active")?.dataset.kevMode) || "fresh";
  let activeCvssMode = (document.querySelector("[data-cvss-filter].active")?.dataset.cvssFilter) || "9.8";
  let hideBrowsers = false;
  let activeVendorFilter = "all"; // "all" | "cloud" | "<vendorKey>"

  const syncVerifiedPill = () => {
    if (!verifiedHiddenPill) return;
    const pkCount = getActivePackObjs().length;
    const cCount = Object.keys(getVerifiedCves()).length;
    const vCount = Object.keys(getHiddenVendors()).length;
    const pCount = Object.keys(getHiddenProducts()).length;
    const total = pkCount + cCount + vCount + pCount;
    if (total > 0) {
      const parts = [];
      if (pkCount) parts.push(`${pkCount} pack${pkCount === 1 ? "" : "s"}`);
      if (vCount) parts.push(`${vCount} vendor${vCount === 1 ? "" : "s"}`);
      if (pCount) parts.push(`${pCount} product${pCount === 1 ? "" : "s"}`);
      if (cCount) parts.push(`${cCount} item${cCount === 1 ? "" : "s"}`);
      verifiedHiddenPill.textContent = `🎛 ${parts.join(", ")} silenced`;
      verifiedHiddenPill.classList.add("active");
    } else {
      verifiedHiddenPill.textContent = "🎛 Silence Noise / Filters";
      verifiedHiddenPill.classList.remove("active");
    }
  };

  const updateCvssTabCounts = (verified, hVendors, hProducts, activePacks) => {
    if (cvssHomeItems.length === 0) return;
    let c98 = 0, c95 = 0, c90 = 0;
    cvssHomeItems.forEach((item) => {
      if (isItemSuppressed(item, verified, hVendors, hProducts, activePacks)) return;
      if (hideBrowsers && item.dataset.browser === "true") return;
      const sc = parseFloat(item.dataset.score || "0");
      c90++;
      if (sc >= 9.5) c95++;
      if (sc >= 9.8) c98++;
    });
    const b98 = document.querySelector('[data-cvss-filter="9.8"]');
    const b95 = document.querySelector('[data-cvss-filter="9.5"]');
    const b90 = document.querySelector('[data-cvss-filter="all"]');
    if (b98) b98.textContent = `9.8+ (${c98})`;
    if (b95) b95.textContent = `9.5+ (${c95})`;
    if (b90) b90.textContent = `9.0+ (${c90})`;
  };

  const updateKevTabCounts = (verified, hVendors, hProducts, activePacks) => {
    if (kevHomeItems.length === 0) return;
    let cFresh = 0, cKev = 0, cVend = 0, cCert = 0, cAll = 0;
    kevHomeItems.forEach((item) => {
      if (isItemSuppressed(item, verified, hVendors, hProducts, activePacks)) return;
      const isFresh = item.dataset.fresh === "true";
      const isAdv = item.dataset.ncsc === "true";
      const isVendorPsirt = item.dataset.advKind === "vendor";
      cAll++;
      if (isFresh) cFresh++;
      if (!isAdv) cKev++;
      if (isAdv && isVendorPsirt) cVend++;
      if (isAdv && !isVendorPsirt) cCert++;
    });
    const bFresh = document.querySelector('[data-kev-mode="fresh"]');
    const bKev = document.querySelector('[data-kev-mode="kev-only"]');
    const bVend = document.querySelector('[data-kev-mode="vendor-psirt"]');
    const bCert = document.querySelector('[data-kev-mode="cert-only"]');
    const bAll = document.querySelector('[data-kev-mode="recent"]');
    if (bFresh) bFresh.textContent = `48h (${cFresh})`;
    if (bKev) bKev.textContent = `🔥 KEV (${cKev})`;
    if (bVend) bVend.textContent = `📡 Vendors (${cVend})`;
    if (bCert) bCert.textContent = `🏛 CERTs (${cCert})`;
    if (bAll) bAll.textContent = `All (${cAll})`;
  };

  const applyHomeKevFilters = () => {
    if (kevHomeItems.length === 0) return;
    const verified = getVerifiedCves();
    const hVendors = getHiddenVendors();
    const hProducts = getHiddenProducts();
    const activePacks = getActivePackObjs();
    updateKevTabCounts(verified, hVendors, hProducts, activePacks);
    let visible = 0;
    kevHomeItems.forEach((item) => {
      if (isItemSuppressed(item, verified, hVendors, hProducts, activePacks)) {
        item.classList.add("is-hidden");
        return;
      }
      const isFresh = item.dataset.fresh === "true";
      const isNcsc = item.dataset.ncsc === "true";
      const isVendorPsirt = item.dataset.advKind === "vendor";
      const isInfra = Boolean(item.dataset.infra && item.dataset.infra !== "none");
      const isCloud = item.dataset.cloud === "true";
      const vendor = item.dataset.vendor || "";

      let show;
      if (activeVendorFilter === "cloud") {
        show = isCloud;
      } else if (activeVendorFilter !== "all") {
        show = vendor === activeVendorFilter;
      } else {
        const hide =
          (activeKevMode === "fresh" && !isFresh) ||
          (activeKevMode === "kev-only" && isNcsc) ||
          (activeKevMode === "ncsc" && !isNcsc) ||
          (activeKevMode === "vendor-psirt" && !(isNcsc && isVendorPsirt)) ||
          (activeKevMode === "cert-only" && !(isNcsc && !isVendorPsirt)) ||
          (activeKevMode === "infra" && !isInfra) ||
          (activeKevMode === "cloud" && !isCloud);
        show = !hide;
      }
      item.classList.toggle("is-hidden", !show);
      if (show) visible++;
    });
    const kevEmptyEl = document.getElementById("kev-home-empty");
    if (kevEmptyEl) kevEmptyEl.style.display = visible === 0 ? "block" : "none";
  };

  const applyHomeCvssFilters = () => {
    if (cvssHomeItems.length === 0) return;
    const verified = getVerifiedCves();
    const hVendors = getHiddenVendors();
    const hProducts = getHiddenProducts();
    const activePacks = getActivePackObjs();
    updateCvssTabCounts(verified, hVendors, hProducts, activePacks);
    let visible = 0;
    cvssHomeItems.forEach((item) => {
      if (isItemSuppressed(item, verified, hVendors, hProducts, activePacks)) {
        item.classList.add("is-hidden");
        return;
      }
      const score = parseFloat(item.dataset.score || "0");
      const inKev = item.dataset.inkev === "true";
      const isBrowser = item.dataset.browser === "true";
      const isInfra = Boolean(item.dataset.infra && item.dataset.infra !== "none");
      const isCloud = item.dataset.cloud === "true";
      const vendor = item.dataset.vendor || "";

      let show;
      if (activeVendorFilter === "cloud") {
        show = isCloud;
      } else if (activeVendorFilter !== "all") {
        show = vendor === activeVendorFilter;
      } else {
        const matchMode =
          activeCvssMode === "all" ||
          (activeCvssMode === "9.8" && score >= 9.8) ||
          (activeCvssMode === "9.5" && score >= 9.5) ||
          (activeCvssMode === "kev" && inKev) ||
          (activeCvssMode === "infra" && isInfra) ||
          (activeCvssMode === "cloud" && isCloud);
        const matchBrowser = !hideBrowsers || !isBrowser;
        show = matchMode && matchBrowser;
      }
      item.classList.toggle("is-hidden", !show);
      if (show) visible++;
    });
    const emptyEl = document.getElementById("cvss-empty");
    if (emptyEl) emptyEl.style.display = visible === 0 ? "block" : "none";
  };

  // Apply verified CVE / Vendor / Product / Silence Pack suppression on initial load
  if (kevHomeItems.length > 0 || cvssHomeItems.length > 0) {
    syncVerifiedPill();
    applyHomeKevFilters();
    applyHomeCvssFilters();
  }

  const syncVendorStripUi = () => {
    document.querySelectorAll("[data-vendor-chip]").forEach((chip) => {
      chip.classList.toggle("active", chip.dataset.vendorChip === activeVendorFilter);
    });
  };

  if (kevModeBtns.length > 0) {
    kevModeBtns.forEach((btn) => {
      btn.addEventListener("click", () => {
        kevModeBtns.forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        activeKevMode = btn.dataset.kevMode || "recent";
        if (activeVendorFilter !== "all") {
          activeVendorFilter = "all";
          syncVendorStripUi();
          applyHomeCvssFilters();
        }
        applyHomeKevFilters();
      });
    });
  }

  if (cvssFilterBtns.length > 0) {
    cvssFilterBtns.forEach((btn) => {
      btn.addEventListener("click", () => {
        cvssFilterBtns.forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        activeCvssMode = btn.dataset.cvssFilter || "all";
        if (activeVendorFilter !== "all") {
          activeVendorFilter = "all";
          syncVendorStripUi();
          applyHomeKevFilters();
        }
        applyHomeCvssFilters();
      });
    });

    if (cvssNoBrowsersBtn) {
      cvssNoBrowsersBtn.addEventListener("click", () => {
        hideBrowsers = !hideBrowsers;
        cvssNoBrowsersBtn.classList.toggle("active", hideBrowsers);
        applyHomeCvssFilters();
      });
    }
  }

  // 5b. Auto-build compact 1-line Affected Vendors strip across both homepage radar panels (respects active Silence Studio!)
  const vendorStrip = document.getElementById("vendor-radar-strip");
  const vendorChipsWrap = document.getElementById("vendor-radar-chips");
  let onTvFilterChanged = null;

  const rebuildVendorRadarStrip = () => {
    if (!vendorStrip || !vendorChipsWrap || (kevHomeItems.length === 0 && cvssHomeItems.length === 0)) return;
    const verified = getVerifiedCves();
    const hVendors = getHiddenVendors();
    const hProducts = getHiddenProducts();
    const activePacks = getActivePackObjs();
    const vMap = new Map();
    let cloudTotal = 0;
    const seenPerVendor = new Map();

    [...kevHomeItems, ...cvssHomeItems].forEach((item) => {
      if (isItemSuppressed(item, verified, hVendors, hProducts, activePacks)) return;
      const key = (item.dataset.vendor || "").trim();
      const label = (item.dataset.vendorLabel || "").trim();
      const prod = (item.dataset.product || "").trim();
      const isCloud = item.dataset.cloud === "true";
      const isInfra = Boolean(item.dataset.infra && item.dataset.infra !== "none");
      const isBrowser = item.dataset.browser === "true";
      const cveLink = item.querySelector(".kev-cve");
      const cveId = cveLink ? cveLink.textContent.trim() : "";

      if (isCloud) cloudTotal++;
      if (!key || !label) return;
      if (!vMap.has(key)) {
        vMap.set(key, { key, label, count: 0, products: new Set(), isPriority: false, isCloud: false, isBrowser });
        seenPerVendor.set(key, new Set());
      }
      const entry = vMap.get(key);
      const dedupeKey = cveId || `${label}:${prod}:${entry.count}`;
      if (!seenPerVendor.get(key).has(dedupeKey)) {
        seenPerVendor.get(key).add(dedupeKey);
        entry.count++;
      }
      if (prod) entry.products.add(prod);
      if (isInfra) entry.isPriority = true;
      if (isCloud) entry.isCloud = true;
      if (!isBrowser) entry.isBrowser = false;
    });

    const sortedVendors = Array.from(vMap.values())
      .sort((a, b) => {
        if (a.isBrowser !== b.isBrowser) return a.isBrowser ? 1 : -1;
        const pa = (a.isPriority || a.isCloud) ? 1 : 0;
        const pb = (b.isPriority || b.isCloud) ? 1 : 0;
        if (pa !== pb) return pb - pa;
        if (b.count !== a.count) return b.count - a.count;
        return a.label.localeCompare(b.label);
      })
      .slice(0, 14);

    if (sortedVendors.length > 0) {
      const { el, replace } = window.SecDOM;
      const onPick = (clicked) => {
        activeVendorFilter = (clicked !== "all" && activeVendorFilter === clicked) ? "all" : clicked;
        syncVendorStripUi();
        applyHomeKevFilters();
        applyHomeCvssFilters();
        if (onTvFilterChanged) onTvFilterChanged();
      };
      const chipNodes = [
        el("button", { type: "button", class: `vendor-chip${activeVendorFilter === "all" ? " active" : ""}`, dataset: { vendorChip: "all" }, title: "Show all affected vendors", onClick: () => onPick("all") }, "All")
      ];
      if (cloudTotal > 0) {
        chipNodes.push(el("button", { type: "button", class: `vendor-chip vendor-chip-cloud${activeVendorFilter === "cloud" ? " active" : ""}`, dataset: { vendorChip: "cloud" }, title: "Filter both panels to Cloud, Kubernetes, SaaS & DevOps CVEs", onClick: () => onPick("cloud") }, "☁ Cloud ", el("span", { class: "vendor-chip-n" }, String(cloudTotal))));
      }
      sortedVendors.forEach((v) => {
        const prodList = Array.from(v.products).slice(0, 5).join(", ");
        const cls = v.isCloud ? "vendor-chip vendor-chip-cloud" : (v.isPriority ? "vendor-chip vendor-chip-prio" : "vendor-chip");
        chipNodes.push(el("button", {
          type: "button",
          class: `${cls}${activeVendorFilter === v.key ? " active" : ""}`,
          dataset: { vendorChip: v.key },
          title: `${v.label}${prodList ? ` — Affected: ${prodList}` : ""}`,
          onClick: () => onPick(v.key)
        }, `${v.label} `, el("span", { class: "vendor-chip-n" }, String(v.count))));
      });

      replace(vendorChipsWrap, ...chipNodes);
      vendorStrip.classList.remove("is-hidden");
    } else {
      vendorStrip.classList.add("is-hidden");
    }
  };
  rebuildVendorRadarStrip();

  // Delegated click handler for per-card Vendor pills (works for dynamically hydrated radar cards)
  document.addEventListener("click", (e) => {
    const btn = e.target.closest("[data-vendor-pick]");
    if (!btn) return;
    const picked = btn.dataset.vendorPick || "";
    if (!picked) return;
    activeVendorFilter = activeVendorFilter === picked ? "all" : picked;
    syncVendorStripUi();
    applyHomeKevFilters();
    applyHomeCvssFilters();
    if (onTvFilterChanged) onTvFilterChanged();
  });

  // 6. Home: Breaches tab switcher (Breach News vs Ransomware Leaks)
  const breachTabBtns = document.querySelectorAll("[data-breach-tab]");
  const storiesList = document.getElementById("breaches-stories-list");
  const victimsList = document.getElementById("breaches-victims-list");
  if (breachTabBtns.length > 0 && storiesList && victimsList) {
    breachTabBtns.forEach((btn) => {
      btn.addEventListener("click", () => {
        breachTabBtns.forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        const tab = btn.dataset.breachTab;
        storiesList.classList.toggle("is-hidden", tab !== "stories");
        victimsList.classList.toggle("is-hidden", tab !== "victims");
      });
    });
  }

  // 7. Home: Security News source filter
  let activeNewsSource = "all";
  const applyNewsSourceFilter = () => {
    const newsList = document.getElementById("secnews-list");
    if (!newsList) return;
    newsList.querySelectorAll(".news-item").forEach((item) => {
      const src = (item.dataset.source || "").toLowerCase();
      const show = activeNewsSource === "all" || src === activeNewsSource.toLowerCase();
      item.classList.toggle("is-hidden", !show);
    });
  };
  document.querySelectorAll("[data-news-source]").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll("[data-news-source]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      activeNewsSource = btn.dataset.newsSource || "all";
      applyNewsSourceFilter();
    });
  });

  // 8. Refresh Feeds button triggers same-origin /api/radar.json?fresh=1 via SecRadarClient
  const refreshBtn = document.getElementById("refresh-feeds-btn");
  if (refreshBtn) {
    refreshBtn.addEventListener("click", async () => {
      if (!window.SecRadarClient || typeof window.SecRadarClient.loadRadar !== "function") return;
      refreshBtn.textContent = "↻ Syncing...";
      try {
        await window.SecRadarClient.loadRadar(true);
      } finally {
        refreshBtn.textContent = "↻ Live";
      }
    });
  }

  // 9. Hunting page live filter (category, kind, platform, severity, text/CVE/table)
  const huntSearch = document.getElementById("hunt-search");
  const huntCards = Array.from(document.querySelectorAll(".hunt-card"));
  if (huntCards.length > 0) {
    let activeKind = "all";
    let activeCat = "all";
    let activeTactic = "all";
    let activePlatform = "all";
    let activeSeverity = "all";

    const applyHuntFilters = () => {
      const q = (huntSearch ? huntSearch.value : "").trim().toLowerCase();
      let visible = 0;
      huntCards.forEach((card) => {
        const kind = (card.dataset.kind || "hunt").toLowerCase();
        const cat = (card.dataset.cat || "").toLowerCase();
        const tactics = (card.dataset.tactics || "").toLowerCase().split("|").filter(Boolean);
        const platforms = (card.dataset.platforms || "").toLowerCase();
        const severity = (card.dataset.severity || "").toLowerCase();
        const haystack = (card.dataset.search || "").toLowerCase();
        const matchKind = activeKind === "all" || kind === activeKind;
        const matchCat = activeCat === "all" || cat === activeCat;
        const matchTactic = activeTactic === "all" || tactics.includes(activeTactic);
        const matchPlatform = activePlatform === "all" || platforms.includes(activePlatform);
        const matchSeverity = activeSeverity === "all" || severity === activeSeverity;
        const matchQuery = !q || haystack.includes(q);
        const show = matchKind && matchCat && matchTactic && matchPlatform && matchSeverity && matchQuery;
        card.style.display = show ? "" : "none";
        if (show) visible++;
      });

      document.querySelectorAll(".hunt-section-group").forEach((group) => {
        const anyVisible = Array.from(group.querySelectorAll(".hunt-card")).some((c) => c.style.display !== "none");
        group.style.display = anyVisible ? "" : "none";
      });

      const emptyEl = document.getElementById("hunt-empty");
      if (emptyEl) emptyEl.style.display = visible === 0 ? "block" : "none";
    };

    if (huntSearch) huntSearch.addEventListener("input", applyHuntFilters);

    document.querySelectorAll("[data-filter-cat]").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll("[data-filter-cat]").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        activeCat = (btn.dataset.filterCat || "all").toLowerCase();
        applyHuntFilters();
      });
    });

    document.querySelectorAll("[data-filter-kind]").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll("[data-filter-kind]").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        activeKind = (btn.dataset.filterKind || "all").toLowerCase();
        applyHuntFilters();
      });
    });

    document.querySelectorAll("[data-filter-platform]").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll("[data-filter-platform]").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        activePlatform = btn.dataset.filterPlatform.toLowerCase();
        applyHuntFilters();
      });
    });

    document.querySelectorAll("[data-filter-tactic]").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll("[data-filter-tactic]").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        activeTactic = (btn.dataset.filterTactic || "all").toLowerCase();
        applyHuntFilters();
      });
    });

    document.querySelectorAll("[data-filter-severity]").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll("[data-filter-severity]").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        activeSeverity = btn.dataset.filterSeverity.toLowerCase();
        applyHuntFilters();
      });
    });
  }

  // 10. KEV page live filter (search + 48h fresh + ransomware) — works with dynamic /api/radar.json hydration
  const kevSearch = document.getElementById("kev-search");
  const kevTableBody = document.getElementById("kev-table-body");
  let applyKevPageFilters = null;
  if (kevTableBody || kevSearch || document.querySelector(".kev-row")) {
    let activeKevFilter = "all";
    applyKevPageFilters = () => {
      const q = (kevSearch ? kevSearch.value : "").trim().toLowerCase();
      document.querySelectorAll(".kev-row").forEach((row) => {
        const matchText = !q || (row.dataset.search || "").toLowerCase().includes(q);
        const matchPill =
          activeKevFilter === "all" ||
          (activeKevFilter === "fresh" && row.dataset.fresh === "true") ||
          (activeKevFilter === "ncsc" && row.dataset.ncsc === "true") ||
          (activeKevFilter === "infra" && Boolean(row.dataset.infra && row.dataset.infra !== "none")) ||
          (activeKevFilter === "cloud" && row.dataset.cloud === "true") ||
          (activeKevFilter === "highepss" && parseFloat(row.dataset.epss || "0") >= 0.1) ||
          (activeKevFilter === "ransomware" && row.dataset.ransomware === "true");
        row.style.display = matchText && matchPill ? "" : "none";
      });
    };
    if (kevSearch) kevSearch.addEventListener("input", applyKevPageFilters);
    document.querySelectorAll("[data-kev-filter]").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll("[data-kev-filter]").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        activeKevFilter = btn.dataset.kevFilter || "all";
        applyKevPageFilters();
      });
    });
  }

  // 10b. FMHY-Style Wiki Live Search, Star Filter & Tag Filter
  const wikiSearch = document.getElementById("wiki-search");
  const wikiItems = Array.from(document.querySelectorAll(".wiki-item"));
  if (wikiItems.length > 0) {
    let onlyStarred = false;
    let activeWikiTag = "all";
    const starBtn = document.getElementById("wiki-star-toggle");
    const catCards = document.getElementById("wiki-category-cards");

    const applyWikiFilters = () => {
      const q = (wikiSearch ? wikiSearch.value : "").trim().toLowerCase();
      let visible = 0;

      wikiItems.forEach((item) => {
        const isStarred = item.dataset.starred === "true";
        const tags = (item.dataset.tags || "").toLowerCase();
        const haystack = (item.dataset.search || "").toLowerCase();
        const matchStar = !onlyStarred || isStarred;
        const matchTag = activeWikiTag === "all" || tags.split(/\s+/).includes(activeWikiTag);
        const matchQuery = !q || haystack.includes(q);
        const show = matchStar && matchTag && matchQuery;
        item.style.display = show ? "" : "none";
        if (show) visible++;
      });

      document.querySelectorAll(".wiki-group").forEach((group) => {
        const any = Array.from(group.querySelectorAll(".wiki-item")).some((i) => i.style.display !== "none");
        group.style.display = any ? "" : "none";
      });

      document.querySelectorAll(".wiki-category-block").forEach((block) => {
        const any = Array.from(block.querySelectorAll(".wiki-item")).some((i) => i.style.display !== "none");
        block.style.display = any ? "" : "none";
      });

      if (catCards) {
        const filtering = Boolean(q) || onlyStarred || activeWikiTag !== "all";
        catCards.style.display = filtering ? "none" : "";
      }

      const emptyEl = document.getElementById("wiki-empty");
      if (emptyEl) emptyEl.style.display = visible === 0 ? "block" : "none";
    };

    if (wikiSearch) wikiSearch.addEventListener("input", applyWikiFilters);

    if (starBtn) {
      starBtn.addEventListener("click", () => {
        onlyStarred = !onlyStarred;
        starBtn.classList.toggle("active", onlyStarred);
        starBtn.dataset.wikiStar = String(onlyStarred);
        applyWikiFilters();
      });
    }

    document.querySelectorAll("[data-wiki-tag]").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll("[data-wiki-tag]").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        activeWikiTag = (btn.dataset.wikiTag || "all").toLowerCase();
        applyWikiFilters();
      });
    });
  }

  // 11. Command Palette Search Modal (/ or Ctrl+K / Cmd+K)
  const modal = document.getElementById("search-modal");
  const modalInput = document.getElementById("search-modal-input");
  const modalResults = document.getElementById("search-modal-results");
  const openBtn = document.getElementById("search-open");
  let indexData = null;
  let activeIdx = 0;

  const QUICK_COMMANDS = [
    { type: "ACTION", title: "🔎 Live CVE Deep-Dive & Lookup (Any CVE)", summary: "Look up any CVE live — affected products & versions, CVSS vector, EPSS, IOCs & KQL", url: "/cve/", external: false },
    { type: "ACTION", title: "⚡ CVE → KQL Builder (IOCs, Devices or Bulk Advisory)", summary: "Paste a CVE, comma list, or full advisory to build IOC or Affected Device KQL", url: "/hunting/builder/", external: false },
    { type: "TOOL", title: "🔍 IP & Domain Threat Triage", summary: "OTX, ThreatFox, URLhaus, Shodan InternetDB, GreyNoise, RDAP age & country tags", url: "/tools/ip-domain/", external: false },
    { type: "TOOL", title: "✉ Email Header & .eml Forensics Analyzer (Local)", summary: "100% in-browser hop timeline, SPF/DKIM/DMARC hints & Defender EmailEvents KQL", url: "/tools/email-analyzer/", external: false },
    { type: "TOOL", title: "🛡 Email DNS Security Auditor (SPF / DKIM / DMARC / MTA-STS)", summary: "Live Cloudflare 1.1.1.1 DoH posture grading & recursive SPF lookup counter", url: "/tools/email-dns/", external: false },
    { type: "TOOL", title: "🔐 Cert Transparency, Subdomains & Lookalike Domain Recon", summary: "crt.sh certs & subdomains, HTTPS security headers & live DoH typosquatting check", url: "/tools/cert-recon/", external: false },
    { type: "TOOL", title: "🧪 SecChef (CyberChef-Lite · Local)", summary: "Base64, PowerShell -enc, SafeLinks unwrap, JWT decode, IOC defang & timestamps", url: "/tools/secchef/", external: false },
    { type: "TOOL", title: ".* Regex & KQL Pattern Tester (Local)", summary: "Live log regex matching, SOC presets & 1-click KQL matches regex escaper", url: "/tools/regex/", external: false },
    { type: "PAGE", title: "🧰 All Analyst Tools", summary: "Browse all local & live SOC utilities", url: "/tools/", external: false },
    { type: "DOCS", title: "📖 Site Docs & Quick-Start Guide", summary: "2-minute handbook covering every feature, privacy model & shortcut on secnotes", url: "/docs/", external: false },
    { type: "PAGE", title: "🚨 CISA KEV & NCSC NZ Tracker", summary: "Filterable Known Exploited Vulnerabilities with EPSS & 1-click Hunt", url: "/kev/", external: false }
  ];

  let radarIndexItems = [];
  const mergeRadarIntoIndex = (snap) => {
    const out = [];
    for (const v of snap?.kev?.vulnerabilities || []) {
      if (!v?.cveID) continue;
      out.push({
        type: "KEV",
        title: `${v.cveID} — ${v.vendorProject || ""} ${v.product || ""}`.trim(),
        summary: v.vulnerabilityName || v.shortDescription || "",
        url: `/cve/?id=${encodeURIComponent(v.cveID)}`,
        external: false,
        searchText: `${v.cveID} ${v.vendorProject || ""} ${v.product || ""} ${v.vulnerabilityName || ""} ${v.shortDescription || ""} kev`.toLowerCase()
      });
    }
    for (const c of snap?.criticalCves?.cves || []) {
      if (!c?.cveID) continue;
      out.push({
        type: `CVSS ${Number(c.cvssScore || 0).toFixed(1)}`,
        title: c.cveID,
        summary: String(c.summary || "").slice(0, 140),
        url: `/cve/?id=${encodeURIComponent(c.cveID)}`,
        external: false,
        searchText: `${c.cveID} ${c.vendor || ""} ${c.product || ""} ${c.summary || ""} critical cvss`.toLowerCase()
      });
    }
    radarIndexItems = out;
  };

  const loadIndex = async () => {
    if (!indexData) {
      try {
        const res = await fetch("/index.json");
        indexData = res.ok ? await res.json() : [];
      } catch (_) {
        indexData = [];
      }
    }
    if (!radarIndexItems.length && window.SecRadarClient && typeof window.SecRadarClient.getSnapshot === "function") {
      const snap = window.SecRadarClient.getSnapshot();
      if (snap) mergeRadarIntoIndex(snap);
    }
    return [...indexData, ...radarIndexItems];
  };

  const buildSmartActions = (rawQuery) => {
    const trimmed = rawQuery.trim();
    if (!trimmed) return [];
    const actions = [];

    // Extract one or more CVEs (including verified/hidden archive awareness)
    const verifiedMap = getVerifiedCves();
    const cveMatches = Array.from(new Set((trimmed.toUpperCase().match(/CVE-\d{4}-\d{4,7}/g) || [])));
    if (cveMatches.length === 1) {
      const vEntry = verifiedMap[cveMatches[0]];
      const vTag = vEntry ? ` [✓ Verified: ${vEntry.reason || "Hidden"}]` : "";
      actions.push({
        type: vEntry ? "VERIFIED" : "ACTION",
        title: `🔎 Live CVE Breakdown & KQL: ${cveMatches[0]}${vTag}`,
        summary: "Fetch live CVE.org CNA + NVD details, affected products & versions, CVSS vector, EPSS, IOCs & KQL",
        url: `/cve/?id=${encodeURIComponent(cveMatches[0])}`,
        external: false
      });
      actions.push({
        type: "ACTION",
        title: `⚡ Hunt ${cveMatches[0]} — Open KQL Builder (IOC / Devices)`,
        summary: "Generate Defender XDR / Sentinel IOC or Affected Device query directly in the builder",
        url: `/hunting/builder/?cve=${encodeURIComponent(cveMatches[0])}`,
        external: false
      });
    } else if (cveMatches.length > 1) {
      const list = cveMatches.slice(0, 15);
      actions.push({
        type: "ACTION",
        title: `⚡ Bulk Hunt ${list.length} CVEs (${list.slice(0, 3).join(", ")}${list.length > 3 ? "…" : ""})`,
        summary: "Merge all extracted CVEs into one unified Defender XDR / Sentinel IOC or Affected Device query",
        url: `/hunting/builder/?cves=${encodeURIComponent(list.join(","))}`,
        external: false
      });
      actions.push({
        type: "ACTION",
        title: `🔎 Live CVE Deep-Dive: ${list[0]}`,
        summary: "Inspect full CVE.org / NVD breakdown, affected versions, and vendor advisories",
        url: `/cve/?id=${encodeURIComponent(list[0])}`,
        external: false
      });
    }

    // Detect MD5 / SHA-1 / SHA-256 file hash
    const hexCandidate = trimmed.replace(/\s+/g, "");
    if (/^[a-f0-9]{64}$|^[a-f0-9]{40}$|^[a-f0-9]{32}$/i.test(hexCandidate)) {
      const algo = hexCandidate.length === 64 ? "SHA-256" : hexCandidate.length === 40 ? "SHA-1" : "MD5";
      actions.push({
        type: "ACTION",
        title: `🔑 Triage ${algo} File Hash (VirusTotal · MalwareBazaar · MetaDefender)`,
        summary: `Look up ${hexCandidate.slice(0, 24)}… across multi-AV feeds, sandboxes & generate hash KQL sweep`,
        url: `/tools/ip-domain/?q=${encodeURIComponent(hexCandidate.toLowerCase())}`,
        external: false
      });
    }

    // Detect IPv4 or Domain (refang automatically)
    const refanged = trimmed
      .replace(/^hxxps?:\/\//i, "")
      .replace(/^https?:\/\//i, "")
      .replace(/\[\.\]/g, ".")
      .replace(/\(\.\)/g, ".")
      .split("/")[0]
      .replace(/:\d+$/, "");

    if (/^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/.test(refanged)) {
      actions.push({
        type: "ACTION",
        title: `🔍 Triage IP ${refanged} (IP & Domain Tool)`,
        summary: "Check OTX, ThreatFox, URLhaus, Shodan InternetDB, GreyNoise, RDAP country & generate KQL",
        url: `/tools/ip-domain/?q=${encodeURIComponent(refanged)}`,
        external: false
      });
    } else if (/^(?=.{3,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i.test(refanged) && cveMatches.length === 0) {
      actions.push({
        type: "ACTION",
        title: `🔍 Triage Domain ${refanged} (Reputation, Age & Tags)`,
        summary: "Check domain age, popular site status, country, OTX, ThreatFox & URLhaus",
        url: `/tools/ip-domain/?q=${encodeURIComponent(refanged)}`,
        external: false
      });
      actions.push({
        type: "ACTION",
        title: `🛡 Audit Email DNS for ${refanged} (SPF / DKIM / DMARC)`,
        summary: "Live Cloudflare 1.1.1.1 DoH check for MX, SPF lookup count, DMARC & MTA-STS",
        url: `/tools/email-dns/?domain=${encodeURIComponent(refanged)}`,
        external: false
      });
      actions.push({
        type: "ACTION",
        title: `🔐 Cert & Lookalike Domain Recon for ${refanged}`,
        summary: "Check crt.sh subdomains, HTTPS headers & live typosquatting/phishing lookalikes",
        url: `/tools/cert-recon/?domain=${encodeURIComponent(refanged)}`,
        external: false
      });
    }

    return actions;
  };

  const updateActiveItem = () => {
    if (!modalResults) return;
    const items = Array.from(modalResults.querySelectorAll(".search-result-item"));
    items.forEach((el, idx) => {
      el.classList.toggle("is-active", idx === activeIdx);
    });
    if (items[activeIdx]) {
      items[activeIdx].scrollIntoView({ block: "nearest" });
    }
  };

  const renderResults = (query) => {
    if (!modalResults) return;
    const q = query.trim().toLowerCase();
    const smart = buildSmartActions(query);
    let matches;
    if (!q) {
      matches = QUICK_COMMANDS;
    } else {
      const terms = q.split(/\s+/).filter(Boolean);
      const combined = [...(indexData || []), ...radarIndexItems];
      const indexed = combined.filter((item) => terms.every((t) => item.searchText.includes(t))).slice(0, 14);
      matches = [...smart, ...indexed].slice(0, 16);
    }

    activeIdx = 0;
    const { el, replace, safeUrl } = window.SecDOM;

    if (matches.length === 0) {
      replace(modalResults, el("div", { class: "search-empty" }, `No matches for "${query}" — try typing a CVE ID, IP, domain, tool, or KQL table`));
      return;
    }

    replace(modalResults, ...matches.map((item, idx) => {
      const badgeClass =
        item.type === "ACTION" ? "badge-accent" :
        item.type === "TOOL" ? "badge-cyan" :
        item.type === "KEV" ? "badge-danger" :
        String(item.type).startsWith("CVSS") || item.type === "WIKI" || item.type === "RESOURCE" ? "badge-warn" :
        item.type === "KQL" || item.type === "TEMPLATE" ? "badge-cyan" : "badge-accent";
      return el("a", {
        class: `search-result-item${idx === 0 ? " is-active" : ""}`,
        href: safeUrl(item.url),
        ...(item.external ? { target: "_blank", rel: "noopener noreferrer" } : {})
      },
        el("div", { class: "search-result-top" },
          el("span", { class: `badge ${badgeClass}` }, item.type),
          el("span", { class: "search-result-title" }, item.title)
        ),
        el("div", { class: "search-result-summary" }, item.summary || "")
      );
    }));
  };

  const openSearch = async () => {
    if (!modal) return;
    modal.classList.add("open");
    renderResults(modalInput ? modalInput.value : "");
    if (modalInput) {
      modalInput.focus();
      modalInput.select();
    }
    await loadIndex();
    if (modalInput && modalInput.value.trim()) {
      renderResults(modalInput.value);
    }
  };

  const closeSearch = () => {
    if (!modal) return;
    modal.classList.remove("open");
  };

  if (openBtn) openBtn.addEventListener("click", openSearch);
  if (modal) {
    modal.addEventListener("click", (e) => {
      if (e.target === modal) closeSearch();
    });
  }
  if (modalInput) {
    modalInput.addEventListener("input", () => renderResults(modalInput.value));
    modalInput.addEventListener("keydown", (e) => {
      const items = modalResults ? Array.from(modalResults.querySelectorAll(".search-result-item")) : [];
      if (e.key === "ArrowDown" && items.length > 0) {
        e.preventDefault();
        activeIdx = (activeIdx + 1) % items.length;
        updateActiveItem();
      } else if (e.key === "ArrowUp" && items.length > 0) {
        e.preventDefault();
        activeIdx = (activeIdx - 1 + items.length) % items.length;
        updateActiveItem();
      } else if (e.key === "Enter" && items[activeIdx]) {
        e.preventDefault();
        const target = items[activeIdx];
        if (target.target === "_blank") {
          window.open(target.href, "_blank", "noopener");
        } else {
          window.location.href = target.href;
        }
        closeSearch();
      }
    });
  }

  // 12. Dual-Option CVE Hunt Picker Modal (Software Exposure KQL vs Post-Exploitation IOC KQL)
  const hpModal = document.getElementById("hunt-picker-modal");
  const hpTitle = document.getElementById("hp-title");
  const hpSubtitle = document.getElementById("hp-subtitle");
  const hpTplBadge = document.getElementById("hp-tpl-badge");
  const hpCopySoft = document.getElementById("hp-copy-software");
  const hpOpenSoft = document.getElementById("hp-open-software");
  const hpOpenIoc = document.getElementById("hp-open-ioc");
  const hpCopyIoc = document.getElementById("hp-copy-ioc");
  const hpStatus = document.getElementById("hp-status");
  const hpClose = document.getElementById("hp-close");

  const templateKqlCache = new Map();
  let quickIocDbCache = null;
  let hpCurrent = null;

  const setHpStatus = (msg, isError = false) => {
    if (!hpStatus) return;
    hpStatus.textContent = msg;
    hpStatus.classList.toggle("is-error", isError);
  };

  const enhanceTemplateKqlWithCve = (rawKql, cve) => {
    const cleanCve = String(cve || "").trim().toUpperCase();
    if (!/^CVE-\d{4}-\d{4,7}$/.test(cleanCve)) return rawKql;
    if (!/\bDeviceId\b/.test(rawKql)) return rawKql;

    let kql = rawKql.trim().replace(/CVE-\d{4}-X{4,6}/gi, cleanCve);

    // Insert FocusCve right after leading // comment header
    const lines = kql.split("\n");
    let insertIdx = 0;
    while (insertIdx < lines.length && (/^\s*\/\//.test(lines[insertIdx]) || lines[insertIdx].trim() === "")) {
      insertIdx++;
    }
    const banner = [
      `// =========================================================================`,
      `// CVE-CONFIRMED MODE: Cross-checking Defender TVM for ${cleanCve}`,
      `// Adds CveConfirmed & CveConfirmedDetail columns and sorts confirmed hosts first.`,
      `// =========================================================================`,
      `let FocusCve = "${cleanCve}";`
    ];
    lines.splice(insertIdx, 0, ...banner);
    kql = lines.join("\n");

    // Replace trailing "| order by ..." with fullouter TVM confirmation join + reorder
    const orderRe = /\n\|\s*order\s+by[^\n]*\s*$/i;
    if (orderRe.test(kql)) {
      kql = kql.replace(orderRe, "");
    }

    const tvmSuffix = [
      `| join kind=fullouter (`,
      `    DeviceTvmSoftwareVulnerabilities`,
      `    | where CveId =~ FocusCve`,
      `    | summarize`,
      `        TvmDeviceName = take_any(DeviceName),`,
      `        CveConfirmedCount = count(),`,
      `        CveConfirmedDetail = make_set(strcat(CveId, " (", SoftwareName, " ", SoftwareVersion, " | ", VulnerabilitySeverityLevel, " | Fix: ", RecommendedSecurityUpdate, ")"), 5)`,
      `      by DeviceId`,
      `) on DeviceId`,
      `| extend DeviceId = coalesce(DeviceId, DeviceId1),`,
      `         DeviceName = coalesce(DeviceName, TvmDeviceName, DeviceId),`,
      `         CveConfirmed = iff(coalesce(CveConfirmedCount, 0) > 0, strcat("YES - ", FocusCve, " Confirmed (TVM)"), "No - Software Present (Verify Version)"),`,
      `         TriagePriority = coalesce(TriagePriority, strcat("0 - CONFIRMED ", FocusCve, " (TVM Only)"))`,
      `| project-away DeviceId1, TvmDeviceName, CveConfirmedCount`,
      `| project-reorder CveConfirmed, CveConfirmedDetail, TriagePriority, PatchWave, DeviceName`,
      `| order by CveConfirmed desc, TriagePriority asc, PatchWave asc`
    ].join("\n");

    return `${kql}\n${tvmSuffix}`;
  };

  const fetchTemplateKql = async (url, cve) => {
    let raw = templateKqlCache.get(url);
    if (!raw) {
      const res = await fetch(url);
      if (!res.ok) throw new Error("Failed to load template");
      const html = await res.text();
      const doc = new DOMParser().parseFromString(html, "text/html");
      const codeEl = doc.querySelector(".code-block-wrap pre code, .code-block-wrap pre, article pre code");
      if (!codeEl) throw new Error("No KQL block found");
      raw = codeEl.textContent || "";
      templateKqlCache.set(url, raw);
    }
    return cve ? enhanceTemplateKqlWithCve(raw, cve) : raw;
  };

  const buildQuickPostExploitKql = async (cve) => {
    let iocData = null;
    try {
      const res = await fetch(`/api/cve-iocs?cve=${encodeURIComponent(cve)}`);
      if (res.ok) iocData = await res.json();
    } catch (_) {}
    const ips = iocData && Array.isArray(iocData.ips) ? iocData.ips : [];
    const domains = iocData && Array.isArray(iocData.domains) ? iocData.domains : [];
    const hashes = iocData && Array.isArray(iocData.hashes) ? iocData.hashes : [];
    const fmt = (arr) => arr.length ? `dynamic([${arr.map((s) => `"${String(s).replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`).join(", ")}])` : "dynamic([])";

    const lines = [
      `// Post-Exploitation IOC & Exposure Hunt for ${cve}`,
      `// Open /hunting/builder/?cve=${cve} for live OTX + ThreatFox + Nuclei enrichment`,
      `let Lookback = 30d;`,
      `let TargetCve = "${cve}";`
    ];
    if (ips.length) lines.push(`let KnownIocIPs = ${fmt(ips)};`);
    if (domains.length) lines.push(`let KnownIocDomains = ${fmt(domains)};`);
    if (hashes.length) lines.push(`let KnownIocHashes = ${fmt(hashes)};`);
    lines.push(`union`);
    const legs = [
      `(\n    DeviceTvmSoftwareVulnerabilities\n    | where CveId =~ TargetCve\n    | project EventTime = datetime(null), DeviceId, DeviceName, Signal = "Vulnerable (TVM CVE)", Indicator = strcat(CveId, " (", SoftwareName, " ", SoftwareVersion, ")")\n)`
    ];
    if (ips.length || domains.length) {
      const c = [];
      if (ips.length) c.push("RemoteIP in (KnownIocIPs)");
      if (domains.length) c.push("RemoteUrl has_any (KnownIocDomains)");
      legs.push(`(\n    DeviceNetworkEvents\n    | where Timestamp > ago(Lookback)\n    | where ${c.join(" or ")}\n    | project EventTime = Timestamp, DeviceId, DeviceName, Signal = "Known IOC hit (Network)", Indicator = strcat(RemoteIP, " | ", RemoteUrl)\n)`);
    }
    if (hashes.length) {
      legs.push(`(\n    DeviceProcessEvents\n    | where Timestamp > ago(Lookback)\n    | where SHA256 in~ (KnownIocHashes) or SHA1 in~ (KnownIocHashes) or MD5 in~ (KnownIocHashes)\n    | project EventTime = Timestamp, DeviceId, DeviceName, Signal = "Known IOC hit (Process Hash)", Indicator = strcat(FileName, " [", SHA256, "]")\n)`);
    }
    legs.push(`(\n    AlertInfo\n    | where Timestamp > ago(Lookback)\n    | where Title contains TargetCve\n    | join kind=inner (AlertEvidence | where Timestamp > ago(Lookback) and isnotempty(DeviceId) | summarize by AlertId, DeviceId) on AlertId\n    | project EventTime = Timestamp, DeviceId, DeviceName = "", Signal = "Related Defender Alert", Indicator = Title\n)`);
    lines.push(legs.join(",\n"));
    lines.push(`| summarize Signals = make_set(Signal), Indicators = make_set(Indicator, 15), LastSeen = max(EventTime) by DeviceId, DeviceName`);
    lines.push(`| order by LastSeen desc`);
    return { kql: lines.join("\n"), iocCount: ips.length + domains.length + hashes.length };
  };

  const openHuntPicker = (btn) => {
    if (!hpModal) return;
    const cve = (btn.dataset.huntCve || "").trim();
    const tplUrl = btn.dataset.huntTemplateUrl || "/hunting/templates/master-software-cve-exposure-template/";
    const tplLabel = btn.dataset.huntTemplateLabel || "Exposure Template";
    const title = btn.dataset.huntTitle || "";
    hpCurrent = { cve, tplUrl, tplLabel, title };

    if (hpTitle) hpTitle.textContent = cve || "CVE Hunt";
    if (hpSubtitle) hpSubtitle.textContent = title;
    if (hpTplBadge) hpTplBadge.textContent = tplLabel;
    if (hpOpenSoft) hpOpenSoft.href = cve ? `${tplUrl}?cve=${encodeURIComponent(cve)}` : tplUrl;
    if (hpOpenIoc) hpOpenIoc.href = `/hunting/builder/?cve=${encodeURIComponent(cve)}`;
    setHpStatus("");
    hpModal.classList.add("open");
  };

  const closeHuntPicker = () => {
    if (hpModal) hpModal.classList.remove("open");
  };

  document.addEventListener("click", (e) => {
    const trigger = e.target.closest("[data-hunt-trigger]");
    if (trigger) {
      e.preventDefault();
      openHuntPicker(trigger);
      return;
    }

    // 13. 1-Click Teams/Slack Vulnerability Brief Copy
    const briefBtn = e.target.closest("[data-brief-trigger]");
    if (briefBtn) {
      e.preventDefault();
      const d = briefBtn.dataset;
      const kind = d.briefKind || "cvss";
      const cve = (d.briefCve || "").trim();
      const cvss = (d.briefCvss || "").trim();
      const affected = (d.briefAffected || "").trim();
      const title = (d.briefTitle || "").trim();
      const summary = (d.briefSummary || "").trim().replace(/\s+/g, " ");
      const advisoryUrl = (d.briefUrl || "").trim();
      const overviewUrl = cve ? `${window.location.origin}/cve/?id=${encodeURIComponent(cve)}` : advisoryUrl;
      const inKev = d.briefKev === "true";
      const isRansomware = d.briefRansomware === "true";
      const due = (d.briefDue || "").trim();
      const issued = (d.briefDate || "").trim();
      const infra = (d.briefInfra || "").trim();

      // Pull live-hydrated EPSS if available
      let epssText = (d.briefEpss || "").trim();
      if (cve && epssRegistry[cve] && epssRegistry[cve].epss !== null && !Number.isNaN(epssRegistry[cve].epss)) {
        epssText = formatEpssPct(epssRegistry[cve].epss);
      }

      const infraTag = infra ? ` [${infra}]` : "";
      let headline = `🔥 New Critical Vulnerability${cvss ? ` (CVSS ${cvss})` : ""}${infraTag}`;
      if (kind === "ncsc") {
        headline = `🇳🇿 New NCSC NZ Security Advisory${infraTag}`;
      } else if (kind === "kev" || inKev) {
        headline = `🚨 Actively Exploited Vulnerability (CISA KEV${cvss ? ` · CVSS ${cvss}` : ""})${infraTag}`;
      }

      const statusParts = [];
      if (kind === "ncsc") {
        statusParts.push(`NCSC NZ has issued a public security advisory${issued ? ` (issued ${issued})` : ""}`);
      }
      if (inKev) {
        statusParts.push(`Actively exploited in the wild — listed on CISA KEV${due ? ` (remediation due ${due})` : ""}`);
      } else if (kind === "cvss") {
        statusParts.push("Not currently listed on CISA KEV");
      }
      if (isRansomware) {
        statusParts.push("Known ransomware campaign use");
      }

      const metrics = [];
      if (cvss) metrics.push(`CVSS ${cvss}`);
      if (epssText) metrics.push(`EPSS ${epssText} (30-day exploit probability)`);

      const lines = [headline];
      if (cve && overviewUrl) {
        lines.push(`${cve} — ${overviewUrl}`);
      } else if (overviewUrl) {
        lines.push(overviewUrl);
      }
      if (kind === "ncsc" && cve && advisoryUrl && advisoryUrl !== overviewUrl) {
        lines.push(`Advisory: ${advisoryUrl}`);
      }
      lines.push("");
      if (affected && affected !== "NCSC NZ / New Zealand Advisory") {
        lines.push(`Affected: ${affected}`);
      }
      if (title && (!summary || !summary.toLowerCase().includes(title.toLowerCase().slice(0, 30)))) {
        lines.push(`Issue: ${title}`);
      }
      if (summary) {
        lines.push(`Summary: ${summary.length > 260 ? `${summary.slice(0, 257)}...` : summary}`);
      }
      lines.push("");
      if (metrics.length > 0) lines.push(`• Scores: ${metrics.join(" | ")}`);
      if (statusParts.length > 0) lines.push(`• Status: ${statusParts.join(" · ")}`);
      if (cve) {
        lines.push(`• Hunt IOCs (Post-Exploitation): ${window.location.origin}/hunting/builder/?cve=${encodeURIComponent(cve)}&mode=ioc`);
      }
      const tplUrl = (d.briefTplUrl || "").trim();
      const tplLabel = (d.briefTplLabel || "Related Software KQL").trim();
      if (tplUrl) {
        const fullTplUrl = cve
          ? `${window.location.origin}${tplUrl}?cve=${encodeURIComponent(cve)}`
          : `${window.location.origin}${tplUrl}`;
        lines.push(`• Hunt Related Software (${tplLabel} + CVE Confirmed): ${fullTplUrl}`);
      }

      const text = lines.join("\n");
      navigator.clipboard.writeText(text).then(() => {
        const orig = briefBtn.textContent;
        briefBtn.textContent = "✓ Copied!";
        briefBtn.classList.add("is-copied");
        setTimeout(() => {
          briefBtn.textContent = orig;
          briefBtn.classList.remove("is-copied");
        }, 1600);
      }).catch(() => {});
    }
  });

  if (hpClose) hpClose.addEventListener("click", closeHuntPicker);
  if (hpModal) {
    hpModal.addEventListener("click", (e) => {
      if (e.target === hpModal) closeHuntPicker();
    });
  }

  if (hpCopySoft) {
    hpCopySoft.addEventListener("click", async () => {
      if (!hpCurrent) return;
      const orig = hpCopySoft.textContent;
      hpCopySoft.textContent = "⏳ Loading KQL...";
      try {
        const kql = await fetchTemplateKql(hpCurrent.tplUrl, hpCurrent.cve);
        await navigator.clipboard.writeText(kql);
        hpCopySoft.textContent = "✓ Copied Software + CVE KQL!";
        setHpStatus(`Copied ${hpCurrent.tplLabel} enhanced with CveConfirmed TVM column for ${hpCurrent.cve} (${kql.split("\n").length} lines).`);
        setTimeout(() => { hpCopySoft.textContent = orig; }, 1800);
      } catch (_) {
        hpCopySoft.textContent = orig;
        setHpStatus("Could not copy automatically — click Open Template to view and copy.", true);
      }
    });
  }

  if (hpCopyIoc) {
    hpCopyIoc.addEventListener("click", async () => {
      if (!hpCurrent) return;
      const orig = hpCopyIoc.textContent;
      hpCopyIoc.textContent = "⏳ Building KQL...";
      try {
        const { kql, iocCount } = await buildQuickPostExploitKql(hpCurrent.cve);
        await navigator.clipboard.writeText(kql);
        hpCopyIoc.textContent = "✓ Copied IOC KQL!";
        setHpStatus(
          iocCount > 0
            ? `Copied post-exploitation KQL with ${iocCount} pre-cached IOCs (or open Live IOC Builder for live OTX/ThreatFox/Nuclei).`
            : `Copied baseline post-exploitation KQL for ${hpCurrent.cve} (open Live IOC Builder to pull live OTX/ThreatFox/Nuclei IOCs).`
        );
        setTimeout(() => { hpCopyIoc.textContent = orig; }, 1800);
      } catch (_) {
        hpCopyIoc.textContent = orig;
        setHpStatus("Clipboard copy blocked — click Open Live IOC Builder instead.", true);
      }
    });
  }

  // 14. Auto-enhance Software Exposure Template pages when opened with ?cve=CVE-YYYY-NNNN
  if (window.location.pathname.startsWith("/hunting/templates/")) {
    const urlCve = (new URLSearchParams(window.location.search).get("cve") || "").trim().toUpperCase();
    if (/^CVE-\d{4}-\d{4,7}$/.test(urlCve)) {
      const firstWrap = document.querySelector(".code-block-wrap");
      const firstCode = firstWrap && firstWrap.querySelector("pre code, pre");
      if (firstWrap && firstCode) {
        const originalText = firstCode.textContent || "";
        const enhancedText = enhanceTemplateKqlWithCve(originalText, urlCve);
        if (enhancedText !== originalText) {
          let isEnhanced = true;
          const { el, replace } = window.SecDOM;
          firstCode.textContent = enhancedText;

          const toggleBtn = el("button", { type: "button", id: "cve-enhance-toggle", class: "mini-tab active" }, "Switch to Generic Software Query");
          toggleBtn.addEventListener("click", () => {
            isEnhanced = !isEnhanced;
            if (isEnhanced) {
              firstCode.textContent = enhancedText;
              toggleBtn.textContent = "Switch to Generic Software Query";
              toggleBtn.classList.add("active");
            } else {
              firstCode.textContent = originalText;
              toggleBtn.textContent = `Re-enable ${urlCve} Confirmation`;
              toggleBtn.classList.remove("active");
            }
          });

          const banner = el("div", {
            class: "privacy-banner privacy-local cve-enhance-banner",
            style: "display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:0.6rem; margin-bottom:0.85rem;"
          },
            el("div", null,
              el("strong", null, `✓ CVE-Confirmed Mode (${urlCve}): `),
              "Added ", el("code", null, "CveConfirmed"), " & ", el("code", null, "CveConfirmedDetail"), " columns via Defender TVM (", el("code", null, "DeviceTvmSoftwareVulnerabilities"), ")."
            ),
            el("div", { style: "display:flex; gap:0.4rem;" },
              toggleBtn,
              el("a", { class: "mini-tab", href: `/cve/?id=${encodeURIComponent(urlCve)}` }, "🔎 CVE Breakdown →"),
              el("a", { class: "mini-tab", href: `/hunting/builder/?cve=${encodeURIComponent(urlCve)}&mode=ioc` }, "⚡ Post-Exploitation IOC Hunt →")
            )
          );
          firstWrap.parentNode.insertBefore(banner, firstWrap);
        }
      }
    }
  }

  // 15. Homepage 12h / 24h / 48h Threat Summary Brief Exporter
  const standupBar = document.getElementById("standup-brief-bar");
  const standupCopyBtn = document.getElementById("standup-brief-copy");
  if (standupBar && standupCopyBtn) {
    let briefHours = 24;
    standupBar.querySelectorAll("[data-brief-hours]").forEach((btn) => {
      btn.addEventListener("click", () => {
        standupBar.querySelectorAll("[data-brief-hours]").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        briefHours = parseInt(btn.dataset.briefHours || "24", 10) || 24;
      });
    });

    standupCopyBtn.addEventListener("click", async () => {
      try {
        const rawPool = JSON.parse(standupBar.dataset.items || "[]");
        const byKey = new Map();
        rawPool.forEach((it) => {
          const key = it.cve || it.url || it.title;
          if (!key) return;
          const prev = byKey.get(key);
          if (!prev) {
            byKey.set(key, { ...it, ts: parseUtcMs(it.publishedAt) });
          } else {
            byKey.set(key, {
              ...prev,
              inKev: prev.inKev || it.inKev,
              ransomware: prev.ransomware || it.ransomware,
              cvss: prev.cvss || it.cvss,
              infra: prev.infra || it.infra,
              tplUrl: prev.tplUrl || it.tplUrl,
              tplLabel: prev.tplLabel || it.tplLabel,
              ts: Math.max(prev.ts, parseUtcMs(it.publishedAt))
            });
          }
        });

        const cutoff = Date.now() - briefHours * 3600 * 1000;
        const allItems = Array.from(byKey.values()).sort((a, b) => {
          const ia = a.infra ? 1 : 0;
          const ib = b.infra ? 1 : 0;
          if (ia !== ib) return ib - ia;
          return b.ts - a.ts;
        });

        let windowItems = allItems.filter((it) => it.ts >= cutoff);
        let fellBack = false;
        if (windowItems.length === 0) {
          windowItems = allItems.slice(0, 6);
          fellBack = true;
        }

        const now = new Date();
        const nzNow = now.toLocaleString("en-NZ", { timeZone: "Pacific/Auckland", hour12: false });
        const fmtLine = (it) => {
          const live = it.cve && epssRegistry[it.cve] && epssRegistry[it.cve].epss != null
            ? formatEpssPct(epssRegistry[it.cve].epss)
            : (it.epssPct || "");
          const tags = [];
          if (it.infra) tags.push(`[${it.infra}]`);
          if (it.kind === "ncsc") tags.push("NCSC NZ Advisory");
          if (it.inKev) tags.push("Actively Exploited (KEV)");
          if (it.ransomware) tags.push("Ransomware");
          if (it.cvss) tags.push(`CVSS ${it.cvss}`);
          if (live) tags.push(`EPSS ${live}`);
          const head = it.cve ? `${it.cve}` : (it.title || "Advisory");
          const desc = it.affected && it.affected !== "NCSC NZ / New Zealand Advisory"
            ? `${it.affected} — ${it.title || it.summary}`
            : (it.title || it.summary);
          const overviewLink = it.cve
            ? `${window.location.origin}/cve/?id=${encodeURIComponent(it.cve)}`
            : (it.url || "");
          const huntLink = it.cve
            ? (it.tplUrl
              ? `${window.location.origin}${it.tplUrl}?cve=${encodeURIComponent(it.cve)}`
              : `${window.location.origin}/hunting/builder/?cve=${encodeURIComponent(it.cve)}&mode=ioc`)
            : "";
          return [
            `• ${head} ${tags.length ? `(${tags.join(" · ")})` : ""}`,
            `  ${desc.slice(0, 175)}${desc.length > 175 ? "..." : ""}`,
            `  Overview: ${overviewLink}${huntLink ? ` | Hunt: ${huntLink}` : ""}`
          ].join("\n");
        };

        const prio = windowItems.filter((it) => it.infra);
        const other = windowItems.filter((it) => !it.infra);

        const lines = [
          `🛡️ Security Threat Summary — Last ${briefHours}h`,
          `Generated: ${now.toISOString().slice(0, 16).replace("T", " ")}Z (${nzNow} NZT)`
        ];
        if (fellBack) {
          lines.push(`(No brand-new non-browser drops in the last ${briefHours}h — showing top latest alerts)`);
        }
        lines.push("");

        if (prio.length > 0) {
          lines.push(`⭐ Priority Infrastructure (${prio.length})`);
          prio.slice(0, 6).forEach((it) => lines.push(fmtLine(it)));
          lines.push("");
        }
        if (other.length > 0) {
          lines.push(`📌 Other Active KEVs / Advisories / Critical CVEs (${Math.min(other.length, 6)})`);
          other.slice(0, 6).forEach((it) => lines.push(fmtLine(it)));
          lines.push("");
        }
        lines.push(`Full live radar: ${window.location.origin}/`);

        await navigator.clipboard.writeText(lines.join("\n"));
        const orig = standupCopyBtn.textContent;
        standupCopyBtn.textContent = `✓ Copied ${briefHours}h Brief!`;
        setTimeout(() => { standupCopyBtn.textContent = orig; }, 1800);
      } catch (_) {}
    });
  }

  // 16. Inline KQL Variable Quick-Filler on /hunting/ pages (TargetUser + Lookback)
  if (window.location.pathname.startsWith("/hunting/") && !window.location.pathname.startsWith("/hunting/builder")) {
    const codeWraps = Array.from(document.querySelectorAll(".code-block-wrap"));
    const kqlBlocks = codeWraps
      .map((wrap) => ({ wrap, code: wrap.querySelector("pre code, pre") }))
      .filter(({ code }) => code && (/let\s+TargetUser\s*=/.test(code.textContent || "") || /let\s+Lookback\s*=\s*\d+d\s*;/.test(code.textContent || "")));

    if (kqlBlocks.length > 0) {
      const hasTargetUser = kqlBlocks.some(({ code }) => /let\s+TargetUser\s*=/.test(code.textContent || ""));
      const hasLookback = kqlBlocks.some(({ code }) => /let\s+Lookback\s*=\s*\d+d\s*;/.test(code.textContent || ""));
      const originals = kqlBlocks.map(({ code }) => code.textContent || "");

      const { el } = window.SecDOM;
      const bar = el("div", { class: "kql-quickfill-bar" },
        el("span", { class: "badge badge-cyan" }, "⚡ QUICK-FILL KQL"),
        hasTargetUser ? el("input", { type: "text", id: "kql-qf-user", class: "kql-qf-input mono", placeholder: "Enter Display Name, UPN/email, SamAccountName, or ObjectId...", autocomplete: "off" }) : null,
        hasLookback ? el("div", { class: "mini-tabs", role: "group", "aria-label": "KQL Lookback" },
          ...["7d", "14d", "30d", "90d"].map((lb) => el("button", { type: "button", class: "mini-tab", dataset: { qfLb: lb } }, lb))
        ) : null,
        el("button", { type: "button", id: "kql-qf-copy", class: "btn-solid", style: "padding:0.32rem 0.72rem; font-size:0.78rem;" }, "⎘ Copy Updated KQL")
      );

      kqlBlocks[0].wrap.parentNode.insertBefore(bar, kqlBlocks[0].wrap);

      let chosenLb = "";
      const userInput = document.getElementById("kql-qf-user");
      const applyQuickFill = () => {
        const uVal = userInput ? userInput.value.trim().replace(/\\/g, "\\\\").replace(/"/g, '\\"') : "";
        kqlBlocks.forEach(({ code }, idx) => {
          let txt = originals[idx];
          if (uVal) {
            txt = txt.replace(/(let\s+TargetUser\s*=\s*")[^"]*(")/g, `$1${uVal}$2`);
          }
          if (chosenLb) {
            txt = txt.replace(/(let\s+Lookback\s*=\s*)\d+d(\s*;)/g, `$1${chosenLb}$2`);
          }
          code.textContent = txt;
        });
      };

      if (userInput) userInput.addEventListener("input", applyQuickFill);
      bar.querySelectorAll("[data-qf-lb]").forEach((btn) => {
        btn.addEventListener("click", () => {
          bar.querySelectorAll("[data-qf-lb]").forEach((b) => b.classList.remove("active"));
          btn.classList.add("active");
          chosenLb = btn.dataset.qfLb;
          applyQuickFill();
        });
      });

      const qfCopy = document.getElementById("kql-qf-copy");
      if (qfCopy) {
        qfCopy.addEventListener("click", async () => {
          applyQuickFill();
          try {
            await navigator.clipboard.writeText(kqlBlocks[0].code.textContent || "");
            const orig = qfCopy.textContent;
            qfCopy.textContent = "✓ Copied!";
            setTimeout(() => { qfCopy.textContent = orig; }, 1600);
          } catch (_) {}
        });
      }
    }
  }

  // 17. Homepage 30-Minute TV Dashboard Auto-Refresh (syncs live radar every 30m unless paused or a modal is open)
  const tvToggleBtn = document.getElementById("tv-refresh-toggle");
  const tvLabelEl = document.getElementById("tv-refresh-label");
  const tvDotEl = document.getElementById("tv-refresh-dot");
  const tvNowBtn = document.getElementById("tv-refresh-now");
  const tvHudRefreshEl = document.getElementById("tv-hud-refresh-status");
  if (tvToggleBtn && tvLabelEl) {
    const TV_KEY = "secnotes-tv-autorefresh";
    const REFRESH_MS = 30 * 60 * 1000;
    let tvPaused = localStorage.getItem(TV_KEY) === "paused";
    let tvRefreshing = false;
    let nextReloadAt = Date.now() + REFRESH_MS;

    const syncTvHudLabel = () => {
      if (tvHudRefreshEl && tvLabelEl.textContent) {
        tvHudRefreshEl.textContent = tvLabelEl.textContent.trim();
      }
    };

    const renderTvState = () => {
      tvToggleBtn.classList.toggle("is-paused", tvPaused);
      if (tvDotEl) {
        tvDotEl.classList.toggle("status-dot-warn", tvPaused);
      }
      if (tvPaused) {
        tvLabelEl.textContent = "Auto-refresh: Paused";
        tvToggleBtn.setAttribute("aria-pressed", "true");
      } else {
        const minsLeft = Math.max(1, Math.ceil((nextReloadAt - Date.now()) / 60000));
        tvLabelEl.textContent = `Auto-refresh: ${minsLeft}m`;
        tvToggleBtn.setAttribute("aria-pressed", "false");
      }
      syncTvHudLabel();
    };

    const runTvRefresh = async (forceFresh) => {
      if (tvRefreshing) return;
      if (window.SecRadarClient && typeof window.SecRadarClient.loadRadar === "function") {
        tvRefreshing = true;
        tvLabelEl.textContent = "Auto-refresh: Syncing...";
        syncTvHudLabel();
        try {
          await window.SecRadarClient.loadRadar(Boolean(forceFresh));
        } finally {
          tvRefreshing = false;
          nextReloadAt = Date.now() + REFRESH_MS;
          renderTvState();
        }
        return;
      }
      window.location.reload();
    };

    tvToggleBtn.addEventListener("click", () => {
      tvPaused = !tvPaused;
      localStorage.setItem(TV_KEY, tvPaused ? "paused" : "on");
      if (!tvPaused) nextReloadAt = Date.now() + REFRESH_MS;
      renderTvState();
    });

    if (tvNowBtn) {
      tvNowBtn.addEventListener("click", () => {
        runTvRefresh(true);
      });
    }

    renderTvState();
    setInterval(() => {
      if (tvPaused || tvRefreshing) return;
      if (Date.now() >= nextReloadAt) {
        const modalOpen = Boolean(document.querySelector(".search-modal.open, .hunt-picker-modal.open"));
        if (modalOpen) {
          nextReloadAt = Date.now() + 60000;
          renderTvState();
          return;
        }
        runTvRefresh(false);
        return;
      }
      renderTvState();
    }, 30000);
  }

  // 18. Feed Hygiene Studio: 1-Click Silence Packs + Vendor Categories + Quick Card Silence & Undo Bar
  const verifiedModal = document.getElementById("verified-modal");
  const verifiedListEl = document.getElementById("verified-list");
  const packsGridEl = document.getElementById("silence-packs-grid");
  const catChipsEl = document.getElementById("silence-cat-chips");
  const undoBarEl = document.getElementById("silence-undo-bar");
  let activeSilenceCat = "live";
  let undoTimer = null;

  const closeVerifiedModal = () => { if (verifiedModal) verifiedModal.classList.remove("open"); };
  const expandedSilencePacks = new Set();

  const isFlashItemSuppressed = (it) => {
    const verified = getVerifiedCves();
    const hVendors = getHiddenVendors();
    const hProducts = getHiddenProducts();
    const enabledMap = getSilencePacks();
    const id = String(it.cveID || "").trim().toUpperCase();
    if (id && verified[id]) return true;
    const txt = `${it.vendor || ""} ${it.product || ""} ${it.advisorySource || ""} ${it.summary || ""} ${id}`.toLowerCase();
    const isUntagged = !String(it.vendor || "").trim() && !String(it.product || "").trim();
    if (matchesActiveSilencePacksForText(txt, isUntagged, enabledMap)) return true;
    for (const [vk, info] of Object.entries(hVendors)) {
      const lbl = String(info?.label || vk).toLowerCase();
      const ivk = normSlug(it.vendor || "");
      if (ivk && (ivk === vk || ivk.includes(vk) || vk.includes(ivk))) return true;
      if (lbl.length >= 3 && txt.includes(lbl)) return true;
    }
    for (const [pk, info] of Object.entries(hProducts)) {
      const lbl = String(info?.label || pk).toLowerCase();
      if (lbl.length >= 3 && txt.includes(lbl)) return true;
    }
    return false;
  };

  const syncFlashBanner = () => {
    if (typeof window.__secnotesRefreshFlash === "function") {
      window.__secnotesRefreshFlash(isFlashItemSuppressed);
    }
  };

  const refreshAllSuppressions = () => {
    syncVerifiedPill();
    applyHomeKevFilters();
    applyHomeCvssFilters();
    rebuildVendorRadarStrip();
    syncFlashBanner();
    renderVerifiedModal();
    if (onTvFilterChanged) onTvFilterChanged();
  };

  // 1-Click Quick Silence button on homepage cards + 6-second Undo / "Also hide Vendor" toast
  const showSilenceUndo = (itemId, vendorLabel) => {
    if (!undoBarEl) return;
    if (undoTimer) clearTimeout(undoTimer);
    const { el, replace } = window.SecDOM;
    const actions = [];
    if (vendorLabel) {
      actions.push(el("button", {
        type: "button",
        class: "mini-tab",
        id: "undo-hide-vendor",
        onClick: () => {
          const vm = getHiddenVendors();
          vm[normSlug(vendorLabel)] = { label: vendorLabel, reason: "Vendor silenced from feed", at: new Date().toISOString() };
          saveHiddenVendors(vm);
          refreshAllSuppressions();
          undoBarEl.classList.add("is-hidden");
        }
      }, `🚫 Also hide all ${vendorLabel}`));
    }
    actions.push(el("button", {
      type: "button",
      class: "btn-outline",
      id: "undo-restore-item",
      style: "padding:0.2rem 0.55rem; font-size:0.74rem;",
      onClick: () => {
        const cm = getVerifiedCves();
        delete cm[itemId];
        saveVerifiedCves(cm);
        refreshAllSuppressions();
        undoBarEl.classList.add("is-hidden");
      }
    }, "↩ Undo"));
    replace(undoBarEl,
      el("span", { class: "mono", style: "font-size:0.78rem;" }, "🔇 Silenced ", el("strong", null, itemId)),
      el("div", { style: "display:flex; gap:0.4rem; align-items:center; flex-wrap:wrap;" }, actions)
    );
    undoBarEl.classList.remove("is-hidden");
    undoTimer = setTimeout(() => undoBarEl.classList.add("is-hidden"), 6500);
  };

  // Delegated click handlers for dynamic radar card silence buttons
  document.addEventListener("click", (e) => {
    const qBtn = e.target.closest("[data-quick-silence]");
    if (qBtn) {
      e.preventDefault();
      e.stopPropagation();
      const rawId = (qBtn.dataset.quickSilence || "").trim().toUpperCase();
      if (!rawId) return;
      const vendor = (qBtn.dataset.silenceVendor || "").trim();
      const title = (qBtn.dataset.silenceTitle || "").trim();
      const cur = getVerifiedCves();
      cur[rawId] = { reason: "Silenced from radar", title, at: new Date().toISOString() };
      saveVerifiedCves(cur);
      refreshAllSuppressions();
      showSilenceUndo(rawId, vendor);
      return;
    }

    const vBtn = e.target.closest("[data-quick-silence-vendor]");
    if (vBtn) {
      e.preventDefault();
      e.stopPropagation();
      const vendorLabel = (vBtn.dataset.quickSilenceVendor || "").trim();
      const vk = normSlug(vendorLabel);
      if (!vendorLabel || !vk) return;
      const vm = getHiddenVendors();
      vm[vk] = { label: vendorLabel, reason: "Vendor silenced from radar", at: new Date().toISOString() };
      saveHiddenVendors(vm);
      refreshAllSuppressions();

      if (undoBarEl) {
        if (undoTimer) clearTimeout(undoTimer);
        const { el, replace } = window.SecDOM;
        replace(undoBarEl,
          el("span", { class: "mono", style: "font-size:0.78rem;" }, "🚫 Silenced all ", el("strong", null, vendorLabel), " CVEs & advisories"),
          el("button", {
            type: "button",
            class: "btn-outline",
            id: "undo-restore-vendor",
            style: "padding:0.2rem 0.55rem; font-size:0.74rem;",
            onClick: () => {
              const curV = getHiddenVendors();
              delete curV[vk];
              saveHiddenVendors(curV);
              refreshAllSuppressions();
              undoBarEl.classList.add("is-hidden");
            }
          }, "↩ Undo")
        );
        undoBarEl.classList.remove("is-hidden");
        undoTimer = setTimeout(() => undoBarEl.classList.add("is-hidden"), 6500);
      }
    }
  });

  const renderSilencePacks = () => {
    if (!packsGridEl) return;
    const { el, replace } = window.SecDOM;
    const enabled = getSilencePacks();
    const allCards = [...kevHomeItems, ...cvssHomeItems];
    replace(packsGridEl, ...SILENCE_PACKS.map((p) => {
      const st = getPackSelectionState(p, enabled);
      const hasMembers = Array.isArray(p.members) && p.members.length > 0;
      const isExpanded = hasMembers && expandedSilencePacks.has(p.id);
      const isPartial = !st.allOn && st.activeCount > 0;
      const isActiveCard = st.allOn || isPartial;
      const hits = allCards.filter((cardEl) => matchesSilencePack(cardEl, p)).length;
      const activeHits = allCards.filter((cardEl) => {
        const txt = `${cardEl.dataset.vendorLabel || ""} ${cardEl.dataset.product || ""} ${cardEl.textContent || ""}`.toLowerCase();
        const isUntagged = cardEl.dataset.untagged === "true" || (!(cardEl.dataset.vendorLabel || "").trim() && !(cardEl.dataset.product || "").trim());
        if (p.untaggedOnly) return Boolean(enabled[p.id]) && isUntagged;
        if (st.allOn) return (p.terms || []).some((t) => txt.includes(t));
        return st.activeMembers.some((m) => (m.terms || []).some((t) => txt.includes(t)));
      }).length;

      let badgeLabel = hits ? `${hits} in feed` : "OFF";
      if (st.allOn) {
        badgeLabel = `✓ ON${activeHits ? ` (${activeHits} hidden)` : ""}`;
      } else if (isPartial) {
        const keptNames = st.inactiveMembers.length <= 2 ? ` · keeps ${st.inactiveMembers.map((m) => m.label.split(" ")[0]).join(", ")}` : "";
        badgeLabel = `${st.activeCount}/${st.totalCount} ON${keptNames}`;
      }

      const memberNodes = isExpanded ? el("div", { class: "silence-pack-members" },
        ...p.members.map((m) => {
          const mSilenced = st.allOn || Boolean(enabled[`${p.id}:${m.id}`]);
          const mHits = allCards.filter((cardEl) => {
            const txt = `${cardEl.dataset.vendorLabel || ""} ${cardEl.dataset.product || ""} ${cardEl.textContent || ""}`.toLowerCase();
            return (m.terms || []).some((t) => txt.includes(t));
          }).length;
          return el("button", {
            type: "button",
            class: `silence-member-chip ${mSilenced ? "is-silenced" : "is-kept"}`,
            "aria-pressed": mSilenced ? "true" : "false",
            onClick: () => {
              togglePackMember(p, m.id);
              refreshAllSuppressions();
            }
          },
            `${mSilenced ? "🚫 " : "✓ "}${m.label}`,
            mHits > 0 ? [" ", el("span", { class: "metric-dim" }, `(${mHits})`)] : null
          );
        })
      ) : null;

      return el("div", {
        class: `silence-pack-card${isActiveCard ? " is-active" : ""}${isExpanded ? " is-expanded" : ""}`,
        dataset: { packCard: p.id }
      },
        el("button", {
          type: "button",
          class: "silence-pack-head-btn",
          "aria-pressed": isActiveCard ? "true" : "false",
          onClick: () => {
            togglePackAll(p);
            refreshAllSuppressions();
          }
        },
          el("div", { class: "silence-pack-top" },
            el("strong", null, `${p.icon} ${p.name}`),
            el("span", { class: `badge ${isActiveCard ? "badge-accent" : "badge-muted"}` }, badgeLabel)
          ),
          el("div", { class: "silence-pack-desc" }, p.desc)
        ),
        hasMembers ? el("div", { class: "silence-pack-footer" },
          el("button", {
            type: "button",
            class: "silence-pack-expand-btn",
            "aria-expanded": isExpanded ? "true" : "false",
            onClick: () => {
              if (expandedSilencePacks.has(p.id)) expandedSilencePacks.delete(p.id);
              else expandedSilencePacks.add(p.id);
              renderSilencePacks();
            }
          }, isExpanded ? "▴ Hide vendors" : "▾ Pick vendors"),
          isExpanded ? el("div", { style: "display:flex; gap:0.3rem;" },
            el("button", {
              type: "button",
              class: "silence-pack-expand-btn",
              onClick: () => {
                const cur = getSilencePacks();
                const prefix = `${p.id}:`;
                Object.keys(cur).forEach((k) => { if (k.startsWith(prefix)) delete cur[k]; });
                cur[p.id] = true;
                saveSilencePacks(cur);
                refreshAllSuppressions();
              }
            }, "Silence All"),
            el("button", {
              type: "button",
              class: "silence-pack-expand-btn",
              onClick: () => {
                clearPackSelection(p);
                refreshAllSuppressions();
              }
            }, "Clear")
          ) : null
        ) : null,
        memberNodes
      );
    }));
  };

  const renderCategoryVendorChips = () => {
    if (!catChipsEl) return;
    const { el, replace } = window.SecDOM;
    const vendorMap = getHiddenVendors();
    const allCards = [...kevHomeItems, ...cvssHomeItems];
    const liveCounts = new Map();
    allCards.forEach((cardEl) => {
      const label = (cardEl.dataset.vendorLabel || "").trim();
      if (!label || label.length < 2) return;
      const key = normSlug(label);
      if (!liveCounts.has(key)) liveCounts.set(key, { label, count: 0 });
      liveCounts.get(key).count += 1;
    });

    let list = [];
    if (activeSilenceCat === "live") {
      list = Array.from(liveCounts.values())
        .sort((a, b) => b.count - a.count || a.label.localeCompare(b.label))
        .slice(0, 26);
    } else {
      list = (VENDOR_CATALOG[activeSilenceCat] || []).map((label) => {
        const k = normSlug(label);
        let hits = liveCounts.get(k)?.count || 0;
        if (!hits) {
          const low = label.toLowerCase();
          hits = allCards.filter((cardEl) => {
            const vk = normSlug(cardEl.dataset.vendor || cardEl.dataset.vendorLabel || "");
            return (vk && (vk === k || vk.includes(k) || k.includes(vk))) || (cardEl.dataset.vendorLabel || "").toLowerCase().includes(low);
          }).length;
        }
        return { label, count: hits };
      });
    }

    if (!list.length) {
      replace(catChipsEl, el("span", { class: "metric-dim mono", style: "font-size:0.75rem;" }, "No vendors detected yet."));
      return;
    }

    replace(catChipsEl, ...list.map((v) => {
      const k = normSlug(v.label);
      const isHidden = Boolean(vendorMap[k]);
      return el("button", {
        type: "button",
        class: `mini-tab${isHidden ? " active" : ""}`,
        onClick: () => {
          const cur = getHiddenVendors();
          if (cur[k]) delete cur[k];
          else cur[k] = { label: v.label, reason: "Vendor not in our environment", at: new Date().toISOString() };
          saveHiddenVendors(cur);
          refreshAllSuppressions();
        }
      },
        `${isHidden ? "🚫 " : ""}${v.label}`,
        v.count > 0 ? [" ", el("span", { class: "metric-dim" }, `(${v.count})`)] : null
      );
    }));
  };

  const renderVerifiedModal = () => {
    renderSilencePacks();
    renderCategoryVendorChips();
    const { el, replace } = window.SecDOM;
    const impactBadge = document.getElementById("silence-impact-badge");
    if (impactBadge) {
      const verified = getVerifiedCves();
      const hVendors = getHiddenVendors();
      const hProducts = getHiddenProducts();
      const activePacks = getActivePackObjs();
      const allCards = [...kevHomeItems, ...cvssHomeItems];
      const hiddenTotal = allCards.filter((cardEl) => isItemSuppressed(cardEl, verified, hVendors, hProducts, activePacks)).length;
      impactBadge.textContent = `${hiddenTotal} of ${allCards.length} items hidden`;
      impactBadge.className = `badge ${hiddenTotal > 0 ? "badge-warn" : "badge-muted"}`;
    }
    if (!verifiedListEl) return;
    const cveMap = getVerifiedCves();
    const vendorMap = getHiddenVendors();
    const prodMap = getHiddenProducts();

    const vEntries = Object.entries(vendorMap).sort((a, b) => Date.parse(b[1]?.at || 0) - Date.parse(a[1]?.at || 0));
    const pEntries = Object.entries(prodMap).sort((a, b) => Date.parse(b[1]?.at || 0) - Date.parse(a[1]?.at || 0));
    const cEntries = Object.entries(cveMap).sort((a, b) => Date.parse(b[1]?.at || 0) - Date.parse(a[1]?.at || 0));

    if (!vEntries.length && !pEntries.length && !cEntries.length) {
      replace(verifiedListEl, el("div", { class: "metric-dim mono", style: "padding:0.5rem 0; font-size:0.78rem;" }, "No individual vendors, products, or CVEs silenced yet — toggle a Silence Pack above or click any vendor chip."));
      return;
    }

    const nodes = [];
    if (vEntries.length) {
      nodes.push(el("div", { class: "verified-group-head mono" }, `🚫 Silenced Vendors (${vEntries.length})`));
      vEntries.forEach(([k, info]) => {
        nodes.push(el("div", { class: "verified-row" },
          el("div", { class: "verified-row-main" },
            el("div", { style: "display:flex; gap:0.45rem; align-items:center; flex-wrap:wrap;" },
              el("strong", null, info?.label || k),
              el("span", { class: "badge badge-warn" }, "VENDOR"),
              info?.at ? el("span", { class: "metric-dim mono", style: "font-size:0.72rem;" }, String(info.at).slice(0, 10)) : null
            )
          ),
          el("button", { type: "button", class: "mini-tab", onClick: () => { const cur = getHiddenVendors(); delete cur[k]; saveHiddenVendors(cur); refreshAllSuppressions(); } }, "↩ Unhide")
        ));
      });
    }
    if (pEntries.length) {
      nodes.push(el("div", { class: "verified-group-head mono" }, `🚫 Silenced Products (${pEntries.length})`));
      pEntries.forEach(([k, info]) => {
        nodes.push(el("div", { class: "verified-row" },
          el("div", { class: "verified-row-main" },
            el("div", { style: "display:flex; gap:0.45rem; align-items:center; flex-wrap:wrap;" },
              el("strong", null, info?.label || k),
              el("span", { class: "badge badge-cyan" }, "PRODUCT"),
              info?.vendor ? el("span", { class: "metric-dim mono", style: "font-size:0.72rem;" }, info.vendor) : null
            )
          ),
          el("button", { type: "button", class: "mini-tab", onClick: () => { const cur = getHiddenProducts(); delete cur[k]; saveHiddenProducts(cur); refreshAllSuppressions(); } }, "↩ Unhide")
        ));
      });
    }
    if (cEntries.length) {
      nodes.push(el("div", { class: "verified-group-head mono" }, `🔇 Silenced / Verified Items (${cEntries.length})`));
      cEntries.forEach(([cveId, info]) => {
        nodes.push(el("div", { class: "verified-row" },
          el("div", { class: "verified-row-main" },
            el("div", { style: "display:flex; gap:0.45rem; align-items:center; flex-wrap:wrap;" },
              /^CVE-\d{4}-\d{4,7}$/.test(cveId) ? el("a", { class: "kev-cve", href: `/cve/?id=${encodeURIComponent(cveId)}` }, cveId) : el("strong", { class: "mono" }, cveId),
              el("span", { class: "badge badge-accent" }, info?.reason || "Verified")
            ),
            info?.title ? el("div", { class: "metric-dim", style: "font-size:0.76rem; margin-top:0.15rem;" }, info.title) : null
          ),
          el("button", { type: "button", class: "mini-tab", onClick: () => { const cur = getVerifiedCves(); delete cur[cveId]; saveVerifiedCves(cur); refreshAllSuppressions(); } }, "↩ Restore")
        ));
      });
    }

    replace(verifiedListEl, ...nodes);
  };

  if (verifiedHiddenPill && verifiedModal) {
    verifiedHiddenPill.addEventListener("click", () => {
      renderVerifiedModal();
      verifiedModal.classList.add("open");
    });
    const vClose = document.getElementById("verified-close");
    if (vClose) vClose.addEventListener("click", closeVerifiedModal);
    verifiedModal.addEventListener("click", (e) => { if (e.target === verifiedModal) closeVerifiedModal(); });

    document.querySelectorAll("[data-silence-preset]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const ids = SILENCE_PRESETS[btn.dataset.silencePreset] || [];
        const next = {};
        ids.forEach((id) => { next[id] = true; });
        saveSilencePacks(next);
        refreshAllSuppressions();
      });
    });

    document.querySelectorAll("[data-silence-cat]").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll("[data-silence-cat]").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        activeSilenceCat = btn.dataset.silenceCat || "live";
        renderCategoryVendorChips();
      });
    });

    const vAddBtn = document.getElementById("verified-add-btn");
    const vAddInput = document.getElementById("verified-add-input");
    const vAddKind = document.getElementById("verified-add-kind");
    const handleAddExclusion = () => {
      const raw = String(vAddInput?.value || "").trim();
      const key = normSlug(raw);
      if (!raw || !key) return;
      if (vAddKind && vAddKind.value === "product") {
        const cur = getHiddenProducts();
        cur[key] = { label: raw, reason: "Product not in our environment", at: new Date().toISOString() };
        saveHiddenProducts(cur);
      } else {
        const cur = getHiddenVendors();
        cur[key] = { label: raw, reason: "Vendor not in our environment", at: new Date().toISOString() };
        saveHiddenVendors(cur);
      }
      if (vAddInput) vAddInput.value = "";
      refreshAllSuppressions();
    };
    if (vAddBtn) vAddBtn.addEventListener("click", handleAddExclusion);
    if (vAddInput) vAddInput.addEventListener("keydown", (e) => { if (e.key === "Enter") handleAddExclusion(); });

    const vRestoreAll = document.getElementById("verified-restore-all");
    if (vRestoreAll) {
      vRestoreAll.addEventListener("click", () => {
        saveAllSilenceBuckets({}, {}, {}, {});
        refreshAllSuppressions();
      });
    }
    const ioStatusEl = document.getElementById("silence-io-status");
    const setIoStatus = (msg, ok = true) => {
      if (!ioStatusEl) return;
      ioStatusEl.textContent = msg;
      ioStatusEl.style.color = ok ? "var(--accent)" : "var(--danger)";
      setTimeout(() => {
        if (ioStatusEl.textContent === msg) ioStatusEl.style.color = "";
      }, 4500);
    };

    const buildFullSilencePayload = () => ({
      version: 1,
      exportedAt: new Date().toISOString(),
      packs: getSilencePacks(),
      vendors: getHiddenVendors(),
      products: getHiddenProducts(),
      cves: getVerifiedCves()
    });

    const encodeCompactSilenceToken = () => {
      const compact = {
        p: Object.keys(getSilencePacks()).filter((k) => getSilencePacks()[k]),
        v: Object.values(getHiddenVendors()).map((x) => x?.label).filter(Boolean),
        pr: Object.values(getHiddenProducts()).map((x) => x?.label).filter(Boolean),
        c: Object.keys(getVerifiedCves()).slice(0, 40)
      };
      const json = JSON.stringify(compact);
      const bytes = new TextEncoder().encode(json);
      let bin = "";
      bytes.forEach((b) => { bin += String.fromCharCode(b); });
      return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    };

    const decodeCompactSilenceToken = (tok) => {
      const b64 = String(tok || "").replace(/-/g, "+").replace(/_/g, "/");
      const pad = b64 + "===".slice((b64.length + 3) % 4);
      const bin = atob(pad);
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      return JSON.parse(new TextDecoder().decode(bytes));
    };

    const applyImportedSilenceConfig = (parsed, replaceMode = false) => {
      if (!parsed || typeof parsed !== "object") return { ok: false, count: 0 };
      const nowIso = new Date().toISOString();
      const nextPk = replaceMode ? {} : getSilencePacks();
      const nextV = replaceMode ? {} : getHiddenVendors();
      const nextP = replaceMode ? {} : getHiddenProducts();
      const nextC = replaceMode ? {} : getVerifiedCves();
      let importedCount = 0;

      // Support compact link format ({ p, v, pr, c }) AND full JSON format ({ packs, vendors, products, cves })
      if (Array.isArray(parsed.p)) {
        parsed.p.forEach((id) => { if (typeof id === "string" && id.trim()) { nextPk[id.trim()] = true; importedCount++; } });
      } else if (parsed.packs && typeof parsed.packs === "object") {
        Object.entries(parsed.packs).forEach(([k, v]) => { if (v) { nextPk[k] = true; importedCount++; } });
      }

      if (Array.isArray(parsed.v)) {
        parsed.v.forEach((lbl) => {
          const s = String(lbl || "").trim().slice(0, 60);
          const nk = normSlug(s);
          if (nk) { nextV[nk] = { label: s, reason: "Team shared config", at: nowIso }; importedCount++; }
        });
      } else if (parsed.vendors && typeof parsed.vendors === "object") {
        Object.entries(parsed.vendors).forEach(([k, v]) => {
          const nk = normSlug(k);
          if (nk && v && typeof v === "object") {
            nextV[nk] = { label: String(v.label || k).slice(0, 60), reason: String(v.reason || "Imported").slice(0, 80), at: String(v.at || nowIso) };
            importedCount++;
          }
        });
      }

      if (Array.isArray(parsed.pr)) {
        parsed.pr.forEach((lbl) => {
          const s = String(lbl || "").trim().slice(0, 60);
          const nk = normSlug(s);
          if (nk) { nextP[nk] = { label: s, vendor: "", reason: "Team shared config", at: nowIso }; importedCount++; }
        });
      } else if (parsed.products && typeof parsed.products === "object") {
        Object.entries(parsed.products).forEach(([k, v]) => {
          const nk = normSlug(k);
          if (nk && v && typeof v === "object") {
            nextP[nk] = { label: String(v.label || k).slice(0, 60), vendor: String(v.vendor || "").slice(0, 60), reason: String(v.reason || "Imported").slice(0, 80), at: String(v.at || nowIso) };
            importedCount++;
          }
        });
      }

      if (Array.isArray(parsed.c)) {
        parsed.c.forEach((id) => {
          const up = String(id || "").trim().toUpperCase();
          if (up.length >= 4) { nextC[up] = { reason: "Team shared config", title: "", at: nowIso }; importedCount++; }
        });
      } else if (parsed.cves && typeof parsed.cves === "object") {
        Object.entries(parsed.cves).forEach(([k, v]) => {
          if (k.length >= 4 && v && typeof v === "object") {
            nextC[k.toUpperCase()] = { reason: String(v.reason || "Imported").slice(0, 80), title: String(v.title || "").slice(0, 120), at: String(v.at || nowIso) };
            importedCount++;
          }
        });
      }

      saveAllSilenceBuckets(nextPk, nextV, nextP, nextC);
      refreshAllSuppressions();
      return { ok: true, count: importedCount };
    };

    // Auto-import shared team config from ?silence=<base64url> link on page load!
    const sharedSilenceParam = new URLSearchParams(window.location.search).get("silence");
    if (sharedSilenceParam) {
      try {
        const decoded = decodeCompactSilenceToken(sharedSilenceParam);
        const res = applyImportedSilenceConfig(decoded, true);
        if (res.ok) {
          const cleanUrl = new URL(window.location.href);
          cleanUrl.searchParams.delete("silence");
          window.history.replaceState({}, "", cleanUrl.toString());
          if (undoBarEl) {
            window.SecDOM.replace(undoBarEl, window.SecDOM.el("span", { class: "mono", style: "font-size:0.78rem;" }, `✓ Applied shared team Silence Config (${res.count} rule${res.count === 1 ? "" : "s"})`));
            undoBarEl.classList.remove("is-hidden");
            setTimeout(() => undoBarEl.classList.add("is-hidden"), 5500);
          }
        }
      } catch (_) {}
    }

    const vShareLink = document.getElementById("verified-share-link");
    const vShareTvLink = document.getElementById("verified-share-tv-link");
    const vCopyJson = document.getElementById("verified-copy-json");
    const vExport = document.getElementById("verified-export");
    const vImportToggle = document.getElementById("verified-import-toggle");
    const vImportDrawer = document.getElementById("verified-import-drawer");
    const vPasteArea = document.getElementById("verified-paste-json");
    const vPasteApply = document.getElementById("verified-paste-apply");
    const vImportBtn = document.getElementById("verified-import-btn");
    const vImportFile = document.getElementById("verified-import-file");
    let importReplaceMode = false; // default: Add Missing (Merge)

    document.querySelectorAll("[data-import-mode]").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll("[data-import-mode]").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        importReplaceMode = btn.dataset.importMode === "replace";
      });
    });

    const copyShareUrl = async (forTv = false) => {
      try {
        const token = encodeCompactSilenceToken();
        const u = new URL(window.location.origin + "/");
        if (forTv) u.searchParams.set("tv", "1");
        u.searchParams.set("silence", token);
        await navigator.clipboard.writeText(u.toString());
        setIoStatus(forTv ? "✓ Copied TV Showcase link with your silence config!" : "✓ Copied 1-click team share link to clipboard!");
      } catch (_) {
        setIoStatus("Could not access clipboard — use Download .json instead.", false);
      }
    };
    if (vShareLink) vShareLink.addEventListener("click", () => copyShareUrl(false));
    if (vShareTvLink) vShareTvLink.addEventListener("click", () => copyShareUrl(true));

    if (vCopyJson) {
      vCopyJson.addEventListener("click", async () => {
        try {
          await navigator.clipboard.writeText(JSON.stringify(buildFullSilencePayload(), null, 2));
          setIoStatus("✓ Copied JSON config to clipboard!");
        } catch (_) {
          setIoStatus("Could not access clipboard — use Download .json instead.", false);
        }
      });
    }
    if (vExport) {
      vExport.addEventListener("click", () => {
        const blob = new Blob([JSON.stringify(buildFullSilencePayload(), null, 2)], { type: "application/json" });
        const a = document.createElement("a");
        a.href = URL.createObjectURL(blob);
        a.download = "secnotes-team-noise-profile.json";
        a.click();
        setTimeout(() => URL.revokeObjectURL(a.href), 1000);
        setIoStatus("✓ Downloaded secnotes-team-noise-profile.json!");
      });
    }
    if (vImportToggle && vImportDrawer) {
      vImportToggle.addEventListener("click", () => {
        vImportDrawer.classList.toggle("is-hidden");
        if (!vImportDrawer.classList.contains("is-hidden") && vPasteArea) vPasteArea.focus();
      });
    }
    const handlePasteImport = () => {
      const raw = String(vPasteArea?.value || "").trim();
      if (!raw) { setIoStatus("Paste JSON config or share link first.", false); return; }
      try {
        let parsed;
        if (raw.includes("silence=")) {
          const m = raw.match(/[?&]silence=([^&#\s]+)/);
          parsed = m ? decodeCompactSilenceToken(decodeURIComponent(m[1])) : null;
        } else {
          parsed = JSON.parse(raw);
        }
        const res = applyImportedSilenceConfig(parsed, importReplaceMode);
        if (res.ok) {
          if (vPasteArea) vPasteArea.value = "";
          if (vImportDrawer) vImportDrawer.classList.add("is-hidden");
          setIoStatus(`✓ ${importReplaceMode ? "Overrode config with" : "Added missing rules from"} pasted profile (${res.count} rules)!`);
        } else {
          setIoStatus("Invalid config format.", false);
        }
      } catch (_) {
        setIoStatus("Invalid JSON or share link — check formatting.", false);
      }
    };
    if (vPasteApply) vPasteApply.addEventListener("click", handlePasteImport);

    if (vImportBtn && vImportFile) {
      vImportBtn.addEventListener("click", () => vImportFile.click());
      vImportFile.addEventListener("change", async () => {
        const file = vImportFile.files && vImportFile.files[0];
        if (!file) return;
        try {
          const parsed = JSON.parse(await file.text());
          const res = applyImportedSilenceConfig(parsed, importReplaceMode);
          if (res.ok) {
            if (vImportDrawer) vImportDrawer.classList.add("is-hidden");
            setIoStatus(`✓ ${importReplaceMode ? "Overrode config with" : "Added missing rules from"} ${file.name} (${res.count} rules)!`);
          } else {
            setIoStatus("File did not contain a valid silence profile.", false);
          }
        } catch (_) {
          setIoStatus("Invalid JSON file.", false);
        }
        vImportFile.value = "";
      });
    }
  }

  // Initial high-signal Flash Banner evaluation (after Silence Studio & ?silence= URL import have loaded!)
  syncFlashBanner();

  // 19. Non-Blocking New CVE (<1h) Toast Notification (30s auto-dismiss for unattended TVs + close button)
  const toastEl = document.getElementById("new-cve-toast");
  const briefBarForToast = document.getElementById("standup-brief-bar");
  if (toastEl && briefBarForToast) {
    try {
      const TOAST_KEY = "secnotes-toasted-cves-v1";
      const nowMs = Date.now();
      const ONE_HOUR_MS = 3600000;
      const seenRaw = JSON.parse(localStorage.getItem(TOAST_KEY) || "{}");
      const seen = {};
      Object.entries(seenRaw || {}).forEach(([k, ts]) => {
        if (typeof ts === "number" && nowMs - ts < 86400000) seen[k] = ts;
      });
      const verified = getVerifiedCves();
      const pool = JSON.parse(briefBarForToast.dataset.items || "[]");
      const fresh1h = pool.filter((item) => {
        if (!item || !item.cve || !item.publishedAt) return false;
        if (verified[item.cve] || seen[item.cve]) return false;
        const ts = Date.parse(item.publishedAt);
        return !Number.isNaN(ts) && (nowMs - ts) >= 0 && (nowMs - ts) <= ONE_HOUR_MS;
      });

      if (fresh1h.length > 0) {
        const top = fresh1h[0];
        const moreCount = fresh1h.length - 1;
        fresh1h.forEach((x) => { seen[x.cve] = nowMs; });
        try { localStorage.setItem(TOAST_KEY, JSON.stringify(seen)); } catch (_) {}

        const minsAgo = Math.max(1, Math.floor((nowMs - Date.parse(top.publishedAt)) / 60000));
        const badgeTxt = top.inKev ? "CISA KEV" : top.cvss ? `CVSS ${top.cvss}` : "NEW <1H";
        const { el, replace } = window.SecDOM;
        const dismissToast = () => toastEl.classList.add("is-hidden");
        const closeBtn = el("button", { type: "button", id: "new-cve-toast-close", class: "icon-btn", style: "width:24px;height:24px;", "aria-label": "Dismiss notification", onClick: dismissToast }, "×");
        replace(toastEl,
          el("div", { class: "new-cve-toast-head" },
            el("div", { style: "display:flex; gap:0.4rem; align-items:center; flex-wrap:wrap;" },
              el("span", { class: "flash-pulse", "aria-hidden": "true" }),
              el("span", { class: "badge badge-danger" }, `🚨 NEW CVE · ${minsAgo}m AGO`),
              el("span", { class: "badge badge-warn" }, badgeTxt)
            ),
            closeBtn
          ),
          el("div", { class: "new-cve-toast-body" },
            el("a", { class: "kev-cve", href: `/cve/?id=${encodeURIComponent(top.cve)}` }, top.cve),
            el("p", null, String(top.title || top.summary || "").slice(0, 125)),
            el("div", { class: "new-cve-toast-foot" },
              el("a", { class: "btn-solid", style: "padding:0.25rem 0.6rem; font-size:0.75rem;", href: `/cve/?id=${encodeURIComponent(top.cve)}` }, "🔎 Inspect CVE & KQL"),
              el("span", { class: "metric-dim mono", style: "font-size:0.72rem;" }, moreCount > 0 ? `+${moreCount} more in last hour` : "Auto-closes in 30s")
            )
          ),
          el("div", { class: "new-cve-toast-bar" }, el("div", { class: "new-cve-toast-bar-fill" }))
        );
        toastEl.classList.remove("is-hidden");
        setTimeout(dismissToast, 30000);
      }
    } catch (_) {}
  }

  // 20. First-Visit Welcome Modal (only when no prior browser state exists & not in ?tv=1 showcase mode)
  const welcomeModal = document.getElementById("welcome-modal");
  const WELCOME_KEY = "secnotes-welcome-seen-v1";
  const urlParamsTv = new URLSearchParams(window.location.search);
  const bootTvShowcase = urlParamsTv.get("tv") === "1" || (typeof sessionStorage !== "undefined" && sessionStorage.getItem("secnotes-tv-showcase") === "1");
  const closeWelcome = () => {
    if (welcomeModal) welcomeModal.classList.remove("open");
    try { localStorage.setItem(WELCOME_KEY, "1"); } catch (_) {}
  };
  if (welcomeModal) {
    const hasPriorState = Boolean(
      bootTvShowcase ||
      localStorage.getItem(WELCOME_KEY) ||
      localStorage.getItem("secnotes-theme") ||
      localStorage.getItem(VERIFIED_CVES_KEY) ||
      localStorage.getItem("secnotes-tv-autorefresh")
    );
    if (!hasPriorState) {
      setTimeout(() => welcomeModal.classList.add("open"), 280);
    }
    const wClose = document.getElementById("welcome-close");
    const wStart = document.getElementById("welcome-start");
    const wDocs = document.getElementById("welcome-docs-link");
    const wReopen = document.getElementById("welcome-reopen");
    if (wClose) wClose.addEventListener("click", closeWelcome);
    if (wStart) wStart.addEventListener("click", closeWelcome);
    if (wDocs) wDocs.addEventListener("click", () => { try { localStorage.setItem(WELCOME_KEY, "1"); } catch (_) {} });
    if (wReopen) wReopen.addEventListener("click", () => welcomeModal.classList.add("open"));
    welcomeModal.addEventListener("click", (e) => { if (e.target === welcomeModal) closeWelcome(); });
  }

  // 21. TV Showcase / Wallboard Mode (Affected Vendors bar + Seamless Endless Loop Scroll on BOTH lists)
  const tvExitBtn = document.getElementById("tv-showcase-exit");
  const tvHudBar = document.getElementById("tv-hud-bar");
  const tvScrollToggle = document.getElementById("tv-scroll-toggle");
  const tvSpeedToggle = document.getElementById("tv-speed-toggle");
  const tvFullscreenBtn = document.getElementById("tv-fullscreen-btn");
  const tvClockEl = document.getElementById("tv-hud-clock");
  const tvFilterStatusEl = document.getElementById("tv-hud-filter-status");
  const tvRefreshStatusEl = document.getElementById("tv-hud-refresh-status");
  const tvKevBadge = document.getElementById("tv-kev-page-badge");
  const tvCvssBadge = document.getElementById("tv-cvss-page-badge");
  const hasTvPanels = Boolean(document.getElementById("home-kev-panel") || document.getElementById("home-cvss-panel"));

  let tvActive = false;
  let tvPaused = false;
  let tvSpeedIdx = 0;
  const TV_SPEEDS = [
    { label: "🐢 Slow", pxPerSec: 18 },
    { label: "🚶 Med", pxPerSec: 32 },
    { label: "🏃 Fast", pxPerSec: 50 }
  ];
  let tvRafId = null;
  let tvClockTimer = null;
  let tvLastTs = 0;
  let tvPrevKevMode = null;

  let tvColumns = [];

  const bindTvColumnEvents = (col) => {
    if (!col.listEl || col.listEl.dataset.tvBound === "1") return;
    col.listEl.dataset.tvBound = "1";
    col.listEl.addEventListener("mouseenter", () => { col.hovered = true; });
    col.listEl.addEventListener("mouseleave", () => {
      col.hovered = false;
      col.pos = col.listEl.scrollTop;
    });
    const onManual = () => {
      if (!tvActive) return;
      col.manualUntil = performance.now() + 5000;
      col.pos = col.listEl.scrollTop;
    };
    col.listEl.addEventListener("wheel", onManual, { passive: true });
    col.listEl.addEventListener("touchstart", onManual, { passive: true });
  };

  const syncTvColumns = () => {
    const specs = [
      { key: "kev", selector: "#home-kev-panel .radar-list", badgeEl: tvKevBadge, unit: "alerts" },
      { key: "cvss", selector: "#home-cvss-panel .radar-list", badgeEl: tvCvssBadge, unit: "CVEs" }
    ];
    const nextCols = [];
    specs.forEach((sp) => {
      const listEl = document.querySelector(sp.selector);
      if (!listEl) return;
      const existing = tvColumns.find((c) => c.key === sp.key && c.listEl === listEl);
      if (existing) {
        nextCols.push(existing);
      } else {
        const col = { key: sp.key, listEl, badgeEl: sp.badgeEl, unit: sp.unit, pos: 0, loopHeight: 0, hovered: false, manualUntil: 0 };
        bindTvColumnEvents(col);
        nextCols.push(col);
      }
    });
    tvColumns = nextCols;
  };
  syncTvColumns();

  const clearTvLoopClones = () => {
    tvColumns.forEach((col) => {
      if (col.listEl) {
        col.listEl.querySelectorAll(".tv-loop-clone").forEach((n) => n.remove());
      }
      col.loopHeight = 0;
    });
  };

  const setupTvEndlessLoop = () => {
    if (!tvActive) return;
    syncTvColumns();
    clearTvLoopClones();

    tvColumns.forEach((col) => {
      const visible = Array.from(col.listEl.querySelectorAll(".radar-item:not(.tv-loop-clone)"))
        .filter((el) => !el.classList.contains("is-hidden"));
      if (col.badgeEl) {
        col.badgeEl.textContent = `${visible.length} ${col.unit}`;
      }
      col.listEl.scrollTop = 0;
      col.pos = 0;

      if (visible.length === 0) return;

      // Only clone for endless seamless looping when items overflow the panel height
      if (col.listEl.scrollHeight <= col.listEl.clientHeight + 12) {
        col.loopHeight = 0;
        return;
      }

      const frag = document.createDocumentFragment();
      let firstClone = null;
      visible.forEach((orig) => {
        const clone = orig.cloneNode(true);
        clone.classList.add("tv-loop-clone");
        clone.setAttribute("aria-hidden", "true");
        if (!firstClone) firstClone = clone;
        frag.appendChild(clone);
      });
      col.listEl.appendChild(frag);

      if (firstClone && visible[0]) {
        const h = firstClone.getBoundingClientRect().top - visible[0].getBoundingClientRect().top;
        col.loopHeight = h > 20 ? h : 0;
      }
    });
  };

  const updateTvHudMeta = () => {
    if (tvClockEl) {
      const now = new Date();
      const timeStr = now.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
      const dateStr = now.toLocaleDateString([], { weekday: "short", day: "2-digit", month: "short" });
      tvClockEl.textContent = `${timeStr} · ${dateStr}`;
    }
    if (tvFilterStatusEl) {
      const pk = getActivePackObjs().length;
      const vn = Object.keys(getHiddenVendors()).length;
      const pr = Object.keys(getHiddenProducts()).length;
      const cv = Object.keys(getVerifiedCves()).length;
      const parts = [];
      if (pk) parts.push(`${pk} pack${pk === 1 ? "" : "s"}`);
      if (vn) parts.push(`${vn} vendor${vn === 1 ? "" : "s"}`);
      if (pr) parts.push(`${pr} product${pr === 1 ? "" : "s"}`);
      if (cv) parts.push(`${cv} item${cv === 1 ? "" : "s"}`);
      const cvssLbl = activeCvssMode === "all" ? "CVSS 9.0+" : (activeCvssMode === "9.5" ? "CVSS 9.5+" : (activeCvssMode === "9.8" ? "CVSS 9.8+" : activeCvssMode.toUpperCase()));
      tvFilterStatusEl.textContent = parts.length ? `🎛 ${parts.join(", ")} silenced · ${cvssLbl}` : `All active feeds · ${cvssLbl}`;
    }
    if (tvRefreshStatusEl) {
      const mainRefreshLbl = document.getElementById("tv-refresh-label");
      if (mainRefreshLbl && mainRefreshLbl.textContent) {
        tvRefreshStatusEl.textContent = mainRefreshLbl.textContent.trim();
      }
    }
  };

  const tvEndlessTick = (ts) => {
    if (!tvActive) return;
    if (!tvLastTs) tvLastTs = ts;
    const dt = Math.min(0.08, (ts - tvLastTs) / 1000);
    tvLastTs = ts;

    if (!tvPaused) {
      const speed = TV_SPEEDS[tvSpeedIdx].pxPerSec;
      tvColumns.forEach((col) => {
        if (col.hovered || ts < col.manualUntil || col.loopHeight <= 0) return;
        col.pos += speed * dt;
        // Seamless invisible wraparound at exact boundary of original list -> cloned list
        if (col.pos >= col.loopHeight) {
          col.pos -= col.loopHeight;
        }
        col.listEl.scrollTop = col.pos;
      });
    }
    tvRafId = requestAnimationFrame(tvEndlessTick);
  };

  onTvFilterChanged = () => {
    if (tvActive) {
      requestAnimationFrame(() => {
        setupTvEndlessLoop();
        updateTvHudMeta();
      });
    }
  };

  const enterTvShowcase = () => {
    if (!tvHudBar || !hasTvPanels) return;
    tvActive = true;
    tvPaused = false;
    syncTvColumns();
    document.body.classList.add("tv-showcase-mode");
    tvHudBar.classList.remove("is-hidden");
    try { sessionStorage.setItem("secnotes-tv-showcase", "1"); } catch (_) {}

    // Show the full filtered KEV + Vendor PSIRTs + CERTs list in TV Mode so the endless loop cycles through everything!
    if (activeKevMode === "fresh") {
      tvPrevKevMode = activeKevMode;
      activeKevMode = "recent";
      applyHomeKevFilters();
    }
    rebuildVendorRadarStrip();

    if (tvScrollToggle) tvScrollToggle.textContent = "⏸ Pause";
    if (tvSpeedToggle) tvSpeedToggle.textContent = TV_SPEEDS[tvSpeedIdx].label;

    updateTvHudMeta();
    if (tvClockTimer) clearInterval(tvClockTimer);
    tvClockTimer = setInterval(updateTvHudMeta, 1000);

    // Wait one frame for full-screen flex heights to settle, then build seamless loop clones and start gliding
    requestAnimationFrame(() => {
      setupTvEndlessLoop();
      tvLastTs = 0;
      if (tvRafId) cancelAnimationFrame(tvRafId);
      tvRafId = requestAnimationFrame(tvEndlessTick);
    });
  };

  const exitTvShowcase = () => {
    tvActive = false;
    document.body.classList.remove("tv-showcase-mode");
    if (tvHudBar) tvHudBar.classList.add("is-hidden");
    try { sessionStorage.removeItem("secnotes-tv-showcase"); } catch (_) {}
    if (tvRafId) { cancelAnimationFrame(tvRafId); tvRafId = null; }
    if (tvClockTimer) { clearInterval(tvClockTimer); tvClockTimer = null; }
    clearTvLoopClones();
    if (document.fullscreenElement && document.exitFullscreen) {
      document.exitFullscreen().catch(() => {});
    }
    if (tvPrevKevMode) {
      activeKevMode = tvPrevKevMode;
      tvPrevKevMode = null;
      applyHomeKevFilters();
    }
    tvColumns.forEach((col) => { col.listEl.scrollTop = 0; });
  };

  let tvResizeTimer = null;
  window.addEventListener("resize", () => {
    if (!tvActive) return;
    if (tvResizeTimer) clearTimeout(tvResizeTimer);
    tvResizeTimer = setTimeout(() => {
      setupTvEndlessLoop();
    }, 180);
  });

  document.querySelectorAll("[data-tv-showcase-trigger]").forEach((btn) => {
    btn.addEventListener("click", enterTvShowcase);
  });
  if (tvExitBtn) tvExitBtn.addEventListener("click", exitTvShowcase);
  if (tvScrollToggle) {
    tvScrollToggle.addEventListener("click", () => {
      tvPaused = !tvPaused;
      tvScrollToggle.textContent = tvPaused ? "▶ Resume" : "⏸ Pause";
      if (!tvPaused) {
        tvColumns.forEach((col) => { col.pos = col.listEl.scrollTop; });
        tvLastTs = 0;
      }
    });
  }
  if (tvSpeedToggle) {
    tvSpeedToggle.addEventListener("click", () => {
      tvSpeedIdx = (tvSpeedIdx + 1) % TV_SPEEDS.length;
      tvSpeedToggle.textContent = TV_SPEEDS[tvSpeedIdx].label;
    });
  }
  if (tvFullscreenBtn) {
    tvFullscreenBtn.addEventListener("click", () => {
      if (!document.fullscreenElement) {
        document.documentElement.requestFullscreen?.().catch(() => {});
      } else {
        document.exitFullscreen?.().catch(() => {});
      }
    });
    document.addEventListener("fullscreenchange", () => {
      tvFullscreenBtn.textContent = document.fullscreenElement ? "⛶ Windowed" : "⛶ Fullscreen";
      if (tvActive) setTimeout(setupTvEndlessLoop, 150);
    });
  }
  if (bootTvShowcase && tvHudBar && hasTvPanels) {
    enterTvShowcase();
  }

  // 22. Curated RSS 2.0 Feed Modal (builds live Worker /rss?silence=...&minCvss=...&include=... URL on any page)
  const rssModal = document.getElementById("rss-modal");
  const rssOpenBtn = document.getElementById("rss-open");
  const rssFromSilenceBtn = document.getElementById("verified-open-rss");
  const rssCloseBtn = document.getElementById("rss-close");
  const rssUrlOut = document.getElementById("rss-url-output");
  const rssCopyBtn = document.getElementById("rss-copy-btn");
  const rssCopyStatus = document.getElementById("rss-copy-status");
  const rssPreviewLink = document.getElementById("rss-preview-link");
  const rssIncKev = document.getElementById("rss-inc-kev");
  const rssIncVendor = document.getElementById("rss-inc-vendor");
  const rssIncCert = document.getElementById("rss-inc-cert");
  const rssIncCve = document.getElementById("rss-inc-cve");
  const rssMinCvss = document.getElementById("rss-min-cvss");
  const rssApplySilence = document.getElementById("rss-apply-silence");
  const rssSilenceSummary = document.getElementById("rss-silence-summary");

  const closeRssModal = () => { if (rssModal) rssModal.classList.remove("open"); };

  const buildSilenceB64ForRss = () => {
    const pkMap = getSilencePacks();
    const compact = {
      p: Object.keys(pkMap).filter((k) => pkMap[k]),
      v: Object.values(getHiddenVendors()).map((x) => x?.label).filter(Boolean),
      pr: Object.values(getHiddenProducts()).map((x) => x?.label).filter(Boolean),
      c: Object.keys(getVerifiedCves()).slice(0, 40)
    };
    const total = compact.p.length + compact.v.length + compact.pr.length + compact.c.length;
    if (total === 0) return { token: "", total: 0, compact };
    const bytes = new TextEncoder().encode(JSON.stringify(compact));
    let bin = "";
    bytes.forEach((b) => { bin += String.fromCharCode(b); });
    const token = btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    return { token, total, compact };
  };

  const updateCuratedRssUrl = () => {
    if (!rssModal || !rssUrlOut) return;
    const u = new URL(`${window.location.origin}/api/rss`);

    const inc = [];
    if (!rssIncKev || rssIncKev.checked) inc.push("kev");
    if (!rssIncVendor || rssIncVendor.checked) inc.push("vendor");
    if (!rssIncCert || rssIncCert.checked) inc.push("cert");
    if (!rssIncCve || rssIncCve.checked) inc.push("cve");
    if (inc.length > 0 && inc.length < 4) {
      u.searchParams.set("include", inc.join(","));
    }
    if (rssMinCvss && rssMinCvss.value) {
      u.searchParams.set("minCvss", rssMinCvss.value);
    }

    const { token, total, compact } = buildSilenceB64ForRss();
    if (rssSilenceSummary) {
      if (total > 0) {
        const bits = [];
        if (compact.p.length) bits.push(`${compact.p.length} pack${compact.p.length === 1 ? "" : "s"}`);
        if (compact.v.length) bits.push(`${compact.v.length} vendor${compact.v.length === 1 ? "" : "s"}`);
        if (compact.pr.length) bits.push(`${compact.pr.length} product${compact.pr.length === 1 ? "" : "s"}`);
        if (compact.c.length) bits.push(`${compact.c.length} item${compact.c.length === 1 ? "" : "s"}`);
        rssSilenceSummary.textContent = `Apply my Silence Rules (${bits.join(", ")})`;
      } else {
        rssSilenceSummary.textContent = "Apply my Silence Rules (none active yet)";
      }
    }
    if (token && (!rssApplySilence || rssApplySilence.checked)) {
      u.searchParams.set("silence", token);
    }

    const finalUrl = u.toString();
    rssUrlOut.value = finalUrl;
    if (rssPreviewLink) rssPreviewLink.href = finalUrl;
  };

  const openRssModal = () => {
    if (!rssModal) return;
    if (verifiedModal && verifiedModal.classList.contains("open")) closeVerifiedModal();
    updateCuratedRssUrl();
    rssModal.classList.add("open");
  };

  if (rssOpenBtn) rssOpenBtn.addEventListener("click", openRssModal);
  if (rssFromSilenceBtn) rssFromSilenceBtn.addEventListener("click", openRssModal);
  if (rssCloseBtn) rssCloseBtn.addEventListener("click", closeRssModal);
  if (rssModal) {
    rssModal.addEventListener("click", (e) => { if (e.target === rssModal) closeRssModal(); });
    [rssIncKev, rssIncVendor, rssIncCert, rssIncCve, rssMinCvss, rssApplySilence].filter(Boolean).forEach((el) => {
      el.addEventListener("change", updateCuratedRssUrl);
    });
  }
  if (rssCopyBtn && rssUrlOut) {
    rssCopyBtn.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(rssUrlOut.value);
        if (rssCopyStatus) {
          rssCopyStatus.textContent = "✓ Copied curated RSS URL! Paste into Microsoft Teams, Slack, or your RSS reader.";
          rssCopyStatus.style.color = "var(--accent)";
        }
      } catch (_) {
        rssUrlOut.select();
        if (rssCopyStatus) rssCopyStatus.textContent = "Select and copy the URL above.";
      }
    });
  }

  // 22. Dynamic Radar Hydration Hook (refreshes card refs, filters, flash banner, EPSS, age badges, TV mode & ⌘K index)
  window.addEventListener("secnotes:radar-loaded", (e) => {
    const snap = e && e.detail;
    kevHomeItems = Array.from(document.querySelectorAll(".kev-home-item"));
    cvssHomeItems = Array.from(document.querySelectorAll(".cvss-home-item"));
    if (typeof window.__secnotesRebuildFlashPool === "function") window.__secnotesRebuildFlashPool();
    if (snap) mergeRadarIntoIndex(snap);
    applyNewsSourceFilter();
    if (typeof applyKevPageFilters === "function") applyKevPageFilters();
    syncTvColumns();
    refreshAllSuppressions();
    hydrateEpssScores();
    updateFreshnessPills();
    if (tvActive) {
      requestAnimationFrame(() => {
        setupTvEndlessLoop();
        updateTvHudMeta();
      });
    }
  });

  // 23. Zero-Knowledge E2EE Team Sync UI Controls inside Silence Studio
  const vaultBadge = document.getElementById("vault-status-badge");
  const vaultMsg = document.getElementById("vault-sync-msg");
  const vaultRoNotice = document.getElementById("vault-ro-notice");
  const vaultCreateBtn = document.getElementById("vault-create-btn");
  const vaultSyncNowBtn = document.getElementById("vault-sync-now-btn");
  const vaultReuploadBtn = document.getElementById("vault-reupload-btn");
  const vaultCopyRwBtn = document.getElementById("vault-copy-rw-btn");
  const vaultCopyRoBtn = document.getElementById("vault-copy-ro-btn");
  const vaultRotateBtn = document.getElementById("vault-rotate-btn");
  const vaultDisconnectBtn = document.getElementById("vault-disconnect-btn");
  const vaultKeyInput = document.getElementById("vault-key-input");
  const vaultJoinBtn = document.getElementById("vault-join-btn");

  const setVaultMsg = (txt, isErr = false) => {
    if (!vaultMsg) return;
    vaultMsg.textContent = txt;
    vaultMsg.style.color = isErr ? "var(--danger)" : "var(--text-muted)";
  };

  const formatSizeKb = (bytes) => (bytes > 0 ? `${(bytes / 1024).toFixed(1)} / 32 KB` : "");

  const renderVaultUi = (st) => {
    const vs = window.SecVaultSync;
    const status = st || (vs ? vs.getStatus() : { connected: false, mode: "local", version: 0 });
    const sizeTxt = formatSizeKb(status.lastSizeBytes || 0);
    if (vaultBadge) {
      if (!status.connected) {
        vaultBadge.textContent = "Local Only";
        vaultBadge.className = "badge badge-muted";
      } else if (status.syncing) {
        vaultBadge.textContent = `Syncing… v${status.version}`;
        vaultBadge.className = "badge badge-cyan";
      } else if (status.vaultMissing || status.lastError) {
        vaultBadge.textContent = `Sync issue · v${status.version}`;
        vaultBadge.className = "badge badge-danger";
      } else if (status.mode === "ro") {
        vaultBadge.textContent = `Read-Only TV · v${status.version}`;
        vaultBadge.className = "badge badge-cyan";
      } else if (status.dirty) {
        vaultBadge.textContent = `Pending sync · v${status.version}`;
        vaultBadge.className = "badge badge-warn";
      } else {
        vaultBadge.textContent = `Synced · v${status.version}${sizeTxt ? ` (${sizeTxt})` : ""}`;
        vaultBadge.className = "badge badge-accent";
      }
    }
    if (vaultRoNotice) {
      const showRo = Boolean(status.connected && status.mode === "ro");
      vaultRoNotice.classList.toggle("is-hidden", !showRo);
      if (showRo) {
        vaultRoNotice.textContent = status.readOnlyWarning
          ? "⚠ Local edits are NOT pushed in Read-Only TV Mode — paste your sn2-rw-... Team Sync Key to edit shared rules."
          : "Read-Only TV Mode: rules pull automatically from the team vault and cannot be edited here.";
      }
    }
    const show = (btn, cond) => { if (btn) btn.classList.toggle("is-hidden", !cond); };
    show(vaultCreateBtn, !status.connected);
    show(vaultSyncNowBtn, status.connected);
    show(vaultReuploadBtn, status.connected && status.mode === "rw" && Boolean(status.vaultMissing));
    show(vaultCopyRwBtn, status.connected && status.mode === "rw");
    show(vaultCopyRoBtn, status.connected);
    show(vaultRotateBtn, status.connected && status.mode === "rw");
    show(vaultDisconnectBtn, status.connected);
    if (status.lastError) {
      setVaultMsg(status.lastError, true);
    } else if (status.connected && status.mode === "rw" && status.dirty && !status.syncing) {
      setVaultMsg("Local changes queued — syncing automatically…", false);
    }
  };

  window.addEventListener("secnotes:vault-status", (e) => renderVaultUi(e && e.detail));
  window.addEventListener("secnotes:vault-updated", (e) => {
    renderVaultUi(e && e.detail ? e.detail.status : null);
    refreshAllSuppressions();
  });

  if (vaultCreateBtn) {
    vaultCreateBtn.addEventListener("click", async () => {
      if (!window.SecVaultSync) return;
      setVaultMsg("Generating 256-bit Team Sync Key & encrypting rules locally…");
      try {
        const res = await window.SecVaultSync.createNewVault();
        if (res.ok) {
          try { await navigator.clipboard.writeText(res.teamKey); } catch (_) {}
          setVaultMsg("✓ Team Vault created! Team Key copied to clipboard (keep secret).");
        } else {
          setVaultMsg(res.error || "Could not create vault.", true);
        }
      } catch (err) {
        setVaultMsg(err?.message || "Web Crypto error.", true);
      }
      renderVaultUi();
    });
  }

  if (vaultJoinBtn && vaultKeyInput) {
    vaultJoinBtn.addEventListener("click", async () => {
      const key = vaultKeyInput.value.trim();
      if (!key || !window.SecVaultSync) { setVaultMsg("Paste a sn2-rw-... or sn2-ro-... key first.", true); return; }
      setVaultMsg("Deriving keys & syncing encrypted vault…");
      try {
        const res = await window.SecVaultSync.joinWithKey(key);
        if (res.ok) {
          vaultKeyInput.value = "";
          setVaultMsg(res.mode === "ro" ? "✓ Joined in Read-Only TV Mode." : "✓ Joined Team Vault & merged rules (LWW).");
        } else {
          setVaultMsg(res.error || "Failed to join vault.", true);
        }
      } catch (err) {
        setVaultMsg(err?.message || "Invalid sync key.", true);
      }
      renderVaultUi();
    });
  }

  if (vaultSyncNowBtn) {
    vaultSyncNowBtn.addEventListener("click", async () => {
      if (!window.SecVaultSync) return;
      setVaultMsg("Syncing vault…");
      const res = typeof window.SecVaultSync.syncNow === "function"
        ? await window.SecVaultSync.syncNow()
        : await window.SecVaultSync.pullVault({ force: true });
      setVaultMsg(res.notModified ? "✓ Already up to date (304 Not Modified)." : res.ok ? "✓ Vault synced." : (res.error || "Sync failed."), !res.ok);
      renderVaultUi();
    });
  }

  if (vaultReuploadBtn) {
    vaultReuploadBtn.addEventListener("click", async () => {
      if (!window.SecVaultSync || typeof window.SecVaultSync.reuploadLocalState !== "function") return;
      setVaultMsg("Re-uploading local rules to vault…");
      const res = await window.SecVaultSync.reuploadLocalState();
      setVaultMsg(res.ok ? "✓ Local rules re-uploaded to vault!" : (res.error || "Re-upload failed."), !res.ok);
      renderVaultUi();
    });
  }

  if (vaultCopyRwBtn) {
    vaultCopyRwBtn.addEventListener("click", async () => {
      if (!window.SecVaultSync) return;
      const { teamKey } = window.SecVaultSync.getExportKeys();
      if (!teamKey) return;
      try {
        await navigator.clipboard.writeText(teamKey);
        setVaultMsg("✓ Copied Team Sync Key (read/write). Share via encrypted password manager.");
      } catch (_) {
        setVaultMsg("Clipboard blocked — copy key manually.", true);
      }
    });
  }

  if (vaultCopyRoBtn) {
    vaultCopyRoBtn.addEventListener("click", async () => {
      if (!window.SecVaultSync) return;
      const { tvUrl } = window.SecVaultSync.getExportKeys();
      if (!tvUrl) return;
      try {
        await navigator.clipboard.writeText(tvUrl);
        setVaultMsg("✓ Copied Read-Only TV Wallboard link (cannot modify rules).");
      } catch (_) {
        setVaultMsg("Clipboard blocked — unable to copy link.", true);
      }
    });
  }

  if (vaultRotateBtn) {
    vaultRotateBtn.addEventListener("click", async () => {
      if (!window.SecVaultSync) return;
      setVaultMsg("Rotating Team Key & deleting old vault…");
      try {
        const res = await window.SecVaultSync.rotateTeamKey();
        if (res.ok) {
          try { await navigator.clipboard.writeText(res.teamKey); } catch (_) {}
          setVaultMsg("✓ Key rotated & old vault deleted! New Team Key copied to clipboard.");
        } else {
          setVaultMsg(res.error || "Key rotation failed.", true);
        }
      } catch (err) {
        setVaultMsg(err?.message || "Key rotation failed.", true);
      }
      renderVaultUi();
    });
  }

  if (vaultDisconnectBtn) {
    vaultDisconnectBtn.addEventListener("click", () => {
      if (!window.SecVaultSync) return;
      window.SecVaultSync.disconnect();
      setVaultMsg("Disconnected. Rules remain stored locally in this browser.");
      renderVaultUi();
    });
  }

  renderVaultUi();

  document.addEventListener("keydown", (e) => {
    const tag = (e.target && e.target.tagName) || "";
    const inInput = tag === "INPUT" || tag === "TEXTAREA" || e.target.isContentEditable;
    if ((e.key.toLowerCase() === "k" && (e.ctrlKey || e.metaKey)) || (e.key === "/" && !inInput)) {
      e.preventDefault();
      if (hpModal && hpModal.classList.contains("open")) closeHuntPicker();
      if (welcomeModal && welcomeModal.classList.contains("open")) closeWelcome();
      if (verifiedModal && verifiedModal.classList.contains("open")) closeVerifiedModal();
      if (rssModal && rssModal.classList.contains("open")) closeRssModal();
      openSearch();
    } else if (e.key === "Escape") {
      if (modal && modal.classList.contains("open")) closeSearch();
      else if (hpModal && hpModal.classList.contains("open")) closeHuntPicker();
      else if (welcomeModal && welcomeModal.classList.contains("open")) closeWelcome();
      else if (verifiedModal && verifiedModal.classList.contains("open")) closeVerifiedModal();
      else if (rssModal && rssModal.classList.contains("open")) closeRssModal();
      else if (tvActive) exitTvShowcase();
    }
  });
})();
