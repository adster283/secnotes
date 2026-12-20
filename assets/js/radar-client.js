/**
 * secnotes-2.0 Dynamic Threat Radar Client (/api/radar.json)
 *
 * Hydrates Homepage Radar, Flash Banner, Standup Brief, News/Breach Wire,
 * and /kev/ table dynamically from the Cloudflare Worker KV snapshot so Hugo
 * only builds once on deploy.
 *
 * Strict XSS Safety: Uses ONLY window.SecDOM (zero innerHTML).
 */
(function () {
  "use strict";

  const D = () => window.SecDOM;
  const RADAR_REFRESH_MS = 30 * 60 * 1000;
  let lastSnapshot = null;

  function truncate(str, n) {
    const s = String(str || "").trim();
    return s.length > n ? `${s.slice(0, n - 1)}…` : s;
  }

  function isStdCve(id) {
    return /^CVE-\d{4}-\d{4,7}$/i.test(String(id || ""));
  }

  function getProductFamily(product) {
    const raw = String(product || "").trim();
    if (!raw) return "";
    const stripped = raw
      .replace(/:\d+(?:\.\d+)*[a-z0-9.-]*$/i, "")
      .replace(/\s+(?:v?\d+(?:\.\d+)*[a-z0-9.-]*)$/i, "")
      .trim();
    return stripped || raw;
  }

  function buildAdvisoryBundleCard(group, showFreshOnly) {
    const { el } = D();
    const sorted = [...group].sort((a, b) => String(b.publishedAt || "").localeCompare(String(a.publishedAt || "")));
    const lead = sorted[0];
    const anyFresh = sorted.some((a) => a.isFresh48h);
    const hidden = Boolean(showFreshOnly && !anyFresh);
    const tier = lead.infraTier || (lead.isCloud ? "cloud" : "");
    const advInfo = advBadgeInfo(lead);
    const vendor = lead.vendor || lead.vendorProject || "";
    const family = getProductFamily(lead.product || "") || lead.product || "";
    const maxCvss = sorted.reduce((m, a) => Math.max(m, Number(a.cvssScore || 0)), 0);
    const versionChips = Array.from(new Set(sorted.map((a) => a.product || a.cveID || a.id).filter(Boolean))).slice(0, 8);

    const ids = [
      el("span", { class: `badge ${advInfo.cls}` }, advInfo.text),
      el("span", { class: "badge badge-cyan" }, `×${sorted.length} versions`)
    ];
    if (maxCvss > 0) {
      ids.push(el("span", { class: `badge ${maxCvss >= 9 ? "badge-danger" : maxCvss >= 7 ? "badge-warn" : "badge-muted"}` }, `CVSS up to ${maxCvss.toFixed(1)}`));
    }
    if (lead.infraMatched && lead.infraLabel) {
      ids.push(el("span", { class: `badge badge-infra-${lead.infraTier}` }, lead.infraLabel));
    } else if (lead.isCloud) {
      ids.push(el("span", { class: "badge badge-infra-cloud" }, "☁ CLOUD"));
    }
    ids.push(el("span", { class: `badge age-pill${anyFresh ? " age-48h" : " is-hidden"}`, dataset: { ageTs: lead.publishedAt || "", ageFallback: anyFresh ? "true" : "false" } }, anyFresh ? "NEW <48H" : ""));

    const childrenBox = el("div", { class: "radar-bundle-children is-hidden" },
      ...sorted.map((a) => {
        const subId = a.cveID || a.id;
        return el("div", { class: "radar-bundle-row" },
          el("div", { class: "radar-bundle-row-main" },
            a.product ? el("span", { class: "vp-product-pill" }, truncate(a.product, 32)) : null,
            a.cveID ? el("a", { class: "kev-cve", href: `/cve/?id=${encodeURIComponent(a.cveID)}` }, a.cveID) : null,
            el("a", { href: a.url, target: "_blank", rel: "noopener noreferrer", class: "radar-bundle-link" }, a.title || subId)
          ),
          el("div", { class: "radar-bundle-row-actions" },
            el("button", {
              type: "button",
              class: "badge badge-muted brief-copy-pill",
              dataset: {
                briefTrigger: "",
                briefKind: "ncsc",
                briefCve: a.cveID || "",
                briefTitle: a.title || "",
                briefAffected: `${vendor} / ${a.product || ""}`,
                briefSummary: a.summary || "",
                briefUrl: a.url || "",
                briefDate: a.date || "",
                briefInfra: a.infraLabel || "",
                ...(a.huntMatched ? { briefTplUrl: a.huntUrl, briefTplLabel: a.huntLabel } : {})
              }
            }, "📋 Brief")
          )
        );
      })
    );

    const toggleBtn = el("button", {
      type: "button",
      class: "mini-tab radar-bundle-toggle",
      "aria-expanded": "false"
    }, `▸ Show all ${sorted.length} advisories`);
    toggleBtn.addEventListener("click", () => {
      const expanded = !childrenBox.classList.contains("is-hidden");
      childrenBox.classList.toggle("is-hidden", expanded);
      toggleBtn.setAttribute("aria-expanded", expanded ? "false" : "true");
      toggleBtn.textContent = expanded ? `▸ Show all ${sorted.length} advisories` : `▾ Hide ${sorted.length} advisories`;
    });

    const leadItemId = lead.cveID || lead.id;
    return el("div", {
      class: `radar-item kev-home-item kev-item-ncsc radar-bundle-card${tier ? ` infra-tier-${tier}` : ""}${hidden ? " is-hidden" : ""}`,
      dataset: {
        itemId: leadItemId,
        fresh: anyFresh ? "true" : "false",
        ncsc: "true",
        advKind: lead.advisoryKind || "vendor",
        infra: lead.infraMatched ? lead.infraTier : "none",
        cloud: lead.isCloud ? "true" : "false",
        vendor: lead.vendorKey || "",
        vendorLabel: vendor,
        product: family,
        untagged: (!vendor && !family) ? "true" : "false",
        browser: "false"
      }
    },
      el("div", { class: "radar-item-top" },
        el("div", { class: "radar-item-ids" }, ids),
        el("span", { class: "radar-date-wrap" },
          el("span", { class: "radar-date" }, `Issued ${lead.date || ""}`),
          el("button", { type: "button", class: "card-silence-btn", title: "Silence lead advisory", "aria-label": "Silence advisory", dataset: { quickSilence: leadItemId, silenceVendor: vendor, silenceTitle: truncate(lead.title, 90) } }, "🔇"),
          vendor ? el("button", { type: "button", class: "card-silence-btn card-silence-vendor", title: `Silence all ${vendor} CVEs & advisories`, "aria-label": `Silence vendor ${vendor}`, dataset: { quickSilenceVendor: vendor } }, "🚫 Vendor") : null
        )
      ),
      vendor ? el("div", { class: "vp-pills" },
        el("button", { type: "button", class: `vp-vendor-pill${tier ? ` vp-tier-${tier}` : ""}`, dataset: { vendorPick: lead.vendorKey || "" }, title: `Filter dashboard to ${vendor}` }, vendor),
        family && family.toLowerCase() !== vendor.toLowerCase()
          ? el("span", { class: "vp-product-pill", title: family }, truncate(family, 36))
          : null,
        ...versionChips.map((vc) => el("span", { class: "badge badge-muted radar-bundle-chip" }, truncate(vc, 22)))
      ) : null,
      el("div", { class: "radar-item-vendor" },
        el("strong", null, `${vendor} — ${family || "Multiple"} (${sorted.length} related advisories on ${lead.date || "same day"})`)
      ),
      el("div", { class: "radar-bundle-bar" }, toggleBtn),
      childrenBox
    );
  }

  function epssClass(val) {
    const n = Number(val);
    if (!Number.isFinite(n) || n <= 0) return "epss-na";
    if (n >= 0.5) return "epss-crit";
    if (n >= 0.1) return "epss-high";
    if (n >= 0.01) return "epss-med";
    return "epss-low";
  }

  function advBadgeInfo(a) {
    const src = a.advisorySource || "Advisory";
    if (a.advisoryKind === "vendor") return { cls: "badge-accent", text: `📡 ${src}` };
    if (src === "ZDI") return { cls: "badge-warn", text: "⚡ ZDI" };
    if (src === "CISA ADV" && a.advisorySubType === "ics") return { cls: "badge-warn", text: "🏭 CISA ICS" };
    if (src === "CISA ADV") return { cls: "badge-cyan", text: "🛡 CISA ADV" };
    if (src === "CERT-EU") return { cls: "badge-cyan", text: "🇪🇺 CERT-EU" };
    if (src === "CERT-FR") return { cls: "badge-danger", text: "🇫🇷 CERT-FR" };
    if (src === "CERT-Bund") return { cls: "badge-cyan", text: "🇩🇪 CERT-Bund" };
    if (src === "JVNDB") return { cls: "badge-cyan", text: "🇯🇵 JVNDB" };
    return { cls: "badge-cyan", text: `✦ ${src}` };
  }

  function buildAdvisoryCard(a, showFreshOnly) {
    const { el } = D();
    const hidden = Boolean(showFreshOnly && !a.isFresh48h);
    const tier = a.infraTier || (a.isCloud ? "cloud" : "");
    const advInfo = advBadgeInfo(a);
    const itemId = a.cveID || a.id;

    const ids = [el("span", { class: `badge ${advInfo.cls}` }, advInfo.text)];
    if (Number(a.cvssScore) > 0) {
      const sc = Number(a.cvssScore);
      ids.push(el("span", { class: `badge ${sc >= 9 ? "badge-danger" : sc >= 7 ? "badge-warn" : "badge-muted"}` }, `CVSS ${sc.toFixed(1)}`));
    }
    if (a.infraMatched && a.infraLabel) {
      ids.push(el("span", { class: `badge badge-infra-${a.infraTier}` }, a.infraLabel));
    } else if (a.isCloud) {
      ids.push(el("span", { class: "badge badge-infra-cloud" }, "☁ CLOUD"));
    }
    if (a.cveID) {
      ids.push(el("a", { class: "kev-cve", href: `/cve/?id=${encodeURIComponent(a.cveID)}`, title: "Open live CVE breakdown, affected versions & KQL" }, a.cveID));
      ids.push(el("span", { class: "epss-pill epss-na", dataset: { epssCve: a.cveID }, title: "FIRST EPSS 30-day exploitation probability" }, "EPSS …"));
    }
    ids.push(el("span", { class: `badge age-pill${a.isFresh48h ? " age-48h" : " is-hidden"}`, dataset: { ageTs: a.publishedAt || "", ageFallback: a.isFresh48h ? "true" : "false" } }, a.isFresh48h ? "NEW <48H" : ""));
    if (a.cveID) {
      ids.push(el("button", {
        type: "button",
        class: "badge badge-accent hunt-jump-pill",
        dataset: {
          huntTrigger: "",
          huntCve: a.cveID,
          huntTemplateUrl: a.huntUrl || "/hunting/templates/master-software-cve-exposure-template/",
          huntTemplateLabel: a.huntLabel || "Hunt Template",
          huntTitle: a.title || a.cveID
        }
      }, a.huntMatched ? `⚡ Hunt (${a.huntLabel})` : "⚡ Hunt"));
    } else if (a.huntMatched) {
      ids.push(el("a", { class: "badge badge-accent hunt-jump-pill", href: a.huntUrl }, `⚡ ${a.huntLabel} →`));
    }
    ids.push(el("button", {
      type: "button",
      class: "badge badge-muted brief-copy-pill",
      dataset: {
        briefTrigger: "",
        briefKind: "ncsc",
        briefCve: a.cveID || "",
        briefTitle: a.title || "",
        briefAffected: `${a.vendorProject || a.vendor || ""} / ${a.product || ""}`,
        briefSummary: a.summary || "",
        briefUrl: a.url || "",
        briefDate: a.date || "",
        briefInfra: a.infraLabel || "",
        ...(a.huntMatched ? { briefTplUrl: a.huntUrl, briefTplLabel: a.huntLabel } : {})
      }
    }, "📋 Brief"));

    const vendor = a.vendor || a.vendorProject || "";
    const card = el("div", {
      class: `radar-item kev-home-item kev-item-ncsc${tier ? ` infra-tier-${tier}` : ""}${hidden ? " is-hidden" : ""}`,
      dataset: {
        itemId,
        fresh: a.isFresh48h ? "true" : "false",
        ncsc: "true",
        advKind: a.advisoryKind || "cert",
        infra: a.infraMatched ? a.infraTier : "none",
        cloud: a.isCloud ? "true" : "false",
        vendor: a.vendorKey || "",
        vendorLabel: vendor,
        product: a.product || "",
        untagged: (!vendor && !a.product) ? "true" : "false",
        browser: "false"
      }
    },
      el("div", { class: "radar-item-top" },
        el("div", { class: "radar-item-ids" }, ids),
        el("span", { class: "radar-date-wrap" },
          el("span", { class: "radar-date" }, `Issued ${a.date || ""}`),
          el("button", { type: "button", class: "card-silence-btn", title: "Silence only this advisory", "aria-label": "Silence advisory", dataset: { quickSilence: itemId, silenceVendor: vendor, silenceTitle: truncate(a.title, 90) } }, "🔇"),
          vendor ? el("button", { type: "button", class: "card-silence-btn card-silence-vendor", title: `Silence all ${vendor} CVEs & advisories`, "aria-label": `Silence vendor ${vendor}`, dataset: { quickSilenceVendor: vendor } }, "🚫 Vendor") : null
        )
      ),
      vendor ? el("div", { class: "vp-pills" },
        el("button", { type: "button", class: `vp-vendor-pill${tier ? ` vp-tier-${tier}` : ""}`, dataset: { vendorPick: a.vendorKey || "" }, title: `Filter dashboard to ${vendor}` }, vendor),
        a.product && a.product.toLowerCase() !== vendor.toLowerCase()
          ? el("span", { class: "vp-product-pill", title: a.product }, truncate(a.product, 42))
          : null
      ) : null,
      el("div", { class: "radar-item-vendor" },
        el("a", { href: a.url, target: "_blank", rel: "noopener noreferrer", style: { color: "var(--text)" } },
          el("strong", null, a.title || itemId)
        )
      ),
      el("div", { class: "radar-item-desc" }, a.summary || "")
    );
    return card;
  }

  function buildKevCard(v, showFreshOnly) {
    const { el } = D();
    const hidden = Boolean(showFreshOnly && !v.isFresh48h);
    const tier = v.infraTier || (v.isCloud ? "cloud" : "");
    const std = isStdCve(v.cveID);
    const vendor = v.vendorProject || v.vendor || "";

    const ids = [
      std
        ? el("a", { class: "kev-cve", href: `/cve/?id=${encodeURIComponent(v.cveID)}`, title: "Open live CVE breakdown, affected versions & KQL" }, v.cveID)
        : el("a", { class: "kev-cve", href: v.url || "#", target: "_blank", rel: "noopener noreferrer" }, v.cveID)
    ];
    for (const s of v.kevSources || []) {
      if (s === "ENISA EUVD") ids.push(el("span", { class: "badge badge-cyan" }, "🇪🇺 ENISA"));
      else if (s === "Shadowserver KEV") ids.push(el("span", { class: "badge badge-danger" }, "🌑 Shadowserver"));
      else if (s === "CIRCL KEV") ids.push(el("span", { class: "badge badge-cyan" }, "🔍 CIRCL"));
    }
    if (v.infraMatched && v.infraLabel) ids.push(el("span", { class: `badge badge-infra-${v.infraTier}` }, v.infraLabel));
    else if (v.isCloud) ids.push(el("span", { class: "badge badge-infra-cloud" }, "☁ CLOUD"));

    ids.push(el("span", { class: `epss-pill ${epssClass(v.epss)}`, dataset: { epssCve: v.cveID }, title: "FIRST EPSS 30-day exploitation probability" }, v.epssPct ? `EPSS ${v.epssPct}` : "EPSS …"));
    ids.push(el("span", { class: `badge age-pill${v.isFresh48h ? " age-48h" : " is-hidden"}`, dataset: { ageTs: v.publishedAt || "", ageDateOnly: v.exactTs ? "false" : "true", ageFallback: v.isFresh48h ? "true" : "false" } }, v.isFresh48h ? "NEW <48H" : ""));
    if (v.knownRansomwareCampaignUse === "Known") ids.push(el("span", { class: "badge badge-danger" }, "RANSOMWARE"));
    ids.push(el("button", {
      type: "button",
      class: `badge ${v.huntMatched ? "badge-accent" : "badge-cyan"} hunt-jump-pill`,
      dataset: {
        huntTrigger: "",
        huntCve: v.cveID,
        huntTemplateUrl: v.huntUrl || "/hunting/templates/master-software-cve-exposure-template/",
        huntTemplateLabel: v.huntLabel || "Hunt Template",
        huntTitle: `${vendor} ${v.product || ""} — ${v.vulnerabilityName || ""}`
      }
    }, v.huntMatched ? `⚡ Hunt · ${v.huntLabel}` : "⚡ Hunt"));
    ids.push(el("button", {
      type: "button",
      class: "badge badge-muted brief-copy-pill",
      dataset: {
        briefTrigger: "",
        briefKind: "kev",
        briefCve: v.cveID,
        briefAffected: `${vendor} / ${v.product || ""}`,
        briefTitle: v.vulnerabilityName || "",
        briefSummary: v.shortDescription || "",
        briefUrl: v.url || "",
        briefEpss: v.epssPct || "",
        briefKev: "true",
        briefRansomware: v.knownRansomwareCampaignUse === "Known" ? "true" : "false",
        briefDue: v.dueDate || "",
        briefInfra: v.infraLabel || "",
        ...(v.huntMatched ? { briefTplUrl: v.huntUrl, briefTplLabel: v.huntLabel } : {})
      }
    }, "📋 Brief"));

    return el("div", {
      class: `radar-item kev-home-item${tier ? ` infra-tier-${tier}` : ""}${hidden ? " is-hidden" : ""}`,
      dataset: {
        itemId: v.cveID,
        fresh: v.isFresh48h ? "true" : "false",
        ncsc: "false",
        infra: v.infraMatched ? v.infraTier : "none",
        cloud: v.isCloud ? "true" : "false",
        vendor: v.vendorKey || "",
        vendorLabel: vendor,
        product: v.product || "",
        untagged: (!vendor && !v.product) ? "true" : "false",
        browser: v.isBrowser ? "true" : "false"
      }
    },
      el("div", { class: "radar-item-top" },
        el("div", { class: "radar-item-ids" }, ids),
        el("span", { class: "radar-date-wrap" },
          el("span", { class: "radar-date", title: `Added ${v.dateAdded}${v.dueDate ? ` · Due ${v.dueDate}` : ""}` }, `Added ${v.dateAdded}${v.dueDate ? ` · Due ${v.dueDate}` : ""}`),
          el("button", { type: "button", class: "card-silence-btn", title: `Silence only ${v.cveID}`, "aria-label": `Silence ${v.cveID}`, dataset: { quickSilence: v.cveID, silenceVendor: vendor, silenceTitle: truncate(`${vendor} ${v.product || ""} — ${v.vulnerabilityName || ""}`, 85) } }, "🔇"),
          vendor ? el("button", { type: "button", class: "card-silence-btn card-silence-vendor", title: `Silence all ${vendor} CVEs & advisories`, "aria-label": `Silence vendor ${vendor}`, dataset: { quickSilenceVendor: vendor } }, "🚫 Vendor") : null
        )
      ),
      vendor ? el("div", { class: "vp-pills" },
        el("button", { type: "button", class: `vp-vendor-pill${tier ? ` vp-tier-${tier}` : ""}`, dataset: { vendorPick: v.vendorKey || "" }, title: `Filter dashboard to ${vendor}` }, vendor),
        v.product && v.product.toLowerCase() !== vendor.toLowerCase()
          ? el("span", { class: "vp-product-pill", title: v.product }, truncate(v.product, 44))
          : null
      ) : null,
      el("div", { class: "radar-item-desc" }, v.shortDescription || v.vulnerabilityName || "")
    );
  }

  function buildCvssCard(c) {
    const { el } = D();
    const score = Number(c.cvssScore || 0);
    const std = isStdCve(c.cveID);
    const tier = c.infraTier || (c.isCloud ? "cloud" : "");
    const vendor = c.vendor || "";
    const belowDefault = score < 9.8;

    const ids = [
      el("span", { class: `cvss-pill ${score >= 9.8 ? "cvss-max" : "cvss-high"}` }, score.toFixed(1)),
      std
        ? el("a", { class: "kev-cve", href: `/cve/?id=${encodeURIComponent(c.cveID)}`, title: "Open live CVE breakdown, affected versions & KQL" }, c.cveID)
        : el("a", { class: "kev-cve", href: c.advisoryUrl || c.url || "#", target: "_blank", rel: "noopener noreferrer" }, c.cveID)
    ];
    if (!std) ids.push(el("span", { class: "badge badge-cyan" }, "NON-CVE"));
    if (c.infraMatched && c.infraLabel) ids.push(el("span", { class: `badge badge-infra-${c.infraTier}` }, c.infraLabel));
    else if (c.isCloud) ids.push(el("span", { class: "badge badge-infra-cloud" }, "☁ CLOUD"));
    if (std) ids.push(el("span", { class: `epss-pill ${epssClass(c.epss)}`, dataset: { epssCve: c.cveID }, title: "FIRST EPSS 30-day exploitation probability" }, c.epssPct ? `EPSS ${c.epssPct}` : "EPSS …"));
    ids.push(el("span", { class: "badge age-pill is-hidden", dataset: { ageTs: c.publishedAt || "" } }));
    if (c.inKev) ids.push(el("span", { class: "badge badge-danger" }, "IN KEV"));
    if (std) {
      ids.push(el("button", {
        type: "button",
        class: `badge ${c.huntMatched ? "badge-accent" : "badge-cyan"} hunt-jump-pill`,
        dataset: {
          huntTrigger: "",
          huntCve: c.cveID,
          huntTemplateUrl: c.huntUrl || "/hunting/templates/master-software-cve-exposure-template/",
          huntTemplateLabel: c.huntLabel || "Hunt Template",
          huntTitle: truncate(c.summary, 110)
        }
      }, c.huntMatched ? `⚡ Hunt · ${c.huntLabel}` : "⚡ Hunt"));
    }
    ids.push(el("button", {
      type: "button",
      class: "badge badge-muted brief-copy-pill",
      dataset: {
        briefTrigger: "",
        briefKind: "cvss",
        briefCve: c.cveID,
        briefCvss: score.toFixed(1),
        briefAffected: vendor ? `${vendor}${c.product ? ` / ${c.product}` : ""}` : "",
        briefSummary: c.summary || "",
        briefUrl: c.advisoryUrl || c.url || "",
        briefEpss: c.epssPct || "",
        briefKev: c.inKev ? "true" : "false",
        briefInfra: c.infraLabel || "",
        ...(c.huntMatched ? { briefTplUrl: c.huntUrl, briefTplLabel: c.huntLabel } : {})
      }
    }, "📋 Brief"));
    if (Array.isArray(c.cwes) && c.cwes[0]) ids.push(el("span", { class: "badge badge-muted" }, c.cwes[0]));

    return el("div", {
      class: `radar-item cvss-home-item${tier ? ` infra-tier-${tier}` : ""}${belowDefault ? " is-hidden" : ""}`,
      dataset: {
        itemId: c.cveID,
        score: score.toFixed(1),
        inkev: c.inKev ? "true" : "false",
        browser: c.isBrowser ? "true" : "false",
        infra: c.infraMatched ? c.infraTier : "none",
        cloud: c.isCloud ? "true" : "false",
        vendor: c.vendorKey || "",
        vendorLabel: vendor,
        product: c.product || "",
        untagged: (!vendor && !c.product) ? "true" : "false"
      }
    },
      el("div", { class: "radar-item-top" },
        el("div", { class: "radar-item-ids" }, ids),
        el("span", { class: "radar-date-wrap" },
          el("span", { class: "radar-date", title: c.publishedAt || c.date || "" }, c.date || ""),
          el("button", { type: "button", class: "card-silence-btn", title: `Silence only ${c.cveID}`, "aria-label": `Silence ${c.cveID}`, dataset: { quickSilence: c.cveID, silenceVendor: vendor, silenceTitle: truncate(c.summary, 90) } }, "🔇"),
          vendor ? el("button", { type: "button", class: "card-silence-btn card-silence-vendor", title: `Silence all ${vendor} CVEs & advisories`, "aria-label": `Silence vendor ${vendor}`, dataset: { quickSilenceVendor: vendor } }, "🚫 Vendor") : null
        )
      ),
      vendor ? el("div", { class: "vp-pills" },
        el("button", { type: "button", class: `vp-vendor-pill${tier ? ` vp-tier-${tier}` : ""}`, dataset: { vendorPick: c.vendorKey || "" }, title: `Filter dashboard to ${vendor}` }, vendor),
        c.product && c.product.toLowerCase() !== vendor.toLowerCase()
          ? el("span", { class: "vp-product-pill", title: c.product }, truncate(c.product, 44))
          : null
      ) : null,
      el("div", { class: "radar-item-desc" }, c.summary || "")
    );
  }

  function renderHome(snap) {
    const { el, replace } = D();
    const kevs = Array.isArray(snap?.kev?.vulnerabilities) ? snap.kev.vulnerabilities : [];
    const advisories = Array.isArray(snap?.advisories) ? snap.advisories : [];
    const critCves = Array.isArray(snap?.criticalCves?.cves) ? snap.criticalCves.cves : [];
    const stories = Array.isArray(snap?.breaches?.stories) ? snap.breaches.stories : [];
    const victims = Array.isArray(snap?.breaches?.victims) ? snap.breaches.victims : [];
    const newsItems = Array.isArray(snap?.secnews?.items) ? snap.secnews.items : [];

    const freshKevs = kevs.filter((v) => v.isFresh48h);
    const freshAdv = advisories.filter((a) => a.isFresh48h);

    // Status bar metrics
    const setTxt = (id, val) => { const n = document.getElementById(id); if (n) n.textContent = String(val); };
    setTxt("stat-kev-48h", freshKevs.length);
    setTxt("stat-kev-total", snap?.kev?.totalCount ? `/ ${snap.kev.totalCount}` : "");
    setTxt("stat-cvss-count", snap?.criticalCves?.count ?? critCves.length);
    const syncDate = snap?.generatedAt ? snap.generatedAt.slice(0, 16).replace("T", " ") + " UTC" : "live";
    setTxt("stat-synced", syncDate);

    // Flash Banner pool
    const flashEl = document.getElementById("flash-banner");
    if (flashEl) {
      const pool = [];
      for (const a of advisories.slice(0, 12)) {
        pool.push({
          kind: a.advisorySource || "Advisory",
          advisorySource: a.advisorySource || "Advisory",
          advisoryKind: a.advisoryKind || "cert",
          cveID: a.cveID || a.id,
          score: Number(a.cvssScore) > 0 ? Number(a.cvssScore).toFixed(1) : "",
          epss: "", epssPct: "", inKev: false, isAdvisory: true,
          vendor: a.vendor || a.vendorProject || "", product: a.product || "",
          summary: truncate(`${a.title} — ${a.summary || ""}`, 135),
          publishedAt: a.publishedAt,
          url: a.cveID ? `/cve/?id=${encodeURIComponent(a.cveID)}` : a.url
        });
      }
      for (const c of critCves.slice(0, 30)) {
        if (c.isBrowser) continue;
        pool.push({
          kind: c.inKev ? "KEV + CVSS" : "CVSS",
          cveID: c.cveID, score: Number(c.cvssScore).toFixed(1),
          epss: c.epss || "", epssPct: c.epssPct || "", inKev: Boolean(c.inKev), isAdvisory: false,
          vendor: c.vendor || "", product: c.product || "",
          summary: truncate(c.summary, 135), publishedAt: c.publishedAt,
          url: isStdCve(c.cveID) ? `/cve/?id=${encodeURIComponent(c.cveID)}` : (c.advisoryUrl || c.url)
        });
      }
      for (const v of kevs.slice(0, 15)) {
        if (v.isBrowser) continue;
        pool.push({
          kind: "KEV", cveID: v.cveID, score: "",
          epss: v.epss || "", epssPct: v.epssPct || "", inKev: true, isAdvisory: false,
          vendor: v.vendor || v.vendorProject || "", product: v.product || "",
          summary: truncate(`${v.vendorProject} ${v.product} — ${v.vulnerabilityName}`, 135),
          publishedAt: v.publishedAt,
          url: isStdCve(v.cveID) ? `/cve/?id=${encodeURIComponent(v.cveID)}` : v.url
        });
      }
      flashEl.dataset.items = JSON.stringify(pool);
    }

    // Team Brief pool
    const briefEl = document.getElementById("standup-brief-bar");
    if (briefEl) {
      const bPool = [
        ...advisories.slice(0, 10).map((a) => ({
          kind: "ncsc", cve: a.cveID || "", title: a.title, affected: `${a.vendorProject || ""} / ${a.product || ""}`,
          summary: truncate(a.summary, 180), url: a.url, publishedAt: a.publishedAt, date: a.date,
          cvss: "", epssPct: "", inKev: false, ransomware: false, infra: a.infraLabel || "",
          tplUrl: a.huntMatched ? a.huntUrl : "", tplLabel: a.huntMatched ? a.huntLabel : ""
        })),
        ...kevs.slice(0, 20).filter((v) => !v.isBrowser).map((v) => ({
          kind: "kev", cve: v.cveID, title: v.vulnerabilityName, affected: `${v.vendorProject} / ${v.product}`,
          summary: truncate(v.shortDescription, 180), url: v.url, publishedAt: v.publishedAt, date: v.dateAdded, due: v.dueDate,
          cvss: "", epssPct: v.epssPct || "", inKev: true, ransomware: v.knownRansomwareCampaignUse === "Known",
          infra: v.infraLabel || "", tplUrl: v.huntMatched ? v.huntUrl : "", tplLabel: v.huntMatched ? v.huntLabel : ""
        })),
        ...critCves.slice(0, 20).filter((c) => !c.isBrowser).map((c) => ({
          kind: "cvss", cve: c.cveID, title: "", affected: c.vendor || "",
          summary: truncate(c.summary, 180), url: c.url, publishedAt: c.publishedAt, date: c.date,
          cvss: Number(c.cvssScore).toFixed(1), epssPct: c.epssPct || "", inKev: Boolean(c.inKev), ransomware: false,
          infra: c.infraLabel || "", tplUrl: c.huntMatched ? c.huntUrl : "", tplLabel: c.huntMatched ? c.huntLabel : ""
        }))
      ];
      briefEl.dataset.items = JSON.stringify(bPool);
    }

    // Left panel: KEV & Advisories
    const kevPanel = document.getElementById("home-kev-panel");
    const kevBadge = document.getElementById("kev-head-badge");
    if (kevBadge) kevBadge.textContent = freshKevs.length + freshAdv.length > 0 ? `${freshKevs.length + freshAdv.length} IN 48H` : "MULTI-SOURCE";
    if (kevPanel) {
      const showFreshOnly = freshKevs.length > 0;
      // Group multi-version vendor advisories (e.g., Red Hat PHP 8.1/8.2/8.3 on same day)
      const bundleBuckets = new Map();
      const advEntries = [];
      for (const a of advisories) {
        const fam = getProductFamily(a.product || "").toLowerCase();
        const canBundle = a.advisoryKind === "vendor" && a.vendorKey && fam && a.date;
        if (canBundle) {
          const bKey = `${a.vendorKey}|${fam}|${a.date}`;
          if (!bundleBuckets.has(bKey)) {
            const arr = [];
            bundleBuckets.set(bKey, arr);
            advEntries.push({ kind: "bundle-slot", bKey, ts: a.publishedAt || "", arr });
          }
          const bucket = bundleBuckets.get(bKey);
          bucket.push(a);
        } else {
          advEntries.push({ kind: "ncsc", ts: a.publishedAt || "", item: a });
        }
      }
      const normalizedAdvEntries = advEntries.map((e) => {
        if (e.kind !== "bundle-slot") return e;
        if (e.arr.length >= 2) {
          const latestTs = e.arr.reduce((mx, x) => String(x.publishedAt || "") > mx ? String(x.publishedAt || "") : mx, "");
          return { kind: "bundle", ts: latestTs, items: e.arr };
        }
        return { kind: "ncsc", ts: e.arr[0].publishedAt || "", item: e.arr[0] };
      });

      const combined = [
        ...normalizedAdvEntries,
        ...kevs.slice(0, 35).map((v) => ({ kind: "kev", ts: v.publishedAt || "", item: v }))
      ].sort((a, b) => String(b.ts).localeCompare(String(a.ts)));

      const listEl = el("div", { class: "radar-list" });
      for (const entry of combined) {
        if (entry.kind === "bundle") listEl.appendChild(buildAdvisoryBundleCard(entry.items, showFreshOnly));
        else if (entry.kind === "ncsc") listEl.appendChild(buildAdvisoryCard(entry.item, showFreshOnly));
        else listEl.appendChild(buildKevCard(entry.item, showFreshOnly));
      }
      const notice = !showFreshOnly
        ? el("div", { class: "panel-notice" }, `No new CISA KEV entries in the last 48 hours. Showing latest drops & advisories:`)
        : null;
      const emptyBox = el("div", { id: "kev-home-empty", class: "empty-terminal", style: { display: "none", border: "none" } },
        el("div", { class: "cmd" }, "$ secnotes --filter=priority-infra"),
        el("div", null, "No items in this window matched the selected filter.")
      );
      if (combined.length > 0) {
        replace(kevPanel, notice, listEl, emptyBox);
      } else {
        replace(kevPanel, el("div", { class: "empty-terminal", style: { border: "none" } },
          el("div", { class: "cmd" }, "$ GET /api/radar.json"),
          el("div", null, "Waiting for first scheduled radar sync (runs automatically every 30 min).")
        ));
      }
      // Update tab counts
      const vendCnt = advisories.filter((a) => a.advisoryKind === "vendor").length;
      const certCnt = advisories.length - vendCnt;
      const updateTab = (mode, txt) => {
        const b = document.querySelector(`[data-kev-mode="${mode}"]`);
        if (b) { b.textContent = txt; b.classList.remove("is-hidden"); }
      };
      if (freshKevs.length > 0) updateTab("fresh", `48h (${freshKevs.length + freshAdv.length})`);
      updateTab("kev-only", `🔥 KEV (${Math.min(35, kevs.length)})`);
      if (vendCnt > 0) updateTab("vendor-psirt", `📡 Vendors (${vendCnt})`);
      if (certCnt > 0) updateTab("cert-only", `🏛 CERTs (${certCnt})`);
      updateTab("recent", `All (${Math.min(35, kevs.length) + advisories.length})`);
    }

    // Right panel: Critical CVEs
    const cvssPanel = document.getElementById("home-cvss-panel");
    if (cvssPanel) {
      const listEl = el("div", { class: "radar-list" });
      for (const c of critCves.slice(0, 100)) listEl.appendChild(buildCvssCard(c));
      const emptyBox = el("div", { id: "cvss-empty", class: "empty-terminal", style: { display: "none", border: "none" } },
        el("div", { class: "cmd" }, "$ jq '.cves[] | select(...)'"),
        el("div", null, "No CVEs in this window matched that filter.")
      );
      if (critCves.length > 0) {
        replace(cvssPanel, listEl, emptyBox);
      } else {
        replace(cvssPanel, el("div", { class: "empty-terminal", style: { border: "none" } },
          el("div", { class: "cmd" }, "$ GET /api/radar.json"),
          el("div", null, "Critical CVEs (CVSS 9.0+) will populate automatically from NVD & GHSA.")
        ));
      }
    }

    // Breach stories
    const storiesEl = document.getElementById("breaches-stories-list");
    if (storiesEl && stories.length > 0) {
      const nodes = stories.slice(0, 10).map((s) =>
        el("a", { class: "news-item", href: s.link, target: "_blank", rel: "noopener noreferrer" },
          el("div", { class: "news-item-top" },
            el("div", { class: "radar-item-ids" },
              el("span", { class: "badge badge-danger" }, "BREACH"),
              el("span", { class: "news-source" }, s.source || "Breach")
            ),
            el("span", null, s.date || "")
          ),
          el("div", { class: "news-title" }, s.title || "")
        )
      );
      replace(storiesEl, ...nodes);
      storiesEl.dataset.hydrated = "live";
    }

    // Ransomware victims
    const victimsEl = document.getElementById("breaches-victims-list");
    if (victimsEl && victims.length > 0) {
      const nodes = victims.slice(0, 12).map((v) =>
        el("a", { class: "news-item", href: v.url, target: "_blank", rel: "noopener noreferrer" },
          el("div", { class: "news-item-top" },
            el("div", { class: "radar-item-ids" },
              el("span", { class: "badge badge-danger" }, String(v.group || "UNKNOWN").toUpperCase()),
              v.country ? el("span", { class: "badge badge-muted" }, v.country) : null,
              v.sector ? el("span", { class: "metric-dim" }, v.sector) : null
            ),
            el("span", null, v.discovered || "")
          ),
          el("div", { class: "news-title" }, v.victim || "")
        )
      );
      replace(victimsEl, ...nodes);
      victimsEl.dataset.hydrated = "live";
    }

    // Security news
    const newsEl = document.getElementById("secnews-list");
    const newsBadge = document.getElementById("news-status-badge");
    if (newsBadge) newsBadge.textContent = "30M SYNC";
    if (newsEl && newsItems.length > 0) {
      const nodes = newsItems.slice(0, 12).map((n) =>
        el("a", { class: "news-item", href: n.link, target: "_blank", rel: "noopener noreferrer", dataset: { source: n.source || "" } },
          el("div", { class: "news-item-top" },
            el("div", { class: "radar-item-ids" },
              el("span", { class: "news-source" }, n.source || "News"),
              n.category === "breach" ? el("span", { class: "badge badge-danger" }, "HACK")
                : n.category === "advisory" ? el("span", { class: "badge badge-warn" }, "ADVISORY") : null
            ),
            el("span", null, n.date || "")
          ),
          el("div", { class: "news-title" }, n.title || "")
        )
      );
      replace(newsEl, ...nodes);
      newsEl.dataset.hydrated = "live";
    }
  }

  function renderKevPage(snap) {
    const tbody = document.getElementById("kev-table-body");
    if (!tbody) return;
    const { el, replace } = D();
    const kevs = Array.isArray(snap?.kev?.vulnerabilities) ? snap.kev.vulnerabilities : [];
    const advisories = Array.isArray(snap?.advisories) ? snap.advisories : [];
    const combined = [
      ...advisories.map((a) => ({ kind: "ncsc", ts: a.publishedAt || "", item: a })),
      ...kevs.map((v) => ({ kind: "kev", ts: v.publishedAt || "", item: v }))
    ].sort((a, b) => String(b.ts).localeCompare(String(a.ts)));

    const rows = combined.map((entry) => {
      if (entry.kind === "ncsc") {
        const a = entry.item;
        const s = `${a.cveID || ""} ${a.vendorProject || ""} ${a.product || ""} ${a.title || ""} ${a.summary || ""}`;
        const tier = a.infraTier || (a.isCloud ? "cloud" : "");
        return el("tr", {
          class: `kev-row kev-row-ncsc${tier ? ` infra-tier-${tier}` : ""}`,
          dataset: { search: s, fresh: a.isFresh48h ? "true" : "false", ncsc: "true", infra: a.infraMatched ? a.infraTier : "none", cloud: a.isCloud ? "true" : "false", epss: "0", ransomware: "false" }
        },
          el("td", null,
            a.cveID ? el("a", { class: "kev-cve", href: `/cve/?id=${encodeURIComponent(a.cveID)}` }, a.cveID) : el("a", { class: "kev-cve", href: a.url, target: "_blank", rel: "noopener noreferrer" }, a.id),
            el("div", { style: "margin-top:0.25rem; display:flex; flex-wrap:wrap; gap:0.25rem;" },
              el("span", { class: "badge badge-cyan" }, a.advisorySource || "Advisory")
            )
          ),
          el("td", null, el("span", { class: "epss-pill epss-na" }, "—")),
          el("td", null, el("div", { class: "kev-vendor" }, a.vendorProject || a.vendor || ""), el("div", { class: "kev-product" }, a.product || "")),
          el("td", null, el("div", null, el("strong", null, a.title || "")), el("div", { class: "kev-desc" }, a.summary || "")),
          el("td", { class: "kev-date" }, a.date || ""),
          el("td", { class: "kev-date" }, "Advisory")
        );
      }
      const v = entry.item;
      const s = `${v.cveID} ${v.vendorProject || ""} ${v.product || ""} ${v.vulnerabilityName || ""} ${v.shortDescription || ""} ${v.knownRansomwareCampaignUse || ""}`;
      const tier = v.infraTier || (v.isCloud ? "cloud" : "");
      return el("tr", {
        class: `kev-row${tier ? ` infra-tier-${tier}` : ""}`,
        dataset: { search: s, fresh: v.isFresh48h ? "true" : "false", ncsc: "false", infra: v.infraMatched ? v.infraTier : "none", cloud: v.isCloud ? "true" : "false", epss: String(v.epss || 0), ransomware: v.knownRansomwareCampaignUse === "Known" ? "true" : "false" }
      },
        el("td", null,
          el("a", { class: "kev-cve", href: `/cve/?id=${encodeURIComponent(v.cveID)}` }, v.cveID),
          v.knownRansomwareCampaignUse === "Known" ? el("div", { style: "margin-top:0.25rem;" }, el("span", { class: "badge badge-danger" }, "RANSOMWARE")) : null
        ),
        el("td", null, el("span", { class: `epss-pill ${epssClass(v.epss)}` }, v.epssPct || "…")),
        el("td", null, el("div", { class: "kev-vendor" }, v.vendorProject || ""), el("div", { class: "kev-product" }, v.product || "")),
        el("td", null, el("div", null, el("strong", null, v.vulnerabilityName || "")), el("div", { class: "kev-desc" }, v.shortDescription || "")),
        el("td", { class: "kev-date" }, v.dateAdded || ""),
        el("td", { class: "kev-date" }, v.dueDate || "")
      );
    });
    replace(tbody, ...rows);
  }

  async function loadRadar(forceFresh = false) {
    try {
      const url = forceFresh ? "/api/radar.json?fresh=1" : "/api/radar.json";
      const res = await fetch(url, { headers: { "Accept": "application/json" } });
      if (!res.ok) return null;
      const snap = await res.json();
      lastSnapshot = snap;
      if (document.getElementById("home-kev-panel") || document.getElementById("home-cvss-panel")) {
        renderHome(snap);
      }
      if (document.getElementById("kev-table-body")) {
        renderKevPage(snap);
      }
      window.dispatchEvent(new CustomEvent("secnotes:radar-loaded", { detail: snap }));
      return snap;
    } catch (_) {
      return null;
    }
  }

  window.SecRadarClient = {
    loadRadar,
    getSnapshot: () => lastSnapshot
  };

  function boot() {
    if (
      document.getElementById("home-kev-panel") ||
      document.getElementById("home-cvss-panel") ||
      document.getElementById("kev-table-body") ||
      document.getElementById("cve-deep-shell")
    ) {
      loadRadar(false);
      // Periodic background radar refresh (30 min) without full page reload
      // Skip when the homepage TV auto-refresh toggle owns the single 30m loop.
      if (document.getElementById("home-kev-panel") && !document.getElementById("tv-refresh-toggle")) {
        setInterval(() => {
          if (document.visibilityState !== "hidden") loadRadar(false);
        }, RADAR_REFRESH_MS);
      }
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }
})();
