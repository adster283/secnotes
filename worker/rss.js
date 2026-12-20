/**
 * Dynamic Curated RSS 2.0 Feed (/api/rss)
 * Consumes the dynamic KV radar snapshot and derives all site links from request.url.
 */

import { normSlug } from "./classify.js";
import { getRadarSnapshot } from "./radar-cron.js";
import { buildSecurityHeaders } from "./security.js";
import { CACHE_TTLS } from "./cache.js";

const RSS_SILENCE_PACK_TERMS = {
  "soho-routers": ["tenda", "totolink", "toto-link", "d-link", "tp-link", "netgear", "linksys", "draytek", "wavlink", "trendnet", "lb-link", "cudy", "mercusys", "hikvision", "dahua", "asus router", "asuswrt", "belkin", "edimax", "reolink", "foscam", "ip camera", "smart home"],
  "soho-routers:tenda": ["tenda"],
  "soho-routers:totolink": ["totolink", "toto-link"],
  "soho-routers:dlink": ["d-link"],
  "soho-routers:tplink": ["tp-link", "mercusys"],
  "soho-routers:netgear": ["netgear"],
  "soho-routers:linksys": ["linksys", "belkin"],
  "soho-routers:draytek": ["draytek"],
  "soho-routers:cameras": ["hikvision", "dahua", "reolink", "foscam", "ip camera", "smart home"],
  "soho-routers:other-soho": ["wavlink", "trendnet", "lb-link", "cudy", "edimax", "asus router", "asuswrt"],
  "cms-plugins": ["wordpress", "elementor", "woocommerce", "drupal", "joomla", "magento", "prestashop", "typo3", "craft cms", "moodle", "phpbb", "mediawiki", "wp-content", "wordpress plugin", "opencart", "ghost cms", "concrete cms", "strapi"],
  "cms-plugins:wordpress": ["wordpress", "elementor", "woocommerce", "wp-content", "wordpress plugin"],
  "cms-plugins:drupal": ["drupal"],
  "cms-plugins:joomla": ["joomla"],
  "cms-plugins:magento": ["magento"],
  "cms-plugins:prestashop": ["prestashop", "opencart"],
  "cms-plugins:typo3": ["typo3"],
  "cms-plugins:moodle": ["moodle"],
  "cms-plugins:other-cms": ["craft cms", "strapi", "ghost cms", "concrete cms", "phpbb", "mediawiki"],
  "niche-php": ["code-projects", "sourcecodester", "phpgurukul", "campcodes", "kashipara", "1000 projects", "oretnom23", "itsourcecode", "phpmaker", "thinkphp", "jeecg", "ruoyi", "yonyou", "weaver e-cology", "seeyon", "school management", "hospital management", "dolibarr", "glpi", "osticket", "liferay", "matomo", "owncloud", "nextcloud"],
  "niche-php:student-php": ["code-projects", "sourcecodester", "phpgurukul", "campcodes", "kashipara", "1000 projects", "oretnom23", "itsourcecode", "phpmaker", "school management", "hospital management"],
  "niche-php:cn-oa": ["thinkphp", "jeecg", "ruoyi", "yonyou", "weaver e-cology", "seeyon"],
  "niche-php:dolibarr": ["dolibarr"],
  "niche-php:glpi": ["glpi"],
  "niche-php:osticket": ["osticket"],
  "niche-php:nextcloud": ["nextcloud", "owncloud"],
  "niche-php:liferay": ["liferay", "matomo"],
  "browsers-mobile": ["google chrome", "chromium", "mozilla firefox", "microsoft edge", "apple safari", "webkit", "android", "ipados", "macos", "xiaomi", "qualcomm", "mediatek", "samsung mobile", "huawei", "opera browser", "brave browser"],
  "browsers-mobile:chrome": ["google chrome", "chromium"],
  "browsers-mobile:firefox": ["mozilla firefox"],
  "browsers-mobile:edge": ["microsoft edge"],
  "browsers-mobile:safari": ["apple safari", "webkit"],
  "browsers-mobile:android": ["android"],
  "browsers-mobile:apple-os": ["ipados", "macos"],
  "browsers-mobile:mobile-hw": ["xiaomi", "qualcomm", "mediatek", "samsung mobile", "huawei", "opera browser", "brave browser"],
  "ot-industrial": ["cisa ics", "icsa-", "icsma-", "scada", "siemens", "schneider electric", "rockwell automation", "allen-bradley", "honeywell", "mitsubishi electric", "yokogawa", "advantech", "moxa", "delta electronics", "hitachi energy", "omron", "emerson", "ge vernova", "beckhoff", "wago", "phoenix contact", "philips healthcare", "ge healthcare", "baxter", "medtronic"],
  "ot-industrial:siemens": ["siemens"],
  "ot-industrial:schneider": ["schneider electric"],
  "ot-industrial:rockwell": ["rockwell automation", "allen-bradley"],
  "ot-industrial:honeywell": ["honeywell"],
  "ot-industrial:mitsubishi": ["mitsubishi electric", "yokogawa"],
  "ot-industrial:advantech": ["advantech", "moxa"],
  "ot-industrial:healthcare": ["icsma-", "philips healthcare", "ge healthcare", "baxter", "medtronic"],
  "ot-industrial:other-ics": ["cisa ics", "icsa-", "scada", "delta electronics", "hitachi energy", "omron", "emerson", "ge vernova", "beckhoff", "wago", "phoenix contact"],
  "dev-packages": ["pysec-", "rustsec-", "pypi", "rubygems", "packagist", "crates.io", "cargo", "nuget", "npm package", "python package", "rustsec"],
  "dev-packages:pypi": ["pysec-", "pypi", "python package"],
  "dev-packages:npm": ["npm package"],
  "dev-packages:rust": ["rustsec-", "rustsec", "crates.io", "cargo"],
  "dev-packages:ruby": ["rubygems"],
  "dev-packages:packagist": ["packagist"],
  "dev-packages:nuget": ["nuget"],
  "nas-printers": ["qnap", "synology", "asustor", "terramaster", "wd my cloud", "western digital", "buffalo nas", "hp printer", "laserjet", "canon printer", "brother printer", "xerox", "ricoh", "lexmark", "kyocera", "konica minolta", "epson"],
  "nas-printers:qnap": ["qnap"],
  "nas-printers:synology": ["synology"],
  "nas-printers:other-nas": ["asustor", "terramaster", "wd my cloud", "western digital", "buffalo nas"],
  "nas-printers:printers": ["hp printer", "laserjet", "canon printer", "brother printer", "xerox", "ricoh", "lexmark", "kyocera", "konica minolta", "epson"],
  "linux-distros": ["ubuntu usn", "usn-", "debian dsa", "dsa-", "red hat rhsa", "rhsa-", "canonical", "suse linux", "fedora", "alpine linux"],
  "linux-distros:ubuntu": ["ubuntu usn", "usn-", "canonical"],
  "linux-distros:debian": ["debian dsa", "dsa-"],
  "linux-distros:redhat": ["red hat rhsa", "rhsa-"],
  "linux-distros:suse": ["suse linux"],
  "linux-distros:fedora": ["fedora"],
  "linux-distros:alpine": ["alpine linux"]
};

function escapeXml(str) {
  return String(str || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

function decodeSilenceParam(tok) {
  if (!tok || tok.length > 4096) return { p: [], v: [], pr: [], c: [] };
  try {
    const b64 = String(tok).replace(/-/g, "+").replace(/_/g, "/");
    const pad = b64 + "===".slice((b64.length + 3) % 4);
    const bin = atob(pad);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    const obj = JSON.parse(new TextDecoder().decode(bytes));
    return {
      p: Array.isArray(obj?.p) ? obj.p.map((x) => String(x || "").trim()).filter(Boolean) : [],
      v: Array.isArray(obj?.v) ? obj.v.map((x) => String(x || "").trim()).filter(Boolean) : [],
      pr: Array.isArray(obj?.pr) ? obj.pr.map((x) => String(x || "").trim()).filter(Boolean) : [],
      c: Array.isArray(obj?.c) ? obj.c.map((x) => String(x || "").trim().toUpperCase()).filter(Boolean) : []
    };
  } catch {
    return { p: [], v: [], pr: [], c: [] };
  }
}

export async function handleCuratedRss(request, url, env = {}, ctx = null) {
  const origin = new URL(request.url).origin;
  const snapshot = await getRadarSnapshot(env, ctx);
  const allItems = Array.isArray(snapshot?.items) ? snapshot.items : [];

  const cfg = decodeSilenceParam(url.searchParams.get("silence") || "");
  const minCvssRaw = parseFloat(url.searchParams.get("minCvss") || "9.5");
  const minCvss = Number.isFinite(minCvssRaw) ? Math.max(0, Math.min(10, minCvssRaw)) : 9.5;
  const includeRaw = (url.searchParams.get("include") || "kev,vendor,cert,cve").toLowerCase();
  const allowedKinds = new Set(includeRaw.split(",").map((s) => s.trim()).filter(Boolean));
  if (allowedKinds.has("all") || allowedKinds.size === 0) {
    ["kev", "vendor", "cert", "cve"].forEach((k) => allowedKinds.add(k));
  }

  const hideUntagged = cfg.p.includes("untagged");
  const packTerms = [];
  cfg.p.forEach((pid) => {
    const terms = RSS_SILENCE_PACK_TERMS[pid];
    if (Array.isArray(terms)) packTerms.push(...terms);
  });
  const hiddenCveSet = new Set(cfg.c);
  const hiddenVendors = cfg.v.map((lbl) => ({ slug: normSlug(lbl), low: lbl.toLowerCase() })).filter((x) => x.slug);
  const hiddenProducts = cfg.pr.map((lbl) => ({ slug: normSlug(lbl), low: lbl.toLowerCase() })).filter((x) => x.slug);

  const filtered = allItems.filter((it) => {
    if (!it || !it.id) return false;
    if (!allowedKinds.has(it.kind || "cve")) return false;
    if (it.kind === "cve" && parseFloat(it.cvssScore || 0) < minCvss) return false;
    if (hideUntagged && !String(it.vendor || "").trim() && !String(it.product || "").trim()) return false;
    const upperId = String(it.id).toUpperCase();
    if (hiddenCveSet.has(upperId)) return false;

    const hay = `${it.vendor || ""} ${it.product || ""} ${it.source || ""} ${it.title || ""} ${it.summary || ""} ${upperId}`.toLowerCase();
    if (packTerms.length > 0 && packTerms.some((term) => hay.includes(term))) return false;

    if (hiddenVendors.length > 0) {
      const ivk = normSlug(it.vendor || "");
      for (const hv of hiddenVendors) {
        if (ivk && (ivk === hv.slug || ivk.includes(hv.slug) || hv.slug.includes(ivk))) return false;
        if (hv.low.length >= 3 && hay.includes(hv.low)) return false;
      }
    }
    if (hiddenProducts.length > 0) {
      const ipk = normSlug(it.product || "");
      for (const hp of hiddenProducts) {
        if (ipk && (ipk === hp.slug || ipk.includes(hp.slug))) return false;
        if (hp.low.length >= 3 && hay.includes(hp.low)) return false;
      }
    }
    return true;
  }).slice(0, 60);

  const ruleBits = [];
  if (cfg.p.length) ruleBits.push(`${cfg.p.length} silence pack${cfg.p.length === 1 ? "" : "s"}`);
  if (cfg.v.length) ruleBits.push(`${cfg.v.length} silenced vendor${cfg.v.length === 1 ? "" : "s"}`);
  if (cfg.pr.length) ruleBits.push(`${cfg.pr.length} product${cfg.pr.length === 1 ? "" : "s"}`);
  const feedDesc = ruleBits.length
    ? `Curated secnotes Threat Radar RSS (CVSS >= ${minCvss.toFixed(1)}, applying ${ruleBits.join(", ")}).`
    : `Live secnotes Threat Radar RSS (KEV, Vendor PSIRTs, National CERTs & CVSS >= ${minCvss.toFixed(1)}).`;

  const lastBuildDate = snapshot?.generatedAt
    ? new Date(snapshot.generatedAt).toUTCString()
    : new Date().toUTCString();

  const itemsXml = filtered.map((it) => {
    const pubDate = it.publishedAt && !Number.isNaN(Date.parse(it.publishedAt))
      ? new Date(it.publishedAt).toUTCString()
      : lastBuildDate;
    const metaParts = [];
    if (it.source) metaParts.push(`Source: ${it.source}`);
    if (it.vendor) metaParts.push(`Vendor: ${it.vendor}${it.product ? ` / ${it.product}` : ""}`);
    if (parseFloat(it.cvssScore || 0) > 0) metaParts.push(`CVSS: ${Number(it.cvssScore).toFixed(1)}`);
    if (it.inKev) metaParts.push("Actively Exploited (KEV)");
    const fullDesc = `${metaParts.length ? `[${metaParts.join(" · ")}] ` : ""}${it.summary || it.title}`;
    const link = it.url || `${origin}/`;
    const guid = `secnotes:${it.kind}:${it.id}:${String(it.publishedAt || "").slice(0, 10)}`;
    const cats = [it.kind, it.source, it.vendor].filter(Boolean).slice(0, 3)
      .map((c) => `<category>${escapeXml(c)}</category>`).join("");

    return `    <item>
      <title>${escapeXml(it.title || it.id)}</title>
      <link>${escapeXml(link)}</link>
      <guid isPermaLink="false">${escapeXml(guid)}</guid>
      <pubDate>${escapeXml(pubDate)}</pubDate>
      ${cats}
      <description>${escapeXml(fullDesc)}</description>
    </item>`;
  }).join("\n");

  const rssXml = `<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom">
  <channel>
    <title>secnotes — Curated SOC Threat Radar</title>
    <link>${escapeXml(`${origin}/`)}</link>
    <atom:link href="${escapeXml(url.toString())}" rel="self" type="application/rss+xml" />
    <description>${escapeXml(feedDesc)}</description>
    <language>en-us</language>
    <lastBuildDate>${escapeXml(lastBuildDate)}</lastBuildDate>
    <ttl>30</ttl>
${itemsXml}
  </channel>
</rss>`;

  return new Response(rssXml, {
    status: 200,
    headers: buildSecurityHeaders(
      request,
      `public, max-age=${CACHE_TTLS.RSS_XML}`,
      { "Content-Type": "application/rss+xml; charset=utf-8" },
      env
    )
  });
}
