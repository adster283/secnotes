/**
 * Staggered Lightweight 30-Minute Radar Cron & KV Snapshot Manager
 *
 * Designed to stay safely under Cloudflare Free's 50-subrequest & 10ms CPU limits
 * while scaling effortlessly on the $5 Paid plan.
 *
 * Zero background IOC enrichment — IOCs are fetched strictly on demand.
 *
 * Cron schedule (wrangler.toml):
 *   - Batch A ("0,30 * * * *"): Core vulns (CISA KEV, ENISA EUVD, NVD 2.0, GHSA, FIRST EPSS)
 *   - Batch B ("5,35 * * * *"): Vendor PSIRTs & National CERTs (conditional GETs)
 *   - Batch C ("10,40 * * * *"): Security news RSS & Ransomware.live recent victims
 */

import {
  classifyRadarItem,
  deriveGhsaVendorProduct,
  extractVendorFromCna,
  extractVendorFromRefs,
  humanizeVendorName,
  isBrowserText
} from "./classify.js";
import { deleteSharedCache } from "./cache.js";
import { safeFetchJson, safeFetchText } from "./security.js";

const KV_COND_PREFIX = "radar:cond:";
const KV_PART_VULNS = "radar:part:vulns";
const KV_PART_ADVISORIES = "radar:part:advisories";
const KV_PART_NEWS = "radar:part:news";
const KV_SNAPSHOT = "radar:snapshot";
export const RADAR_CACHE_KEY = "https://cache.secnotes.internal/api/radar.json";

const VENDOR_CERT_FEEDS = [
  { id: "cisco", source: "Cisco", kind: "vendor", url: "https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml", vendor: "Cisco" },
  { id: "fortinet", source: "Fortinet", kind: "vendor", url: "https://filestore.fortinet.com/fortiguard/rss/ir.xml", vendor: "Fortinet" },
  { id: "paloalto", source: "Palo Alto", kind: "vendor", url: "https://security.paloaltonetworks.com/rss.xml", vendor: "Palo Alto Networks" },
  { id: "sonicwall", source: "SonicWall", kind: "vendor", url: "https://psirtapi.global.sonicwall.com/api/v1/feed/rss.xml", vendor: "SonicWall" },
  { id: "juniper", source: "Juniper", kind: "vendor", url: "https://supportportal.juniper.net/knowledgerss?type=Security", vendor: "Juniper" },
  { id: "citrix", source: "Citrix", kind: "vendor", url: "https://support.citrix.com/feed/products/all/securitybulletins.rss", vendor: "Citrix" },
  { id: "ivanti", source: "Ivanti", kind: "vendor", url: "https://www.ivanti.com/blog/topics/security-advisory/rss", vendor: "Ivanti" },
  { id: "msrc", source: "MSRC", kind: "vendor", url: "https://api.msrc.microsoft.com/update-guide/rss", vendor: "Microsoft" },
  { id: "veeam", source: "Veeam", kind: "vendor", url: "https://www.veeam.com/services/open/kb/security-feed", vendor: "Veeam" },
  { id: "cloudflare", source: "Cloudflare", kind: "vendor", url: "https://blog.cloudflare.com/tag/security/rss/", vendor: "Cloudflare" },
  { id: "aws", source: "AWS", kind: "vendor", url: "https://aws.amazon.com/security/security-bulletins/feed", vendor: "AWS" },
  { id: "gcp", source: "Google Cloud", kind: "vendor", url: "https://cloud.google.com/feeds/google-cloud-security-bulletins.xml", vendor: "Google Cloud" },
  { id: "hpe", source: "HPE", kind: "vendor", url: "https://support.hpe.com/hpesc/public/api/document/sec_bull_rss_feed", vendor: "HPE" },
  { id: "redhat", source: "Red Hat", kind: "vendor", url: "https://access.redhat.com/security/data/metrics/rhsa.rss", vendor: "Red Hat" },
  { id: "oracle", source: "Oracle", kind: "vendor", url: "https://www.oracle.com/docs/tech/security-alerts/oracle-cpu-csaf-rss.xml", vendor: "Oracle" },
  { id: "okta", source: "Okta", kind: "vendor", url: "https://feeds.feedburner.com/OktaTrustRSS", vendor: "Okta" },
  { id: "ubuntu", source: "Ubuntu", kind: "vendor", url: "https://ubuntu.com/security/notices/rss.xml", vendor: "Ubuntu" },
  { id: "debian", source: "Debian", kind: "vendor", url: "https://www.debian.org/security/dsa-long", vendor: "Debian" },
  { id: "qnap", source: "QNAP", kind: "vendor", url: "https://www.qnap.com/en/security-advisory/feed", vendor: "QNAP" },
  { id: "synology", source: "Synology", kind: "vendor", url: "https://www.synology.com/api/rssfeed/security/en-global", vendor: "Synology" },
  { id: "cisa-adv", source: "CISA ADV", kind: "cert", url: "https://www.cisa.gov/cybersecurity-advisories/all.xml", vendor: "" },
  { id: "zdi", source: "ZDI", kind: "cert", url: "https://www.zerodayinitiative.com/rss/published/", vendor: "" },
  { id: "certeu", source: "CERT-EU", kind: "cert", url: "https://cert.europa.eu/publications/security-advisories-rss", vendor: "" },
  { id: "certfr", source: "CERT-FR", kind: "cert", url: "https://www.cert.ssi.gouv.fr/alerte/feed/", vendor: "" },
  { id: "certbund", source: "CERT-Bund", kind: "cert", url: "https://vulnerability.circl.lu/recent/csaf_certbund.atom", vendor: "" },
  { id: "jvndb", source: "JVNDB", kind: "cert", url: "https://vulnerability.circl.lu/recent/jvndb.atom", vendor: "" }
];

const NEWS_FEEDS = [
  { id: "thn", source: "The Hacker News", category: "news", url: "https://feeds.feedburner.com/TheHackersNews" },
  { id: "bleeping", source: "BleepingComputer", category: "news", url: "https://www.bleepingcomputer.com/feed/" },
  { id: "therecord", source: "The Record", category: "news", url: "https://therecord.media/feed" },
  { id: "securityweek", source: "SecurityWeek", category: "news", url: "https://feeds.feedburner.com/securityweek" },
  { id: "databreaches", source: "DataBreaches.net", category: "breach", url: "https://databreaches.net/feed/" },
  { id: "msrc-blog", source: "MSRC Blog", category: "advisory", url: "https://msrc.microsoft.com/blog/feed" }
];

function decodeXmlEntities(str) {
  return String(str || "")
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, "$1")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&#39;/g, "'")
    .replace(/&#x27;/gi, "'")
    .replace(/&amp;/g, "&")
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function extractXmlTag(block, tagName) {
  const re = new RegExp(`<${tagName}(?:\\s[^>]*)?>([\\s\\S]*?)<\\/${tagName}>`, "i");
  const m = block.match(re);
  return m ? decodeXmlEntities(m[1]) : "";
}

function extractAtomLink(block) {
  const hrefMatch = block.match(/<link[^>]+href=["']([^"']+)["'][^>]*>/i);
  if (hrefMatch) return hrefMatch[1].trim();
  return extractXmlTag(block, "link");
}

function safeHttpLink(raw) {
  try {
    const u = new URL(String(raw || "").trim());
    if (u.protocol === "https:" || u.protocol === "http:") return u.toString();
  } catch {
    // ignore
  }
  return "";
}

function toIsoDate(raw) {
  if (!raw) return "";
  const ts = Date.parse(raw);
  if (Number.isNaN(ts)) return "";
  return new Date(ts).toISOString();
}

/**
 * Lightweight bounded regex RSS/Atom parser (keeps Worker CPU well under 10ms).
 */
export function parseRssAtomItems(xmlText, maxItems = 10) {
  const items = [];
  const text = String(xmlText || "").slice(0, 262144); // cap 256 KB
  const entryRe = /<(item|entry)(?:\s[^>]*)?>([\s\S]*?)<\/\1>/gi;
  let m;
  while ((m = entryRe.exec(text)) !== null && items.length < maxItems) {
    const block = m[2];
    const title = extractXmlTag(block, "title").slice(0, 220);
    const link = safeHttpLink(extractAtomLink(block));
    const desc = (
      extractXmlTag(block, "description") ||
      extractXmlTag(block, "summary") ||
      extractXmlTag(block, "content")
    ).slice(0, 320);
    const rawDate =
      extractXmlTag(block, "pubDate") ||
      extractXmlTag(block, "published") ||
      extractXmlTag(block, "updated") ||
      extractXmlTag(block, "dc:date");
    const publishedAt = toIsoDate(rawDate) || new Date().toISOString();
    if (title && link) {
      items.push({ title, link, summary: desc, publishedAt, date: publishedAt.slice(0, 10) });
    }
  }
  return items;
}

async function kvGetJson(env, key) {
  if (!env?.SECNOTES_KV) return null;
  try {
    const raw = await env.SECNOTES_KV.get(key);
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}

async function kvPutJson(env, key, value, ttlSec = undefined) {
  if (!env?.SECNOTES_KV) return;
  try {
    const opts = ttlSec ? { expirationTtl: ttlSec } : undefined;
    await env.SECNOTES_KV.put(key, JSON.stringify(value), opts);
  } catch {
    // Fail-safe
  }
}

/**
 * Conditional GET with ETag / Last-Modified persisted in KV.
 * Returns cached items immediately on 304 Not Modified.
 */
export async function fetchConditionalFeed(feedId, url, env, { maxItems = 8, timeoutMs = 5000 } = {}) {
  const condKey = `${KV_COND_PREFIX}${feedId}`;
  const prev = (await kvGetJson(env, condKey)) || {};
  const headers = {
    "Accept": "application/rss+xml, application/atom+xml, application/xml, text/xml;q=0.9, */*;q=0.1",
    "User-Agent": "secnotes-radar/2.0"
  };
  if (prev.etag) headers["If-None-Match"] = prev.etag;
  if (prev.lastModified) headers["If-Modified-Since"] = prev.lastModified;

  const res = await safeFetchText(url, { headers }, { timeoutMs, authenticated: false, allowRedirects: false });
  if (res.notModified && Array.isArray(prev.items)) {
    return { status: "not_modified", items: prev.items };
  }
  if (!res.ok) {
    return { status: "error", items: Array.isArray(prev.items) ? prev.items : [] };
  }

  const parsed = parseRssAtomItems(res.text, maxItems);
  await kvPutJson(
    env,
    condKey,
    {
      etag: res.etag || prev.etag || "",
      lastModified: res.lastModified || prev.lastModified || "",
      updatedAt: new Date().toISOString(),
      items: parsed
    },
    7 * 24 * 3600
  );
  return { status: "updated", items: parsed };
}

function isFreshHours(iso, hours) {
  if (!iso) return false;
  const ts = Date.parse(iso);
  if (Number.isNaN(ts)) return false;
  return Date.now() - ts <= hours * 3600 * 1000;
}

function extractCveId(str) {
  const m = String(str || "").match(/CVE-\d{4}-\d{4,7}/i);
  return m ? m[0].toUpperCase() : "";
}

function extractCvssScore(str) {
  const m = String(str || "").match(/CVSS[:\s]*(?:v?[34]\.[01][:\s]*)?(\d{1,2}\.\d)/i);
  if (!m) return 0;
  const n = parseFloat(m[1]);
  return Number.isFinite(n) && n >= 0 && n <= 10 ? n : 0;
}

const CISA_ROLLUP_RE = /^(?:CISA\s+Releases\s+(?:One|Two|Three|Four|Five|Six|Seven|Eight|Nine|Ten|Eleven|Twelve|Thirteen|Fourteen|Fifteen|Sixteen|Seventeen|Eighteen|Nineteen|Twenty|\d+|Multiple|Several)\s+(?:Industrial Control Systems|ICS|Cybersecurity|Medical)|CISA\s+Adds\s+(?:One|Two|Three|Four|Five|Six|Seven|Eight|Nine|Ten|\d+|Multiple|Several)\s+Known\s+Exploited\s+Vulnerabilit|CISA\s+Updates\s+Known\s+Exploited\s+Vulnerabilit|ICS\s+Advisory\s+Summary\b)/i;
const CISA_SPECIFIC_ID_RE = /\b(?:CVE-\d{4}-\d{4,7}|ICSA-\d{2}-\d{3}-\d+|ICSMA-\d{2}-\d{3}-\d+|AA\d{2}-\d{3}[A-Z]?)\b/i;
const ADV_PREFIX_RE = /^(?:ICSA|ICSMA|AA\d{2})-\d{2,3}-\d+(?:-\d+)?[A-Z]?\s*[:\-–]\s*/i;

export function isCisaMetaRollup(feedId, title) {
  if (feedId !== "cisa-adv") return false;
  const t = String(title || "").trim();
  if (!t || CISA_SPECIFIC_ID_RE.test(t)) return false;
  return CISA_ROLLUP_RE.test(t);
}

function extractNvdCpeHint(nvdCve) {
  const cfgs = Array.isArray(nvdCve?.configurations) ? nvdCve.configurations : [];
  for (const cfg of cfgs) {
    for (const node of Array.isArray(cfg?.nodes) ? cfg.nodes : []) {
      for (const cm of Array.isArray(node?.cpeMatch) ? node.cpeMatch : []) {
        if (!cm || cm.vulnerable === false || !cm.criteria) continue;
        const parts = String(cm.criteria).split(":");
        if (parts.length < 5) continue;
        const rawV = parts[3] && parts[3] !== "*" && parts[3] !== "-" ? parts[3] : "";
        const rawP = parts[4] && parts[4] !== "*" && parts[4] !== "-" ? parts[4] : "";
        if (rawV || rawP) {
          return { vendor: humanizeVendorName(rawV), product: humanizeVendorName(rawP) };
        }
      }
    }
  }
  return { vendor: "", product: "" };
}

// ============================================================================
// Batch A: Core Vulns + EPSS (0,30 * * * *)
// ============================================================================
export async function runRadarBatchVulns(env, { bootstrapOnly = false } = {}) {
  const nowIso = new Date().toISOString();
  const cutoff48h = new Date(Date.now() - 48 * 3600 * 1000).toISOString().slice(0, 10);

  const condCisa = (await kvGetJson(env, `${KV_COND_PREFIX}cisa-kev`)) || {};
  const cisaHeaders = { "Accept": "application/json", "User-Agent": "secnotes-radar/2.0" };
  if (condCisa.etag) cisaHeaders["If-None-Match"] = condCisa.etag;
  if (condCisa.lastModified) cisaHeaders["If-Modified-Since"] = condCisa.lastModified;

  const jobs = [
    safeFetchText("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", { headers: cisaHeaders }, { timeoutMs: 7000 }),
    safeFetchJson("https://api.github.com/advisories?severity=critical&per_page=60", { headers: { "Accept": "application/vnd.github+json", "User-Agent": "secnotes-radar/2.0" } }, { timeoutMs: 7000 })
  ];

  if (!bootstrapOnly) {
    const startDate = new Date(Date.now() - 7 * 24 * 3600 * 1000).toISOString().replace(/\.\d+Z$/, ".000");
    const endDate = nowIso.replace(/\.\d+Z$/, ".000");
    const euvdFrom = new Date(Date.now() - 21 * 24 * 3600 * 1000).toISOString().slice(0, 10);
    jobs.push(
      safeFetchJson(`https://services.nvd.nist.gov/rest/json/cves/2.0?pubStartDate=${encodeURIComponent(startDate)}&pubEndDate=${encodeURIComponent(endDate)}&cvssV3Severity=CRITICAL&resultsPerPage=100`, { headers: { "Accept": "application/json", "User-Agent": "secnotes-radar/2.0" } }, { timeoutMs: 8000 }),
      safeFetchJson(`https://euvdservices.enisa.europa.eu/api/search?exploited=true&fromDate=${encodeURIComponent(euvdFrom)}&size=30`, { headers: { "Accept": "application/json", "User-Agent": "secnotes-radar/2.0" } }, { timeoutMs: 6000 })
    );
  }

  const results = await Promise.allSettled(jobs);
  const cisaRes = results[0]?.status === "fulfilled" ? results[0].value : null;
  const ghsaRes = results[1]?.status === "fulfilled" ? results[1].value : null;
  const nvdRes = !bootstrapOnly && results[2]?.status === "fulfilled" ? results[2].value : null;
  const euvdRes = !bootstrapOnly && results[3]?.status === "fulfilled" ? results[3].value : null;

  // Parse CISA KEV (or reuse conditional 304 cache)
  let kevCatalog = null;
  if (cisaRes?.notModified && condCisa.data) {
    kevCatalog = condCisa.data;
  } else if (cisaRes?.ok && cisaRes.text) {
    try {
      const parsed = JSON.parse(cisaRes.text);
      if (parsed && Array.isArray(parsed.vulnerabilities)) {
        const sorted = [...parsed.vulnerabilities].sort((a, b) => String(b.dateAdded || "").localeCompare(String(a.dateAdded || "")));
        kevCatalog = {
          catalogVersion: parsed.catalogVersion || "",
          dateReleased: parsed.dateReleased || "",
          totalCount: sorted.length,
          vulnerabilities: sorted.slice(0, 120)
        };
        await kvPutJson(
          env,
          `${KV_COND_PREFIX}cisa-kev`,
          { etag: cisaRes.etag || "", lastModified: cisaRes.lastModified || "", updatedAt: nowIso, data: kevCatalog },
          7 * 24 * 3600
        );
      }
    } catch {
      kevCatalog = condCisa.data || null;
    }
  } else {
    kevCatalog = condCisa.data || null;
  }

  // Fallback mirror for CISA KEV on cold start if primary failed
  if (!kevCatalog) {
    const mirror = await safeFetchJson(
      "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json",
      { headers: { "Accept": "application/json", "User-Agent": "secnotes-radar/2.0" } },
      { timeoutMs: 7000 }
    );
    if (mirror.ok && Array.isArray(mirror.data?.vulnerabilities)) {
      const sorted = [...mirror.data.vulnerabilities].sort((a, b) => String(b.dateAdded || "").localeCompare(String(a.dateAdded || "")));
      kevCatalog = {
        catalogVersion: mirror.data.catalogVersion || "",
        dateReleased: mirror.data.dateReleased || "",
        totalCount: sorted.length,
        vulnerabilities: sorted.slice(0, 120)
      };
    }
  }

  const prevPart = (await kvGetJson(env, KV_PART_VULNS)) || {};
  const kevMap = new Map();
  const kevList = [];
  const kevRel = kevCatalog?.dateReleased || "";
  const kevRelDate = kevRel.length >= 10 ? kevRel.slice(0, 10) : "";

  for (const v of kevCatalog?.vulnerabilities || prevPart.kev?.vulnerabilities || []) {
    if (!v?.cveID) continue;
    const cveID = String(v.cveID).toUpperCase();
    if (kevMap.has(cveID)) continue;
    const ts = kevRel && v.dateAdded === kevRelDate ? kevRel : (v.dateAdded ? `${v.dateAdded}T12:00:00Z` : nowIso);
    const meta = classifyRadarItem({
      vendor: v.vendorProject || "",
      product: v.product || "",
      title: v.vulnerabilityName || "",
      summary: v.shortDescription || ""
    });
    const entry = {
      cveID,
      vendorProject: v.vendorProject || meta.vendor,
      product: v.product || meta.product,
      vulnerabilityName: v.vulnerabilityName || cveID,
      shortDescription: v.shortDescription || "",
      dateAdded: v.dateAdded || "",
      dueDate: v.dueDate || "",
      requiredAction: v.requiredAction || "",
      knownRansomwareCampaignUse: v.knownRansomwareCampaignUse || "Unknown",
      publishedAt: ts,
      exactTs: Boolean(kevRel && v.dateAdded === kevRelDate),
      isFresh48h: Boolean(v.dateAdded && v.dateAdded >= cutoff48h),
      kevSources: Array.isArray(v.kevSources) ? v.kevSources : ["CISA KEV"],
      cwes: Array.isArray(v.cwes) ? v.cwes.slice(0, 4) : [],
      epss: v.epss ?? null,
      epssPct: v.epssPct || "",
      url: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cveID)}`,
      ...meta
    };
    kevMap.set(cveID, entry);
    kevList.push(entry);
  }

  // Merge ENISA EUVD exploited vulns if available
  const euvdItems = Array.isArray(euvdRes?.data?.items) ? euvdRes.data.items : [];
  for (const it of euvdItems) {
    const rawId = String(it.aliases || "").match(/CVE-\d{4}-\d{4,7}/i)?.[0]?.toUpperCase() || "";
    if (!rawId) continue;
    if (kevMap.has(rawId)) {
      const existing = kevMap.get(rawId);
      if (!existing.kevSources.includes("ENISA EUVD")) existing.kevSources.push("ENISA EUVD");
      continue;
    }
    const desc = String(it.description || "").slice(0, 280);
    const meta = classifyRadarItem({ title: rawId, summary: desc });
    const pub = toIsoDate(it.datePublished || it.dateUpdated) || nowIso;
    const entry = {
      cveID: rawId,
      vendorProject: meta.vendor || "Unknown",
      product: meta.product || "",
      vulnerabilityName: desc.slice(0, 90) || rawId,
      shortDescription: desc,
      dateAdded: pub.slice(0, 10),
      dueDate: "",
      requiredAction: "Assess exposure and apply vendor remediation.",
      knownRansomwareCampaignUse: "Unknown",
      publishedAt: pub,
      exactTs: false,
      isFresh48h: pub.slice(0, 10) >= cutoff48h,
      kevSources: ["ENISA EUVD"],
      cwes: [],
      epss: null,
      epssPct: "",
      url: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(rawId)}`,
      ...meta
    };
    kevMap.set(rawId, entry);
    kevList.push(entry);
  }

  kevList.sort((a, b) => String(b.publishedAt || "").localeCompare(String(a.publishedAt || "")));

  // Build Critical CVEs list (CVSS >= 9.0) from NVD + GHSA
  const critMap = new Map();
  const nvdVulns = Array.isArray(nvdRes?.data?.vulnerabilities) ? nvdRes.data.vulnerabilities : [];
  for (const wrap of nvdVulns) {
    const c = wrap?.cve;
    if (!c?.id) continue;
    const cveID = String(c.id).toUpperCase();
    const m4 = c.metrics?.cvssMetricV40?.[0]?.cvssData;
    const m31 = c.metrics?.cvssMetricV31?.[0]?.cvssData;
    const m30 = c.metrics?.cvssMetricV30?.[0]?.cvssData;
    const score = Number((m4 || m31 || m30)?.baseScore || 0);
    if (score < 9.0) continue;
    const summary = (c.descriptions || []).find((d) => d.lang === "en")?.value || "";
    const pub = toIsoDate(c.published) || nowIso;
    const cwes = (c.weaknesses || [])
      .flatMap((w) => (w.description || []).map((d) => d.value))
      .filter((v) => /^CWE-\d+$/i.test(v))
      .slice(0, 4);
    const cpeHint = extractNvdCpeHint(c);
    const refHint = (!cpeHint.vendor) ? extractVendorFromRefs(c.references) : { vendor: "", product: "" };
    const cnaVendor = (!cpeHint.vendor && !refHint.vendor) ? extractVendorFromCna(c.sourceIdentifier) : "";
    const meta = classifyRadarItem({
      vendor: cpeHint.vendor || refHint.vendor || cnaVendor,
      product: cpeHint.product || refHint.product,
      title: cveID,
      summary
    });
    critMap.set(cveID, {
      cveID,
      cvssScore: score,
      cvssVector: (m4 || m31 || m30)?.vectorString || "",
      summary: summary.slice(0, 320),
      publishedAt: pub,
      date: pub.slice(0, 10),
      source: "NVD",
      inKev: kevMap.has(cveID),
      cwes,
      epss: null,
      epssPct: "",
      url: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cveID)}`,
      advisoryUrl: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cveID)}`,
      ...meta
    });
  }

  const ghsaList = Array.isArray(ghsaRes?.data) ? ghsaRes.data : [];
  for (const adv of ghsaList) {
    const score = Number(adv?.cvss?.score || 0);
    if (score < 9.0) continue;
    const id = String(adv.cve_id || adv.ghsa_id || "").toUpperCase();
    if (!id) continue;
    const prev = critMap.get(id);
    if (prev && prev.cvssScore >= score) continue;
    const summary = String(adv.summary || adv.description || "").slice(0, 320);
    const pub = toIsoDate(adv.published_at) || nowIso;
    const cwes = Array.isArray(adv.cwes) ? adv.cwes.map((x) => x.cwe_id).filter(Boolean).slice(0, 4) : [];
    const pkgObj = adv.vulnerabilities?.[0]?.package || {};
    const pkg = pkgObj.name || "";
    const ecosystem = pkgObj.ecosystem || "";
    const ghsaHint = deriveGhsaVendorProduct(pkg, ecosystem, adv.source_code_location || "");
    const fullText = `${adv.summary || ""} ${adv.description || ""}`.slice(0, 600);
    const kevMatch = kevMap.get(id);
    // Let classifyRadarItem check full GHSA text/pkg + KEV cross-fill first
    let meta = classifyRadarItem({
      vendor: kevMatch?.vendor || kevMatch?.vendorProject || "",
      product: kevMatch?.product || pkg,
      title: adv.summary || id,
      summary: fullText
    });
    if (!meta.vendor && ghsaHint.vendor) {
      meta = classifyRadarItem({ vendor: ghsaHint.vendor, product: ghsaHint.product || pkg, title: adv.summary || id, summary: fullText });
    } else if (!meta.product && ghsaHint.product) {
      meta = { ...meta, product: ghsaHint.product };
    }
    critMap.set(id, {
      cveID: id,
      cvssScore: score,
      cvssVector: adv.cvss?.vector_string || "",
      summary,
      publishedAt: pub,
      date: pub.slice(0, 10),
      source: "GHSA",
      inKev: kevMap.has(id),
      cwes,
      epss: null,
      epssPct: "",
      url: safeHttpLink(adv.html_url) || `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(id)}`,
      advisoryUrl: safeHttpLink(adv.html_url) || "",
      ...meta
    });
  }

  // Carry over prior critical CVEs if NVD was skipped/rate-limited
  if (critMap.size < 20 && Array.isArray(prevPart.criticalCves?.cves)) {
    for (const old of prevPart.criticalCves.cves) {
      if (old?.cveID && !critMap.has(old.cveID)) {
        critMap.set(old.cveID, { ...old, inKev: old.inKev || kevMap.has(old.cveID) });
      }
    }
  }

  const criticalCves = Array.from(critMap.values())
    .sort((a, b) => String(b.publishedAt || "").localeCompare(String(a.publishedAt || "")))
    .slice(0, 120);

  // FIRST EPSS batch enrichment (single subrequest for top 60 CVEs)
  const epssIds = Array.from(
    new Set([
      ...kevList.slice(0, 35).map((v) => v.cveID),
      ...criticalCves.slice(0, 35).map((c) => c.cveID)
    ])
  ).filter((id) => /^CVE-\d{4}-\d{4,7}$/.test(id)).slice(0, 60);

  if (epssIds.length > 0) {
    const epssRes = await safeFetchJson(
      `https://api.first.org/data/v1/epss?cve=${encodeURIComponent(epssIds.join(","))}`,
      { headers: { "Accept": "application/json" } },
      { timeoutMs: 5000 }
    );
    if (epssRes.ok && Array.isArray(epssRes.data?.data)) {
      const epssMap = new Map();
      for (const row of epssRes.data.data) {
        const val = parseFloat(row.epss);
        if (row.cve && Number.isFinite(val)) {
          epssMap.set(row.cve.toUpperCase(), {
            epss: val,
            epssPct: `${(val * 100).toFixed(val >= 0.1 ? 1 : 2)}%`
          });
        }
      }
      for (const v of kevList) {
        const e = epssMap.get(v.cveID);
        if (e) { v.epss = e.epss; v.epssPct = e.epssPct; }
      }
      for (const c of criticalCves) {
        const e = epssMap.get(c.cveID);
        if (e) { c.epss = e.epss; c.epssPct = e.epssPct; }
      }
    }
  }

  const part = {
    updatedAt: nowIso,
    kev: {
      catalogVersion: kevCatalog?.catalogVersion || "",
      dateReleased: kevRel,
      totalCount: kevCatalog?.totalCount || kevList.length,
      cutoff48h,
      fetchedAt: nowIso,
      vulnerabilities: kevList.slice(0, 120)
    },
    criticalCves: {
      count: criticalCves.length,
      fetchedAt: nowIso,
      cves: criticalCves
    }
  };

  await kvPutJson(env, KV_PART_VULNS, part);
  return await rebuildRadarSnapshot(env);
}

// ============================================================================
// Batch B: Vendor PSIRTs & National CERTs (5,35 * * * *)
// ============================================================================
export async function runRadarBatchAdvisories(env) {
  const nowIso = new Date().toISOString();
  const settled = await Promise.allSettled(
    VENDOR_CERT_FEEDS.map(async (f) => {
      const maxItems = (f.id === "cisa-adv" || f.id === "redhat") ? 12 : 5;
      const res = await fetchConditionalFeed(f.id, f.url, env, { maxItems, timeoutMs: 4500 });
      return { feed: f, res };
    })
  );

  const alerts = [];
  let updatedCount = 0;
  let notModifiedCount = 0;

  for (const s of settled) {
    if (s.status !== "fulfilled") continue;
    const { feed, res } = s.value;
    if (res.status === "updated") updatedCount += 1;
    if (res.status === "not_modified") notModifiedCount += 1;

    let keptForFeed = 0;
    const perFeedCap = feed.id === "redhat" ? 10 : feed.id === "cisa-adv" ? 6 : 5;
    for (const item of res.items || []) {
      if (isCisaMetaRollup(feed.id, item.title)) continue;
      if (keptForFeed >= perFeedCap) break;
      keptForFeed += 1;
      const cveID = extractCveId(`${item.title} ${item.summary}`);
      const cvssScore = extractCvssScore(`${item.title} ${item.summary}`);
      const cleanTitle = feed.id === "cisa-adv" ? String(item.title || "").replace(ADV_PREFIX_RE, "") : item.title;
      const meta = classifyRadarItem({
        vendor: feed.vendor,
        title: cleanTitle,
        summary: item.summary
      });
      alerts.push({
        id: `${feed.id}:${item.link.slice(-24)}`,
        advisorySource: feed.source,
        advisoryKind: feed.kind,
        advisorySubType: feed.id === "cisa-adv" && /icsa-|icsma-/i.test(item.title) ? "ics" : "",
        cveID,
        cvssScore,
        title: item.title,
        summary: item.summary,
        url: item.link,
        publishedAt: item.publishedAt,
        date: item.date,
        isFresh48h: isFreshHours(item.publishedAt, 48),
        vendorProject: meta.vendor || feed.vendor,
        ...meta
      });
    }
  }

  alerts.sort((a, b) => String(b.publishedAt || "").localeCompare(String(a.publishedAt || "")));

  const part = {
    updatedAt: nowIso,
    stats: { totalFeeds: VENDOR_CERT_FEEDS.length, updatedCount, notModifiedCount },
    alerts: alerts.slice(0, 80)
  };

  await kvPutJson(env, KV_PART_ADVISORIES, part);
  return await rebuildRadarSnapshot(env);
}

// ============================================================================
// Batch C: Security News & Breaches (10,40 * * * *)
// ============================================================================
export async function runRadarBatchNews(env) {
  const nowIso = new Date().toISOString();
  const [feedResults, victimsRes] = await Promise.all([
    Promise.allSettled(
      NEWS_FEEDS.map(async (f) => {
        const res = await fetchConditionalFeed(`news-${f.id}`, f.url, env, { maxItems: 6, timeoutMs: 4500 });
        return { feed: f, res };
      })
    ),
    safeFetchJson("https://api.ransomware.live/v2/recentvictims", { headers: { "Accept": "application/json", "User-Agent": "secnotes-radar/2.0" } }, { timeoutMs: 5000 })
  ]);

  const newsItems = [];
  const breachStories = [];

  for (const s of feedResults) {
    if (s.status !== "fulfilled") continue;
    const { feed, res } = s.value;
    for (const item of res.items || []) {
      const cat =
        feed.category === "breach" || /(breach|ransomware|hacked|data leak|compromis)/i.test(item.title)
          ? "breach"
          : feed.category;
      const rec = {
        source: feed.source,
        category: cat,
        title: item.title,
        link: item.link,
        publishedAt: item.publishedAt,
        date: item.date
      };
      newsItems.push(rec);
      if (cat === "breach") breachStories.push(rec);
    }
  }

  newsItems.sort((a, b) => String(b.publishedAt || "").localeCompare(String(a.publishedAt || "")));
  breachStories.sort((a, b) => String(b.publishedAt || "").localeCompare(String(a.publishedAt || "")));

  const victims = [];
  if (victimsRes.ok && Array.isArray(victimsRes.data)) {
    for (const v of victimsRes.data.slice(0, 15)) {
      const victimName = String(v.victim || v.post_title || "").trim();
      if (!victimName) continue;
      victims.push({
        victim: victimName.slice(0, 120),
        group: String(v.group || v.group_name || "unknown").slice(0, 60),
        country: String(v.country || "").slice(0, 10),
        sector: String(v.activity || v.sector || "").slice(0, 60),
        discovered: String(v.discovered || v.published || "").slice(0, 10),
        url: safeHttpLink(v.permalink || v.post_url) || "https://www.ransomware.live/"
      });
    }
  } else {
    const prevNews = await kvGetJson(env, KV_PART_NEWS);
    if (Array.isArray(prevNews?.breaches?.victims)) {
      victims.push(...prevNews.breaches.victims);
    }
  }

  const part = {
    updatedAt: nowIso,
    secnews: {
      fetchedAt: nowIso,
      items: newsItems.slice(0, 24)
    },
    breaches: {
      fetchedAt: nowIso,
      stories: breachStories.slice(0, 15),
      victims
    }
  };

  await kvPutJson(env, KV_PART_NEWS, part);
  return await rebuildRadarSnapshot(env);
}

// ============================================================================
// Merge Snapshot + Unified RSS Feed Items
// ============================================================================
export async function rebuildRadarSnapshot(env) {
  const [vulnsPart, advPart, newsPart] = await Promise.all([
    kvGetJson(env, KV_PART_VULNS),
    kvGetJson(env, KV_PART_ADVISORIES),
    kvGetJson(env, KV_PART_NEWS)
  ]);

  const kev = vulnsPart?.kev || { catalogVersion: "", dateReleased: "", totalCount: 0, cutoff48h: "", vulnerabilities: [] };
  const criticalCves = vulnsPart?.criticalCves || { count: 0, cves: [] };
  const advisories = advPart?.alerts || [];
  const secnews = newsPart?.secnews || { items: [] };
  const breaches = newsPart?.breaches || { stories: [], victims: [] };

  // Unified items list used by /api/rss and flash banner
  const items = [];
  for (const v of kev.vulnerabilities.slice(0, 40)) {
    items.push({
      kind: "kev",
      id: v.cveID,
      source: (v.kevSources || ["CISA KEV"]).join(", "),
      vendor: v.vendor || v.vendorProject || "",
      product: v.product || "",
      title: `${v.cveID} — ${v.vendorProject} ${v.product}: ${v.vulnerabilityName}`,
      summary: v.shortDescription || "",
      cvssScore: 0,
      epss: v.epss,
      epssPct: v.epssPct || "",
      inKev: true,
      publishedAt: v.publishedAt,
      url: v.url,
      isBrowser: Boolean(v.isBrowser)
    });
  }
  for (const a of advisories.slice(0, 45)) {
    items.push({
      kind: a.advisoryKind === "vendor" ? "vendor" : "cert",
      id: a.cveID || a.id,
      source: a.advisorySource,
      vendor: a.vendor || a.vendorProject || "",
      product: a.product || "",
      title: a.title,
      summary: a.summary || "",
      cvssScore: a.cvssScore || 0,
      epss: null,
      epssPct: "",
      inKev: false,
      publishedAt: a.publishedAt,
      url: a.url,
      isBrowser: Boolean(a.isBrowser)
    });
  }
  for (const c of criticalCves.cves.slice(0, 60)) {
    items.push({
      kind: "cve",
      id: c.cveID,
      source: c.source || "NVD",
      vendor: c.vendor || "",
      product: c.product || "",
      title: `${c.cveID} (CVSS ${Number(c.cvssScore).toFixed(1)})`,
      summary: c.summary || "",
      cvssScore: c.cvssScore,
      epss: c.epss,
      epssPct: c.epssPct || "",
      inKev: Boolean(c.inKev),
      publishedAt: c.publishedAt,
      url: c.advisoryUrl || c.url,
      isBrowser: Boolean(c.isBrowser || isBrowserText(c.summary))
    });
  }

  items.sort((a, b) => String(b.publishedAt || "").localeCompare(String(a.publishedAt || "")));

  const snapshot = {
    schemaVersion: 2,
    generatedAt: new Date().toISOString(),
    batches: {
      vulnsAt: vulnsPart?.updatedAt || "",
      advisoriesAt: advPart?.updatedAt || "",
      newsAt: newsPart?.updatedAt || ""
    },
    kev,
    criticalCves,
    advisories,
    secnews,
    breaches,
    items: items.slice(0, 150)
  };

  await kvPutJson(env, KV_SNAPSHOT, snapshot);
  await deleteSharedCache(RADAR_CACHE_KEY, env);
  return snapshot;
}

export async function getRadarSnapshot(env, ctx = null, { allowBootstrap = true } = {}) {
  const existing = await kvGetJson(env, KV_SNAPSHOT);
  if (existing && existing.schemaVersion === 2) {
    return existing;
  }
  if (allowBootstrap) {
    // First visit after 1-click deploy before cron fires: run fast Batch A subset
    return await runRadarBatchVulns(env, { bootstrapOnly: true });
  }
  return {
    schemaVersion: 2,
    generatedAt: new Date().toISOString(),
    batches: { vulnsAt: "", advisoriesAt: "", newsAt: "" },
    kev: { catalogVersion: "", dateReleased: "", totalCount: 0, cutoff48h: "", vulnerabilities: [] },
    criticalCves: { count: 0, cves: [] },
    advisories: [],
    secnews: { items: [] },
    breaches: { stories: [], victims: [] },
    items: []
  };
}

export async function handleScheduledCron(cronExpr, env) {
  if (cronExpr === "0,30 * * * *") {
    return await runRadarBatchVulns(env);
  }
  if (cronExpr === "5,35 * * * *") {
    return await runRadarBatchAdvisories(env);
  }
  if (cronExpr === "10,40 * * * *") {
    return await runRadarBatchNews(env);
  }
  // Fallback: run core vulns batch
  return await runRadarBatchVulns(env);
}
