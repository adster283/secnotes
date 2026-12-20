/**
 * Live On-Demand Threat Intel, CVE Deep-Dive & Cert Recon Handlers
 *
 * Security guarantees:
 * - Every upstream call goes through safeFetch() with hardcoded host allowlist & AbortController timeout.
 * - ALL authenticated calls (OTX, ThreatFox, URLhaus, MalwareBazaar, VirusTotal, AbuseIPDB, IPinfo, MetaDefender)
 *   enforce authenticated: true -> redirect: "manual", preventing API-key leaks on 3xx redirects.
 * - Zero raw upstream error bodies or headers are ever echoed to callers.
 * - Cert recon HTTPS probe uses strict publicDomainProbe validation (no private/loopback/reserved hosts, no redirects, no auth headers).
 */

import {
  CVE_RE,
  DEFAULT_UPSTREAM_TIMEOUT_MS,
  DOMAIN_RE,
  IPV4_RE,
  IPV6_RE,
  MD5_RE,
  SHA1_RE,
  SHA256_RE,
  isPrivateIp,
  isValidPublicDomain,
  safeFetch,
  safeFetchJson,
  sha256Hex
} from "./security.js";

const POPULAR_DOMAINS = new Set([
  "google.com", "youtube.com", "facebook.com", "microsoft.com", "apple.com",
  "amazon.com", "cloudflare.com", "github.com", "githubusercontent.com",
  "linkedin.com", "wikipedia.org", "reddit.com", "instagram.com", "whatsapp.com",
  "netflix.com", "office.com", "office365.com", "live.com", "outlook.com",
  "microsoftonline.com", "windows.net", "azure.com", "amazonaws.com",
  "cloudfront.net", "akamai.net", "akamaiedge.net", "fastly.net", "googleapis.com",
  "gstatic.com", "googlevideo.com", "gmail.com", "yahoo.com", "bing.com",
  "x.com", "twitter.com", "tiktok.com", "zoom.us", "slack.com", "discord.com",
  "dropbox.com", "salesforce.com", "adobe.com", "oracle.com", "cisco.com",
  "okta.com", "atlassian.com", "stripe.com", "paypal.com", "shopify.com",
  "mozilla.org", "wordpress.org", "npmjs.org", "pypi.org", "docker.com",
  "ubuntu.com", "debian.org", "redhat.com", "nist.gov", "cisa.gov", "govt.nz",
  "trademe.co.nz", "stuff.co.nz", "nzherald.co.nz", "xero.com", "spark.co.nz"
]);

const ABUSEIPDB_CATEGORIES = {
  3: "Fraud Orders", 4: "DDoS Attack", 5: "FTP Brute-Force", 6: "Ping of Death",
  7: "Phishing", 8: "Fraud VoIP", 9: "Open Proxy", 10: "Web Spam", 11: "Email Spam",
  12: "Blog Spam", 13: "VPN IP", 14: "Port Scan", 15: "Hacking", 16: "SQL Injection",
  17: "Spoofing", 18: "Brute-Force", 19: "Bad Web Bot", 20: "Exploited Host",
  21: "Web App Attack", 22: "SSH", 23: "IoT Targeted"
};

function toBase64UrlNoPad(str) {
  const bytes = new TextEncoder().encode(str);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function getRegistrableDomain(domain) {
  const parts = domain.toLowerCase().split(".").filter(Boolean);
  if (parts.length <= 2) return parts.join(".");
  const multiTlds = new Set(["co.nz", "org.nz", "govt.nz", "net.nz", "ac.nz", "co.uk", "org.uk", "gov.uk", "com.au", "net.au", "org.au", "gov.au", "co.jp", "com.br"]);
  const last2 = parts.slice(-2).join(".");
  if (multiTlds.has(last2) && parts.length >= 3) return parts.slice(-3).join(".");
  return last2;
}

function countryFlag(code) {
  if (!code || !/^[A-Z]{2}$/i.test(code)) return "";
  const upper = code.toUpperCase();
  return String.fromCodePoint(...[...upper].map((c) => 0x1f1e6 + c.charCodeAt(0) - 65));
}

function normalizeIsoUtc(ts) {
  const raw = String(ts || "").trim();
  if (!raw) return "";
  if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/.test(raw) && !/(Z|[+-]\d{2}:?\d{2})$/i.test(raw)) {
    return `${raw}Z`;
  }
  return raw;
}

function humanizeCpeToken(s) {
  return String(s || "").replace(/\\(.)/g, "$1").replace(/_/g, " ").trim();
}

function safeStatusNote(provider, status) {
  if (status === 429) return `${provider} rate limit hit — open directly or rely on backup feeds.`;
  if (status === 0) return `${provider} request timed out or was blocked.`;
  return `${provider} temporarily unavailable.`;
}

// ============================================================================
// CVE -> IOCs (OTX + ThreatFox, on-demand only)
// ============================================================================

async function queryOtxCve(cve, apiKey) {
  const ips = new Set();
  const domains = new Set();
  const hashes = new Set();
  const adversaries = new Set();
  const malware = new Set();
  const attackIds = new Set();
  const pulseSummaries = [];

  if (!apiKey) {
    return { source: "AlienVault OTX", status: "unconfigured", ips, domains, hashes, adversaries, malware, attackIds, pulseSummaries, pulseCount: 0 };
  }

  const headers = { "X-OTX-API-KEY": apiKey, "Accept": "application/json" };
  const general = await safeFetchJson(
    `https://otx.alienvault.com/api/v1/indicators/cve/${encodeURIComponent(cve)}/general`,
    { headers },
    { timeoutMs: DEFAULT_UPSTREAM_TIMEOUT_MS, authenticated: true }
  );

  if (!general.ok || !general.data) {
    return { source: "AlienVault OTX", status: "degraded", ips, domains, hashes, adversaries, malware, attackIds, pulseSummaries, pulseCount: 0 };
  }

  const rawPulses = general.data?.pulse_info?.pulses;
  const pulseCount = Number(general.data?.pulse_info?.count || (Array.isArray(rawPulses) ? rawPulses.length : 0));
  const pulses = Array.isArray(rawPulses) ? rawPulses.slice(0, 6) : [];

  for (const p of pulses) {
    if (!p || typeof p !== "object") continue;
    if (p.adversary && typeof p.adversary === "string" && p.adversary.trim()) adversaries.add(p.adversary.trim());
    if (Array.isArray(p.malware_families)) {
      for (const mf of p.malware_families) {
        const name = typeof mf === "string" ? mf : (mf?.display_name || mf?.id || "");
        if (name && String(name).trim()) malware.add(String(name).trim());
      }
    }
    if (Array.isArray(p.attack_ids)) {
      for (const aid of p.attack_ids) {
        const id = typeof aid === "string" ? aid : (aid?.id || aid?.display_name || "");
        if (id && /^T\d{4}/i.test(String(id).trim())) attackIds.add(String(id).trim().toUpperCase());
      }
    }
    if (p.id && p.name) {
      pulseSummaries.push({
        id: String(p.id),
        name: String(p.name).trim(),
        url: `https://otx.alienvault.com/pulse/${encodeURIComponent(String(p.id))}`,
        adversary: p.adversary ? String(p.adversary).trim() : "",
        created: p.created ? String(p.created).slice(0, 10) : ""
      });
    }
  }

  if (pulses.length > 0) {
    const pulseResults = await Promise.allSettled(
      pulses.slice(0, 5).map((p) =>
        p && p.id && /^[a-f0-9]+$/i.test(String(p.id))
          ? safeFetchJson(
              `https://otx.alienvault.com/api/v1/pulses/${encodeURIComponent(p.id)}/indicators?limit=40`,
              { headers },
              { timeoutMs: 5000, authenticated: true }
            )
          : Promise.resolve({ ok: false, data: null })
      )
    );

    for (const r of pulseResults) {
      if (r.status !== "fulfilled" || !r.value?.ok || !Array.isArray(r.value.data?.results)) continue;
      for (const ind of r.value.data.results) {
        if (!ind || typeof ind.indicator !== "string") continue;
        const val = ind.indicator.trim();
        if (!val) continue;
        if (ind.type === "IPv4") ips.add(val);
        else if (ind.type === "domain" || ind.type === "hostname" || ind.type === "URL") domains.add(val);
        else if (ind.type === "FileHash-SHA256" || ind.type === "FileHash-SHA1" || ind.type === "FileHash-MD5") hashes.add(val.toLowerCase());
      }
    }
  }

  return { source: "AlienVault OTX (Live)", status: "ok", ips, domains, hashes, adversaries, malware, attackIds, pulseSummaries, pulseCount };
}

async function queryThreatFoxCve(cve, authKey) {
  const ips = new Set();
  const domains = new Set();
  const hashes = new Set();
  const malware = new Set();

  if (!authKey) {
    return { source: "ThreatFox", status: "unconfigured", ips, domains, hashes, malware };
  }

  const tf = await safeFetchJson(
    "https://threatfox-api.abuse.ch/api/v1/",
    {
      method: "POST",
      headers: { "Auth-Key": authKey, "Content-Type": "application/json", "Accept": "application/json" },
      body: JSON.stringify({ query: "taginfo", tag: cve, limit: 40 })
    },
    { timeoutMs: DEFAULT_UPSTREAM_TIMEOUT_MS, authenticated: true }
  );

  if (!tf.ok || !tf.data) return { source: "ThreatFox", status: "degraded", ips, domains, hashes, malware };
  if (tf.data.query_status && tf.data.query_status !== "ok" && tf.data.query_status !== "no_result") {
    return { source: "ThreatFox", status: "degraded", ips, domains, hashes, malware };
  }

  const rows = Array.isArray(tf.data.data) ? tf.data.data : [];
  for (const row of rows) {
    if (!row || typeof row.ioc !== "string") continue;
    const rawIoc = row.ioc.trim();
    if (!rawIoc) continue;
    if (row.malware_printable && row.malware_printable !== "Unknown malware") malware.add(String(row.malware_printable).trim());
    if (row.ioc_type === "ip:port" || row.ioc_type === "ip") ips.add(rawIoc.split(":")[0]);
    else if (row.ioc_type === "domain" || row.ioc_type === "url") domains.add(rawIoc);
    else if (row.ioc_type === "sha256_hash" || row.ioc_type === "sha1_hash" || row.ioc_type === "md5_hash") hashes.add(rawIoc.toLowerCase());
  }

  return { source: "ThreatFox (Live)", status: "ok", ips, domains, hashes, malware };
}

export async function handleCveIocs(rawCve, env = {}) {
  const upper = String(rawCve || "").trim().toUpperCase();
  if (!CVE_RE.test(upper)) {
    return { status: 400, body: { error: "Invalid CVE format", ips: [], domains: [], hashes: [], sources: [] } };
  }
  const [otxSettled, tfSettled] = await Promise.allSettled([
    queryOtxCve(upper, env.OTX_API_KEY),
    queryThreatFoxCve(upper, env.ABUSECH_AUTH_KEY)
  ]);

  const ips = new Set();
  const domains = new Set();
  const hashes = new Set();
  const sources = [];
  const degraded = [];

  for (const settled of [otxSettled, tfSettled]) {
    if (settled.status !== "fulfilled" || !settled.value) {
      degraded.push("upstream-error");
      continue;
    }
    const r = settled.value;
    if (r.status === "degraded") {
      degraded.push(r.source);
      continue;
    }
    r.ips.forEach((v) => ips.add(v));
    r.domains.forEach((v) => domains.add(v));
    r.hashes.forEach((v) => hashes.add(v));
    if (r.status === "ok" && (r.ips.size || r.domains.size || r.hashes.size)) sources.push(r.source);
  }

  return {
    status: 200,
    body: {
      cve: upper,
      sources,
      degraded,
      ips: Array.from(ips).slice(0, 40),
      domains: Array.from(domains).slice(0, 40),
      hashes: Array.from(hashes).slice(0, 40)
    }
  };
}

// ============================================================================
// Shared Helpers for /api/intel
// ============================================================================

async function dohQuery(name, type) {
  const res = await safeFetchJson(
    `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`,
    { headers: { "Accept": "application/dns-json" } },
    { timeoutMs: 4000, authenticated: false }
  );
  if (!res.ok || !res.data || !Array.isArray(res.data.Answer)) return [];
  return res.data.Answer.map((a) => String(a.data || "").replace(/^"|"$/g, "").trim()).filter(Boolean);
}

function extractVcardField(entity, fieldName) {
  if (!entity || !Array.isArray(entity.vcardArray) || !Array.isArray(entity.vcardArray[1])) return "";
  for (const row of entity.vcardArray[1]) {
    if (Array.isArray(row) && row[0] === fieldName && typeof row[3] === "string") return row[3].trim();
  }
  return "";
}

function parseRdapSummary(rdap, isIp) {
  if (!rdap || typeof rdap !== "object") return null;
  const events = Array.isArray(rdap.events) ? rdap.events : [];
  const findEvent = (action) => {
    const e = events.find((ev) => ev && String(ev.eventAction || "").toLowerCase() === action);
    return e && e.eventDate ? String(e.eventDate) : "";
  };

  let registrar = "";
  let orgName = rdap.name || "";
  let abuseEmail = "";
  for (const ent of (Array.isArray(rdap.entities) ? rdap.entities : [])) {
    const roles = Array.isArray(ent.roles) ? ent.roles.map((r) => String(r).toLowerCase()) : [];
    const fn = extractVcardField(ent, "fn");
    const email = extractVcardField(ent, "email");
    if (roles.includes("registrar") && fn && !registrar) registrar = fn;
    if ((roles.includes("registrant") || roles.includes("administrative") || roles.includes("technical")) && fn && !orgName) orgName = fn;
    if (roles.includes("abuse") && email && !abuseEmail) abuseEmail = email;
    if (Array.isArray(ent.entities)) {
      for (const sub of ent.entities) {
        const subRoles = Array.isArray(sub.roles) ? sub.roles.map((r) => String(r).toLowerCase()) : [];
        const subEmail = extractVcardField(sub, "email");
        if (subRoles.includes("abuse") && subEmail && !abuseEmail) abuseEmail = subEmail;
      }
    }
  }

  const created = findEvent("registration");
  const expires = findEvent("expiration");
  const updated = findEvent("last changed");
  let ageDays = null;
  if (created) {
    const ts = Date.parse(created);
    if (!Number.isNaN(ts)) ageDays = Math.max(0, Math.floor((Date.now() - ts) / 86400000));
  }

  const cidr = Array.isArray(rdap.cidr0_cidrs) && rdap.cidr0_cidrs[0]
    ? `${rdap.cidr0_cidrs[0].v4prefix || rdap.cidr0_cidrs[0].v6prefix || ""}/${rdap.cidr0_cidrs[0].length ?? ""}`
    : (rdap.startAddress && rdap.endAddress ? `${rdap.startAddress} - ${rdap.endAddress}` : "");

  return {
    name: orgName || "",
    registrar,
    country: rdap.country ? String(rdap.country).toUpperCase() : "",
    handle: rdap.handle || "",
    cidr: isIp ? cidr : "",
    created,
    expires,
    updated,
    ageDays,
    abuseEmail,
    status: Array.isArray(rdap.status) ? rdap.status.slice(0, 6) : [],
    nameservers: Array.isArray(rdap.nameservers)
      ? rdap.nameservers.map((n) => n && n.ldhName).filter(Boolean).slice(0, 6)
      : []
  };
}

function hashPrefixQuery(hash) {
  const h = String(hash || "").trim().toLowerCase();
  if (h.length === 64) return `sha256:${h}`;
  if (h.length === 40) return `sha1:${h}`;
  if (h.length === 32) return `md5:${h}`;
  return h;
}

async function buildExternalTriageLinks(type, indicator, hostname = "") {
  const enc = encodeURIComponent(indicator);
  const host = hostname || indicator;
  const encHost = encodeURIComponent(host);
  if (type === "hash") {
    const mbQ = encodeURIComponent(hashPrefixQuery(indicator));
    return [
      { id: "virustotal", name: "VirusTotal", url: `https://www.virustotal.com/gui/file/${enc}`, kind: "Multi-AV" },
      { id: "malwarebazaar", name: "MalwareBazaar", url: `https://bazaar.abuse.ch/browse.php?search=${mbQ}`, kind: "Samples" },
      { id: "metadefender", name: "MetaDefender", url: `https://metadefender.opswat.com/results/file/${enc}/hash/overview`, kind: "Multi-AV" },
      { id: "joesandbox", name: "Joe Sandbox", url: `https://www.joesandbox.com/search?q=${enc}`, kind: "Sandbox" },
      { id: "hybridanalysis", name: "Hybrid Analysis", url: `https://www.hybrid-analysis.com/search?query=${enc}`, kind: "Sandbox" },
      { id: "anyrun", name: "ANY.RUN", url: `https://app.any.run/submissions/?query=${encodeURIComponent(`#filehash:${indicator}`)}`, kind: "Sandbox" },
      { id: "otx", name: "AlienVault OTX", url: `https://otx.alienvault.com/indicator/file/${enc}`, kind: "Threat Intel" }
    ];
  }
  if (type === "ip") {
    const otxType = String(indicator).includes(":") ? "IPv6" : "IPv4";
    return [
      { id: "ipinfo", name: "IPinfo", url: `https://ipinfo.io/${enc}`, kind: "Geo / ASN" },
      { id: "abuseipdb", name: "AbuseIPDB", url: `https://www.abuseipdb.com/check/${enc}`, kind: "Reputation" },
      { id: "virustotal", name: "VirusTotal", url: `https://www.virustotal.com/gui/ip-address/${enc}`, kind: "Multi-Engine" },
      { id: "greynoise", name: "GreyNoise", url: `https://viz.greynoise.io/ip/${enc}`, kind: "Scanner / RIOT" },
      { id: "shodan", name: "Shodan", url: `https://www.shodan.io/host/${enc}`, kind: "Ports / CVEs" },
      { id: "urlscan", name: "URLScan.io", url: `https://urlscan.io/search/#ip:${enc}`, kind: "Web Scans" },
      { id: "talos", name: "Cisco Talos", url: `https://talosintelligence.com/reputation_center/lookup?search=${enc}`, kind: "Reputation" },
      { id: "otx", name: "AlienVault OTX", url: `https://otx.alienvault.com/indicator/${otxType}/${enc}`, kind: "Threat Intel" }
    ];
  }
  let vtUrl = `https://www.virustotal.com/gui/domain/${encHost}`;
  if (type === "url") {
    try {
      const urlHash = await sha256Hex(indicator);
      if (urlHash) vtUrl = `https://www.virustotal.com/gui/url/${urlHash}`;
    } catch {}
  }
  return [
    { id: "virustotal", name: "VirusTotal", url: vtUrl, kind: "Multi-Engine" },
    { id: "urlscan", name: "URLScan.io", url: `https://urlscan.io/search/#domain:${encHost}`, kind: "Screenshots" },
    { id: "otx", name: "AlienVault OTX", url: `https://otx.alienvault.com/indicator/domain/${encHost}`, kind: "Threat Intel" },
    { id: "urlhaus", name: "URLhaus", url: `https://urlhaus.abuse.ch/browse.php?search=${encHost}`, kind: "Malware URLs" },
    { id: "shodan", name: "Shodan", url: `https://www.shodan.io/search?query=${encodeURIComponent(`hostname:${host}`)}`, kind: "Exposed Hosts" },
    { id: "talos", name: "Cisco Talos", url: `https://talosintelligence.com/reputation_center/lookup?search=${encHost}`, kind: "Reputation" },
    { id: "crtsh", name: "crt.sh CT", url: `https://crt.sh/?q=${encHost}`, kind: "Certificates" }
  ];
}

async function queryVirusTotal(type, indicator, apiKey) {
  let fallbackUrl = `https://www.virustotal.com/gui/domain/${encodeURIComponent(indicator)}`;
  if (type === "hash") {
    fallbackUrl = `https://www.virustotal.com/gui/file/${encodeURIComponent(indicator)}`;
  } else if (type === "ip") {
    fallbackUrl = `https://www.virustotal.com/gui/ip-address/${encodeURIComponent(indicator)}`;
  } else if (type === "url") {
    try {
      const urlHash = await sha256Hex(indicator);
      if (urlHash) fallbackUrl = `https://www.virustotal.com/gui/url/${urlHash}`;
    } catch {}
  }

  if (!apiKey) return { status: "unconfigured", data: null, fallbackUrl, note: "Add VIRUSTOTAL_API_KEY secret for live multi-AV stats." };

  let endpoint = "";
  if (type === "ip") endpoint = `https://www.virustotal.com/api/v3/ip_addresses/${encodeURIComponent(indicator)}`;
  else if (type === "domain") endpoint = `https://www.virustotal.com/api/v3/domains/${encodeURIComponent(indicator)}`;
  else if (type === "hash") endpoint = `https://www.virustotal.com/api/v3/files/${encodeURIComponent(indicator)}`;
  else if (type === "url") endpoint = `https://www.virustotal.com/api/v3/urls/${toBase64UrlNoPad(indicator)}`;
  else return { status: "degraded", data: null, fallbackUrl, note: "Unsupported indicator type." };

  const res = await safeFetchJson(
    endpoint,
    { headers: { "x-apikey": apiKey, "Accept": "application/json" } },
    { timeoutMs: DEFAULT_UPSTREAM_TIMEOUT_MS, authenticated: true }
  );

  if (res.status === 429) return { status: "rate_limited", data: null, fallbackUrl, note: safeStatusNote("VirusTotal", 429) };
  if (res.status === 404) return { status: "not_found", data: null, fallbackUrl, note: "Not yet observed in VirusTotal." };
  if (!res.ok || !res.data?.data?.attributes) return { status: "degraded", data: null, fallbackUrl, note: safeStatusNote("VirusTotal", res.status) };

  const a = res.data.data.attributes;
  const stats = a.last_analysis_stats || {};
  const malicious = Number(stats.malicious || 0);
  const suspicious = Number(stats.suspicious || 0);
  const harmless = Number(stats.harmless || 0);
  const undetected = Number(stats.undetected || 0);
  const totalEngines = malicious + suspicious + harmless + undetected;

  const flaggedEngines = [];
  if (a.last_analysis_results && typeof a.last_analysis_results === "object") {
    for (const [eng, val] of Object.entries(a.last_analysis_results)) {
      if (val && (val.category === "malicious" || val.category === "suspicious") && val.result) {
        flaggedEngines.push({ engine: eng, category: val.category, result: String(val.result) });
      }
      if (flaggedEngines.length >= 12) break;
    }
  }

  return {
    status: "ok",
    fallbackUrl,
    note: "",
    data: {
      malicious,
      suspicious,
      harmless,
      undetected,
      totalEngines,
      reputation: typeof a.reputation === "number" ? a.reputation : null,
      popularLabel: a.popular_threat_classification?.suggested_threat_label || "",
      categories: a.categories && typeof a.categories === "object" ? Array.from(new Set(Object.values(a.categories).map((v) => String(v)))).slice(0, 6) : [],
      tags: Array.isArray(a.tags) ? a.tags.slice(0, 10) : [],
      asOwner: a.as_owner || "",
      asn: a.asn ? `AS${a.asn}` : "",
      country: a.country || "",
      meaningfulName: a.meaningful_name || "",
      names: Array.isArray(a.names) ? a.names.slice(0, 6) : [],
      fileType: a.type_description || a.magic || "",
      fileSize: typeof a.size === "number" ? a.size : null,
      sha256: a.sha256 || "",
      sha1: a.sha1 || "",
      md5: a.md5 || "",
      signer: a.signature_info?.product || a.signature_info?.signers || "",
      firstSeen: a.first_submission_date ? new Date(a.first_submission_date * 1000).toISOString().slice(0, 10) : "",
      lastAnalysis: a.last_analysis_date ? new Date(a.last_analysis_date * 1000).toISOString().slice(0, 10) : "",
      flaggedEngines,
      guiUrl: fallbackUrl
    }
  };
}

async function queryAbuseIpdb(ip, apiKey) {
  const fallbackUrl = `https://www.abuseipdb.com/check/${encodeURIComponent(ip)}`;
  if (!apiKey) return { status: "unconfigured", data: null, fallbackUrl, note: "Add ABUSEIPDB_API_KEY secret for IP abuse confidence." };

  const res = await safeFetchJson(
    `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=90&verbose`,
    { headers: { "Key": apiKey, "Accept": "application/json" } },
    { timeoutMs: DEFAULT_UPSTREAM_TIMEOUT_MS, authenticated: true }
  );

  if (res.status === 429) return { status: "rate_limited", data: null, fallbackUrl, note: safeStatusNote("AbuseIPDB", 429) };
  if (!res.ok || !res.data?.data) return { status: "degraded", data: null, fallbackUrl, note: safeStatusNote("AbuseIPDB", res.status) };

  const d = res.data.data;
  const catCounts = new Map();
  if (Array.isArray(d.reports)) {
    for (const rep of d.reports.slice(0, 50)) {
      if (Array.isArray(rep.categories)) {
        for (const cid of rep.categories) {
          const name = ABUSEIPDB_CATEGORIES[cid] || `Cat ${cid}`;
          catCounts.set(name, (catCounts.get(name) || 0) + 1);
        }
      }
    }
  }
  const topCategories = Array.from(catCounts.entries()).sort((a, b) => b[1] - a[1]).slice(0, 6).map(([name]) => name);

  return {
    status: "ok",
    fallbackUrl,
    note: "",
    data: {
      confidenceScore: Number(d.abuseConfidenceScore || 0),
      totalReports: Number(d.totalReports || 0),
      numDistinctUsers: Number(d.numDistinctUsers || 0),
      usageType: d.usageType || "",
      isp: d.isp || "",
      domain: d.domain || "",
      countryCode: d.countryCode || "",
      isTor: Boolean(d.isTor),
      isWhitelisted: Boolean(d.isWhitelisted),
      lastReportedAt: d.lastReportedAt || "",
      categories: topCategories,
      guiUrl: fallbackUrl
    }
  };
}

async function queryIpGeoAsn(ip, ipinfoToken) {
  const fallbackUrl = `https://ipinfo.io/${encodeURIComponent(ip)}`;
  let ipinfoStatus = ipinfoToken ? "degraded" : "unconfigured";
  let ipinfoNote = ipinfoToken ? "" : "IPINFO_TOKEN not configured — used free ipwho.is fallback automatically.";

  if (ipinfoToken) {
    const std = await safeFetchJson(
      `https://ipinfo.io/${encodeURIComponent(ip)}/json?token=${encodeURIComponent(ipinfoToken)}`,
      { headers: { "Accept": "application/json" } },
      { timeoutMs: 4500, authenticated: true }
    );
    if (std.ok && std.data && !std.data.bogon && (std.data.country || std.data.org)) {
      const d = std.data;
      const orgStr = String(d.org || "");
      const asnMatch = orgStr.match(/^(AS\d+)\s*(.*)$/i);
      return {
        status: "ok",
        fallbackUrl,
        note: "",
        data: {
          provider: "IPinfo",
          ip: d.ip || ip,
          country: String(d.country || "").toUpperCase(),
          countryName: "",
          region: d.region || "",
          city: d.city || "",
          asn: asnMatch ? asnMatch[1].toUpperCase() : "",
          org: asnMatch ? (asnMatch[2] || orgStr) : orgStr,
          hostname: d.hostname || "",
          anycast: Boolean(d.anycast),
          privacy: d.privacy && typeof d.privacy === "object"
            ? {
                vpn: Boolean(d.privacy.vpn),
                proxy: Boolean(d.privacy.proxy),
                tor: Boolean(d.privacy.tor),
                relay: Boolean(d.privacy.relay),
                hosting: Boolean(d.privacy.hosting),
                service: d.privacy.service || ""
              }
            : null,
          fallbackUsed: false
        }
      };
    }
    if (std.status === 429) {
      ipinfoStatus = "rate_limited";
      ipinfoNote = "IPinfo rate limit hit — fell back to free ipwho.is automatically.";
    } else {
      const lite = await safeFetchJson(
        `https://api.ipinfo.io/lite/${encodeURIComponent(ip)}?token=${encodeURIComponent(ipinfoToken)}`,
        { headers: { "Accept": "application/json" } },
        { timeoutMs: 4500, authenticated: true }
      );
      if (lite.ok && lite.data && (lite.data.country_code || lite.data.asn)) {
        const l = lite.data;
        return {
          status: "ok",
          fallbackUrl,
          note: "",
          data: {
            provider: "IPinfo Lite",
            ip: l.ip || ip,
            country: String(l.country_code || "").toUpperCase(),
            countryName: l.country || "",
            region: "",
            city: "",
            asn: l.asn || "",
            org: l.as_name || "",
            hostname: l.as_domain || "",
            anycast: false,
            privacy: null,
            fallbackUsed: false
          }
        };
      }
      if (lite.status === 429) {
        ipinfoStatus = "rate_limited";
        ipinfoNote = "IPinfo rate limit hit — fell back to free ipwho.is automatically.";
      }
    }
  }

  // Tier 2 Automatic Backup: ipwho.is
  const who = await safeFetchJson(
    `https://ipwho.is/${encodeURIComponent(ip)}`,
    { headers: { "Accept": "application/json" } },
    { timeoutMs: 4500, authenticated: false }
  );
  if (who.ok && who.data && who.data.success !== false) {
    const w = who.data;
    const conn = w.connection || {};
    return {
      status: ipinfoStatus === "rate_limited" ? "rate_limited" : "fallback_used",
      fallbackUrl,
      note: ipinfoNote,
      data: {
        provider: "ipwho.is (Auto Backup)",
        ip: w.ip || ip,
        country: String(w.country_code || "").toUpperCase(),
        countryName: w.country || "",
        region: w.region || "",
        city: w.city || "",
        asn: conn.asn ? `AS${conn.asn}` : "",
        org: conn.org || conn.isp || "",
        hostname: conn.domain || "",
        anycast: false,
        privacy: null,
        fallbackUsed: true
      }
    };
  }

  return { status: ipinfoStatus, data: null, fallbackUrl, note: ipinfoNote || "Geo/ASN lookup unavailable." };
}

async function queryMetaDefenderHash(hash, apiKey) {
  const fallbackUrl = `https://metadefender.opswat.com/results/file/${encodeURIComponent(hash)}/hash/overview`;
  if (!apiKey) return { status: "unconfigured", data: null, fallbackUrl, note: "Optional backup Multi-AV (add METADEFENDER_API_KEY)." };

  const res = await safeFetchJson(
    `https://api.metadefender.com/v4/hash/${encodeURIComponent(hash)}`,
    { headers: { "apikey": apiKey, "Accept": "application/json" } },
    { timeoutMs: DEFAULT_UPSTREAM_TIMEOUT_MS, authenticated: true }
  );

  if (res.status === 429) return { status: "rate_limited", data: null, fallbackUrl, note: safeStatusNote("MetaDefender", 429) };
  if (res.status === 404) return { status: "not_found", data: null, fallbackUrl, note: "Hash not found in MetaDefender." };
  if (!res.ok || !res.data?.scan_results) return { status: "degraded", data: null, fallbackUrl, note: safeStatusNote("MetaDefender", res.status) };

  const sr = res.data.scan_results;
  const fi = res.data.file_info || {};
  return {
    status: "ok",
    fallbackUrl,
    note: "",
    data: {
      detected: Number(sr.total_detected_avs || 0),
      totalAvs: Number(sr.total_avs || 0),
      threatName: sr.threat_name || "",
      fileType: fi.file_type_description || "",
      fileSize: typeof fi.file_size === "number" ? fi.file_size : null,
      displayName: fi.display_name || "",
      scanTime: sr.start_time ? String(sr.start_time).slice(0, 10) : "",
      guiUrl: fallbackUrl
    }
  };
}

async function queryMalwareBazaarHash(hash, authKey) {
  const fallbackUrl = `https://bazaar.abuse.ch/browse.php?search=${encodeURIComponent(hashPrefixQuery(hash))}`;
  if (!authKey) return { status: "unconfigured", data: null, fallbackUrl, note: "Requires ABUSECH_AUTH_KEY secret." };

  const res = await safeFetchJson(
    "https://mb-api.abuse.ch/api/v1/",
    {
      method: "POST",
      headers: { "Auth-Key": authKey, "Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json" },
      body: `query=get_info&hash=${encodeURIComponent(hash)}`
    },
    { timeoutMs: DEFAULT_UPSTREAM_TIMEOUT_MS, authenticated: true }
  );

  if (res.status === 429) return { status: "rate_limited", data: null, fallbackUrl, note: safeStatusNote("MalwareBazaar", 429) };
  if (!res.ok || !res.data) return { status: "degraded", data: null, fallbackUrl, note: safeStatusNote("MalwareBazaar", res.status) };
  if (res.data.query_status === "hash_not_found" || !Array.isArray(res.data.data) || !res.data.data.length) {
    return { status: "not_found", data: null, fallbackUrl, note: "Not listed in MalwareBazaar." };
  }

  const m = res.data.data[0];
  return {
    status: "ok",
    fallbackUrl,
    note: "",
    data: {
      signature: m.signature || "",
      fileName: m.file_name || "",
      fileType: m.file_type_mime || m.file_type || "",
      fileSize: typeof m.file_size === "number" ? m.file_size : null,
      deliveryMethod: m.delivery_method || "",
      firstSeen: m.first_seen || "",
      lastSeen: m.last_seen || "",
      reporter: m.reporter || "",
      tags: Array.isArray(m.tags) ? m.tags.slice(0, 10) : [],
      sha256: m.sha256_hash || "",
      sha1: m.sha1_hash || "",
      md5: m.md5_hash || "",
      yaraRules: Array.isArray(m.yara_rules) ? m.yara_rules.map((y) => y.rule_name).filter(Boolean).slice(0, 6) : [],
      guiUrl: m.sha256_hash ? `https://bazaar.abuse.ch/sample/${encodeURIComponent(m.sha256_hash)}/` : fallbackUrl
    }
  };
}

async function queryUrlScan(type, value) {
  const field = type === "ip" ? "ip" : "domain";
  const q = `${field}:${value}`;
  const fallbackUrl = `https://urlscan.io/search/#${field}:${encodeURIComponent(value)}`;
  const res = await safeFetchJson(
    `https://urlscan.io/api/v1/search/?q=${encodeURIComponent(q)}&size=5`,
    { headers: { "Accept": "application/json", "User-Agent": "secnotes-soc-worker/2.0" } },
    { timeoutMs: 5000, authenticated: false }
  );
  if (res.status === 429) return { status: "rate_limited", data: null, fallbackUrl, note: safeStatusNote("URLScan.io", 429) };
  if (!res.ok || !res.data) return { status: "degraded", data: null, fallbackUrl, note: "" };

  const rows = Array.isArray(res.data.results) ? res.data.results : [];
  let maliciousCount = 0;
  const recentScans = rows.slice(0, 5).map((r) => {
    const mal = Boolean(r?.verdicts?.overall?.malicious || (r?.verdicts?.overall?.score > 0));
    if (mal) maliciousCount += 1;
    return {
      url: r?.page?.url || r?.task?.url || "",
      domain: r?.page?.domain || "",
      ip: r?.page?.ip || "",
      country: r?.page?.country || "",
      server: r?.page?.server || "",
      title: r?.page?.title || "",
      score: Number(r?.verdicts?.overall?.score || 0),
      malicious: mal,
      time: r?.task?.time ? String(r.task.time).slice(0, 10) : "",
      resultUrl: r?.result ? String(r.result).replace("/api/v1/result/", "/result/") : fallbackUrl
    };
  });
  return { status: "ok", fallbackUrl, note: "", data: { total: Number(res.data.total || rows.length || 0), maliciousCount, recentScans, guiUrl: fallbackUrl } };
}

export function classifyIntelInput(rawQuery) {
  const trimmed = String(rawQuery || "").trim();
  if (!trimmed || trimmed.length > 2048 || /[\r\n\0]/.test(trimmed)) return null;
  const refanged = trimmed
    .replace(/^hxxps:\/\//i, "https://")
    .replace(/^hxxp:\/\//i, "http://")
    .replace(/\[\.\]/g, ".")
    .replace(/\(\.\)/g, ".")
    .replace(/\{\.\}/g, ".");

  const hexOnly = refanged.replace(/\s+/g, "");
  if (SHA256_RE.test(hexOnly)) return { type: "hash", hashAlgo: "SHA-256", query: hexOnly.toLowerCase(), hostname: "" };
  if (SHA1_RE.test(hexOnly)) return { type: "hash", hashAlgo: "SHA-1", query: hexOnly.toLowerCase(), hostname: "" };
  if (MD5_RE.test(hexOnly)) return { type: "hash", hashAlgo: "MD5", query: hexOnly.toLowerCase(), hostname: "" };

  if (/^https?:\/\//i.test(refanged)) {
    try {
      const u = new URL(refanged);
      if (u.username || u.password) return null;
      const host = u.hostname.toLowerCase().replace(/\.$/, "");
      const hasPathOrQuery = (u.pathname && u.pathname !== "/") || Boolean(u.search);
      if (hasPathOrQuery && (isValidPublicDomain(host) || (IPV4_RE.test(host) && !isPrivateIp(host)))) {
        return { type: "url", hashAlgo: "", query: u.href, hostname: host };
      }
      if (IPV4_RE.test(host)) return { type: "ip", hashAlgo: "", query: host, hostname: host };
      if (isValidPublicDomain(host)) return { type: "domain", hashAlgo: "", query: host, hostname: host };
    } catch {
      return null;
    }
  }

  const cleaned = refanged
    .replace(/^https?:\/\//i, "")
    .split("/")[0]
    .split("?")[0]
    .split("#")[0]
    .replace(/:\d+$/, "")
    .replace(/\.$/, "")
    .toLowerCase();

  if (IPV4_RE.test(cleaned)) return { type: "ip", hashAlgo: "", query: cleaned, hostname: cleaned };
  if (IPV6_RE.test(cleaned) && cleaned.includes(":")) return { type: "ip", hashAlgo: "", query: cleaned, hostname: cleaned };
  if (isValidPublicDomain(cleaned)) return { type: "domain", hashAlgo: "", query: cleaned, hostname: cleaned };
  return null;
}

export async function handleIntelLookup(rawQuery, env = {}) {
  const parsed = classifyIntelInput(rawQuery);
  if (!parsed) {
    return { status: 400, body: { error: "Enter a valid public IP address, domain, URL, or MD5 / SHA-1 / SHA-256 file hash." } };
  }

  const { type, hashAlgo, query: cleaned, hostname } = parsed;
  const externalLinks = await buildExternalTriageLinks(type, cleaned, hostname);

  if (type === "ip" && isPrivateIp(cleaned)) {
    return {
      status: 200,
      body: {
        query: cleaned,
        type: "ip",
        private: true,
        tags: [{ label: "🏠 Private / RFC1918 IP", tone: "cyan", detail: "Internal or reserved address — no external lookup was performed." }],
        sources: [],
        degraded: [],
        sourceStatus: {},
        externalLinks
      }
    };
  }

  const otxHeaders = env.OTX_API_KEY ? { "X-OTX-API-KEY": env.OTX_API_KEY, "Accept": "application/json" } : null;
  const abuseHeaders = env.ABUSECH_AUTH_KEY ? { "Auth-Key": env.ABUSECH_AUTH_KEY, "Accept": "application/json" } : null;

  if (type === "hash") {
    const [vtRes, mdRes, mbRes, tfRes, otxRes] = await Promise.all([
      queryVirusTotal("hash", cleaned, env.VIRUSTOTAL_API_KEY),
      queryMetaDefenderHash(cleaned, env.METADEFENDER_API_KEY),
      queryMalwareBazaarHash(cleaned, env.ABUSECH_AUTH_KEY),
      abuseHeaders
        ? safeFetchJson("https://threatfox-api.abuse.ch/api/v1/", {
            method: "POST",
            headers: { ...abuseHeaders, "Content-Type": "application/json" },
            body: JSON.stringify({ query: "search_hash", hash: cleaned })
          }, { timeoutMs: DEFAULT_UPSTREAM_TIMEOUT_MS, authenticated: true })
        : Promise.resolve({ ok: false, skipped: true, data: null }),
      otxHeaders
        ? safeFetchJson(`https://otx.alienvault.com/api/v1/indicators/file/${encodeURIComponent(cleaned)}/general`, { headers: otxHeaders }, { timeoutMs: DEFAULT_UPSTREAM_TIMEOUT_MS, authenticated: true })
        : Promise.resolve({ ok: false, skipped: true, data: null })
    ]);

    const sources = [];
    const degraded = [];
    const tags = [];
    const sourceStatus = {
      virustotal: { name: "VirusTotal", status: vtRes.status, note: vtRes.note, fallbackUrl: vtRes.fallbackUrl },
      metadefender: { name: "OPSWAT MetaDefender", status: mdRes.status, note: mdRes.note, fallbackUrl: mdRes.fallbackUrl },
      malwarebazaar: { name: "MalwareBazaar", status: mbRes.status, note: mbRes.note, fallbackUrl: mbRes.fallbackUrl }
    };

    if (vtRes.status === "ok") sources.push("VirusTotal");
    else if (vtRes.status === "rate_limited" || vtRes.status === "degraded") degraded.push(vtRes.status === "rate_limited" ? "VirusTotal (429)" : "VirusTotal");

    if (mdRes.status === "ok") sources.push("OPSWAT MetaDefender");
    else if (mdRes.status === "rate_limited" || mdRes.status === "degraded") degraded.push(mdRes.status === "rate_limited" ? "MetaDefender (429)" : "MetaDefender");

    if (mbRes.status === "ok" || mbRes.status === "not_found") sources.push("MalwareBazaar");
    else if (mbRes.status === "rate_limited" || mbRes.status === "degraded") degraded.push("MalwareBazaar");

    let tfMatches = [];
    if (tfRes?.ok && tfRes.data) {
      sources.push("ThreatFox");
      sourceStatus.threatfox = { name: "ThreatFox", status: "ok", note: "", fallbackUrl: `https://threatfox.abuse.ch/browse.php?search=${encodeURIComponent(cleaned)}` };
      if (Array.isArray(tfRes.data.data)) {
        tfMatches = tfRes.data.data.slice(0, 8).map((row) => ({
          ioc: row.ioc || "",
          malware: row.malware_printable || row.malware || "",
          threatType: row.threat_type || "",
          confidence: row.confidence_level ?? null,
          firstSeen: row.first_seen || "",
          tags: Array.isArray(row.tags) ? row.tags.slice(0, 4) : []
        }));
      }
    } else if (!tfRes?.skipped) {
      degraded.push("ThreatFox");
      sourceStatus.threatfox = { name: "ThreatFox", status: tfRes?.status === 429 ? "rate_limited" : "degraded", note: safeStatusNote("ThreatFox", tfRes?.status), fallbackUrl: `https://threatfox.abuse.ch/browse.php?search=${encodeURIComponent(cleaned)}` };
    }

    let otxSummary = null;
    if (otxRes?.ok && otxRes.data) {
      sources.push("AlienVault OTX");
      sourceStatus.otx = { name: "AlienVault OTX", status: "ok", note: "", fallbackUrl: `https://otx.alienvault.com/indicator/file/${encodeURIComponent(cleaned)}` };
      const pulseCount = Number(otxRes.data?.pulse_info?.count || 0);
      const pulses = Array.isArray(otxRes.data?.pulse_info?.pulses)
        ? otxRes.data.pulse_info.pulses.slice(0, 6).map((p) => ({ name: p.name || "", tags: Array.isArray(p.tags) ? p.tags.slice(0, 5) : [], modified: p.modified || "" }))
        : [];
      otxSummary = { pulseCount, pulses, validations: [] };
    } else if (!otxRes?.skipped) {
      degraded.push("AlienVault OTX");
      sourceStatus.otx = { name: "AlienVault OTX", status: otxRes?.status === 429 ? "rate_limited" : "degraded", note: safeStatusNote("AlienVault OTX", otxRes?.status), fallbackUrl: `https://otx.alienvault.com/indicator/file/${encodeURIComponent(cleaned)}` };
    }

    tags.push({ label: `🔑 ${hashAlgo} Hash`, tone: "cyan", detail: "File hash lookup — raw file never leaves your browser" });
    if (vtRes.data) {
      const v = vtRes.data;
      if (v.malicious >= 5) tags.push({ label: `🔴 VirusTotal ${v.malicious}/${v.totalEngines} Malicious`, tone: "danger", detail: v.popularLabel || "High multi-AV detection consensus" });
      else if (v.malicious > 0 || v.suspicious > 0) tags.push({ label: `🟠 VirusTotal ${v.malicious} Mal / ${v.suspicious} Susp`, tone: "warn", detail: v.popularLabel || "Partial AV detections" });
      else tags.push({ label: `🟢 VirusTotal 0/${v.totalEngines} Clean`, tone: "ok", detail: "Zero AV detections on VirusTotal" });
      if (v.popularLabel) tags.push({ label: `🦠 ${v.popularLabel}`, tone: "danger", detail: "VirusTotal threat label" });
      if (v.signer) tags.push({ label: `✍ Signed: ${String(v.signer).slice(0, 40)}`, tone: "muted", detail: "Code signature" });
    }
    if (mdRes.data) {
      const m = mdRes.data;
      const tone = m.detected >= 3 ? "danger" : m.detected > 0 ? "warn" : "ok";
      tags.push({ label: `${tone === "ok" ? "🟢" : tone === "warn" ? "🟠" : "🔴"} MetaDefender ${m.detected}/${m.totalAvs}`, tone, detail: m.threatName || "OPSWAT multi-AV backup scan" });
    }
    if (mbRes.data) tags.push({ label: `🔴 MalwareBazaar (${mbRes.data.signature || "Known Malware"})`, tone: "danger", detail: `Seen in abuse.ch MalwareBazaar${mbRes.data.fileName ? ` as ${mbRes.data.fileName}` : ""}` });
    if (tfMatches.length > 0) tags.push({ label: `🔴 ThreatFox (${tfMatches[0].malware || "IOC Match"})`, tone: "danger", detail: `${tfMatches.length} ThreatFox IOC record(s)` });
    if (otxSummary && otxSummary.pulseCount > 0) tags.push({ label: `${otxSummary.pulseCount >= 3 ? "🔴" : "🟠"} OTX (${otxSummary.pulseCount} Pulses)`, tone: otxSummary.pulseCount >= 3 ? "danger" : "warn", detail: "Referenced in OTX pulses" });
    if (tags.every((t) => t.tone !== "danger" && t.tone !== "warn") && sources.length > 0) {
      tags.unshift({ label: "✅ No Known Malware Hits", tone: "ok", detail: "No positive detections across active feeds" });
    }

    return {
      status: 200,
      body: {
        query: cleaned,
        type: "hash",
        hashAlgo,
        tags,
        sources,
        degraded,
        sourceStatus,
        externalLinks,
        virustotal: vtRes.data,
        metadefender: mdRes.data,
        malwarebazaar: mbRes.data,
        threatfox: tfMatches,
        otx: otxSummary
      }
    };
  }

  // IP / Domain / URL branch
  const isIp = type === "ip";
  const isIpv4 = isIp && IPV4_RE.test(cleaned);
  const isDomainOrUrl = type === "domain" || type === "url";
  const hostTarget = isDomainOrUrl ? hostname : cleaned;
  const rootDomain = isDomainOrUrl && DOMAIN_RE.test(hostTarget) ? getRegistrableDomain(hostTarget) : "";

  const tasks = {
    virustotal: queryVirusTotal(type, cleaned, env.VIRUSTOTAL_API_KEY),
    abuseipdb: isIp ? queryAbuseIpdb(cleaned, env.ABUSEIPDB_API_KEY) : Promise.resolve({ status: "skipped", data: null }),
    ipinfo: isIp ? queryIpGeoAsn(cleaned, env.IPINFO_TOKEN) : Promise.resolve({ status: "skipped", data: null }),
    urlscan: queryUrlScan(isIp ? "ip" : "domain", hostTarget),
    otx: otxHeaders
      ? safeFetchJson(`https://otx.alienvault.com/api/v1/indicators/${isIp ? (isIpv4 ? "IPv4" : "IPv6") : "domain"}/${encodeURIComponent(hostTarget)}/general`, { headers: otxHeaders }, { timeoutMs: DEFAULT_UPSTREAM_TIMEOUT_MS, authenticated: true })
      : Promise.resolve({ ok: false, skipped: true, data: null }),
    threatfox: abuseHeaders
      ? safeFetchJson("https://threatfox-api.abuse.ch/api/v1/", {
          method: "POST",
          headers: { ...abuseHeaders, "Content-Type": "application/json" },
          body: JSON.stringify({ query: "search_ioc", search_term: hostTarget })
        }, { timeoutMs: DEFAULT_UPSTREAM_TIMEOUT_MS, authenticated: true })
      : Promise.resolve({ ok: false, skipped: true, data: null }),
    urlhaus: abuseHeaders
      ? safeFetchJson("https://urlhaus-api.abuse.ch/v1/host/", {
          method: "POST",
          headers: { ...abuseHeaders, "Content-Type": "application/x-www-form-urlencoded" },
          body: `host=${encodeURIComponent(hostTarget)}`
        }, { timeoutMs: DEFAULT_UPSTREAM_TIMEOUT_MS, authenticated: true })
      : Promise.resolve({ ok: false, skipped: true, data: null }),
    rdap: safeFetchJson(
      isIp ? `https://rdap.org/ip/${encodeURIComponent(cleaned)}` : `https://rdap.org/domain/${encodeURIComponent(rootDomain || hostTarget)}`,
      { headers: { "Accept": "application/rdap+json, application/json" } },
      { timeoutMs: DEFAULT_UPSTREAM_TIMEOUT_MS, authenticated: false }
    ),
    shodan: isIpv4
      ? safeFetchJson(`https://internetdb.shodan.io/${encodeURIComponent(cleaned)}`, { headers: { "Accept": "application/json" } }, { timeoutMs: 4500, authenticated: false })
      : Promise.resolve({ ok: false, skipped: true, data: null }),
    greynoise: isIpv4
      ? safeFetchJson(`https://api.greynoise.io/v3/community/${encodeURIComponent(cleaned)}`, { headers: { "Accept": "application/json", "User-Agent": "secnotes-soc-worker/2.0" } }, { timeoutMs: 4500, authenticated: false })
      : Promise.resolve({ ok: false, skipped: true, data: null }),
    dnsA: isDomainOrUrl && DOMAIN_RE.test(hostTarget) ? dohQuery(hostTarget, "A") : Promise.resolve([]),
    dnsAAAA: isDomainOrUrl && DOMAIN_RE.test(hostTarget) ? dohQuery(hostTarget, "AAAA") : Promise.resolve([]),
    dnsMX: isDomainOrUrl && DOMAIN_RE.test(hostTarget) ? dohQuery(hostTarget, "MX") : Promise.resolve([]),
    dnsPTR: isIpv4 ? dohQuery(`${cleaned.split(".").reverse().join(".")}.in-addr.arpa`, "PTR") : Promise.resolve([])
  };

  const keys = Object.keys(tasks);
  const settled = await Promise.allSettled(Object.values(tasks));
  const res = {};
  keys.forEach((k, i) => {
    res[k] = settled[i].status === "fulfilled" ? settled[i].value : { ok: false, status: "degraded", data: null };
  });

  const resolvedIps = Array.isArray(res.dnsA) ? res.dnsA.filter((ip) => IPV4_RE.test(ip) && !isPrivateIp(ip)) : [];
  let hostShodan = null;
  let hostRdap = null;
  let hostGeo = null;
  if (isDomainOrUrl && resolvedIps.length > 0) {
    const [sHost, rHost, gHost] = await Promise.allSettled([
      safeFetchJson(`https://internetdb.shodan.io/${encodeURIComponent(resolvedIps[0])}`, { headers: { "Accept": "application/json" } }, { timeoutMs: 3500 }),
      safeFetchJson(`https://rdap.org/ip/${encodeURIComponent(resolvedIps[0])}`, { headers: { "Accept": "application/rdap+json, application/json" } }, { timeoutMs: 3500 }),
      queryIpGeoAsn(resolvedIps[0], env.IPINFO_TOKEN)
    ]);
    if (sHost.status === "fulfilled" && sHost.value?.ok) hostShodan = sHost.value.data;
    if (rHost.status === "fulfilled" && rHost.value?.ok) hostRdap = parseRdapSummary(rHost.value.data, true);
    if (gHost.status === "fulfilled" && gHost.value?.data) hostGeo = gHost.value.data;
  }

  const sources = [];
  const degraded = [];
  const tags = [];
  const sourceStatus = {};

  const vt = res.virustotal || { status: "degraded", data: null };
  sourceStatus.virustotal = { name: "VirusTotal", status: vt.status, note: vt.note || "", fallbackUrl: vt.fallbackUrl || "" };
  if (vt.status === "ok" && vt.data) sources.push("VirusTotal");
  else if (vt.status === "rate_limited") degraded.push("VirusTotal (429)");
  else if (vt.status === "degraded") degraded.push("VirusTotal");

  const abuse = res.abuseipdb || { status: "skipped", data: null };
  if (isIp) {
    sourceStatus.abuseipdb = { name: "AbuseIPDB", status: abuse.status, note: abuse.note || "", fallbackUrl: abuse.fallbackUrl || "" };
    if (abuse.status === "ok" && abuse.data) sources.push("AbuseIPDB");
    else if (abuse.status === "rate_limited") degraded.push("AbuseIPDB (429)");
    else if (abuse.status === "degraded") degraded.push("AbuseIPDB");
  }

  const geoRes = isIp ? (res.ipinfo || { status: "degraded", data: null }) : { status: hostGeo ? "ok" : "skipped", data: hostGeo };
  const geoInfo = geoRes.data || null;
  if (isIp) {
    sourceStatus.ipinfo = { name: geoInfo?.provider || "IPinfo", status: geoRes.status, note: geoRes.note || "", fallbackUrl: geoRes.fallbackUrl || `https://ipinfo.io/${encodeURIComponent(cleaned)}` };
    if (geoInfo) sources.push(geoInfo.provider);
    else if (geoRes.status === "rate_limited") degraded.push("IPinfo (429)");
  } else if (geoInfo) {
    sources.push(geoInfo.provider);
  }

  const urlscan = res.urlscan || { status: "degraded", data: null };
  sourceStatus.urlscan = { name: "URLScan.io", status: urlscan.status, note: urlscan.note || "", fallbackUrl: urlscan.fallbackUrl || "" };
  if (urlscan.status === "ok" && urlscan.data) sources.push("URLScan.io");
  else if (urlscan.status === "rate_limited") degraded.push("URLScan (429)");

  const rdapInfo = res.rdap?.ok ? parseRdapSummary(res.rdap.data, isIp) : null;
  if (rdapInfo) sources.push("RDAP");
  else degraded.push("RDAP");

  let otxSummary = null;
  let otxPopular = false;
  if (res.otx?.ok && res.otx.data) {
    sources.push("AlienVault OTX");
    const d = res.otx.data;
    const pulseCount = Number(d?.pulse_info?.count || 0);
    const pulses = Array.isArray(d?.pulse_info?.pulses)
      ? d.pulse_info.pulses.slice(0, 6).map((p) => ({ name: p.name || "", tags: Array.isArray(p.tags) ? p.tags.slice(0, 5) : [], modified: p.modified || "" }))
      : [];
    const validations = Array.isArray(d?.validation) ? d.validation : [];
    otxPopular = validations.some((v) => /alexa|majestic|akamai|whitelist|top|cisco|umbrella|tranco/i.test(`${v.source || ""} ${v.name || ""} ${v.message || ""}`));
    otxSummary = { pulseCount, country: d.country_code || "", countryName: d.country_name || "", asn: d.asn || "", reputation: d.reputation ?? null, validations: validations.map((v) => v.name || v.source).filter(Boolean).slice(0, 4), pulses };
  } else if (!res.otx?.skipped) {
    degraded.push("AlienVault OTX");
  }

  let tfMatches = [];
  if (res.threatfox?.ok && res.threatfox.data) {
    sources.push("ThreatFox");
    if (Array.isArray(res.threatfox.data.data)) {
      tfMatches = res.threatfox.data.data.slice(0, 8).map((row) => ({
        ioc: row.ioc || "",
        malware: row.malware_printable || row.malware || "",
        threatType: row.threat_type || "",
        confidence: row.confidence_level ?? null,
        firstSeen: row.first_seen || "",
        tags: Array.isArray(row.tags) ? row.tags.slice(0, 4) : []
      }));
    }
  } else if (!res.threatfox?.skipped) {
    degraded.push("ThreatFox");
  }

  let uhSummary = null;
  if (res.urlhaus?.ok && res.urlhaus.data) {
    sources.push("URLhaus");
    const d = res.urlhaus.data;
    const urls = Array.isArray(d.urls) ? d.urls : [];
    uhSummary = {
      status: d.query_status || "",
      urlCount: Number(d.url_count || urls.length || 0),
      blacklists: d.blacklists || {},
      recentUrls: urls.slice(0, 6).map((u) => ({ url: u.url || "", status: u.url_status || "", threat: u.threat || "", dateAdded: u.date_added || "", tags: Array.isArray(u.tags) ? u.tags.slice(0, 4) : [] }))
    };
  } else if (!res.urlhaus?.skipped) {
    degraded.push("URLhaus");
  }

  const shodanRaw = isIp ? (res.shodan?.ok ? res.shodan.data : null) : hostShodan;
  const shodanSummary = shodanRaw
    ? {
        ip: shodanRaw.ip || (isIp ? cleaned : resolvedIps[0] || ""),
        ports: Array.isArray(shodanRaw.ports) ? shodanRaw.ports.slice(0, 20) : [],
        vulns: Array.isArray(shodanRaw.vulns) ? shodanRaw.vulns.slice(0, 15) : [],
        tags: Array.isArray(shodanRaw.tags) ? shodanRaw.tags.slice(0, 10) : [],
        hostnames: Array.isArray(shodanRaw.hostnames) ? shodanRaw.hostnames.slice(0, 8) : [],
        cpes: Array.isArray(shodanRaw.cpes) ? shodanRaw.cpes.slice(0, 8) : []
      }
    : null;
  if (shodanSummary) sources.push("Shodan InternetDB");

  let gnSummary = null;
  if (isIpv4 && res.greynoise?.ok && res.greynoise.data) {
    sources.push("GreyNoise");
    const g = res.greynoise.data;
    gnSummary = { noise: Boolean(g.noise), riot: Boolean(g.riot), classification: g.classification || "unknown", name: g.name || "", lastSeen: g.last_seen || "", message: g.message || "", link: g.link || "" };
  } else if (isIpv4 && res.greynoise?.status === 429) {
    sourceStatus.greynoise = { name: "GreyNoise", status: "rate_limited", note: safeStatusNote("GreyNoise", 429), fallbackUrl: `https://viz.greynoise.io/ip/${encodeURIComponent(cleaned)}` };
    degraded.push("GreyNoise (429)");
  }

  const isPopularDomain = isDomainOrUrl && (POPULAR_DOMAINS.has(hostTarget) || POPULAR_DOMAINS.has(rootDomain) || otxPopular);
  if (isPopularDomain) tags.push({ label: "⭐ Popular Site", tone: "ok", detail: "Recognized top/allowlisted domain" });
  if (gnSummary?.riot) tags.push({ label: `🟢 Known Benign Service (${gnSummary.name || "GreyNoise RIOT"})`, tone: "ok", detail: "Verified common service" });

  if (vt.data) {
    if (vt.data.malicious >= 3) tags.push({ label: `🔴 VirusTotal ${vt.data.malicious}/${vt.data.totalEngines} Malicious`, tone: "danger", detail: "Flagged malicious by multiple engines" });
    else if (vt.data.malicious > 0 || vt.data.suspicious > 0) tags.push({ label: `🟠 VirusTotal ${vt.data.malicious} Mal / ${vt.data.suspicious} Susp`, tone: "warn", detail: "Low-count detection" });
    else if (vt.data.totalEngines > 0) tags.push({ label: `🟢 VirusTotal 0/${vt.data.totalEngines}`, tone: "ok", detail: "Zero detections" });
  }
  if (abuse.data) {
    const sc = abuse.data.confidenceScore;
    if (sc >= 50) tags.push({ label: `🔴 AbuseIPDB ${sc}% (${abuse.data.totalReports} reports)`, tone: "danger", detail: abuse.data.categories.join(", ") || "Multiple abuse reports" });
    else if (sc >= 10 || abuse.data.totalReports > 0) tags.push({ label: `🟠 AbuseIPDB ${sc}% (${abuse.data.totalReports} reports)`, tone: "warn", detail: abuse.data.categories.join(", ") || "Recent reports" });
    else tags.push({ label: "🟢 AbuseIPDB 0% Clean", tone: "ok", detail: "No recent abuse reports (90d)" });
    if (abuse.data.isTor) tags.push({ label: "🧅 Tor Exit Node (AbuseIPDB)", tone: "warn", detail: "Tor infrastructure" });
  }
  if (tfMatches.length > 0) tags.push({ label: `🔴 ThreatFox Match (${tfMatches[0].malware || "Malware IOC"})`, tone: "danger", detail: `${tfMatches.length} active IOC record(s)` });
  if (uhSummary && uhSummary.urlCount > 0) tags.push({ label: `🔴 URLhaus (${uhSummary.urlCount} Malicious URLs)`, tone: "danger", detail: "Host seen serving malware" });
  if (urlscan.data && urlscan.data.maliciousCount > 0) tags.push({ label: `🔴 URLScan (${urlscan.data.maliciousCount} Malicious Scans)`, tone: "danger", detail: "Malicious verdict(s) on URLScan" });
  if (otxSummary && otxSummary.pulseCount > 0 && !isPopularDomain && !gnSummary?.riot) {
    const tone = otxSummary.pulseCount >= 5 ? "danger" : "warn";
    tags.push({ label: `${tone === "danger" ? "🔴" : "🟠"} OTX (${otxSummary.pulseCount} Pulses)`, tone, detail: "Referenced in OTX pulses" });
  }
  if (gnSummary?.noise) {
    tags.push({ label: `⚡ Internet Scanner (${gnSummary.classification})`, tone: gnSummary.classification === "malicious" ? "danger" : "warn", detail: gnSummary.name || "Mass-scanning host" });
  }
  if (geoInfo?.privacy) {
    const p = geoInfo.privacy;
    if (p.tor) tags.push({ label: "🧅 Tor Node (IPinfo)", tone: "warn", detail: p.service || "Tor egress" });
    if (p.vpn) tags.push({ label: `🔒 VPN${p.service ? ` (${p.service})` : ""}`, tone: "warn", detail: "VPN egress" });
    if (p.proxy) tags.push({ label: "🛡 Proxy Egress", tone: "warn", detail: "Proxy detected" });
    if (p.hosting) tags.push({ label: "☁ Hosting / VPS", tone: "muted", detail: geoInfo.org || "Cloud/VPS" });
  }
  if (isDomainOrUrl && rdapInfo && rdapInfo.ageDays !== null) {
    const d = rdapInfo.ageDays;
    if (d < 30) tags.push({ label: `🍼 Newly Registered (${d}d old)`, tone: "danger", detail: `Created ${rdapInfo.created.slice(0, 10)}` });
    else if (d < 90) tags.push({ label: `⚠ Young Domain (${d}d old)`, tone: "warn", detail: `Created ${rdapInfo.created.slice(0, 10)}` });
    else if (d < 365) tags.push({ label: `📅 Domain Age: ${Math.floor(d / 30)}mo`, tone: "muted", detail: `Created ${rdapInfo.created.slice(0, 10)}` });
    else tags.push({ label: `🏛 Established (${(d / 365.25).toFixed(1).replace(/\.0$/, "")} yrs)`, tone: "cyan", detail: `Created ${rdapInfo.created.slice(0, 10)}` });
  }
  const cc = (geoInfo?.country || abuse.data?.countryCode || vt.data?.country || otxSummary?.country || rdapInfo?.country || hostRdap?.country || "").toUpperCase();
  if (cc) {
    tags.push({ label: `${countryFlag(cc) || "🌍"} ${geoInfo?.city ? `${geoInfo.city}, ` : ""}${cc}`, tone: "cyan", detail: `Geo / ASN${geoInfo?.asn ? ` · ${geoInfo.asn} ${geoInfo.org}` : ""}` });
  }
  if (shodanSummary) {
    if (shodanSummary.vulns.length > 0) tags.push({ label: `⚠ ${shodanSummary.vulns.length} Known CVEs Exposed`, tone: "warn", detail: shodanSummary.vulns.slice(0, 5).join(", ") });
    if (shodanSummary.ports.length > 0) tags.push({ label: `🔓 ${shodanSummary.ports.length} Open Ports`, tone: "muted", detail: shodanSummary.ports.slice(0, 10).join(", ") });
  }
  if (tags.every((t) => t.tone !== "danger" && t.tone !== "warn") && sources.length > 0) {
    tags.unshift({ label: "✅ No Active Threat Hits", tone: "ok", detail: "Clean across queried threat intel feeds" });
  }

  return {
    status: 200,
    body: {
      query: cleaned,
      type,
      hostname: hostTarget,
      rootDomain,
      tags,
      sources,
      degraded,
      sourceStatus,
      externalLinks,
      virustotal: vt.data,
      abuseipdb: abuse.data,
      ipinfo: geoInfo,
      urlscan: urlscan.data,
      dns: {
        a: resolvedIps,
        aaaa: Array.isArray(res.dnsAAAA) ? res.dnsAAAA.slice(0, 6) : [],
        mx: Array.isArray(res.dnsMX) ? res.dnsMX.slice(0, 6) : [],
        ptr: Array.isArray(res.dnsPTR) ? res.dnsPTR.slice(0, 6) : []
      },
      rdap: rdapInfo,
      hostRdap,
      otx: otxSummary,
      threatfox: tfMatches,
      urlhaus: uhSummary,
      shodan: shodanSummary,
      greynoise: gnSummary
    }
  };
}

// ============================================================================
// Certificate Transparency, Security Headers & Lookalike Recon (/api/certs)
// ============================================================================

function generateLookalikeCandidates(rootDomain) {
  const parts = rootDomain.toLowerCase().split(".");
  if (parts.length < 2) return [];
  const label = parts[0];
  const tld = parts.slice(1).join(".");
  if (label.length < 3 || label.length > 40) return [];

  const candidates = new Set();
  const add = (dom, kind) => {
    const clean = dom.toLowerCase();
    if (clean !== rootDomain && isValidPublicDomain(clean)) candidates.add(`${clean}|${kind}`);
  };
  for (const kw of ["login", "secure", "verify", "portal", "mail", "support", "auth", "account"]) {
    add(`${label}-${kw}.${tld}`, "Phish keyword");
    add(`${kw}-${label}.${tld}`, "Phish keyword");
  }
  for (const altTld of ["com", "net", "org", "co", "io", "xyz", "top", "online", "co.nz", "com.au"]) {
    if (altTld !== tld) add(`${label}.${altTld}`, "Alt TLD");
  }
  if (label.length >= 4) {
    const mid = Math.floor(label.length / 2);
    add(`${label.slice(0, mid - 1)}${label[mid]}${label[mid - 1]}${label.slice(mid + 1)}.${tld}`, "Typo (swap)");
    add(`${label.slice(0, mid)}${label.slice(mid + 1)}.${tld}`, "Typo (omission)");
  }
  if (label.includes("o")) add(`${label.replace("o", "0")}.${tld}`, "Lookalike (o→0)");
  if (label.includes("l")) add(`${label.replace("l", "1")}.${tld}`, "Lookalike (l→1)");

  return Array.from(candidates).slice(0, 24).map((entry) => {
    const [domain, kind] = entry.split("|");
    return { domain, kind };
  });
}

async function fetchSecurityHeadersSafe(domain) {
  const res = await safeFetch(
    `https://${domain}/`,
    { method: "GET", headers: { "User-Agent": "secnotes-cert-recon/2.0" } },
    { timeoutMs: 5000, authenticated: false, allowRedirects: false, publicDomainProbe: true }
  );
  if (!res.ok || !res.response) {
    return { ok: false, status: res.status || 0, finalUrl: "", server: "", poweredBy: "", checks: [] };
  }
  const h = res.response.headers;
  const get = (k) => h.get(k) || "";
  return {
    ok: true,
    status: res.status,
    finalUrl: `https://${domain}/`,
    server: get("server"),
    poweredBy: get("x-powered-by"),
    checks: [
      { name: "Strict-Transport-Security (HSTS)", value: get("strict-transport-security"), present: Boolean(get("strict-transport-security")) },
      { name: "Content-Security-Policy (CSP)", value: get("content-security-policy").slice(0, 180), present: Boolean(get("content-security-policy")) },
      { name: "X-Frame-Options", value: get("x-frame-options"), present: Boolean(get("x-frame-options")) },
      { name: "X-Content-Type-Options", value: get("x-content-type-options"), present: Boolean(get("x-content-type-options")) },
      { name: "Referrer-Policy", value: get("referrer-policy"), present: Boolean(get("referrer-policy")) },
      { name: "Permissions-Policy", value: get("permissions-policy").slice(0, 140), present: Boolean(get("permissions-policy")) }
    ]
  };
}

export async function handleCertRecon(rawDomain) {
  const cleaned = String(rawDomain || "")
    .trim()
    .replace(/^hxxps?:\/\//i, "")
    .replace(/^https?:\/\//i, "")
    .replace(/\[\.\]/g, ".")
    .split("/")[0]
    .replace(/:\d+$/, "")
    .replace(/\.$/, "")
    .toLowerCase();

  if (!isValidPublicDomain(cleaned)) {
    return { status: 400, body: { error: "Enter a valid public domain name (e.g. microsoft.com or ncsc.govt.nz)." } };
  }

  const rootDomain = getRegistrableDomain(cleaned);
  const lookalikeCandidates = generateLookalikeCandidates(rootDomain);
  const sources = [];
  const degraded = [];

  const [crtSettled, secHdrSettled, lookalikeSettled] = await Promise.allSettled([
    safeFetchJson(`https://crt.sh/?q=%25.${encodeURIComponent(rootDomain)}&output=json`, {
      headers: { "Accept": "application/json", "User-Agent": "secnotes-cert-recon/2.0" }
    }, { timeoutMs: 7500, authenticated: false }),
    fetchSecurityHeadersSafe(cleaned),
    Promise.allSettled(
      lookalikeCandidates.map(async (c) => {
        const [a, mx] = await Promise.all([dohQuery(c.domain, "A"), dohQuery(c.domain, "MX")]);
        if (a.length === 0 && mx.length === 0) return null;
        return { domain: c.domain, kind: c.kind, ips: a.slice(0, 4), hasMx: mx.length > 0, mx: mx.slice(0, 2) };
      })
    )
  ]);

  const subdomains = new Set();
  const issuers = new Set();
  const recentCerts = [];
  let totalCerts = 0;

  let crtRows = null;
  if (crtSettled.status === "fulfilled" && crtSettled.value?.ok && Array.isArray(crtSettled.value.data) && crtSettled.value.data.length > 0) {
    crtRows = crtSettled.value.data;
  } else {
    const crtFallback = await safeFetchJson(`https://crt.sh/?q=${encodeURIComponent(rootDomain)}&output=json`, {
      headers: { "Accept": "application/json", "User-Agent": "secnotes-cert-recon/2.0" }
    }, { timeoutMs: 6500, authenticated: false });
    if (crtFallback?.ok && Array.isArray(crtFallback.data)) {
      crtRows = crtFallback.data;
    }
  }

  if (crtRows) {
    sources.push("crt.sh (CT Logs)");
    const rows = crtRows;
    totalCerts = rows.length;
    const seenCert = new Set();
    for (const row of rows) {
      if (row.issuer_name) {
        const cn = String(row.issuer_name).match(/O=([^,]+)/i);
        issuers.add(cn ? cn[1].trim() : String(row.issuer_name).slice(0, 50));
      }
      const names = String(row.name_value || "").split(/\r?\n/).map((n) => n.trim().toLowerCase().replace(/^\*\./, "")).filter(Boolean);
      for (const n of names) {
        if (n.endsWith(rootDomain) && DOMAIN_RE.test(n)) subdomains.add(n);
      }
      const certKey = `${row.common_name || ""}|${row.not_before || ""}|${row.not_after || ""}`;
      if (recentCerts.length < 15 && !seenCert.has(certKey)) {
        seenCert.add(certKey);
        recentCerts.push({
          commonName: row.common_name || names[0] || "",
          issuer: (String(row.issuer_name || "").match(/O=([^,]+)/i) || [])[1] || String(row.issuer_name || "").slice(0, 45),
          notBefore: String(row.not_before || "").slice(0, 10),
          notAfter: String(row.not_after || "").slice(0, 10)
        });
      }
    }
  } else {
    degraded.push("crt.sh (rate-limited or slow)");
  }

  const secHeaders = secHdrSettled.status === "fulfilled" && secHdrSettled.value?.ok ? secHdrSettled.value : null;
  if (secHeaders) sources.push("HTTPS Security Headers");
  else degraded.push("HTTPS Probe");

  const liveLookalikes = [];
  if (lookalikeSettled.status === "fulfilled" && Array.isArray(lookalikeSettled.value)) {
    sources.push("Cloudflare DoH (Lookalikes)");
    for (const r of lookalikeSettled.value) {
      if (r.status === "fulfilled" && r.value) liveLookalikes.push(r.value);
    }
  }

  return {
    status: 200,
    body: {
      domain: cleaned,
      rootDomain,
      sources,
      degraded,
      ct: { totalCerts, subdomains: Array.from(subdomains).sort().slice(0, 80), issuers: Array.from(issuers).slice(0, 10), recentCerts },
      securityHeaders: secHeaders,
      lookalikes: { checkedCount: lookalikeCandidates.length, live: liveLookalikes }
    }
  };
}

// ============================================================================
// Live CVE Deep-Dive (/api/cve?id=CVE-YYYY-NNNN)
// ============================================================================

function parseCveOrgRecord(data) {
  if (!data || typeof data !== "object" || !data.containers || !data.containers.cna) return null;
  const cna = data.containers.cna;
  const meta = data.cveMetadata || {};
  const adpList = Array.isArray(data.containers.adp) ? data.containers.adp : [];
  const descArr = Array.isArray(cna.descriptions) ? cna.descriptions : [];
  const enDesc = descArr.find((d) => d && /^en/i.test(d.lang || "")) || descArr[0];
  const allMetrics = [...(Array.isArray(cna.metrics) ? cna.metrics : []), ...adpList.flatMap((a) => (Array.isArray(a?.metrics) ? a.metrics : []))];

  let cvss = null;
  const cvssAll = [];
  for (const key of ["cvssV4_0", "cvssV3_1", "cvssV3_0"]) {
    for (const m of allMetrics) {
      if (m && m[key] && typeof m[key].baseScore === "number") {
        const obj = {
          version: String(m[key].version || key.replace("cvssV", "").replace("_", ".")),
          score: m[key].baseScore,
          severity: String(m[key].baseSeverity || "").toUpperCase(),
          vector: String(m[key].vectorString || ""),
          source: "CVE.org CNA"
        };
        cvssAll.push(obj);
        if (!cvss || key === "cvssV3_1") cvss = obj;
        break;
      }
    }
  }

  let ssvc = null;
  let adpKev = null;
  for (const m of allMetrics) {
    const other = m?.other;
    if (!other?.content) continue;
    const t = String(other.type || "").toLowerCase();
    if (t === "ssvc" && Array.isArray(other.content.options)) {
      const opts = {};
      for (const o of other.content.options) if (o && typeof o === "object") Object.assign(opts, o);
      ssvc = opts;
    } else if (t === "kev") {
      adpKev = { inKev: true, dateAdded: String(other.content.dateAdded || ""), reference: String(other.content.reference || "") };
    }
  }

  const affected = [];
  for (const a of (Array.isArray(cna.affected) ? cna.affected : [])) {
    if (!a || typeof a !== "object") continue;
    const vendor = String(a.vendor || "").trim();
    const product = String(a.product || "").trim();
    if (!vendor && !product) continue;
    const affectedVers = [];
    const fixedVers = [];
    for (const v of (Array.isArray(a.versions) ? a.versions : [])) {
      if (!v || typeof v !== "object") continue;
      const st = String(v.status || a.defaultStatus || "affected").toLowerCase();
      const ver = String(v.version || "").trim();
      const lt = v.lessThan ? String(v.lessThan).trim() : "";
      const lte = v.lessThanOrEqual ? String(v.lessThanOrEqual).trim() : "";
      if (st === "affected") {
        if (lt && lt !== "*") { affectedVers.push(ver && ver !== "0" && ver !== "*" ? `${ver} to < ${lt}` : `< ${lt}`); fixedVers.push(lt); }
        else if (lte && lte !== "*") affectedVers.push(ver && ver !== "0" && ver !== "*" ? `${ver} through ${lte}` : `<= ${lte}`);
        else if (ver) affectedVers.push(ver);
      } else if (st === "unaffected" && ver && ver !== "0" && ver !== "*") {
        fixedVers.push(ver);
      }
    }
    affected.push({ vendor: vendor || "Unknown", product: product || "Unknown", versions: Array.from(new Set(affectedVers)).slice(0, 8), fixed: Array.from(new Set(fixedVers)).slice(0, 8), platforms: Array.isArray(a.platforms) ? a.platforms.slice(0, 4) : [], source: "CVE.org CNA" });
  }

  const cwes = [];
  for (const pt of [...(Array.isArray(cna.problemTypes) ? cna.problemTypes : []), ...adpList.flatMap((a) => (Array.isArray(a?.problemTypes) ? a.problemTypes : []))]) {
    for (const d of (Array.isArray(pt?.descriptions) ? pt.descriptions : [])) {
      if (d?.cweId && /^CWE-\d+$/i.test(d.cweId)) cwes.push({ id: d.cweId.toUpperCase(), desc: String(d.description || "").trim() });
    }
  }

  const references = [...(Array.isArray(cna.references) ? cna.references : []), ...adpList.flatMap((a) => (Array.isArray(a?.references) ? a.references : []))]
    .filter((r) => r && r.url)
    .map((r) => ({ url: String(r.url).trim(), name: String(r.name || "").trim(), tags: Array.isArray(r.tags) ? r.tags.map((t) => String(t)) : [] }));

  return {
    title: cna.title ? String(cna.title).trim() : "",
    description: enDesc?.value ? String(enDesc.value).trim() : "",
    assigner: String(meta.assignerShortName || "").trim(),
    state: String(meta.state || "").trim(),
    publishedAt: normalizeIsoUtc(meta.datePublished),
    updatedAt: normalizeIsoUtc(meta.dateUpdated),
    cvss,
    cvssAll,
    ssvc,
    adpKev,
    affected,
    cwes,
    solutions: [...(Array.isArray(cna.solutions) ? cna.solutions : []), ...(Array.isArray(cna.workarounds) ? cna.workarounds : [])].filter((s) => s?.value).map((s) => String(s.value).trim()),
    exploits: (Array.isArray(cna.exploits) ? cna.exploits : []).filter((e) => e?.value).map((e) => String(e.value).trim()),
    configurations: (Array.isArray(cna.configurations) ? cna.configurations : []).filter((c) => c?.value).map((c) => String(c.value).trim()),
    impacts: (Array.isArray(cna.impacts) ? cna.impacts : []).map((imp) => ({ capecId: String(imp?.capecId || ""), desc: String(imp?.descriptions?.[0]?.value || "") })).filter((x) => x.capecId || x.desc),
    credits: (Array.isArray(cna.credits) ? cna.credits : []).filter((cr) => cr?.value).map((cr) => ({ value: String(cr.value).trim(), type: String(cr.type || "finder") })),
    timeline: (Array.isArray(cna.timeline) ? cna.timeline : []).filter((tl) => tl?.time || tl?.value).map((tl) => ({ time: normalizeIsoUtc(tl.time), value: String(tl.value || "").trim() })),
    tags: Array.isArray(cna.tags) ? cna.tags.map((t) => String(t).trim()).filter(Boolean) : [],
    references
  };
}

function parseNvdRecord(data) {
  const vuln = data?.vulnerabilities?.[0]?.cve;
  if (!vuln) return null;
  const enDesc = (vuln.descriptions || []).find((d) => d?.lang === "en") || vuln.descriptions?.[0];
  let cvss = null;
  const cvssAll = [];
  const m = vuln.metrics || {};
  for (const key of ["cvssMetricV40", "cvssMetricV31", "cvssMetricV30"]) {
    const arr = Array.isArray(m[key]) ? m[key] : [];
    const primary = arr.find((x) => x?.type === "Primary") || arr[0];
    if (primary?.cvssData?.baseScore != null) {
      const obj = { version: String(primary.cvssData.version || ""), score: primary.cvssData.baseScore, severity: String(primary.cvssData.baseSeverity || "").toUpperCase(), vector: String(primary.cvssData.vectorString || ""), source: "NVD" };
      cvssAll.push(obj);
      if (!cvss || key === "cvssMetricV31") cvss = obj;
    }
  }
  const cwes = (vuln.weaknesses || []).flatMap((w) => (w.description || []).map((d) => d.value)).filter((v) => /^CWE-\d+$/i.test(v)).map((id) => ({ id: id.toUpperCase(), desc: "" }));
  const cpeMap = new Map();
  for (const cfg of (vuln.configurations || [])) {
    for (const node of (cfg.nodes || [])) {
      for (const cm of (node.cpeMatch || [])) {
        if (!cm || cm.vulnerable === false || !cm.criteria) continue;
        const parts = String(cm.criteria).split(":");
        if (parts.length < 6) continue;
        const vendor = humanizeCpeToken(parts[3]);
        const product = humanizeCpeToken(parts[4]);
        const ver = parts[5] && parts[5] !== "*" && parts[5] !== "-" ? humanizeCpeToken(parts[5]) : "";
        const key = `${vendor.toLowerCase()}::${product.toLowerCase()}`;
        if (!cpeMap.has(key)) cpeMap.set(key, { vendor, product, versions: new Set(), fixed: new Set(), platforms: [], source: "NVD CPE" });
        const entry = cpeMap.get(key);
        if (cm.versionStartIncluding || cm.versionEndExcluding || cm.versionEndIncluding) {
          const lo = cm.versionStartIncluding ? `>= ${cm.versionStartIncluding}` : (cm.versionStartExcluding ? `> ${cm.versionStartExcluding}` : "");
          const hi = cm.versionEndExcluding ? `< ${cm.versionEndExcluding}` : (cm.versionEndIncluding ? `<= ${cm.versionEndIncluding}` : "");
          entry.versions.add([lo, hi].filter(Boolean).join(" and "));
          if (cm.versionEndExcluding) entry.fixed.add(String(cm.versionEndExcluding));
        } else if (ver) entry.versions.add(ver);
      }
    }
  }
  return {
    description: enDesc?.value ? String(enDesc.value).trim() : "",
    vulnStatus: String(vuln.vulnStatus || ""),
    publishedAt: normalizeIsoUtc(vuln.published),
    updatedAt: normalizeIsoUtc(vuln.lastModified),
    cvss,
    cvssAll,
    cwes,
    affected: Array.from(cpeMap.values()).map((e) => ({ vendor: e.vendor, product: e.product, versions: Array.from(e.versions).slice(0, 8), fixed: Array.from(e.fixed).slice(0, 8), platforms: [], source: e.source })),
    kev: vuln.cisaExploitAdd ? { inKev: true, dateAdded: String(vuln.cisaExploitAdd), dueDate: String(vuln.cisaActionDue || ""), requiredAction: String(vuln.cisaRequiredAction || ""), name: String(vuln.cisaVulnerabilityName || "") } : null,
    references: (vuln.references || []).filter((r) => r?.url).map((r) => ({ url: String(r.url).trim(), name: "", tags: Array.isArray(r.tags) ? r.tags.map((t) => String(t)) : [] }))
  };
}

function parseShodanCvedb(data) {
  if (!data || typeof data !== "object" || !data.cve_id) return null;
  const cpeMap = new Map();
  for (const cpe of (Array.isArray(data.cpes) ? data.cpes : [])) {
    const parts = String(cpe || "").split(":");
    if (parts.length < 5) continue;
    const vendor = humanizeCpeToken(parts[3]);
    const product = humanizeCpeToken(parts[4]);
    const ver = parts[5] && parts[5] !== "*" && parts[5] !== "-" ? humanizeCpeToken(parts[5]) : "";
    const key = `${vendor.toLowerCase()}::${product.toLowerCase()}`;
    if (!cpeMap.has(key)) cpeMap.set(key, { vendor, product, versions: new Set(), fixed: [], platforms: [], source: "Shodan CVEDB" });
    if (ver) cpeMap.get(key).versions.add(ver);
  }
  const cvssScore = typeof data.cvss_v3 === "number" ? data.cvss_v3 : (typeof data.cvss === "number" ? data.cvss : null);
  return {
    summary: String(data.summary || "").trim(),
    cvss: cvssScore != null ? { version: data.cvss_v3 != null ? "3.1" : "2.0", score: cvssScore, severity: cvssScore >= 9 ? "CRITICAL" : cvssScore >= 7 ? "HIGH" : cvssScore >= 4 ? "MEDIUM" : "LOW", vector: "", source: "Shodan CVEDB" } : null,
    epss: typeof data.epss === "number" ? { score: data.epss, percentile: typeof data.ranking_epss === "number" ? data.ranking_epss : null, date: "" } : null,
    inKev: Boolean(data.kev),
    ransomware: Boolean(data.ransomware_campaign),
    proposeAction: String(data.propose_action || "").trim(),
    publishedAt: normalizeIsoUtc(data.published_time),
    affected: Array.from(cpeMap.values()).map((e) => ({ vendor: e.vendor, product: e.product, versions: Array.from(e.versions).slice(0, 8), fixed: [], platforms: [], source: e.source })),
    references: (Array.isArray(data.references) ? data.references : []).filter(Boolean).map((u) => ({ url: String(u).trim(), name: "", tags: [] }))
  };
}

export async function handleCveDetail(rawId, env = {}) {
  const clean = String(rawId || "").trim().toUpperCase();
  if (!CVE_RE.test(clean)) {
    return { status: 400, body: { error: "Enter a valid CVE identifier (e.g. CVE-2026-22719 or CVE-2024-1709)." } };
  }
  const cve = clean;

  const [cveOrgSettled, nvdSettled, shodanSettled, ghsaSettled, epssSettled, otxSettled, tfSettled] = await Promise.allSettled([
    safeFetchJson(`https://cveawg.mitre.org/api/cve/${encodeURIComponent(cve)}`, { headers: { "Accept": "application/json", "User-Agent": "secnotes-cve-lookup/2.0" } }, { timeoutMs: DEFAULT_UPSTREAM_TIMEOUT_MS }),
    safeFetchJson(`https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(cve)}`, { headers: { "Accept": "application/json", "User-Agent": "secnotes-cve-lookup/2.0" } }, { timeoutMs: DEFAULT_UPSTREAM_TIMEOUT_MS }),
    safeFetchJson(`https://cvedb.shodan.io/cve/${encodeURIComponent(cve)}`, { headers: { "Accept": "application/json", "User-Agent": "secnotes-cve-lookup/2.0" } }, { timeoutMs: 5000 }),
    safeFetchJson(`https://api.github.com/advisories?cve_id=${encodeURIComponent(cve)}`, { headers: { "Accept": "application/vnd.github+json", "User-Agent": "secnotes-cve-lookup/2.0" } }, { timeoutMs: 5000 }),
    safeFetchJson(`https://api.first.org/data/v1/epss?cve=${encodeURIComponent(cve)}`, { headers: { "Accept": "application/json" } }, { timeoutMs: 5000 }),
    queryOtxCve(cve, env.OTX_API_KEY),
    queryThreatFoxCve(cve, env.ABUSECH_AUTH_KEY)
  ]);

  const sources = [];
  const degraded = [];
  const cveOrgRes = cveOrgSettled.status === "fulfilled" ? cveOrgSettled.value : null;
  const cveOrg = cveOrgRes?.ok ? parseCveOrgRecord(cveOrgRes.data) : null;
  if (cveOrg) sources.push("CVE.org CNA"); else if (cveOrgRes && cveOrgRes.status !== 404) degraded.push("CVE.org");

  const nvdRes = nvdSettled.status === "fulfilled" ? nvdSettled.value : null;
  const nvd = nvdRes?.ok ? parseNvdRecord(nvdRes.data) : null;
  if (nvd) sources.push("NVD API 2.0"); else if (nvdRes && nvdRes.status !== 404) degraded.push("NVD");

  const shodanRes = shodanSettled.status === "fulfilled" ? shodanSettled.value : null;
  const shodan = shodanRes?.ok ? parseShodanCvedb(shodanRes.data) : null;
  if (shodan) sources.push("Shodan CVEDB");

  const ghsaRes = ghsaSettled.status === "fulfilled" ? ghsaSettled.value : null;
  const ghsaAdv = ghsaRes?.ok && Array.isArray(ghsaRes.data) && ghsaRes.data[0] ? ghsaRes.data[0] : null;
  if (ghsaAdv) sources.push("GHSA");

  const epssRes = epssSettled.status === "fulfilled" ? epssSettled.value : null;
  const epssRow = epssRes?.ok && epssRes.data?.data?.[0] ? epssRes.data.data[0] : null;
  const epss = epssRow
    ? { score: parseFloat(epssRow.epss), percentile: epssRow.percentile != null ? parseFloat(epssRow.percentile) : null, date: String(epssRow.date || "") }
    : (shodan?.epss || null);
  if (epssRow) sources.push("FIRST EPSS");

  const ips = new Set();
  const domains = new Set();
  const hashes = new Set();
  const adversaries = new Set();
  const malware = new Set();
  const attackIds = new Set();
  let otxPulses = [];
  let otxPulseCount = 0;

  for (const s of [otxSettled, tfSettled]) {
    if (s.status !== "fulfilled" || !s.value) continue;
    const r = s.value;
    if (r.status === "degraded") { degraded.push(r.source); continue; }
    r.ips.forEach((v) => ips.add(v));
    r.domains.forEach((v) => domains.add(v));
    r.hashes.forEach((v) => hashes.add(v));
    r.adversaries?.forEach((v) => adversaries.add(v));
    r.malware?.forEach((v) => malware.add(v));
    r.attackIds?.forEach((v) => attackIds.add(v));
    if (Array.isArray(r.pulseSummaries) && r.pulseSummaries.length) {
      otxPulses = r.pulseSummaries;
      otxPulseCount = r.pulseCount || r.pulseSummaries.length;
    }
    if (r.status === "ok" && (r.ips.size || r.domains.size || r.hashes.size || r.pulseCount > 0)) sources.push(r.source);
  }

  const affected = [];
  const seenAff = new Set();
  const pushAff = (row) => {
    const key = `${String(row.vendor || "").toLowerCase()}::${String(row.product || "").toLowerCase()}`;
    if (!key || key === "::" || seenAff.has(key)) return;
    seenAff.add(key);
    affected.push(row);
  };
  cveOrg?.affected.forEach(pushAff);
  nvd?.affected.forEach(pushAff);
  shodan?.affected.forEach(pushAff);
  if (ghsaAdv && Array.isArray(ghsaAdv.vulnerabilities)) {
    for (const v of ghsaAdv.vulnerabilities) {
      if (!v?.package?.name) continue;
      pushAff({ vendor: String(v.package.ecosystem || "Open Source"), product: String(v.package.name), versions: v.vulnerable_version_range ? [String(v.vulnerable_version_range)] : [], fixed: v.first_patched_version ? [String(v.first_patched_version)] : [], platforms: [], source: "GHSA" });
    }
  }

  const cweMap = new Map();
  for (const c of [...(cveOrg?.cwes || []), ...(nvd?.cwes || [])]) {
    if (!cweMap.has(c.id) || (!cweMap.get(c.id).desc && c.desc)) cweMap.set(c.id, c);
  }
  if (ghsaAdv && Array.isArray(ghsaAdv.cwes)) {
    for (const c of ghsaAdv.cwes) if (c?.cwe_id && !cweMap.has(c.cwe_id)) cweMap.set(c.cwe_id, { id: c.cwe_id, desc: String(c.name || "") });
  }

  const refMap = new Map();
  const pushRef = (r) => {
    if (!r?.url) return;
    const key = r.url.replace(/\/+$/, "").toLowerCase();
    if (!refMap.has(key)) refMap.set(key, { url: r.url, name: r.name || "", tags: new Set(r.tags || []) });
  };
  cveOrg?.references.forEach(pushRef);
  nvd?.references.forEach(pushRef);
  shodan?.references.forEach(pushRef);
  if (ghsaAdv?.html_url) pushRef({ url: ghsaAdv.html_url, name: ghsaAdv.ghsa_id || "GitHub Advisory", tags: ["Advisory"] });
  const references = Array.from(refMap.values()).map((r) => ({ url: r.url, name: r.name, tags: Array.from(r.tags) })).slice(0, 25);

  const ghsaCvssScore = ghsaAdv ? Math.max(ghsaAdv.cvss?.score || 0, ghsaAdv.cvss_severities?.cvss_v3?.score || 0, ghsaAdv.cvss_severities?.cvss_v4?.score || 0) : 0;
  const ghsaCvss = ghsaCvssScore > 0 ? { version: "3.1", score: ghsaCvssScore, severity: String(ghsaAdv.severity || "").toUpperCase(), vector: String(ghsaAdv.cvss?.vector_string || ""), source: "GHSA" } : null;
  const cvss = nvd?.cvss || cveOrg?.cvss || ghsaCvss || shodan?.cvss || null;
  const cvssByVer = new Map();
  for (const c of [...(nvd?.cvssAll || []), ...(cveOrg?.cvssAll || []), ...(ghsaCvss ? [ghsaCvss] : [])]) {
    if (c?.version && !cvssByVer.has(c.version)) cvssByVer.set(c.version, c);
  }

  const baseKev = nvd?.kev || cveOrg?.adpKev || { inKev: false };
  const kev = { inKev: Boolean(baseKev.inKev || shodan?.inKev), dateAdded: baseKev.dateAdded || "", dueDate: baseKev.dueDate || "", requiredAction: baseKev.requiredAction || shodan?.proposeAction || "", name: baseKev.name || "" };
  const found = Boolean(cveOrg || nvd || shodan || ghsaAdv);
  const resolvedTitle = cveOrg?.title || kev.name || ghsaAdv?.summary || "";
  const resolvedDesc = cveOrg?.description || nvd?.description || shodan?.summary || ghsaAdv?.description || "";
  const resolvedPub = cveOrg?.publishedAt || nvd?.publishedAt || shodan?.publishedAt || normalizeIsoUtc(ghsaAdv?.published_at);

  const relatedMap = new Map();
  const textBlob = [resolvedTitle, resolvedDesc, ...(cveOrg?.solutions || []), ...references.map((r) => `${r.name} ${r.url}`)].join(" ");
  for (const m of textBlob.matchAll(/\bCVE-\d{4}-\d{4,7}\b/gi)) {
    const id = m[0].toUpperCase();
    if (id !== cve) relatedMap.set(id, { cve: id, summary: "", cvssScore: null, publishedAt: "", relation: "Mentioned in Record" });
  }

  return {
    status: 200,
    body: {
      cve,
      found,
      title: resolvedTitle,
      description: resolvedDesc,
      nvdDescription: nvd?.description && nvd.description !== cveOrg?.description ? nvd.description : "",
      assigner: cveOrg?.assigner || "",
      state: cveOrg?.state || nvd?.vulnStatus || "",
      publishedAt: resolvedPub,
      updatedAt: nvd?.updatedAt || cveOrg?.updatedAt || normalizeIsoUtc(ghsaAdv?.updated_at),
      cvss,
      cvssAll: Array.from(cvssByVer.values()),
      epss,
      kev,
      ransomware: Boolean(shodan?.ransomware),
      proposeAction: shodan?.proposeAction || "",
      ssvc: cveOrg?.ssvc || null,
      cwes: Array.from(cweMap.values()).slice(0, 10),
      impacts: (cveOrg?.impacts || []).slice(0, 6),
      affected: affected.slice(0, 40),
      relatedCves: Array.from(relatedMap.values()).slice(0, 15),
      relatedQuery: "",
      solutions: (cveOrg?.solutions || []).slice(0, 5),
      exploits: (cveOrg?.exploits || []).slice(0, 5),
      configurations: (cveOrg?.configurations || []).slice(0, 5),
      credits: (cveOrg?.credits || []).slice(0, 6),
      timeline: (cveOrg?.timeline || []).slice(0, 8),
      tags: (cveOrg?.tags || []).slice(0, 8),
      references,
      ips: Array.from(ips).slice(0, 40),
      domains: Array.from(domains).slice(0, 40),
      hashes: Array.from(hashes).slice(0, 40),
      threatContext: {
        pulseCount: otxPulseCount,
        pulses: otxPulses.slice(0, 6),
        adversaries: Array.from(adversaries).slice(0, 10),
        malware: Array.from(malware).slice(0, 12),
        attackIds: Array.from(attackIds).slice(0, 12)
      },
      sources: Array.from(new Set(sources)),
      degraded: Array.from(new Set(degraded))
    }
  };
}
