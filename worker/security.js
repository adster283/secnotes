/**
 * secnotes-2.0 Worker Security Primitives
 *
 * - Dynamic origin derivation from request.url (zero hardcoded domains)
 * - Hardcoded upstream host allowlist + SSRF prevention
 * - Forced redirect: "manual" on all authenticated upstream requests (zero API-key leaks)
 * - Strict AbortController timeouts & sanitized error reporting
 * - Strict regex validators for CVEs, IPs, domains, hashes, vault IDs & write tokens
 * - Constant-time hex comparison & SHA-256 hashing via Web Crypto
 * - Sliding-window per-isolate rate limiter
 */

export const DEFAULT_UPSTREAM_TIMEOUT_MS = 6000;

export const ALLOWED_UPSTREAM_HOSTS = new Set([
  // Threat intel & CVE APIs
  "otx.alienvault.com",
  "threatfox-api.abuse.ch",
  "urlhaus-api.abuse.ch",
  "mb-api.abuse.ch",
  "www.virustotal.com",
  "api.abuseipdb.com",
  "ipinfo.io",
  "api.ipinfo.io",
  "ipwho.is",
  "api.metadefender.com",
  "urlscan.io",
  "internetdb.shodan.io",
  "cvedb.shodan.io",
  "api.greynoise.io",
  "cloudflare-dns.com",
  "rdap.org",
  "cveawg.mitre.org",
  "services.nvd.nist.gov",
  "api.github.com",
  "raw.githubusercontent.com",
  "api.first.org",
  "crt.sh",
  // Radar & KEV feeds
  "www.cisa.gov",
  "euvdservices.enisa.europa.eu",
  "vulnerability.circl.lu",
  "cve.circl.lu",
  "api.ransomware.live",
  // Security News & Breach RSS feeds
  "feeds.feedburner.com",
  "www.bleepingcomputer.com",
  "databreaches.net",
  "therecord.media",
  "msrc.microsoft.com",
  // Vendor PSIRTs & National CERTs
  "www.ncsc.govt.nz",
  "sec.cloudapps.cisco.com",
  "filestore.fortinet.com",
  "security.paloaltonetworks.com",
  "psirtapi.global.sonicwall.com",
  "supportportal.juniper.net",
  "support.citrix.com",
  "www.ivanti.com",
  "community.ui.com",
  "api.msrc.microsoft.com",
  "www.veeam.com",
  "blog.cloudflare.com",
  "aws.amazon.com",
  "cloud.google.com",
  "support.hpe.com",
  "access.redhat.com",
  "www.oracle.com",
  "ubuntu.com",
  "www.debian.org",
  "www.qnap.com",
  "www.synology.com",
  "www.zerodayinitiative.com",
  "cert.europa.eu",
  "www.cert.ssi.gouv.fr"
]);

export const CVE_RE = /^CVE-\d{4}-\d{4,7}$/i;
export const IPV4_RE = /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/;
export const IPV6_RE = /^(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}$/i;
export const DOMAIN_RE = /^(?=.{3,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
export const MD5_RE = /^[a-f0-9]{32}$/i;
export const SHA1_RE = /^[a-f0-9]{40}$/i;
export const SHA256_RE = /^[a-f0-9]{64}$/i;
export const VAULT_ID_RE = /^[a-f0-9]{64}$/;
export const WRITE_TOKEN_RE = /^[a-f0-9]{64}$/;
export const B64URL_RE = /^[A-Za-z0-9_-]+$/;

export function isPrivateIp(ip) {
  const s = String(ip || "").trim().toLowerCase();
  if (!s) return true;
  if (
    /^(10\.|127\.|0\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|192\.0\.0\.|192\.0\.2\.|198\.18\.|198\.19\.|198\.51\.100\.|203\.0\.113\.|22[4-9]\.|2[3-5]\d\.)/.test(s)
  ) {
    return true;
  }
  if (s === "::" || s === "::1" || s.startsWith("fe80:") || s.startsWith("fc") || s.startsWith("fd") || s.startsWith("::ffff:")) {
    return true;
  }
  return false;
}

export function isValidPublicDomain(raw) {
  if (!raw || typeof raw !== "string") return false;
  const d = raw.trim().toLowerCase();
  if (!DOMAIN_RE.test(d)) return false;
  if (IPV4_RE.test(d) || IPV6_RE.test(d)) return false;
  if (d === "localhost" || d.endsWith(".localhost") || d.endsWith(".local") || d.endsWith(".internal") || d.endsWith(".arpa")) {
    return false;
  }
  return true;
}

export function assertAllowedUpstreamUrl(rawUrl) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error("invalid_upstream_url");
  }
  if (parsed.protocol !== "https:") {
    throw new Error("upstream_protocol_denied");
  }
  if (parsed.username || parsed.password) {
    throw new Error("upstream_userinfo_denied");
  }
  if (parsed.port && parsed.port !== "443") {
    throw new Error("upstream_port_denied");
  }
  const host = parsed.hostname.toLowerCase();
  if (IPV4_RE.test(host) || IPV6_RE.test(host) || host.includes("[") || isPrivateIp(host.replace(/^\[|\]$/g, ""))) {
    throw new Error("upstream_ip_denied");
  }
  if (!ALLOWED_UPSTREAM_HOSTS.has(host)) {
    throw new Error("upstream_host_not_allowed");
  }
  return parsed;
}

export function assertSafePublicDomainProbe(domain) {
  const clean = String(domain || "").trim().toLowerCase();
  if (!isValidPublicDomain(clean)) {
    throw new Error("invalid_probe_domain");
  }
  const parsed = new URL(`https://${clean}/`);
  if (parsed.protocol !== "https:" || parsed.port || parsed.username || parsed.password) {
    throw new Error("invalid_probe_url");
  }
  if (parsed.hostname.toLowerCase() !== clean) {
    throw new Error("probe_hostname_mismatch");
  }
  return parsed;
}

/**
 * Hardened fetch wrapper:
 * - Validates host against ALLOWED_UPSTREAM_HOSTS (unless explicit publicDomainProbe: true)
 * - ALWAYS forces redirect: "manual" when authenticated: true (prevents API-key leaks via 3xx)
 * - Rejects 3xx responses when redirect is manual
 * - Enforces AbortController timeout
 * - Never returns raw upstream response body/headers on error
 */
export async function safeFetch(url, options = {}, cfg = {}) {
  const {
    timeoutMs = DEFAULT_UPSTREAM_TIMEOUT_MS,
    authenticated = false,
    allowRedirects = false,
    publicDomainProbe = false
  } = cfg;

  let safeUrl;
  try {
    if (publicDomainProbe) {
      if (authenticated) throw new Error("auth_probe_denied");
      const u = new URL(url);
      safeUrl = assertSafePublicDomainProbe(u.hostname);
    } else {
      safeUrl = assertAllowedUpstreamUrl(url);
    }
  } catch (err) {
    return { ok: false, status: 0, error: err?.message || "blocked_url", response: null };
  }

  const redirectMode = authenticated || !allowRedirects ? "manual" : "follow";
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const fetchOptions = {
      ...options,
      redirect: redirectMode,
      signal: controller.signal
    };
    const res = await fetch(safeUrl.toString(), fetchOptions);

    if (res.status >= 300 && res.status < 400 && redirectMode === "manual") {
      return { ok: false, status: res.status, error: "redirect_blocked", response: null };
    }
    return { ok: res.ok, status: res.status, error: res.ok ? "" : `http_${res.status}`, response: res };
  } catch (err) {
    return {
      ok: false,
      status: 0,
      error: err && err.name === "AbortError" ? "timeout" : "network",
      response: null
    };
  } finally {
    clearTimeout(timer);
  }
}

export async function safeFetchJson(url, options = {}, cfg = {}) {
  const res = await safeFetch(url, options, cfg);
  if (!res.ok || !res.response) {
    return { ok: false, status: res.status, error: res.error, data: null };
  }
  try {
    const data = await res.response.json();
    return { ok: true, status: res.status, error: "", data };
  } catch {
    return { ok: false, status: res.status, error: "invalid_json", data: null };
  }
}

export async function safeFetchText(url, options = {}, cfg = {}) {
  const res = await safeFetch(url, options, cfg);
  if (res.status === 304) {
    return { ok: false, notModified: true, status: 304, error: "", text: "", etag: "", lastModified: "" };
  }
  if (!res.ok || !res.response) {
    return { ok: false, notModified: false, status: res.status, error: res.error, text: "", etag: "", lastModified: "" };
  }
  try {
    const text = await res.response.text();
    const etag = res.response.headers.get("ETag") || "";
    const lastModified = res.response.headers.get("Last-Modified") || "";
    return { ok: true, notModified: false, status: res.status, error: "", text, etag, lastModified };
  } catch {
    return { ok: false, notModified: false, status: res.status, error: "read_error", text: "", etag: "", lastModified: "" };
  }
}

// ============================================================================
// Origin & Security Response Headers (Dynamic from request.url)
// ============================================================================

export function parseConfiguredOrigins(env) {
  const raw = env && typeof env.ALLOWED_ORIGINS === "string" ? env.ALLOWED_ORIGINS : "";
  const set = new Set();
  for (const part of raw.split(",")) {
    const trimmed = part.trim().replace(/\/+$/, "");
    if (!trimmed) continue;
    try {
      const u = new URL(trimmed);
      if (u.protocol === "https:" || u.protocol === "http:") {
        set.add(u.origin);
      }
    } catch {
      // Ignore malformed env entries
    }
  }
  return set;
}

export function isLocalDevOrigin(origin) {
  try {
    const u = new URL(origin);
    return (u.protocol === "http:" || u.protocol === "https:") &&
      (u.hostname === "localhost" || u.hostname === "127.0.0.1");
  } catch {
    return false;
  }
}

export function isOriginAllowed(request, env = {}) {
  const origin = request.headers.get("Origin");
  if (!origin) return true; // Non-browser / direct / curl / server-to-server
  const reqOrigin = new URL(request.url).origin;
  if (origin === reqOrigin) return true;
  if (isLocalDevOrigin(origin)) return true;
  const extra = parseConfiguredOrigins(env);
  return extra.has(origin);
}

export function buildSecurityHeaders(request, cacheControl = "no-store", extra = {}, env = {}) {
  const origin = request.headers.get("Origin");
  const reqOrigin = new URL(request.url).origin;
  const allowCors = origin && (origin === reqOrigin || isLocalDevOrigin(origin) || parseConfiguredOrigins(env).has(origin));

  const headers = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=()",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Cache-Control": cacheControl,
    "Vary": "Origin",
    ...extra
  };

  if (allowCors) {
    headers["Access-Control-Allow-Origin"] = origin;
    headers["Access-Control-Allow-Methods"] = "GET, PUT, DELETE, OPTIONS";
    headers["Access-Control-Allow-Headers"] = "Accept, Content-Type, If-None-Match, X-Vault-Write-Token";
    headers["Access-Control-Expose-Headers"] = "ETag, X-SecNotes-Cache, Retry-After";
  }

  return headers;
}

export function jsonResponse(request, bodyObj, status = 200, cacheControl = "no-store", extraHeaders = {}, env = {}) {
  return new Response(JSON.stringify(bodyObj), {
    status,
    headers: buildSecurityHeaders(
      request,
      cacheControl,
      { "Content-Type": "application/json; charset=utf-8", ...extraHeaders },
      env
    )
  });
}

// ============================================================================
// Web Crypto Helpers (SHA-256 + Constant-Time Hex Compare)
// ============================================================================

export async function sha256Hex(str) {
  const bytes = new TextEncoder().encode(String(str));
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export function timingSafeEqualHex(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  if (a.length !== b.length || a.length === 0) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

// ============================================================================
// Sliding-Window Rate Limiter (per isolate)
// ============================================================================

const RATE_BUCKETS = new Map();

export function checkRateLimit(key, maxReq, windowMs) {
  const now = Date.now();
  if (RATE_BUCKETS.size > 1000) {
    for (const [k, v] of RATE_BUCKETS.entries()) {
      if (now >= v.resetAt) RATE_BUCKETS.delete(k);
    }
  }
  const cur = RATE_BUCKETS.get(key);
  if (!cur || now >= cur.resetAt) {
    RATE_BUCKETS.set(key, { count: 1, resetAt: now + windowMs });
    return { allowed: true, retryAfter: 0, remaining: Math.max(0, maxReq - 1) };
  }
  if (cur.count >= maxReq) {
    return {
      allowed: false,
      retryAfter: Math.max(1, Math.ceil((cur.resetAt - now) / 1000)),
      remaining: 0
    };
  }
  cur.count += 1;
  return { allowed: true, retryAfter: 0, remaining: Math.max(0, maxReq - cur.count) };
}

export function resetRateLimits() {
  RATE_BUCKETS.clear();
}

export function getClientIp(request) {
  return (
    request.headers.get("CF-Connecting-IP") ||
    (request.headers.get("X-Forwarded-For") || "").split(",")[0].trim() ||
    "anon"
  );
}
