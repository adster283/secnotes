/**
 * secnotes-2.0 Unified Cloudflare Worker Entrypoint
 *
 * Serves both:
 *   1. Static Hugo site via Workers Static Assets (env.ASSETS)
 *   2. Hardened same-origin /api/* backend + staggered 30-min KV radar cron
 *
 * Routes:
 *   GET  /api/health
 *   GET  /api/radar.json        (5m shared cache, rate-limited ?fresh=1)
 *   GET  /api/rss               (10m shared cache, dynamic silence filters)
 *   GET  /api/cve?id=CVE-...    (6h shared cache)
 *   GET  /api/cve-iocs?cve=...  (6h shared cache, on-demand only)
 *   GET  /api/intel?q=...       (6h IP/URL, 24h hash/domain shared cache)
 *   GET  /api/certs?domain=...  (12h shared cache)
 *   GET|PUT|DELETE /api/vault/:id  (Zero-knowledge E2EE team sync vault)
 */

import { CACHE_TTLS, getSharedCache, putSharedCache } from "./cache.js";
import { classifyIntelInput, handleCertRecon, handleCveDetail, handleCveIocs, handleIntelLookup } from "./intel.js";
import { RADAR_CACHE_KEY, getRadarSnapshot, handleScheduledCron } from "./radar-cron.js";
import { handleCuratedRss } from "./rss.js";
import {
  buildSecurityHeaders,
  checkRateLimit,
  getClientIp,
  isOriginAllowed,
  jsonResponse
} from "./security.js";
import { handleVaultRequest } from "./vault.js";

async function serveCachedJson(request, url, env, ctx, { cacheKey, computeFn, ttlChooser, freshAllowed = true }) {
  const clientIp = getClientIp(request);
  const wantFresh = freshAllowed && url.searchParams.get("fresh") === "1";

  if (!wantFresh) {
    const cached = await getSharedCache(cacheKey, env);
    if (cached && cached.data) {
      const ttl = Number(cached.data.cacheTtlSec || 300);
      return jsonResponse(
        request,
        { ...cached.data, cacheHit: true, cacheLayer: cached.layer },
        200,
        `public, max-age=${ttl}`,
        { "X-SecNotes-Cache": "HIT", "X-SecNotes-Cache-Layer": cached.layer },
        env
      );
    }
  } else {
    const freshLimit = checkRateLimit(`fresh:${clientIp}`, 6, 60000);
    if (!freshLimit.allowed) {
      return jsonResponse(
        request,
        { error: "Refresh rate limit exceeded — please wait before forcing a fresh fetch.", retryAfter: freshLimit.retryAfter },
        429,
        "no-store",
        { "Retry-After": String(freshLimit.retryAfter) },
        env
      );
    }
  }

  const missLimit = checkRateLimit(`miss:${clientIp}`, 45, 60000);
  if (!missLimit.allowed) {
    return jsonResponse(
      request,
      { error: "Rate limit exceeded. Please wait briefly and try again.", retryAfter: missLimit.retryAfter },
      429,
      "no-store",
      { "Retry-After": String(missLimit.retryAfter) },
      env
    );
  }

  const result = await computeFn();
  if (result.status !== 200 || !result.body) {
    return jsonResponse(request, result.body || { error: "Lookup failed" }, result.status || 400, "no-store", {}, env);
  }

  const ttlSec = ttlChooser(result.body);
  const payload = {
    ...result.body,
    cachedAt: new Date().toISOString(),
    cacheTtlSec: ttlSec,
    cacheHit: false
  };

  if (ttlSec > 0) {
    await putSharedCache(cacheKey, payload, ttlSec, env, ctx);
  }

  return jsonResponse(
    request,
    payload,
    200,
    ttlSec > 0 ? `public, max-age=${ttlSec}` : "no-store",
    { "X-SecNotes-Cache": "MISS" },
    env
  );
}

function attachStaticSecurityHeaders(res) {
  const headers = new Headers(res.headers);
  if (!headers.has("X-Content-Type-Options")) headers.set("X-Content-Type-Options", "nosniff");
  if (!headers.has("X-Frame-Options")) headers.set("X-Frame-Options", "DENY");
  if (!headers.has("Referrer-Policy")) headers.set("Referrer-Policy", "no-referrer");
  if (!headers.has("Permissions-Policy")) headers.set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()");
  if (!headers.has("Strict-Transport-Security")) headers.set("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  const ct = (headers.get("Content-Type") || "").toLowerCase();
  if (ct.includes("text/html")) {
    headers.set("Cache-Control", "no-cache");
  }
  return new Response(res.body, { status: res.status, statusText: res.statusText, headers });
}

export default {
  async fetch(request, env = {}, ctx = null) {
    const url = new URL(request.url);
    const path = url.pathname;

    // Non-API requests fall through to Workers Static Assets
    if (!path.startsWith("/api/")) {
      if (env && env.ASSETS && typeof env.ASSETS.fetch === "function") {
        const assetRes = await env.ASSETS.fetch(request);
        return attachStaticSecurityHeaders(assetRes);
      }
      return jsonResponse(request, { error: "Not found" }, 404, "no-store", {}, env);
    }

    // Strict dynamic origin validation for /api/*
    if (request.method === "OPTIONS") {
      if (!isOriginAllowed(request, env)) {
        return new Response(null, { status: 403 });
      }
      return new Response(null, {
        status: 204,
        headers: buildSecurityHeaders(request, "no-store", {}, env)
      });
    }

    if (!isOriginAllowed(request, env)) {
      return jsonResponse(request, { error: "Origin not allowed" }, 403, "no-store", {}, env);
    }

    try {
      // 1. Health endpoint (never leaks secret values)
      if (request.method === "GET" && path === "/api/health") {
        return jsonResponse(
          request,
          {
            ok: true,
            service: "secnotes-2.0",
            origin: url.origin,
            endpoints: [
              "/api/health",
              "/api/radar.json",
              "/api/rss?silence=<b64>&minCvss=9.5&include=kev,vendor,cert,cve",
              "/api/cve?id=CVE-YYYY-NNNN",
              "/api/cve-iocs?cve=CVE-YYYY-NNNN",
              "/api/intel?q=<ip|domain|url|hash>",
              "/api/certs?domain=<domain>",
              "/api/vault/:id"
            ],
            configured: {
              kv: Boolean(env?.SECNOTES_KV),
              otx: Boolean(env?.OTX_API_KEY),
              threatfox: Boolean(env?.ABUSECH_AUTH_KEY),
              urlhaus: Boolean(env?.ABUSECH_AUTH_KEY),
              malwarebazaar: Boolean(env?.ABUSECH_AUTH_KEY),
              virustotal: Boolean(env?.VIRUSTOTAL_API_KEY),
              abuseipdb: Boolean(env?.ABUSEIPDB_API_KEY),
              ipinfo: Boolean(env?.IPINFO_TOKEN),
              metadefender: Boolean(env?.METADEFENDER_API_KEY)
            }
          },
          200,
          "no-store",
          {},
          env
        );
      }

      // 2. Zero-Knowledge E2EE Vault API
      if (path.startsWith("/api/vault/")) {
        const vaultId = path.slice("/api/vault/".length).trim();
        return await handleVaultRequest(request, url, vaultId, env);
      }

      // All remaining /api/* endpoints are GET-only
      if (request.method !== "GET") {
        return jsonResponse(request, { error: "Method not allowed" }, 405, "no-store", {}, env);
      }

      // 3. Dynamic Threat Radar Snapshot (/api/radar.json)
      if (path === "/api/radar.json") {
        return await serveCachedJson(request, url, env, ctx, {
          cacheKey: RADAR_CACHE_KEY,
          computeFn: async () => {
            const snapshot = await getRadarSnapshot(env, ctx);
            return { status: 200, body: snapshot };
          },
          ttlChooser: () => CACHE_TTLS.RADAR_JSON
        });
      }

      // 4. Dynamic Curated RSS 2.0 Feed (/api/rss)
      if (path === "/api/rss" || path === "/api/rss.xml") {
        return await handleCuratedRss(request, url, env, ctx);
      }

      // 5. Live Any-CVE Deep-Dive (/api/cve?id=CVE-YYYY-NNNN)
      if (path === "/api/cve") {
        const rawId = (url.searchParams.get("id") || url.searchParams.get("cve") || "").trim().toUpperCase();
        const cacheKey = `https://cache.secnotes.internal/api/cve?id=${encodeURIComponent(rawId)}`;
        return await serveCachedJson(request, url, env, ctx, {
          cacheKey,
          computeFn: () => handleCveDetail(rawId, env),
          ttlChooser: (b) => (b.found && (!b.degraded || b.degraded.length === 0) ? CACHE_TTLS.CVE_DETAIL : CACHE_TTLS.DEGRADED_SHORT)
        });
      }

      // 6. On-demand CVE -> IOCs (/api/cve-iocs?cve=CVE-YYYY-NNNN)
      if (path === "/api/cve-iocs") {
        const rawCve = (url.searchParams.get("cve") || url.searchParams.get("id") || "").trim().toUpperCase();
        const cacheKey = `https://cache.secnotes.internal/api/cve-iocs?cve=${encodeURIComponent(rawCve)}`;
        return await serveCachedJson(request, url, env, ctx, {
          cacheKey,
          computeFn: () => handleCveIocs(rawCve, env),
          ttlChooser: (b) => (!b.degraded || b.degraded.length === 0 ? CACHE_TTLS.CVE_IOCS : CACHE_TTLS.DEGRADED_SHORT)
        });
      }

      // 7. Unified IP / Domain / URL / Hash Triage (/api/intel?q=...)
      if (path === "/api/intel") {
        const rawQ = (url.searchParams.get("q") || "").trim();
        const parsed = classifyIntelInput(rawQ);
        const canonical = parsed ? `${parsed.type}:${parsed.query}` : rawQ.toLowerCase().slice(0, 128);
        const cacheKey = `https://cache.secnotes.internal/api/intel?q=${encodeURIComponent(canonical)}`;
        return await serveCachedJson(request, url, env, ctx, {
          cacheKey,
          computeFn: () => handleIntelLookup(rawQ, env),
          ttlChooser: (b) => {
            if (b.private) return 0;
            const degraded = Array.isArray(b.degraded) && b.degraded.length > 0;
            if (b.type === "hash" || b.type === "domain") {
              return degraded ? CACHE_TTLS.DEGRADED_HASH : CACHE_TTLS.INTEL_HASH_DOM;
            }
            return degraded ? CACHE_TTLS.DEGRADED_SHORT * 2 : CACHE_TTLS.INTEL_IP_URL;
          }
        });
      }

      // 8. CT Logs, Security Headers & Lookalike Recon (/api/certs?domain=...)
      if (path === "/api/certs") {
        const rawDom = (url.searchParams.get("domain") || "").trim().toLowerCase();
        const cacheKey = `https://cache.secnotes.internal/api/certs?domain=${encodeURIComponent(rawDom)}`;
        return await serveCachedJson(request, url, env, ctx, {
          cacheKey,
          computeFn: () => handleCertRecon(rawDom),
          ttlChooser: (b) => (!b.degraded || b.degraded.length === 0 ? CACHE_TTLS.CERTS : CACHE_TTLS.DEGRADED_SHORT)
        });
      }

      return jsonResponse(request, { error: "API route not found" }, 404, "no-store", {}, env);
    } catch {
      // Never leak stack traces or upstream details
      return jsonResponse(request, { error: "Internal proxy error" }, 500, "no-store", {}, env);
    }
  },

  async scheduled(event, env, ctx) {
    const work = handleScheduledCron(event?.cron || "", env);
    if (ctx && typeof ctx.waitUntil === "function") {
      ctx.waitUntil(work);
    } else {
      await work;
    }
  }
};
