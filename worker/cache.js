/**
 * Two-Tier Shared Edge Cache: L1 (caches.default) + L2 (SECNOTES_KV)
 *
 * Ensures multiple analysts querying the same IOC/CVE trigger only 1 upstream API call.
 */

export const CACHE_TTLS = {
  RADAR_JSON: 300,      // 5 min
  RSS_XML: 600,         // 10 min
  CVE_DETAIL: 21600,    // 6 hours
  CVE_IOCS: 21600,      // 6 hours
  INTEL_IP_URL: 21600,  // 6 hours
  INTEL_HASH_DOM: 86400,// 24 hours
  CERTS: 43200,         // 12 hours
  DEGRADED_SHORT: 300,  // 5 min
  DEGRADED_HASH: 7200   // 2 hours
};

const KV_CACHE_PREFIX = "cache:";

function getEdgeCache() {
  try {
    if (typeof caches !== "undefined" && caches.default) return caches.default;
  } catch {
    // Not available in some local test environments
  }
  return null;
}

export async function getSharedCache(cacheKeyUrl, env = {}) {
  const edge = getEdgeCache();
  // L1: Edge Cache
  if (edge) {
    try {
      const hit = await edge.match(new Request(cacheKeyUrl, { method: "GET" }));
      if (hit) {
        const parsed = await hit.json();
        if (parsed && typeof parsed === "object") {
          return { data: parsed, layer: "edge" };
        }
      }
    } catch {
      // Fall through to L2 KV
    }
  }

  // L2: KV fallback
  if (env && env.SECNOTES_KV && typeof env.SECNOTES_KV.get === "function") {
    try {
      const raw = await env.SECNOTES_KV.get(`${KV_CACHE_PREFIX}${cacheKeyUrl}`);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (parsed && typeof parsed === "object") {
          // Best-effort backfill into L1 edge cache
          if (edge) {
            const ttl = Math.max(60, Number(parsed.cacheTtlSec || 300));
            const backfill = new Response(raw, {
              status: 200,
              headers: {
                "Content-Type": "application/json; charset=utf-8",
                "Cache-Control": `public, max-age=${ttl}`
              }
            });
            edge.put(new Request(cacheKeyUrl, { method: "GET" }), backfill).catch(() => {});
          }
          return { data: parsed, layer: "kv" };
        }
      }
    } catch {
      // Fail-safe cache miss
    }
  }

  return null;
}

export async function putSharedCache(cacheKeyUrl, valueObj, ttlSec, env = {}, ctx = null) {
  if (!ttlSec || ttlSec <= 0) return;
  const serialized = JSON.stringify(valueObj);
  const edgeTtl = Math.max(1, Math.floor(ttlSec));
  const kvTtl = Math.max(60, Math.floor(ttlSec));
  const tasks = [];

  const edge = getEdgeCache();
  if (edge) {
    const res = new Response(serialized, {
      status: 200,
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": `public, max-age=${edgeTtl}`
      }
    });
    tasks.push(edge.put(new Request(cacheKeyUrl, { method: "GET" }), res).catch(() => {}));
  }

  if (env && env.SECNOTES_KV && typeof env.SECNOTES_KV.put === "function") {
    tasks.push(
      env.SECNOTES_KV.put(`${KV_CACHE_PREFIX}${cacheKeyUrl}`, serialized, { expirationTtl: kvTtl }).catch(() => {})
    );
  }

  const all = Promise.all(tasks);
  if (ctx && typeof ctx.waitUntil === "function") {
    ctx.waitUntil(all);
  } else {
    await all;
  }
}

export async function deleteSharedCache(cacheKeyUrl, env = {}) {
  const edge = getEdgeCache();
  if (edge) {
    try {
      await edge.delete(new Request(cacheKeyUrl, { method: "GET" }));
    } catch {
      // ignore
    }
  }
  if (env && env.SECNOTES_KV && typeof env.SECNOTES_KV.delete === "function") {
    try {
      await env.SECNOTES_KV.delete(`${KV_CACHE_PREFIX}${cacheKeyUrl}`);
    } catch {
      // ignore
    }
  }
}
