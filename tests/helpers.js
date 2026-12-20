/**
 * Shared in-memory mocks for Cloudflare KV and caches.default in Vitest.
 */
export function createMockKv() {
  const store = new Map();
  const puts = [];
  return {
    store,
    puts,
    async get(key) {
      return store.has(key) ? store.get(key) : null;
    },
    async put(key, value, options = {}) {
      store.set(key, String(value));
      puts.push({ key, value: String(value), options });
    },
    async delete(key) {
      store.delete(key);
    }
  };
}

export function createMockEdgeCache() {
  const store = new Map();
  return {
    store,
    async match(req) {
      const k = typeof req === "string" ? req : req.url;
      const res = store.get(k);
      return res ? res.clone() : undefined;
    },
    async put(req, res) {
      const k = typeof req === "string" ? req : req.url;
      store.set(k, res.clone());
    },
    async delete(req) {
      const k = typeof req === "string" ? req : req.url;
      return store.delete(k);
    },
    clear() {
      store.clear();
    }
  };
}

export function installMockCaches() {
  const edge = createMockEdgeCache();
  globalThis.caches = { default: edge };
  return edge;
}
