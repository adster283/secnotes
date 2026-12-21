import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { beforeEach, describe, expect, it } from "vitest";
import worker from "../worker/index.js";
import { resetRateLimits } from "../worker/security.js";
import { resetVaultCoherenceCache } from "../worker/vault.js";
import { createMockKv, installMockCaches } from "./helpers.js";

const ROOT = process.cwd();
const BASE = "https://secnotes.workers.dev";
const CRYPTO_SRC = fs.readFileSync(path.join(ROOT, "assets/js/vault-crypto.js"), "utf8");
const SYNC_SRC = fs.readFileSync(path.join(ROOT, "assets/js/vault-sync.js"), "utf8");

function makeLocalStorage() {
  const store = new Map();
  return {
    getItem: (k) => (store.has(k) ? store.get(k) : null),
    setItem: (k, v) => store.set(k, String(v)),
    removeItem: (k) => store.delete(k),
    clear: () => store.clear(),
    _map: store
  };
}

function createClient(fetchImpl, opts = {}) {
  const ls = opts.localStorage || makeLocalStorage();
  const winListeners = new Map();
  const docListeners = new Map();
  const events = [];

  const document = {
    readyState: "loading", // prevent auto-init so tests control init() explicitly
    visibilityState: "visible",
    addEventListener(type, fn) {
      if (!docListeners.has(type)) docListeners.set(type, []);
      docListeners.get(type).push(fn);
    },
    dispatchEvent(evt) {
      (docListeners.get(evt.type) || []).forEach((fn) => fn(evt));
    }
  };

  const win = {
    crypto: globalThis.crypto,
    document,
    localStorage: ls,
    location: {
      origin: BASE,
      pathname: "/",
      search: opts.search || "",
      hash: opts.hash || ""
    },
    history: {
      replaceState(_s, _t, url) {
        const u = new URL(url, BASE);
        win.location.pathname = u.pathname;
        win.location.search = u.search;
        win.location.hash = u.hash;
      }
    },
    CustomEvent: class CustomEvent {
      constructor(type, init = {}) {
        this.type = type;
        this.detail = init.detail;
      }
    },
    addEventListener(type, fn) {
      if (!winListeners.has(type)) winListeners.set(type, []);
      winListeners.get(type).push(fn);
    },
    dispatchEvent(evt) {
      events.push(evt);
      (winListeners.get(evt.type) || []).forEach((fn) => fn(evt));
    },
    fetch: fetchImpl,
    setTimeout,
    clearTimeout,
    setInterval,
    clearInterval,
    TextEncoder,
    TextDecoder,
    atob,
    btoa,
    URL,
    Date,
    Math,
    JSON,
    Promise,
    Uint8Array,
    Set,
    Object,
    Array,
    Number,
    String,
    Boolean,
    Error,
    RegExp,
    encodeURIComponent,
    decodeURIComponent,
    parseInt
  };
  win.window = win;
  win.globalThis = win;

  const ctx = vm.createContext(win);
  vm.runInContext(CRYPTO_SRC, ctx);
  vm.runInContext(SYNC_SRC, ctx);

  return {
    win,
    ls,
    events,
    document,
    C: win.SecVaultCrypto,
    S: win.SecVaultSync
  };
}

function makeWorkerFetch(env, interceptor) {
  return async (url, init = {}) => {
    const fullUrl = String(url).startsWith("http") ? String(url) : `${BASE}${url}`;
    const req = new Request(fullUrl, init);
    if (interceptor) {
      const overridden = await interceptor(req, env, () => worker.fetch(req, env));
      if (overridden) return overridden;
    }
    return await worker.fetch(req, env);
  };
}

describe("Vault Sync Client State Machine (End-to-End)", () => {
  let kv;
  let env;

  beforeEach(() => {
    resetRateLimits();
    resetVaultCoherenceCache();
    installMockCaches();
    kv = createMockKv();
    env = { SECNOTES_KV: kv };
  });

  it("creates a vault, debounces rapid edits into a single v2 push, and persists metadata", async () => {
    let putCount = 0;
    const client = createClient(makeWorkerFetch(env, (req, _e, next) => {
      if (req.method === "PUT") putCount += 1;
      return next();
    }));

    const created = await client.S.createNewVault();
    expect(created.ok).toBe(true);
    expect(putCount).toBe(1);
    expect(client.S.getStatus().version).toBe(1);

    // Three rapid edits -> single debounced push
    client.S.recordLocalDelta("vendors", "cisco", true, { label: "Cisco" });
    client.S.recordLocalDelta("vendors", "oracle", true, { label: "Oracle" });
    client.S.recordLocalDelta("packs", "soho-routers", true);
    expect(client.S.getStatus().dirty).toBe(true);

    const pRes = await client.S.pushState();
    expect(pRes.ok).toBe(true);
    expect(pRes.version).toBe(2);
    expect(putCount).toBe(2);
    expect(client.S.getStatus().dirty).toBe(false);

    const meta = JSON.parse(client.ls.getItem("secnotes-vault-meta-v1"));
    expect(meta.version).toBe(2);
    expect(meta.dirty).toBe(false);
    expect(meta.lastSizeBytes).toBeGreaterThan(0);
  });

  it("ignores stale Cloudflare KV edge reads returning an older version right after PUT", async () => {
    let staleV1Payload = null;
    let serveStale = false;
    const client = createClient(makeWorkerFetch(env, async (req, _e, next) => {
      if (serveStale && req.method === "GET") {
        return new Response(JSON.stringify(staleV1Payload), {
          status: 200,
          headers: { "Content-Type": "application/json" }
        });
      }
      return await next();
    }));

    const created = await client.S.createNewVault();
    expect(created.ok).toBe(true);
    const mat = await client.C.deriveTeamKeyMaterial(created.teamKey);
    const getV1 = await worker.fetch(new Request(`${BASE}/api/vault/${mat.vaultId}`), env);
    staleV1Payload = await getV1.json();

    // Push v2 with Cisco
    client.S.recordLocalDelta("vendors", "cisco", true, { label: "Cisco" });
    const p2 = await client.S.pushState();
    expect(p2.version).toBe(2);

    // Edge returns stale v1 -> client must NOT rewind to v1 or drop Cisco
    serveStale = true;
    const pull = await client.S.pullVault({ force: true });
    expect(pull.ok).toBe(true);
    expect(pull.staleIgnored).toBe(true);
    expect(client.S.getStatus().version).toBe(2);
    const lww = JSON.parse(client.ls.getItem("secnotes-vault-lww-state-v1"));
    expect(lww.vendors.cisco.hidden).toBe(true);
    expect(lww.vendors.cisco.label).toBe("Cisco");
  });

  it("merges concurrent two-analyst 409 conflicts and beats future-skewed teammate tombstones", async () => {
    const fetchFn = makeWorkerFetch(env);
    const a = createClient(fetchFn);
    const b = createClient(fetchFn);

    const created = await a.S.createNewVault();
    expect(created.ok).toBe(true);
    await b.S.joinWithKey(created.teamKey);

    // Analyst A adds Cisco (v2)
    a.S.recordLocalDelta("vendors", "cisco", true, { label: "Cisco" });
    const aPush = await a.S.pushState();
    expect(aPush.version).toBe(2);

    // Analyst B (still on v1) adds Oracle -> 409 -> LWW merge -> v3 preserving both
    b.S.recordLocalDelta("vendors", "oracle", true, { label: "Oracle" });
    const bPush = await b.S.pushState();
    expect(bPush.ok).toBe(true);
    expect(bPush.version).toBe(3);

    const bVendors = JSON.parse(b.ls.getItem("secnotes-hidden-vendors-v1"));
    expect(bVendors.cisco).toBeDefined();
    expect(bVendors.oracle).toBeDefined();

    // Clock-skew resilience: inject a teammate tombstone 1 hour in the future for "juniper"
    const mat = await a.C.deriveTeamKeyMaterial(created.teamKey);
    const futureTs = Date.now() + 3600 * 1000;
    const skewedState = a.C.mergeVaultStates(
      JSON.parse(b.ls.getItem("secnotes-vault-lww-state-v1")),
      { v: 1, packs: {}, vendors: { juniper: { hidden: false, updatedAt: futureTs } }, products: {}, cves: {} }
    );
    const encSkew = await a.C.encryptVaultState(skewedState, mat.encKey, mat.vaultId, 4);
    await worker.fetch(new Request(`${BASE}/api/vault/${mat.vaultId}`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", "X-Vault-Write-Token": mat.writeToken },
      body: JSON.stringify({ expectedVersion: 3, iv: encSkew.iv, ciphertext: encSkew.ciphertext })
    }), env);

    await a.S.pullVault({ force: true });
    // Analyst A re-adds Juniper locally -> monotonicNow beats futureTs + 1!
    a.S.recordLocalDelta("vendors", "juniper", true, { label: "Juniper" });
    const readd = await a.S.pushState();
    expect(readd.ok).toBe(true);
    await b.S.pullVault({ force: true });
    const finalVendors = JSON.parse(b.ls.getItem("secnotes-hidden-vendors-v1"));
    expect(finalVendors.juniper).toBeDefined();
  });

  it("refuses to let a #tvkey=sn2-ro-... URL downgrade an existing sn2-rw-... key for the same vault", async () => {
    const fetchFn = makeWorkerFetch(env);
    const ls = makeLocalStorage();
    const initial = createClient(fetchFn, { localStorage: ls });
    const created = await initial.S.createNewVault();
    expect(created.ok).toBe(true);

    // Open same vault's Read-Only TV link in the same browser
    const reopened = createClient(fetchFn, {
      localStorage: ls,
      hash: `#tvkey=${encodeURIComponent(created.tvKey)}`
    });
    await reopened.S.init();

    expect(reopened.win.location.hash).toBe(""); // fragment stripped
    expect(reopened.S.getStatus().mode).toBe("rw");
    expect(reopened.ls.getItem("secnotes-vault-key-v1")).toBe(created.teamKey);
  });

  it("persists dirty state on 429 and flushes on retry; handles 404 re-upload and tombstone-stripping disconnect", async () => {
    let return429 = false;
    const fetchFn = makeWorkerFetch(env, async (req, _e, next) => {
      if (return429 && req.method === "PUT") {
        return new Response(JSON.stringify({ error: "Rate limited", retryAfter: 1 }), {
          status: 429,
          headers: { "Content-Type": "application/json", "Retry-After": "1" }
        });
      }
      return await next();
    });

    const client = createClient(fetchFn);
    const created = await client.S.createNewVault();
    expect(created.ok).toBe(true);

    // Simulate 429 on edit push
    return429 = true;
    client.S.recordLocalDelta("vendors", "fortinet", true, { label: "Fortinet" });
    const failPush = await client.S.pushState();
    expect(failPush.ok).toBe(false);
    expect(failPush.status).toBe(429);
    expect(client.S.getStatus().dirty).toBe(true);

    const metaAfter429 = JSON.parse(client.ls.getItem("secnotes-vault-meta-v1"));
    expect(metaAfter429.dirty).toBe(true);

    // Recover from 429
    return429 = false;
    const retryOk = await client.S.syncNow();
    expect(retryOk.ok).toBe(true);
    expect(client.S.getStatus().dirty).toBe(false);
    expect(client.S.getStatus().version).toBe(2);

    // Delete vault on server to simulate 90-day expiry / key deletion
    const mat = await client.C.deriveTeamKeyMaterial(created.teamKey);
    await worker.fetch(new Request(`${BASE}/api/vault/${mat.vaultId}`, {
      method: "DELETE",
      headers: { "X-Vault-Write-Token": mat.writeToken }
    }), env);
    resetVaultCoherenceCache();

    const missingPull = await client.S.pullVault({ force: true });
    expect(missingPull.missing).toBe(true);
    expect(client.S.getStatus().vaultMissing).toBe(true);

    // Re-upload local rules recovers cleanly at v1
    const reup = await client.S.reuploadLocalState();
    expect(reup.ok).toBe(true);
    expect(reup.version).toBe(1);
    expect(client.S.getStatus().vaultMissing).toBe(false);

    // Un-hide a vendor to create a tombstone, then disconnect() -> tombstone stripped, active kept
    client.S.recordLocalDelta("vendors", "fortinet", false);
    client.S.recordLocalDelta("vendors", "palo-alto", true, { label: "Palo Alto" });
    client.S.disconnect();
    expect(client.S.getStatus().connected).toBe(false);
    const localAfterDisc = JSON.parse(client.ls.getItem("secnotes-vault-lww-state-v1"));
    expect(localAfterDisc.vendors.fortinet).toBeUndefined();
    expect(localAfterDisc.vendors["palo-alto"].hidden).toBe(true);
  });

  it("auto-compacts heavily churned vaults to avoid 413 Payload Too Large", async () => {
    const client = createClient(makeWorkerFetch(env));
    const created = await client.S.createNewVault();
    expect(created.ok).toBe(true);

    const state = client.C.createEmptyVaultState();
    const now = Date.now();
    for (let i = 0; i < 240; i++) {
      state.cves[`CVE-2025-${String(1000 + i)}`] = {
        hidden: true,
        updatedAt: now - (240 - i) * 1000,
        reason: "Bulk triage noise suppression",
        title: "X".repeat(120)
      };
    }
    client.ls.setItem("secnotes-vault-lww-state-v1", JSON.stringify(state));

    const pushed = await client.S.pushState();
    expect(pushed.ok).toBe(true);
    expect(pushed.sizeBytes).toBeLessThan(32 * 1024);
  });

  it("updates state across tabs when a storage event arrives", async () => {
    const client = createClient(makeWorkerFetch(env));
    const created = await client.S.createNewVault();
    expect(created.ok).toBe(true);
    await client.S.init();

    const mat = await client.C.deriveTeamKeyMaterial(created.teamKey);
    const updatedState = {
      v: 1,
      packs: { "cms-plugins": { hidden: true, updatedAt: Date.now() } },
      vendors: {},
      products: {},
      cves: {}
    };
    const nextMeta = {
      vaultId: mat.vaultId,
      version: 9,
      etag: "abc123",
      dirty: false,
      lastSyncAt: new Date().toISOString()
    };

    client.ls.setItem("secnotes-vault-meta-v1", JSON.stringify(nextMeta));
    client.win.dispatchEvent({ type: "storage", key: "secnotes-vault-meta-v1", newValue: JSON.stringify(nextMeta) });
    expect(client.S.getStatus().version).toBe(9);

    const beforeCount = client.events.filter((e) => e.type === "secnotes:vault-updated").length;
    client.ls.setItem("secnotes-vault-lww-state-v1", JSON.stringify(updatedState));
    client.win.dispatchEvent({ type: "storage", key: "secnotes-vault-lww-state-v1", newValue: JSON.stringify(updatedState) });
    const afterCount = client.events.filter((e) => e.type === "secnotes:vault-updated").length;
    expect(afterCount).toBe(beforeCount + 1);
  });
});
