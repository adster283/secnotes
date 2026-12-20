/**
 * secnotes-2.0 Zero-Knowledge E2EE Team Sync Client (window.SecVaultSync)
 *
 * - Syncs Silence Studio rules (packs, vendors, products, CVEs) across a team with zero login & zero PII.
 * - Uses Web Crypto LWW-Element-Set encryption (SecVaultCrypto).
 * - Polls GET /api/vault/:id every 60s + on tab focus/visibility with If-None-Match (304 when unchanged).
 * - Optimistic locking (expectedVersion): on 409 Conflict, decrypts latest blob, merges deterministically
 *   by newest updatedAt, re-encrypts with fresh random 96-bit IV, and retries.
 * - Supports Read-Only TV Keys (via manual paste or /#tvkey=sn2-ro-... hash fragment, stripped immediately).
 * - Supports "Rotate Team Key" for offboarding an analyst (creates new vault, deletes old vault).
 */
(function (root) {
  "use strict";

  const KEY_STORAGE = "secnotes-vault-key-v1";
  const STATE_STORAGE = "secnotes-vault-lww-state-v1";
  const PACKS_LS = "secnotes-silence-packs-v1";
  const VENDORS_LS = "secnotes-hidden-vendors-v1";
  const PRODUCTS_LS = "secnotes-hidden-products-v1";
  const CVES_LS = "secnotes-verified-cves-v1";
  const POLL_INTERVAL_MS = 60000;

  let activeMaterial = null;
  let currentVersion = 0;
  let currentEtag = "";
  let lastSyncAt = "";
  let lastError = "";
  let syncInFlight = false;
  let pushTimer = null;
  let pollTimer = null;

  const C = () => root.SecVaultCrypto;

  function loadJson(key, fallback) {
    try {
      const raw = root.localStorage.getItem(key);
      return raw ? JSON.parse(raw) : fallback;
    } catch (_) {
      return fallback;
    }
  }

  function saveJson(key, val) {
    try {
      root.localStorage.setItem(key, JSON.stringify(val));
    } catch (_) {}
  }

  function readLocalLegacyIntoLww() {
    const base = C().normalizeVaultState(loadJson(STATE_STORAGE, null));
    const now = Date.now();
    const packs = loadJson(PACKS_LS, {});
    const vendors = loadJson(VENDORS_LS, {});
    const products = loadJson(PRODUCTS_LS, {});
    const cves = loadJson(CVES_LS, {});

    for (const [k, v] of Object.entries(packs || {})) {
      if (v && !base.packs[k]) base.packs[k] = { hidden: true, updatedAt: now };
    }
    for (const [k, v] of Object.entries(vendors || {})) {
      if (v && !base.vendors[k]) {
        base.vendors[k] = {
          hidden: true,
          updatedAt: Date.parse(v.at || "") || now,
          label: v.label || k,
          reason: v.reason || ""
        };
      }
    }
    for (const [k, v] of Object.entries(products || {})) {
      if (v && !base.products[k]) {
        base.products[k] = {
          hidden: true,
          updatedAt: Date.parse(v.at || "") || now,
          label: v.label || k,
          vendor: v.vendor || ""
        };
      }
    }
    for (const [k, v] of Object.entries(cves || {})) {
      if (v && !base.cves[k]) {
        base.cves[k] = {
          hidden: true,
          updatedAt: Date.parse(v.at || "") || now,
          reason: v.reason || "Silenced",
          title: v.title || ""
        };
      }
    }
    return base;
  }

  function applyLwwStateToLegacyStorage(state) {
    const norm = C().normalizeVaultState(state);
    saveJson(STATE_STORAGE, norm);

    const packs = {};
    for (const [k, e] of Object.entries(norm.packs)) {
      if (e.hidden) packs[k] = true;
    }
    const vendors = {};
    for (const [k, e] of Object.entries(norm.vendors)) {
      if (e.hidden) vendors[k] = { label: e.label || k, reason: e.reason || "Silenced", at: new Date(e.updatedAt || Date.now()).toISOString() };
    }
    const products = {};
    for (const [k, e] of Object.entries(norm.products)) {
      if (e.hidden) products[k] = { label: e.label || k, vendor: e.vendor || "", at: new Date(e.updatedAt || Date.now()).toISOString() };
    }
    const cves = {};
    for (const [k, e] of Object.entries(norm.cves)) {
      if (e.hidden) cves[k] = { reason: e.reason || "Silenced", title: e.title || "", at: new Date(e.updatedAt || Date.now()).toISOString() };
    }

    saveJson(PACKS_LS, packs);
    saveJson(VENDORS_LS, vendors);
    saveJson(PRODUCTS_LS, products);
    saveJson(CVES_LS, cves);

    if (typeof root.dispatchEvent === "function") {
      root.dispatchEvent(new CustomEvent("secnotes:vault-updated", { detail: { state: norm, status: getStatus() } }));
    }
  }

  function emitStatus() {
    if (typeof root.dispatchEvent === "function") {
      root.dispatchEvent(new CustomEvent("secnotes:vault-status", { detail: getStatus() }));
    }
  }

  function getStatus() {
    return {
      connected: Boolean(activeMaterial),
      mode: activeMaterial ? activeMaterial.mode : "local",
      vaultIdShort: activeMaterial ? `${activeMaterial.vaultId.slice(0, 8)}…` : "",
      version: currentVersion,
      lastSyncAt,
      lastError,
      syncing: syncInFlight
    };
  }

  function recordLocalDelta(bucket, key, hidden, meta = {}) {
    const state = readLocalLegacyIntoLww();
    if (!state[bucket]) return;
    state[bucket][key] = {
      hidden: Boolean(hidden),
      updatedAt: Date.now(),
      ...(meta.label ? { label: meta.label } : {}),
      ...(meta.reason ? { reason: meta.reason } : {}),
      ...(meta.title ? { title: meta.title } : {}),
      ...(meta.vendor ? { vendor: meta.vendor } : {})
    };
    saveJson(STATE_STORAGE, state);
    if (activeMaterial && activeMaterial.mode === "rw") {
      schedulePush();
    }
  }

  function syncLegacySnapshotToLww(packs, vendors, products, cves) {
    const state = C().normalizeVaultState(loadJson(STATE_STORAGE, null));
    const now = Date.now();

    const syncBucket = (bucketName, activeMap, metaFn) => {
      const target = state[bucketName];
      const nextKeys = new Set(Object.keys(activeMap || {}));
      for (const k of nextKeys) {
        if (!target[k] || !target[k].hidden) {
          target[k] = { hidden: true, updatedAt: now, ...metaFn(k, activeMap[k]) };
        }
      }
      for (const k of Object.keys(target)) {
        if (target[k].hidden && !nextKeys.has(k)) {
          target[k] = { ...target[k], hidden: false, updatedAt: now };
        }
      }
    };

    syncBucket("packs", packs, () => ({}));
    syncBucket("vendors", vendors, (k, v) => ({ label: v?.label || k, reason: v?.reason || "" }));
    syncBucket("products", products, (k, v) => ({ label: v?.label || k, vendor: v?.vendor || "" }));
    syncBucket("cves", cves, (_, v) => ({ reason: v?.reason || "", title: v?.title || "" }));

    saveJson(STATE_STORAGE, state);
    if (activeMaterial && activeMaterial.mode === "rw") {
      schedulePush();
    }
  }

  function schedulePush() {
    if (pushTimer) clearTimeout(pushTimer);
    pushTimer = setTimeout(() => {
      pushState().catch(() => {});
    }, 600);
  }

  async function pullVault({ force = false } = {}) {
    if (!activeMaterial) return { ok: false, skipped: true };
    if (syncInFlight) return { ok: false, busy: true };
    syncInFlight = true;
    lastError = "";
    emitStatus();

    try {
      const headers = { "Accept": "application/json" };
      if (!force && currentEtag) headers["If-None-Match"] = `"${currentEtag}"`;

      const res = await fetch(`/api/vault/${encodeURIComponent(activeMaterial.vaultId)}`, {
        method: "GET",
        headers,
        cache: "no-store"
      });

      if (res.status === 304) {
        lastSyncAt = new Date().toISOString();
        return { ok: true, notModified: true };
      }

      if (res.status === 404) {
        currentVersion = 0;
        currentEtag = "";
        lastSyncAt = new Date().toISOString();
        return { ok: true, empty: true };
      }

      if (!res.ok) {
        lastError = `Pull failed (HTTP ${res.status})`;
        return { ok: false, status: res.status };
      }

      const data = await res.json();
      const decrypted = await C().decryptVaultState(
        data.iv,
        data.ciphertext,
        activeMaterial.encKey,
        activeMaterial.vaultId,
        data.version
      );

      currentVersion = data.version;
      currentEtag = data.etag || "";
      lastSyncAt = new Date().toISOString();

      const localState = readLocalLegacyIntoLww();
      const merged = activeMaterial.mode === "ro"
        ? decrypted
        : C().mergeVaultStates(localState, decrypted);

      applyLwwStateToLegacyStorage(merged);
      return { ok: true, version: currentVersion, merged };
    } catch (err) {
      lastError = err && err.message ? err.message : "Sync decrypt error";
      return { ok: false, error: lastError };
    } finally {
      syncInFlight = false;
      emitStatus();
    }
  }

  async function pushState(attempt = 0) {
    if (!activeMaterial || activeMaterial.mode !== "rw") return { ok: false, error: "Read-only or disconnected." };
    if (attempt > 3) {
      lastError = "Too many concurrent sync conflicts.";
      emitStatus();
      return { ok: false, error: lastError };
    }

    syncInFlight = true;
    lastError = "";
    emitStatus();

    try {
      let localState = readLocalLegacyIntoLww();
      const nextVersion = currentVersion + 1;
      const encrypted = await C().encryptVaultState(localState, activeMaterial.encKey, activeMaterial.vaultId, nextVersion);

      const res = await fetch(`/api/vault/${encodeURIComponent(activeMaterial.vaultId)}`, {
        method: "PUT",
        headers: {
          "Content-Type": "application/json",
          "X-Vault-Write-Token": activeMaterial.writeToken
        },
        body: JSON.stringify({
          expectedVersion: currentVersion,
          iv: encrypted.iv,
          ciphertext: encrypted.ciphertext
        })
      });

      if (res.status === 409) {
        const conflict = await res.json();
        if (conflict && conflict.version > 0 && conflict.iv && conflict.ciphertext) {
          const remoteState = await C().decryptVaultState(
            conflict.iv,
            conflict.ciphertext,
            activeMaterial.encKey,
            activeMaterial.vaultId,
            conflict.version
          );
          const merged = C().mergeVaultStates(localState, remoteState);
          currentVersion = conflict.version;
          currentEtag = conflict.etag || "";
          applyLwwStateToLegacyStorage(merged);
          syncInFlight = false;
          return await pushState(attempt + 1);
        }
        currentVersion = 0;
        currentEtag = "";
        syncInFlight = false;
        return await pushState(attempt + 1);
      }

      if (!res.ok) {
        const errBody = await res.json().catch(() => ({}));
        lastError = errBody.error || `Push failed (HTTP ${res.status})`;
        return { ok: false, status: res.status, error: lastError };
      }

      const okData = await res.json();
      currentVersion = okData.version;
      currentEtag = okData.etag || "";
      lastSyncAt = new Date().toISOString();
      return { ok: true, version: currentVersion, etag: currentEtag };
    } catch (err) {
      lastError = err && err.message ? err.message : "Push failed";
      return { ok: false, error: lastError };
    } finally {
      syncInFlight = false;
      emitStatus();
    }
  }

  async function createNewVault() {
    const teamKey = C().generateTeamSyncKey();
    activeMaterial = await C().deriveTeamKeyMaterial(teamKey);
    currentVersion = 0;
    currentEtag = "";
    root.localStorage.setItem(KEY_STORAGE, teamKey);
    startPolling();

    const pushed = await pushState();
    return {
      ok: pushed.ok,
      teamKey,
      tvKey: C().exportReadOnlyTvKey(activeMaterial),
      error: pushed.error || ""
    };
  }

  async function joinWithKey(rawKey) {
    const mat = await C().parseSyncKey(rawKey);
    activeMaterial = mat;
    currentVersion = 0;
    currentEtag = "";
    root.localStorage.setItem(KEY_STORAGE, mat.teamKey);
    startPolling();
    const res = await pullVault({ force: true });
    if (res.empty && mat.mode === "rw") {
      await pushState();
    }
    return {
      ok: res.ok !== false,
      mode: mat.mode,
      tvKey: C().exportReadOnlyTvKey(mat),
      teamKey: mat.mode === "rw" ? mat.teamKey : "",
      error: res.error || ""
    };
  }

  async function rotateTeamKey() {
    if (!activeMaterial || activeMaterial.mode !== "rw") {
      return { ok: false, error: "Only Team Sync Keys (read/write) can rotate." };
    }
    const oldMaterial = activeMaterial;
    const latestState = readLocalLegacyIntoLww();

    const newKey = C().generateTeamSyncKey();
    const newMaterial = await C().deriveTeamKeyMaterial(newKey);
    activeMaterial = newMaterial;
    currentVersion = 0;
    currentEtag = "";
    saveJson(STATE_STORAGE, latestState);

    const pushed = await pushState();
    if (!pushed.ok) {
      activeMaterial = oldMaterial;
      emitStatus();
      return { ok: false, error: pushed.error || "Failed to initialize rotated vault." };
    }

    root.localStorage.setItem(KEY_STORAGE, newKey);

    // Best-effort delete of the old vault so offboarded analysts lose access immediately
    try {
      await fetch(`/api/vault/${encodeURIComponent(oldMaterial.vaultId)}`, {
        method: "DELETE",
        headers: { "X-Vault-Write-Token": oldMaterial.writeToken }
      });
    } catch (_) {}

    emitStatus();
    return {
      ok: true,
      teamKey: newKey,
      tvKey: C().exportReadOnlyTvKey(newMaterial)
    };
  }

  function disconnect() {
    activeMaterial = null;
    currentVersion = 0;
    currentEtag = "";
    lastSyncAt = "";
    lastError = "";
    root.localStorage.removeItem(KEY_STORAGE);
    stopPolling();
    emitStatus();
  }

  function getExportKeys() {
    if (!activeMaterial) return { teamKey: "", tvKey: "", tvUrl: "" };
    const tvKey = C().exportReadOnlyTvKey(activeMaterial);
    return {
      teamKey: activeMaterial.mode === "rw" ? activeMaterial.teamKey : "",
      tvKey,
      tvUrl: `${root.location.origin}/?tv=1#tvkey=${encodeURIComponent(tvKey)}`
    };
  }

  function startPolling() {
    stopPolling();
    pollTimer = setInterval(() => {
      if (document.visibilityState === "hidden") return;
      pullVault().catch(() => {});
    }, POLL_INTERVAL_MS);
  }

  function stopPolling() {
    if (pollTimer) {
      clearInterval(pollTimer);
      pollTimer = null;
    }
  }

  async function init() {
    if (!C() || !root.localStorage) return;

    // 1. Check URL hash fragment for one-click Read-Only TV Key (#tvkey=sn2-ro-...)
    const hash = String(root.location.hash || "");
    const tvMatch = hash.match(/tvkey=([^&]+)/);
    if (tvMatch) {
      const candidate = decodeURIComponent(tvMatch[1]);
      // Strip secret key fragment from URL bar immediately
      try {
        const cleanUrl = root.location.pathname + root.location.search;
        root.history.replaceState(null, "", cleanUrl);
      } catch (_) {}
      if (candidate.startsWith(C().RO_PREFIX)) {
        try {
          await joinWithKey(candidate);
          return;
        } catch (_) {}
      }
    }

    // 2. Resume previously configured key
    const savedKey = root.localStorage.getItem(KEY_STORAGE);
    if (savedKey) {
      try {
        activeMaterial = await C().parseSyncKey(savedKey);
        startPolling();
        await pullVault({ force: false });
      } catch (_) {
        lastError = "Stored sync key could not be loaded.";
        emitStatus();
      }
    }

    // 3. Poll on tab focus / visibility restore
    document.addEventListener("visibilitychange", () => {
      if (document.visibilityState === "visible" && activeMaterial) {
        pullVault().catch(() => {});
      }
    });
    root.addEventListener("focus", () => {
      if (activeMaterial) pullVault().catch(() => {});
    });
  }

  root.SecVaultSync = {
    init,
    getStatus,
    getExportKeys,
    createNewVault,
    joinWithKey,
    rotateTeamKey,
    disconnect,
    pullVault,
    pushState,
    recordLocalDelta,
    syncLegacySnapshotToLww
  };

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})(window);
