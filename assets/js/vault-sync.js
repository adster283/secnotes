/**
 * secnotes-2.0 Zero-Knowledge E2EE Team Sync Client (window.SecVaultSync)
 *
 * Hardened, serialized, self-healing sync state machine:
 * - Syncs Silence Studio rules (packs, vendors, products, CVEs) with zero login & zero PII.
 * - Uses Web Crypto LWW-Element-Set encryption (SecVaultCrypto) + automatic compaction under 32 KB.
 * - Serializes all async pull/push/join/rotate/re-upload ops through a single promise queue (opChain).
 * - Persists sync metadata (vaultId, version, etag, dirty, lastSyncAt, lastPushAt, vaultUpdatedAt,
 *   lastSizeBytes, vaultMissing) so pending edits survive reloads, offline periods, and 429s.
 * - Guards against Cloudflare KV eventual-consistency stale reads (90s monotonic version floor).
 * - Uses monotonic timestamps so local re-additions beat future-skewed teammate tombstones.
 * - Refuses to let a #tvkey=sn2-ro-... URL downgrade an existing sn2-rw-... key for the same vault.
 * - Syncs across open browser tabs via the window "storage" event.
 */
(function (root) {
  "use strict";

  const KEY_STORAGE = "secnotes-vault-key-v1";
  const STATE_STORAGE = "secnotes-vault-lww-state-v1";
  const META_STORAGE = "secnotes-vault-meta-v1";
  const PACKS_LS = "secnotes-silence-packs-v1";
  const VENDORS_LS = "secnotes-hidden-vendors-v1";
  const PRODUCTS_LS = "secnotes-hidden-products-v1";
  const CVES_LS = "secnotes-verified-cves-v1";

  const POLL_INTERVAL_MS = 60000;
  const MIN_AUTO_PULL_GAP_MS = 15000;
  const PUSH_DEBOUNCE_MS = 1200;
  const COHERENCE_WINDOW_MS = 90000;
  const KEEPALIVE_PUSH_AGE_MS = 30 * 24 * 60 * 60 * 1000;
  const MAX_CONFLICT_RETRIES = 5;
  const MAX_FUTURE_SKEW_MS = 30 * 24 * 60 * 60 * 1000;
  const BACKOFF_MS = [2000, 4000, 8000, 16000, 30000];
  const MAX_BACKOFF_MS = 60000;

  let activeMaterial = null;
  let currentVersion = 0;
  let currentEtag = "";
  let dirty = false;
  let lastSyncAt = "";
  let lastPushAt = 0;
  let lastAutoPullAt = 0;
  let vaultUpdatedAt = "";
  let lastSizeBytes = 0;
  let vaultMissing = false;
  let readOnlyWarning = false;
  let lastError = "";
  let syncInFlight = false;
  let localEditSeq = 0;
  let retryCount = 0;

  let pushTimer = null;
  let retryTimer = null;
  let pollTimer = null;
  let opChain = Promise.resolve();
  let listenersAttached = false;

  const C = () => root.SecVaultCrypto;

  function sleep(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
  }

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

  function loadMetaForVault(vaultId) {
    const meta = loadJson(META_STORAGE, null);
    if (!meta || typeof meta !== "object" || meta.vaultId !== vaultId) return null;
    return meta;
  }

  function applyMeta(meta) {
    if (!meta) {
      currentVersion = 0;
      currentEtag = "";
      dirty = false;
      lastSyncAt = "";
      lastPushAt = 0;
      vaultUpdatedAt = "";
      lastSizeBytes = 0;
      vaultMissing = false;
      return;
    }
    currentVersion = Number.isInteger(meta.version) && meta.version >= 0 ? meta.version : 0;
    currentEtag = typeof meta.etag === "string" ? meta.etag : "";
    dirty = Boolean(meta.dirty);
    lastSyncAt = typeof meta.lastSyncAt === "string" ? meta.lastSyncAt : "";
    lastPushAt = Number.isFinite(Number(meta.lastPushAt)) ? Number(meta.lastPushAt) : 0;
    vaultUpdatedAt = typeof meta.vaultUpdatedAt === "string" ? meta.vaultUpdatedAt : "";
    lastSizeBytes = Number.isFinite(Number(meta.lastSizeBytes)) ? Number(meta.lastSizeBytes) : 0;
    vaultMissing = Boolean(meta.vaultMissing);
  }

  function persistMeta() {
    if (!activeMaterial) {
      try { root.localStorage.removeItem(META_STORAGE); } catch (_) {}
      return;
    }
    saveJson(META_STORAGE, {
      vaultId: activeMaterial.vaultId,
      version: currentVersion,
      etag: currentEtag,
      dirty: Boolean(dirty),
      lastSyncAt,
      lastPushAt,
      vaultUpdatedAt,
      lastSizeBytes,
      vaultMissing: Boolean(vaultMissing)
    });
  }

  function monotonicNow(prevTs) {
    const wall = Date.now();
    const p = Number.isFinite(Number(prevTs)) ? Number(prevTs) : 0;
    const safeP = p > wall + MAX_FUTURE_SKEW_MS ? 0 : p;
    return Math.max(wall, safeP + 1);
  }

  function enqueue(fn) {
    const run = opChain.then(() => fn(), () => fn());
    opChain = run.catch(() => {});
    return run;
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
      if (e.hidden) {
        vendors[k] = {
          label: e.label || k,
          reason: e.reason || "Silenced",
          at: new Date(e.updatedAt || Date.now()).toISOString()
        };
      }
    }
    const products = {};
    for (const [k, e] of Object.entries(norm.products)) {
      if (e.hidden) {
        products[k] = {
          label: e.label || k,
          vendor: e.vendor || "",
          at: new Date(e.updatedAt || Date.now()).toISOString()
        };
      }
    }
    const cves = {};
    for (const [k, e] of Object.entries(norm.cves)) {
      if (e.hidden) {
        cves[k] = {
          reason: e.reason || "Silenced",
          title: e.title || "",
          at: new Date(e.updatedAt || Date.now()).toISOString()
        };
      }
    }

    saveJson(PACKS_LS, packs);
    saveJson(VENDORS_LS, vendors);
    saveJson(PRODUCTS_LS, products);
    saveJson(CVES_LS, cves);

    if (typeof root.dispatchEvent === "function") {
      root.dispatchEvent(new CustomEvent("secnotes:vault-updated", { detail: { state: norm, status: getStatus() } }));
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
      syncing: syncInFlight,
      dirty: Boolean(dirty),
      vaultMissing: Boolean(vaultMissing),
      lastSizeBytes,
      readOnlyWarning: Boolean(readOnlyWarning)
    };
  }

  function emitStatus() {
    if (typeof root.dispatchEvent === "function") {
      root.dispatchEvent(new CustomEvent("secnotes:vault-status", { detail: getStatus() }));
    }
  }

  function clearTimers() {
    if (pushTimer) {
      clearTimeout(pushTimer);
      pushTimer = null;
    }
    if (retryTimer) {
      clearTimeout(retryTimer);
      retryTimer = null;
    }
  }

  function schedulePush(delayMs = PUSH_DEBOUNCE_MS) {
    if (!activeMaterial || activeMaterial.mode !== "rw") return;
    if (pushTimer) clearTimeout(pushTimer);
    pushTimer = setTimeout(() => {
      pushTimer = null;
      enqueue(() => pushStateInternal()).catch(() => {});
    }, delayMs);
  }

  function scheduleRetry(explicitMs) {
    if (!activeMaterial || activeMaterial.mode !== "rw") return;
    if (retryTimer) clearTimeout(retryTimer);
    const delay = Number.isFinite(explicitMs) && explicitMs > 0
      ? Math.min(explicitMs, MAX_BACKOFF_MS)
      : Math.min(BACKOFF_MS[Math.min(retryCount, BACKOFF_MS.length - 1)], MAX_BACKOFF_MS);
    retryCount += 1;
    retryTimer = setTimeout(() => {
      retryTimer = null;
      if (activeMaterial && activeMaterial.mode === "rw" && dirty) {
        enqueue(() => pushStateInternal()).catch(() => {});
      }
    }, delay);
  }

  function markLocalEdit() {
    localEditSeq += 1;
    if (!activeMaterial) return;
    if (activeMaterial.mode === "ro") {
      readOnlyWarning = true;
      emitStatus();
      return;
    }
    dirty = true;
    persistMeta();
    emitStatus();
    schedulePush();
  }

  function recordLocalDelta(bucket, key, hidden, meta = {}) {
    const state = readLocalLegacyIntoLww();
    if (!state[bucket]) return;
    const prev = state[bucket][key];
    const ts = monotonicNow(prev && prev.updatedAt);
    if (hidden) {
      state[bucket][key] = {
        hidden: true,
        updatedAt: ts,
        ...(meta.label ? { label: meta.label } : {}),
        ...(meta.reason ? { reason: meta.reason } : {}),
        ...(meta.title ? { title: meta.title } : {}),
        ...(meta.vendor ? { vendor: meta.vendor } : {})
      };
    } else {
      state[bucket][key] = { hidden: false, updatedAt: ts };
    }
    saveJson(STATE_STORAGE, state);
    markLocalEdit();
  }

  function syncLegacySnapshotToLww(packs, vendors, products, cves) {
    const state = C().normalizeVaultState(loadJson(STATE_STORAGE, null));
    let changed = false;

    const syncBucket = (bucketName, activeMap, metaFn) => {
      const target = state[bucketName];
      const nextKeys = new Set(Object.keys(activeMap || {}));
      for (const k of nextKeys) {
        if (!target[k] || !target[k].hidden) {
          target[k] = {
            hidden: true,
            updatedAt: monotonicNow(target[k] && target[k].updatedAt),
            ...metaFn(k, activeMap[k])
          };
          changed = true;
        }
      }
      for (const k of Object.keys(target)) {
        if (target[k].hidden && !nextKeys.has(k)) {
          target[k] = {
            hidden: false,
            updatedAt: monotonicNow(target[k].updatedAt)
          };
          changed = true;
        }
      }
    };

    syncBucket("packs", packs, () => ({}));
    syncBucket("vendors", vendors, (k, v) => ({ label: (v && v.label) || k, reason: (v && v.reason) || "" }));
    syncBucket("products", products, (k, v) => ({ label: (v && v.label) || k, vendor: (v && v.vendor) || "" }));
    syncBucket("cves", cves, (_, v) => ({ reason: (v && v.reason) || "", title: (v && v.title) || "" }));

    saveJson(STATE_STORAGE, state);
    if (changed) {
      markLocalEdit();
    }
  }

  function parseRetryAfterMs(res, body) {
    const hdr = res && res.headers && typeof res.headers.get === "function" ? res.headers.get("Retry-After") : "";
    const hdrSec = parseInt(hdr || "", 10);
    if (Number.isFinite(hdrSec) && hdrSec > 0) return hdrSec * 1000;
    const bodySec = body && Number(body.retryAfter);
    if (Number.isFinite(bodySec) && bodySec > 0) return Math.ceil(bodySec) * 1000;
    return 5000;
  }

  function withinCoherenceWindow() {
    return lastPushAt > 0 && (Date.now() - lastPushAt) < COHERENCE_WINDOW_MS;
  }

  async function pullVaultInternal({ force = false, silent = false } = {}) {
    if (!activeMaterial) return { ok: false, skipped: true };
    if (!force && lastAutoPullAt > 0 && (Date.now() - lastAutoPullAt) < MIN_AUTO_PULL_GAP_MS) {
      return { ok: true, throttled: true };
    }
    if (!force) lastAutoPullAt = Date.now();

    if (!silent) {
      syncInFlight = true;
      emitStatus();
    }

    let pushAfter = false;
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
        lastError = "";
        persistMeta();
        if (activeMaterial.mode === "rw") {
          if (dirty) {
            pushAfter = true;
          } else if (vaultUpdatedAt) {
            const ageMs = Date.now() - Date.parse(vaultUpdatedAt);
            if (Number.isFinite(ageMs) && ageMs >= KEEPALIVE_PUSH_AGE_MS) {
              dirty = true;
              persistMeta();
              schedulePush(1500);
            }
          }
        }
        return { ok: true, notModified: true };
      }

      if (res.status === 404) {
        if (currentVersion > 0) {
          vaultMissing = true;
          lastError = "Vault not found on server (expired or key rotated). Re-upload local rules or join a new key.";
          persistMeta();
          return { ok: false, status: 404, missing: true, error: lastError };
        }
        lastSyncAt = new Date().toISOString();
        lastError = "";
        persistMeta();
        return { ok: true, empty: true };
      }

      if (!res.ok) {
        lastError = `Pull failed (HTTP ${res.status})`;
        return { ok: false, status: res.status, error: lastError };
      }

      const data = await res.json();
      const decrypted = await C().decryptVaultState(
        data.iv,
        data.ciphertext,
        activeMaterial.encKey,
        activeMaterial.vaultId,
        data.version
      );

      // Guard against stale Cloudflare KV edge read returning an older version right after our PUT
      if (data.version < currentVersion && withinCoherenceWindow()) {
        lastSyncAt = new Date().toISOString();
        return { ok: true, staleIgnored: true, version: currentVersion };
      }

      currentVersion = data.version;
      currentEtag = data.etag || "";
      vaultUpdatedAt = data.updatedAt || vaultUpdatedAt || new Date().toISOString();
      lastSyncAt = new Date().toISOString();
      vaultMissing = false;
      lastError = "";

      const localState = readLocalLegacyIntoLww();
      const merged = activeMaterial.mode === "ro"
        ? decrypted
        : C().mergeVaultStates(localState, decrypted);

      const differsFromLocal = !C().statesEqual(merged, localState);
      const differsFromRemote = !C().statesEqual(merged, decrypted);

      if (activeMaterial.mode === "ro" || differsFromLocal) {
        applyLwwStateToLegacyStorage(merged);
      } else {
        saveJson(STATE_STORAGE, merged);
      }

      if (activeMaterial.mode === "rw" && (dirty || differsFromRemote)) {
        dirty = true;
        pushAfter = true;
      }

      persistMeta();
      return { ok: true, version: currentVersion, merged, differsFromRemote };
    } catch (err) {
      lastError = err && err.message ? err.message : "Sync decrypt error";
      return { ok: false, error: lastError };
    } finally {
      if (!silent) syncInFlight = false;
      emitStatus();
      if (pushAfter) {
        await pushStateInternal();
      }
    }
  }

  async function pushStateInternal(attempt = 0, overrideMaxBytes = 20000, did413Retry = false) {
    if (!activeMaterial || activeMaterial.mode !== "rw") {
      return { ok: false, error: "Read-only or disconnected." };
    }
    if (attempt > MAX_CONFLICT_RETRIES) {
      dirty = true;
      lastError = "Too many concurrent sync conflicts — will retry shortly.";
      persistMeta();
      emitStatus();
      scheduleRetry(5000);
      return { ok: false, error: lastError };
    }

    syncInFlight = true;
    emitStatus();

    const seqAtStart = localEditSeq;
    try {
      const rawLocal = readLocalLegacyIntoLww();
      const comp = C().compactVaultState(rawLocal, { maxPlaintextBytes: overrideMaxBytes });
      const localState = comp.state;
      if (comp.droppedCves > 0) {
        applyLwwStateToLegacyStorage(localState);
      } else if (comp.compacted) {
        saveJson(STATE_STORAGE, localState);
      }

      const nextVersion = currentVersion + 1;
      const encrypted = await C().encryptVaultState(localState, activeMaterial.encKey, activeMaterial.vaultId, nextVersion);
      const payloadStr = JSON.stringify({
        expectedVersion: currentVersion,
        iv: encrypted.iv,
        ciphertext: encrypted.ciphertext
      });
      const payloadBytes = new TextEncoder().encode(payloadStr).byteLength;

      const res = await fetch(`/api/vault/${encodeURIComponent(activeMaterial.vaultId)}`, {
        method: "PUT",
        headers: {
          "Content-Type": "application/json",
          "X-Vault-Write-Token": activeMaterial.writeToken
        },
        body: payloadStr
      });

      if (res.status === 409) {
        const conflict = await res.json().catch(() => ({}));
        if (conflict && conflict.version > 0 && conflict.iv && conflict.ciphertext) {
          // Stale KV read returning a lower version right after our own PUT: wait briefly & retry
          if (conflict.version < currentVersion && withinCoherenceWindow() && attempt < 2) {
            await sleep(600 * (attempt + 1));
            return await pushStateInternal(attempt + 1, overrideMaxBytes, did413Retry);
          }

          const remoteState = await C().decryptVaultState(
            conflict.iv,
            conflict.ciphertext,
            activeMaterial.encKey,
            activeMaterial.vaultId,
            conflict.version
          );
          const freshLocal = readLocalLegacyIntoLww();
          const merged = C().mergeVaultStates(freshLocal, remoteState);
          currentVersion = conflict.version;
          currentEtag = conflict.etag || "";
          vaultUpdatedAt = conflict.updatedAt || vaultUpdatedAt;
          vaultMissing = false;
          applyLwwStateToLegacyStorage(merged);
          persistMeta();
          return await pushStateInternal(attempt + 1, overrideMaxBytes, did413Retry);
        }

        // Server says vault does not exist at expectedVersion (version === 0)
        if (withinCoherenceWindow() && attempt < 2) {
          await sleep(600 * (attempt + 1));
          return await pushStateInternal(attempt + 1, overrideMaxBytes, did413Retry);
        }
        currentVersion = 0;
        currentEtag = "";
        persistMeta();
        return await pushStateInternal(attempt + 1, overrideMaxBytes, did413Retry);
      }

      if (res.status === 413 && !did413Retry) {
        return await pushStateInternal(attempt, 14000, true);
      }

      if (res.status === 429) {
        const errBody = await res.json().catch(() => ({}));
        const waitMs = parseRetryAfterMs(res, errBody);
        dirty = true;
        lastError = `Rate limited — retrying in ${Math.max(1, Math.ceil(waitMs / 1000))}s…`;
        persistMeta();
        scheduleRetry(waitMs);
        return { ok: false, status: 429, error: lastError };
      }

      if (res.status === 403) {
        dirty = true;
        lastError = "Forbidden (403): invalid Team Key write token.";
        persistMeta();
        return { ok: false, status: 403, error: lastError };
      }

      if (!res.ok) {
        const errBody = await res.json().catch(() => ({}));
        dirty = true;
        lastError = errBody.error || `Push failed (HTTP ${res.status})`;
        persistMeta();
        if (res.status >= 500) {
          scheduleRetry();
        }
        return { ok: false, status: res.status, error: lastError };
      }

      const okData = await res.json();
      currentVersion = okData.version;
      currentEtag = okData.etag || "";
      vaultUpdatedAt = okData.updatedAt || new Date().toISOString();
      lastSyncAt = new Date().toISOString();
      lastPushAt = Date.now();
      lastSizeBytes = payloadBytes;
      vaultMissing = false;
      lastError = "";
      retryCount = 0;

      if (localEditSeq === seqAtStart) {
        dirty = false;
      } else {
        dirty = true;
        schedulePush(400);
      }

      persistMeta();
      return { ok: true, version: currentVersion, etag: currentEtag, sizeBytes: lastSizeBytes };
    } catch (err) {
      dirty = true;
      lastError = err && err.message ? err.message : "Push failed (network error)";
      persistMeta();
      scheduleRetry();
      return { ok: false, error: lastError };
    } finally {
      syncInFlight = false;
      emitStatus();
    }
  }

  function pullVault(opts = {}) {
    return enqueue(() => pullVaultInternal(opts));
  }

  function pushState() {
    if (pushTimer) {
      clearTimeout(pushTimer);
      pushTimer = null;
    }
    return enqueue(() => pushStateInternal());
  }

  function syncNow() {
    return enqueue(async () => {
      if (!activeMaterial) return { ok: false, skipped: true };
      if (dirty && activeMaterial.mode === "rw") {
        const pRes = await pushStateInternal();
        if (!pRes.ok) return pRes;
      }
      return await pullVaultInternal({ force: true, silent: false });
    });
  }

  function reuploadLocalState() {
    return enqueue(async () => {
      if (!activeMaterial || activeMaterial.mode !== "rw") {
        return { ok: false, error: "Only Team Sync Keys (read/write) can re-upload rules." };
      }
      currentVersion = 0;
      currentEtag = "";
      vaultMissing = false;
      lastError = "";
      dirty = true;
      persistMeta();
      return await pushStateInternal();
    });
  }

  function createNewVault() {
    return enqueue(async () => {
      clearTimers();
      const prevMaterial = activeMaterial;
      const prevKey = root.localStorage.getItem(KEY_STORAGE);
      const prevMeta = loadJson(META_STORAGE, null);

      const teamKey = C().generateTeamSyncKey();
      const newMaterial = await C().deriveTeamKeyMaterial(teamKey);
      const cleaned = C().stripTombstones(readLocalLegacyIntoLww());
      saveJson(STATE_STORAGE, cleaned);

      activeMaterial = newMaterial;
      applyMeta(null);
      dirty = true;
      lastError = "";
      readOnlyWarning = false;

      const pushed = await pushStateInternal();
      if (!pushed.ok) {
        activeMaterial = prevMaterial;
        if (prevKey) root.localStorage.setItem(KEY_STORAGE, prevKey);
        else root.localStorage.removeItem(KEY_STORAGE);
        if (prevMeta) saveJson(META_STORAGE, prevMeta);
        else root.localStorage.removeItem(META_STORAGE);
        applyMeta(prevMeta && prevMaterial && prevMeta.vaultId === prevMaterial.vaultId ? prevMeta : null);
        emitStatus();
        return { ok: false, teamKey: "", tvKey: "", error: pushed.error || "Failed to create vault." };
      }

      root.localStorage.setItem(KEY_STORAGE, teamKey);
      persistMeta();
      startPolling();
      emitStatus();
      return {
        ok: true,
        teamKey,
        tvKey: C().exportReadOnlyTvKey(activeMaterial),
        error: ""
      };
    });
  }

  function joinWithKey(rawKey) {
    return enqueue(async () => {
      clearTimers();
      const mat = await C().parseSyncKey(rawKey);
      const prevMaterial = activeMaterial;
      const prevKey = root.localStorage.getItem(KEY_STORAGE);
      const prevMeta = loadJson(META_STORAGE, null);
      const isDifferentVault = !prevMaterial || prevMaterial.vaultId !== mat.vaultId;

      if (isDifferentVault) {
        // Drop tombstones from any previous vault so they cannot erase items in the new vault
        saveJson(STATE_STORAGE, C().stripTombstones(readLocalLegacyIntoLww()));
      }

      activeMaterial = mat;
      const savedMeta = loadMetaForVault(mat.vaultId);
      applyMeta(savedMeta);
      readOnlyWarning = false;
      lastError = "";
      vaultMissing = false;

      const res = await pullVaultInternal({ force: true, silent: false });
      if (!res.ok && !res.empty && !res.missing) {
        // Roll back on hard failure (e.g., network/decrypt/5xx) so user isn't stuck with a broken key
        activeMaterial = prevMaterial;
        if (prevKey) root.localStorage.setItem(KEY_STORAGE, prevKey);
        else root.localStorage.removeItem(KEY_STORAGE);
        if (prevMeta) saveJson(META_STORAGE, prevMeta);
        else root.localStorage.removeItem(META_STORAGE);
        applyMeta(prevMeta && prevMaterial && prevMeta.vaultId === prevMaterial.vaultId ? prevMeta : null);
        emitStatus();
        return { ok: false, mode: mat.mode, tvKey: "", teamKey: "", error: res.error || "Failed to join vault." };
      }

      root.localStorage.setItem(KEY_STORAGE, mat.teamKey);
      persistMeta();
      startPolling();

      if (res.empty && mat.mode === "rw") {
        dirty = true;
        persistMeta();
        const pushed = await pushStateInternal();
        if (!pushed.ok) {
          return {
            ok: false,
            mode: mat.mode,
            tvKey: C().exportReadOnlyTvKey(mat),
            teamKey: mat.teamKey,
            error: pushed.error || "Joined empty vault, but initial upload failed."
          };
        }
      }

      emitStatus();
      return {
        ok: true,
        mode: mat.mode,
        tvKey: C().exportReadOnlyTvKey(mat),
        teamKey: mat.mode === "rw" ? mat.teamKey : "",
        error: ""
      };
    });
  }

  function rotateTeamKey() {
    return enqueue(async () => {
      if (!activeMaterial || activeMaterial.mode !== "rw") {
        return { ok: false, error: "Only Team Sync Keys (read/write) can rotate." };
      }
      clearTimers();

      // Pull latest so no teammate's recent rule is dropped during rotation
      await pullVaultInternal({ force: true, silent: true });

      const oldMaterial = activeMaterial;
      const oldMeta = loadMetaForVault(oldMaterial.vaultId);
      const latestCleaned = C().stripTombstones(readLocalLegacyIntoLww());

      const newKey = C().generateTeamSyncKey();
      const newMaterial = await C().deriveTeamKeyMaterial(newKey);
      activeMaterial = newMaterial;
      applyMeta(null);
      dirty = true;
      saveJson(STATE_STORAGE, latestCleaned);

      const pushed = await pushStateInternal();
      if (!pushed.ok) {
        activeMaterial = oldMaterial;
        applyMeta(oldMeta);
        persistMeta();
        emitStatus();
        return { ok: false, error: pushed.error || "Failed to initialize rotated vault." };
      }

      root.localStorage.setItem(KEY_STORAGE, newKey);
      persistMeta();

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
    });
  }

  function disconnect() {
    clearTimers();
    stopPolling();
    // Strip tombstones while preserving active local rules
    try {
      const cleaned = C().stripTombstones(readLocalLegacyIntoLww());
      saveJson(STATE_STORAGE, cleaned);
    } catch (_) {}
    activeMaterial = null;
    applyMeta(null);
    lastError = "";
    readOnlyWarning = false;
    retryCount = 0;
    try {
      root.localStorage.removeItem(KEY_STORAGE);
      root.localStorage.removeItem(META_STORAGE);
    } catch (_) {}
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
      if (typeof document !== "undefined" && document.visibilityState === "hidden") return;
      if (dirty && activeMaterial && activeMaterial.mode === "rw") {
        enqueue(() => pushStateInternal()).catch(() => {});
      } else {
        enqueue(() => pullVaultInternal({ force: false, silent: true })).catch(() => {});
      }
    }, POLL_INTERVAL_MS);
  }

  function stopPolling() {
    if (pollTimer) {
      clearInterval(pollTimer);
      pollTimer = null;
    }
  }

  function attachListeners() {
    if (listenersAttached) return;
    listenersAttached = true;

    if (typeof document !== "undefined" && typeof document.addEventListener === "function") {
      document.addEventListener("visibilitychange", () => {
        if (document.visibilityState === "visible" && activeMaterial) {
          if (dirty && activeMaterial.mode === "rw") {
            enqueue(() => pushStateInternal()).catch(() => {});
          } else {
            enqueue(() => pullVaultInternal({ force: false, silent: true })).catch(() => {});
          }
        }
      });
    }

    if (typeof root.addEventListener === "function") {
      root.addEventListener("focus", () => {
        if (activeMaterial) {
          enqueue(() => pullVaultInternal({ force: false, silent: true })).catch(() => {});
        }
      });

      root.addEventListener("online", () => {
        if (activeMaterial && activeMaterial.mode === "rw" && dirty) {
          retryCount = 0;
          enqueue(() => pushStateInternal()).catch(() => {});
        } else if (activeMaterial) {
          enqueue(() => pullVaultInternal({ force: false, silent: true })).catch(() => {});
        }
      });

      root.addEventListener("pagehide", () => {
        if (activeMaterial && activeMaterial.mode === "rw" && dirty) {
          if (pushTimer) {
            clearTimeout(pushTimer);
            pushTimer = null;
          }
          persistMeta();
        }
      });

      root.addEventListener("storage", async (e) => {
        if (!e || !e.key) return;
        if (e.key === KEY_STORAGE) {
          const nextKey = e.newValue;
          if (!nextKey) {
            activeMaterial = null;
            applyMeta(null);
            stopPolling();
            clearTimers();
            emitStatus();
          } else {
            try {
              activeMaterial = await C().parseSyncKey(nextKey);
              applyMeta(loadMetaForVault(activeMaterial.vaultId));
              startPolling();
              emitStatus();
            } catch (_) {}
          }
        } else if (e.key === META_STORAGE && activeMaterial) {
          applyMeta(loadMetaForVault(activeMaterial.vaultId));
          emitStatus();
        } else if (e.key === STATE_STORAGE) {
          const st = C().normalizeVaultState(loadJson(STATE_STORAGE, null));
          if (typeof root.dispatchEvent === "function") {
            root.dispatchEvent(new CustomEvent("secnotes:vault-updated", { detail: { state: st, status: getStatus() } }));
          }
        }
      });
    }
  }

  async function init() {
    if (!C() || !root.localStorage) return;

    attachListeners();

    const savedKey = root.localStorage.getItem(KEY_STORAGE);
    let savedMaterial = null;
    if (savedKey) {
      try {
        savedMaterial = await C().parseSyncKey(savedKey);
      } catch (_) {
        savedMaterial = null;
      }
    }

    // 1. Check URL hash fragment for one-click Read-Only TV Key (#tvkey=sn2-ro-...)
    const hash = String((root.location && root.location.hash) || "");
    const tvMatch = hash.match(/tvkey=([^&]+)/);
    let handledTvKey = false;
    if (tvMatch) {
      const candidate = decodeURIComponent(tvMatch[1]);
      // Strip secret key fragment from URL bar immediately
      try {
        const cleanUrl = root.location.pathname + root.location.search;
        root.history.replaceState(null, "", cleanUrl);
      } catch (_) {}
      if (candidate.startsWith(C().RO_PREFIX)) {
        try {
          const tvMat = await C().parseSyncKey(candidate);
          // NEVER downgrade an existing Read/Write Team Sync key for the same vault
          if (savedMaterial && savedMaterial.mode === "rw" && savedMaterial.vaultId === tvMat.vaultId) {
            activeMaterial = savedMaterial;
            applyMeta(loadMetaForVault(savedMaterial.vaultId));
            startPolling();
            emitStatus();
            await pullVault({ force: false, silent: true });
            handledTvKey = true;
          } else {
            await joinWithKey(candidate);
            handledTvKey = true;
          }
        } catch (_) {}
      }
    }

    // 2. Resume previously configured key
    if (!handledTvKey && savedKey) {
      if (savedMaterial) {
        activeMaterial = savedMaterial;
        applyMeta(loadMetaForVault(savedMaterial.vaultId));
        startPolling();
        emitStatus();
        if (dirty && activeMaterial.mode === "rw") {
          await pushState();
        } else {
          await pullVault({ force: false, silent: true });
        }
      } else {
        lastError = "Stored sync key could not be loaded.";
        emitStatus();
      }
    }
  }

  root.SecVaultSync = {
    init,
    getStatus,
    getExportKeys,
    createNewVault,
    joinWithKey,
    rotateTeamKey,
    disconnect,
    reuploadLocalState,
    syncNow,
    pullVault,
    pushState,
    recordLocalDelta,
    syncLegacySnapshotToLww
  };

  if (typeof document !== "undefined") {
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", init);
    } else {
      init();
    }
  }
})(typeof globalThis !== "undefined" ? globalThis : window);
