/**
 * secnotes-2.0 Zero-Knowledge E2EE Vault Cryptography & LWW-Element-Set Merge
 *
 * Uses ONLY browser-native Web Crypto API (zero third-party crypto libraries):
 *   - Team Sync Key: 256-bit CSPRNG secret formatted as "sn2-rw-<base64url>"
 *   - HKDF-SHA256 derives three domain-separated values:
 *       1. vaultId    (32 bytes hex)   -> public lookup ID sent in URL path
 *       2. writeToken (32 bytes hex)   -> sent in X-Vault-Write-Token (server stores ONLY SHA-256)
 *       3. encKey     (AES-256-GCM)    -> NEVER leaves the browser
 *   - Read-Only TV Key: "sn2-ro-<vaultId>.<rawEncKeyB64>" (cannot write/delete)
 *   - Fresh random 96-bit IV on every encryption + AAD binding ("secnotes-v1:<vaultId>:<version>")
 *   - Deterministic LWW-Element-Set merge per item ({ hidden, updatedAt, ... })
 */
(function (root) {
  "use strict";

  const RW_PREFIX = "sn2-rw-";
  const RO_PREFIX = "sn2-ro-";
  const HKDF_SALT = new TextEncoder().encode("secnotes-2.0-e2ee-vault-salt-v1");
  const INFO_VAULT_ID = new TextEncoder().encode("secnotes-v1:vault-id");
  const INFO_WRITE_TOKEN = new TextEncoder().encode("secnotes-v1:write-token");
  const INFO_ENC_KEY = new TextEncoder().encode("secnotes-v1:aes-256-gcm-key");

  function bytesToBase64Url(bytes) {
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function base64UrlToBytes(b64u) {
    const clean = String(b64u || "").trim().replace(/-/g, "+").replace(/_/g, "/");
    const pad = clean + "===".slice((clean.length + 3) % 4);
    const bin = atob(pad);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function bytesToHex(bytes) {
    let out = "";
    for (let i = 0; i < bytes.length; i++) out += bytes[i].toString(16).padStart(2, "0");
    return out;
  }

  function getSubtle() {
    if (root.crypto && root.crypto.subtle) return root.crypto.subtle;
    throw new Error("Web Crypto API is unavailable in this environment.");
  }

  function randomBytes(len) {
    const arr = new Uint8Array(len);
    root.crypto.getRandomValues(arr);
    return arr;
  }

  function generateTeamSyncKey() {
    return `${RW_PREFIX}${bytesToBase64Url(randomBytes(32))}`;
  }

  async function importAesKey(rawBytes) {
    if (!(rawBytes instanceof Uint8Array) || rawBytes.byteLength !== 32) {
      throw new Error("Encryption key must be exactly 256 bits (32 bytes).");
    }
    return await getSubtle().importKey(
      "raw",
      rawBytes,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    );
  }

  async function deriveTeamKeyMaterial(teamKeyStr) {
    const rawStr = String(teamKeyStr || "").trim();
    if (!rawStr.startsWith(RW_PREFIX)) {
      throw new Error("Invalid Team Sync Key format (expected sn2-rw-...).");
    }
    const masterBytes = base64UrlToBytes(rawStr.slice(RW_PREFIX.length));
    if (masterBytes.byteLength !== 32) {
      throw new Error("Team Sync Key must decode to exactly 32 bytes (256 bits).");
    }

    const subtle = getSubtle();
    const hkdfKey = await subtle.importKey("raw", masterBytes, "HKDF", false, ["deriveBits"]);

    const [vaultIdBits, writeTokenBits, encKeyBits] = await Promise.all([
      subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: HKDF_SALT, info: INFO_VAULT_ID }, hkdfKey, 256),
      subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: HKDF_SALT, info: INFO_WRITE_TOKEN }, hkdfKey, 256),
      subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: HKDF_SALT, info: INFO_ENC_KEY }, hkdfKey, 256)
    ]);

    const vaultId = bytesToHex(new Uint8Array(vaultIdBits));
    const writeToken = bytesToHex(new Uint8Array(writeTokenBits));
    const rawEncKeyBytes = new Uint8Array(encKeyBits);
    const encKey = await importAesKey(rawEncKeyBytes);

    return {
      mode: "rw",
      teamKey: rawStr,
      vaultId,
      writeToken,
      encKey,
      rawEncKeyB64: bytesToBase64Url(rawEncKeyBytes)
    };
  }

  function exportReadOnlyTvKey(material) {
    if (!material || !material.vaultId || !material.rawEncKeyB64) {
      throw new Error("Cannot export Read-Only TV Key without derived material.");
    }
    return `${RO_PREFIX}${material.vaultId}.${material.rawEncKeyB64}`;
  }

  async function parseSyncKey(keyStr) {
    const clean = String(keyStr || "").trim();
    if (clean.startsWith(RW_PREFIX)) {
      return await deriveTeamKeyMaterial(clean);
    }
    if (clean.startsWith(RO_PREFIX)) {
      const rest = clean.slice(RO_PREFIX.length);
      const dot = rest.indexOf(".");
      if (dot !== 64) throw new Error("Invalid Read-Only TV Key format.");
      const vaultId = rest.slice(0, 64).toLowerCase();
      if (!/^[a-f0-9]{64}$/.test(vaultId)) throw new Error("Invalid vault ID inside TV Key.");
      const rawEncKeyB64 = rest.slice(dot + 1);
      const rawEncKeyBytes = base64UrlToBytes(rawEncKeyB64);
      const encKey = await importAesKey(rawEncKeyBytes);
      return {
        mode: "ro",
        teamKey: clean,
        vaultId,
        writeToken: null,
        encKey,
        rawEncKeyB64
      };
    }
    throw new Error("Unrecognized sync key. Expected sn2-rw-... or sn2-ro-...");
  }

  function buildAad(vaultId, version) {
    return new TextEncoder().encode(`secnotes-v1:${vaultId}:${version}`);
  }

  async function encryptVaultState(stateObj, encKey, vaultId, version) {
    const ivBytes = randomBytes(12); // Fresh random 96-bit IV on every write
    const plaintext = new TextEncoder().encode(JSON.stringify(normalizeVaultState(stateObj)));
    const aad = buildAad(vaultId, version);

    const cipherBuf = await getSubtle().encrypt(
      { name: "AES-GCM", iv: ivBytes, additionalData: aad, tagLength: 128 },
      encKey,
      plaintext
    );

    return {
      iv: bytesToBase64Url(ivBytes),
      ciphertext: bytesToBase64Url(new Uint8Array(cipherBuf))
    };
  }

  async function decryptVaultState(ivB64, ciphertextB64, encKey, vaultId, version) {
    const ivBytes = base64UrlToBytes(ivB64);
    if (ivBytes.byteLength !== 12) {
      throw new Error("Invalid IV length (expected 96-bit IV).");
    }
    const ctBytes = base64UrlToBytes(ciphertextB64);
    const aad = buildAad(vaultId, version);

    const plainBuf = await getSubtle().decrypt(
      { name: "AES-GCM", iv: ivBytes, additionalData: aad, tagLength: 128 },
      encKey,
      ctBytes
    );

    const parsed = JSON.parse(new TextDecoder().decode(plainBuf));
    return normalizeVaultState(parsed);
  }

  // ============================================================================
  // Deterministic LWW-Element-Set State Schema & Merge
  // ============================================================================
  function createEmptyVaultState() {
    return { v: 1, packs: {}, vendors: {}, products: {}, cves: {} };
  }

  function normalizeEntry(entry) {
    if (!entry || typeof entry !== "object") return null;
    const updatedAt = Number.isFinite(Number(entry.updatedAt))
      ? Number(entry.updatedAt)
      : (typeof entry.at === "string" && !Number.isNaN(Date.parse(entry.at)) ? Date.parse(entry.at) : 0);
    const hidden = Boolean(entry.hidden);
    if (!hidden) {
      // Strip optional metadata from tombstones to minimize encrypted payload size.
      return { hidden: false, updatedAt };
    }
    const out = { hidden, updatedAt };
    if (typeof entry.label === "string" && entry.label) out.label = entry.label.slice(0, 120);
    if (typeof entry.reason === "string" && entry.reason) out.reason = entry.reason.slice(0, 140);
    if (typeof entry.title === "string" && entry.title) out.title = entry.title.slice(0, 160);
    if (typeof entry.vendor === "string" && entry.vendor) out.vendor = entry.vendor.slice(0, 100);
    return out;
  }

  function normalizeBucket(bucket) {
    const out = {};
    if (!bucket || typeof bucket !== "object") return out;
    for (const [k, v] of Object.entries(bucket)) {
      const key = String(k || "").trim();
      if (!key) continue;
      if (typeof v === "boolean") {
        out[key] = { hidden: v, updatedAt: 0 };
      } else {
        const norm = normalizeEntry(v);
        if (norm) out[key] = norm;
      }
    }
    return out;
  }

  function normalizeVaultState(raw) {
    if (!raw || typeof raw !== "object") return createEmptyVaultState();
    return {
      v: 1,
      packs: normalizeBucket(raw.packs),
      vendors: normalizeBucket(raw.vendors),
      products: normalizeBucket(raw.products),
      cves: normalizeBucket(raw.cves)
    };
  }

  function mergeBucket(a, b) {
    const out = {};
    const keys = new Set([...Object.keys(a || {}), ...Object.keys(b || {})]);
    for (const k of keys) {
      const ea = a && a[k] ? normalizeEntry(a[k]) : null;
      const eb = b && b[k] ? normalizeEntry(b[k]) : null;
      if (ea && !eb) out[k] = ea;
      else if (eb && !ea) out[k] = eb;
      else if (ea && eb) {
        if (eb.updatedAt > ea.updatedAt) {
          out[k] = eb;
        } else if (ea.updatedAt > eb.updatedAt) {
          out[k] = ea;
        } else {
          // Deterministic tie-breaker when timestamps are identical: hidden: true wins
          out[k] = (eb.hidden && !ea.hidden) ? eb : ea;
        }
      }
    }
    return out;
  }

  function mergeVaultStates(localState, remoteState) {
    const a = normalizeVaultState(localState);
    const b = normalizeVaultState(remoteState);
    return {
      v: 1,
      packs: mergeBucket(a.packs, b.packs),
      vendors: mergeBucket(a.vendors, b.vendors),
      products: mergeBucket(a.products, b.products),
      cves: mergeBucket(a.cves, b.cves)
    };
  }

  const BUCKET_NAMES = ["packs", "vendors", "products", "cves"];

  function stripTombstones(state) {
    const norm = normalizeVaultState(state);
    const out = createEmptyVaultState();
    for (const bucket of BUCKET_NAMES) {
      for (const [k, entry] of Object.entries(norm[bucket])) {
        if (entry && entry.hidden) {
          out[bucket][k] = { ...entry };
        }
      }
    }
    return out;
  }

  function estimateStateBytes(state) {
    return new TextEncoder().encode(JSON.stringify(normalizeVaultState(state))).byteLength;
  }

  function statesEqual(a, b) {
    const na = normalizeVaultState(a);
    const nb = normalizeVaultState(b);
    for (const bucket of BUCKET_NAMES) {
      const ba = na[bucket];
      const bb = nb[bucket];
      const ka = Object.keys(ba);
      const kb = Object.keys(bb);
      if (ka.length !== kb.length) return false;
      for (const k of ka) {
        if (!Object.prototype.hasOwnProperty.call(bb, k)) return false;
        const ea = ba[k];
        const eb = bb[k];
        if (
          ea.hidden !== eb.hidden ||
          ea.updatedAt !== eb.updatedAt ||
          (ea.label || "") !== (eb.label || "") ||
          (ea.reason || "") !== (eb.reason || "") ||
          (ea.title || "") !== (eb.title || "") ||
          (ea.vendor || "") !== (eb.vendor || "")
        ) {
          return false;
        }
      }
    }
    return true;
  }

  function compactVaultState(state, opts = {}) {
    const maxPlaintextBytes = Number.isFinite(opts.maxPlaintextBytes) ? opts.maxPlaintextBytes : 20000;
    const tombstoneMaxAgeMs = Number.isFinite(opts.tombstoneMaxAgeMs) ? opts.tombstoneMaxAgeMs : 30 * 24 * 60 * 60 * 1000;
    const now = Number.isFinite(opts.now) ? opts.now : Date.now();

    const cur = normalizeVaultState(state);
    let prunedTombstones = 0;
    let droppedCves = 0;
    let compacted = false;

    // Pass 1: prune expired tombstones (> tombstoneMaxAgeMs)
    for (const bucket of BUCKET_NAMES) {
      for (const [k, entry] of Object.entries(cur[bucket])) {
        if (!entry.hidden && entry.updatedAt > 0 && (now - entry.updatedAt) > tombstoneMaxAgeMs) {
          delete cur[bucket][k];
          prunedTombstones += 1;
        }
      }
    }

    let bytes = estimateStateBytes(cur);
    if (bytes <= maxPlaintextBytes) {
      return { state: cur, bytes, compacted: false, droppedCves, prunedTombstones };
    }

    compacted = true;

    // Pass 2: evict remaining tombstones oldest-first until within budget
    const tombstones = [];
    for (const bucket of BUCKET_NAMES) {
      for (const [k, entry] of Object.entries(cur[bucket])) {
        if (!entry.hidden) {
          tombstones.push({ bucket, key: k, updatedAt: entry.updatedAt || 0 });
        }
      }
    }
    tombstones.sort((a, b) => a.updatedAt - b.updatedAt);
    for (const t of tombstones) {
      if (bytes <= maxPlaintextBytes) break;
      delete cur[t.bucket][t.key];
      prunedTombstones += 1;
      bytes = estimateStateBytes(cur);
    }

    // Pass 3: trim optional descriptive metadata while preserving hidden:true + updatedAt
    if (bytes > maxPlaintextBytes) {
      for (const entry of Object.values(cur.cves)) {
        delete entry.title;
        delete entry.reason;
      }
      for (const entry of Object.values(cur.vendors)) {
        delete entry.reason;
      }
      for (const entry of Object.values(cur.products)) {
        delete entry.reason;
      }
      bytes = estimateStateBytes(cur);
    }

    // Pass 4: drop oldest active CVEs one-by-one until within budget
    if (bytes > maxPlaintextBytes) {
      const cveEntries = Object.entries(cur.cves)
        .filter(([, entry]) => entry.hidden)
        .sort((a, b) => (a[1].updatedAt || 0) - (b[1].updatedAt || 0));
      for (const [k] of cveEntries) {
        if (bytes <= maxPlaintextBytes) break;
        delete cur.cves[k];
        droppedCves += 1;
        bytes = estimateStateBytes(cur);
      }
    }

    return { state: cur, bytes, compacted, droppedCves, prunedTombstones };
  }

  root.SecVaultCrypto = {
    RW_PREFIX,
    RO_PREFIX,
    generateTeamSyncKey,
    deriveTeamKeyMaterial,
    exportReadOnlyTvKey,
    parseSyncKey,
    encryptVaultState,
    decryptVaultState,
    createEmptyVaultState,
    normalizeVaultState,
    mergeVaultStates,
    stripTombstones,
    estimateStateBytes,
    statesEqual,
    compactVaultState,
    bytesToBase64Url,
    base64UrlToBytes
  };
})(typeof globalThis !== "undefined" ? globalThis : window);
