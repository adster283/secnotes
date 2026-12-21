/**
 * Zero-Knowledge E2EE Team Sync Vault API (/api/vault/:id)
 *
 * Security invariants:
 * - Server NEVER sees plaintext silence rules, encKey, or raw Team Sync Key.
 * - Server stores ONLY SHA-256(writeToken) and verifies with constant-time compare.
 * - Read-Only TV Keys do not contain writeToken and can only call GET.
 * - Max ciphertext envelope size: 32 KB (413 Payload Too Large).
 * - Optimistic concurrency control via expectedVersion (409 Conflict returns latest blob).
 * - ETag + If-None-Match conditional GET (304 Not Modified when unchanged).
 * - 90-day inactivity TTL in KV (refreshed on every successful PUT).
 */

import {
  B64URL_RE,
  VAULT_ID_RE,
  WRITE_TOKEN_RE,
  checkRateLimit,
  getClientIp,
  jsonResponse,
  sha256Hex,
  timingSafeEqualHex
} from "./security.js";

export const MAX_VAULT_BYTES = 32 * 1024; // 32 KB
export const VAULT_TTL_SECONDS = 90 * 24 * 60 * 60; // 90 days (7,776,000s)
export const TTL_REFRESH_THRESHOLD_MS = 7 * 24 * 60 * 60 * 1000; // Refresh TTL on GET once >=7d since last touch
const RECENT_VAULT_TTL_MS = 90 * 1000; // Cover Cloudflare KV eventual consistency window
const MAX_RECENT_VAULTS = 256;
const VAULT_KV_PREFIX = "vault:";

// Bounded in-isolate coherence cache so immediate GET/PUT/DELETE after write see monotonic state
// despite Cloudflare KV eventual consistency across edge reads.
const recentVaults = new Map();

export function resetVaultCoherenceCache() {
  recentVaults.clear();
}

function getRecentVault(vaultId, now = Date.now()) {
  const entry = recentVaults.get(vaultId);
  if (!entry) return null;
  if (now >= entry.expiresAt) {
    recentVaults.delete(vaultId);
    return null;
  }
  // Refresh LRU position
  recentVaults.delete(vaultId);
  recentVaults.set(vaultId, entry);
  return entry;
}

function setRecentVault(vaultId, entry) {
  if (recentVaults.has(vaultId)) {
    recentVaults.delete(vaultId);
  } else if (recentVaults.size >= MAX_RECENT_VAULTS) {
    const oldestKey = recentVaults.keys().next().value;
    if (oldestKey !== undefined) recentVaults.delete(oldestKey);
  }
  recentVaults.set(vaultId, entry);
}

async function readVaultRecord(kv, vaultId, now = Date.now()) {
  const kvKey = `${VAULT_KV_PREFIX}${vaultId}`;
  const raw = await kv.get(kvKey);
  let kvRec = null;
  if (raw) {
    try {
      kvRec = JSON.parse(raw);
    } catch {
      return { record: null, corrupted: true, source: "kv" };
    }
  }

  const recent = getRecentVault(vaultId, now);
  if (recent && recent.deleted) {
    if (!kvRec || kvRec.version <= recent.deletedVersion) {
      return { record: null, corrupted: false, source: "coherence" };
    }
  } else if (recent && !recent.deleted && recent.record) {
    if (!kvRec || kvRec.version < recent.record.version) {
      return { record: recent.record, corrupted: false, source: "coherence" };
    }
  }

  return { record: kvRec, corrupted: false, source: "kv" };
}

async function maybeRefreshReadTtl(kv, kvKey, vaultId, record, now = Date.now()) {
  if (!record || typeof record !== "object") return;
  const lastActivityMs = Date.parse(record.lastTouchedAt || record.updatedAt || "");
  if (!Number.isFinite(lastActivityMs) || (now - lastActivityMs) < TTL_REFRESH_THRESHOLD_MS) {
    return;
  }
  const touched = {
    ...record,
    lastTouchedAt: new Date(now).toISOString()
  };
  try {
    await kv.put(kvKey, JSON.stringify(touched), { expirationTtl: VAULT_TTL_SECONDS });
    setRecentVault(vaultId, { record: touched, deleted: false, expiresAt: now + RECENT_VAULT_TTL_MS });
  } catch {
    // Best-effort TTL keepalive; never fail a read
  }
}

function isValidIvBase64Url(iv) {
  if (typeof iv !== "string" || !B64URL_RE.test(iv)) return false;
  // 12 bytes (96-bit GCM IV) in base64url without padding is exactly 16 chars
  return iv.length === 16;
}

function isValidCiphertextBase64Url(ct) {
  if (typeof ct !== "string" || ct.length < 22 || ct.length > MAX_VAULT_BYTES) return false;
  return B64URL_RE.test(ct);
}

function normalizeIfNoneMatch(headerVal) {
  if (!headerVal || typeof headerVal !== "string") return "";
  return headerVal.trim().replace(/^W\//i, "").replace(/^"|"$/g, "");
}

async function computeVaultEtag(version, iv, ciphertext) {
  const hash = await sha256Hex(`v1:${version}:${iv}:${ciphertext}`);
  return hash.slice(0, 32);
}

function getKv(env) {
  if (!env || !env.SECNOTES_KV || typeof env.SECNOTES_KV.get !== "function") {
    return null;
  }
  return env.SECNOTES_KV;
}

export async function handleVaultRequest(request, url, vaultId, env = {}) {
  if (!VAULT_ID_RE.test(vaultId)) {
    return jsonResponse(request, { error: "Invalid vault ID format" }, 400, "no-store", {}, env);
  }

  const kv = getKv(env);
  if (!kv) {
    return jsonResponse(request, { error: "Vault storage not configured" }, 503, "no-store", {}, env);
  }

  const kvKey = `${VAULT_KV_PREFIX}${vaultId}`;
  const clientIp = getClientIp(request);

  // GET /api/vault/:id
  if (request.method === "GET") {
    const readLimit = checkRateLimit(`vault-read:${clientIp}`, 90, 60000);
    if (!readLimit.allowed) {
      return jsonResponse(
        request,
        { error: "Rate limit exceeded", retryAfter: readLimit.retryAfter },
        429,
        "no-store",
        { "Retry-After": String(readLimit.retryAfter) },
        env
      );
    }

    const now = Date.now();
    const { record, corrupted } = await readVaultRecord(kv, vaultId, now);
    if (corrupted) {
      return jsonResponse(request, { error: "Vault record corrupted" }, 500, "no-store", {}, env);
    }
    if (!record) {
      return jsonResponse(request, { error: "Vault not found" }, 404, "no-store", {}, env);
    }

    await maybeRefreshReadTtl(kv, kvKey, vaultId, record, now);

    const etag = record.etag || (await computeVaultEtag(record.version, record.iv, record.ciphertext));
    const inm = normalizeIfNoneMatch(request.headers.get("If-None-Match"));
    if (inm && inm === etag) {
      return new Response(null, {
        status: 304,
        headers: {
          "ETag": `"${etag}"`,
          "Cache-Control": "no-store",
          "X-Content-Type-Options": "nosniff",
          "X-Frame-Options": "DENY",
          "Referrer-Policy": "no-referrer"
        }
      });
    }

    return jsonResponse(
      request,
      {
        version: record.version,
        etag,
        iv: record.iv,
        ciphertext: record.ciphertext,
        updatedAt: record.updatedAt
      },
      200,
      "no-store",
      { "ETag": `"${etag}"` },
      env
    );
  }

  // PUT /api/vault/:id
  if (request.method === "PUT") {
    const ipLimit = checkRateLimit(`vault-write-ip:${clientIp}`, 30, 60000);
    const idLimit = checkRateLimit(`vault-write-id:${vaultId}`, 45, 60000);
    if (!ipLimit.allowed || !idLimit.allowed) {
      const retryAfter = Math.max(ipLimit.retryAfter, idLimit.retryAfter, 1);
      return jsonResponse(
        request,
        { error: "Vault write rate limit exceeded", retryAfter },
        429,
        "no-store",
        { "Retry-After": String(retryAfter) },
        env
      );
    }

    const declaredLen = parseInt(request.headers.get("Content-Length") || "0", 10);
    if (Number.isFinite(declaredLen) && declaredLen > MAX_VAULT_BYTES) {
      return jsonResponse(request, { error: "Vault payload exceeds 32 KB limit" }, 413, "no-store", {}, env);
    }

    const writeToken = (request.headers.get("X-Vault-Write-Token") || "").trim().toLowerCase();
    if (!WRITE_TOKEN_RE.test(writeToken)) {
      return jsonResponse(request, { error: "Missing or invalid X-Vault-Write-Token" }, 401, "no-store", {}, env);
    }

    let buf;
    try {
      buf = await request.arrayBuffer();
    } catch {
      return jsonResponse(request, { error: "Failed to read request body" }, 400, "no-store", {}, env);
    }

    if (buf.byteLength > MAX_VAULT_BYTES) {
      return jsonResponse(request, { error: "Vault payload exceeds 32 KB limit" }, 413, "no-store", {}, env);
    }

    let body;
    try {
      body = JSON.parse(new TextDecoder().decode(buf));
    } catch {
      return jsonResponse(request, { error: "Invalid JSON body" }, 400, "no-store", {}, env);
    }

    if (!body || typeof body !== "object") {
      return jsonResponse(request, { error: "Invalid vault envelope" }, 400, "no-store", {}, env);
    }

    const { expectedVersion, iv, ciphertext } = body;
    if (!Number.isInteger(expectedVersion) || expectedVersion < 0) {
      return jsonResponse(request, { error: "expectedVersion must be a non-negative integer" }, 400, "no-store", {}, env);
    }
    if (!isValidIvBase64Url(iv)) {
      return jsonResponse(request, { error: "Invalid IV (expected 96-bit base64url)" }, 400, "no-store", {}, env);
    }
    if (!isValidCiphertextBase64Url(ciphertext)) {
      return jsonResponse(request, { error: "Invalid ciphertext payload" }, 400, "no-store", {}, env);
    }

    const incomingHash = await sha256Hex(writeToken);
    const now = Date.now();
    const { record: existing, corrupted } = await readVaultRecord(kv, vaultId, now);
    if (corrupted) {
      return jsonResponse(request, { error: "Vault record corrupted" }, 500, "no-store", {}, env);
    }
    let nextVersion = 1;

    if (existing) {
      if (!timingSafeEqualHex(incomingHash, existing.writeTokenHash)) {
        return jsonResponse(request, { error: "Forbidden: invalid write token" }, 403, "no-store", {}, env);
      }

      if (expectedVersion !== existing.version) {
        const curEtag = existing.etag || (await computeVaultEtag(existing.version, existing.iv, existing.ciphertext));
        return jsonResponse(
          request,
          {
            error: "Version conflict",
            version: existing.version,
            etag: curEtag,
            iv: existing.iv,
            ciphertext: existing.ciphertext,
            updatedAt: existing.updatedAt
          },
          409,
          "no-store",
          { "ETag": `"${curEtag}"` },
          env
        );
      }

      nextVersion = existing.version + 1;
    } else if (expectedVersion !== 0) {
      return jsonResponse(
        request,
        { error: "Vault does not exist at expectedVersion", version: 0 },
        409,
        "no-store",
        {},
        env
      );
    }

    const updatedAt = new Date(now).toISOString();
    const etag = await computeVaultEtag(nextVersion, iv, ciphertext);
    const stored = {
      version: nextVersion,
      etag,
      iv,
      ciphertext,
      updatedAt,
      writeTokenHash: incomingHash
    };

    await kv.put(kvKey, JSON.stringify(stored), { expirationTtl: VAULT_TTL_SECONDS });
    setRecentVault(vaultId, { record: stored, deleted: false, expiresAt: now + RECENT_VAULT_TTL_MS });

    return jsonResponse(
      request,
      { version: nextVersion, etag, updatedAt },
      200,
      "no-store",
      { "ETag": `"${etag}"` },
      env
    );
  }

  // DELETE /api/vault/:id
  if (request.method === "DELETE") {
    const ipLimit = checkRateLimit(`vault-write-ip:${clientIp}`, 30, 60000);
    if (!ipLimit.allowed) {
      return jsonResponse(
        request,
        { error: "Vault write rate limit exceeded", retryAfter: ipLimit.retryAfter },
        429,
        "no-store",
        { "Retry-After": String(ipLimit.retryAfter) },
        env
      );
    }

    const writeToken = (request.headers.get("X-Vault-Write-Token") || "").trim().toLowerCase();
    if (!WRITE_TOKEN_RE.test(writeToken)) {
      return jsonResponse(request, { error: "Missing or invalid X-Vault-Write-Token" }, 401, "no-store", {}, env);
    }

    const now = Date.now();
    const { record: existing, corrupted } = await readVaultRecord(kv, vaultId, now);
    if (corrupted) {
      return jsonResponse(request, { error: "Vault record corrupted" }, 500, "no-store", {}, env);
    }
    if (!existing) {
      return jsonResponse(request, { error: "Vault not found" }, 404, "no-store", {}, env);
    }

    const incomingHash = await sha256Hex(writeToken);
    if (!timingSafeEqualHex(incomingHash, existing.writeTokenHash)) {
      return jsonResponse(request, { error: "Forbidden: invalid write token" }, 403, "no-store", {}, env);
    }

    await kv.delete(kvKey);
    setRecentVault(vaultId, { record: null, deleted: true, deletedVersion: existing.version, expiresAt: now + RECENT_VAULT_TTL_MS });
    return jsonResponse(request, { deleted: true }, 200, "no-store", {}, env);
  }

  return jsonResponse(request, { error: "Method not allowed" }, 405, "no-store", {}, env);
}
