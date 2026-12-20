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
const VAULT_KV_PREFIX = "vault:";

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

    const raw = await kv.get(kvKey);
    if (!raw) {
      return jsonResponse(request, { error: "Vault not found" }, 404, "no-store", {}, env);
    }

    let record;
    try {
      record = JSON.parse(raw);
    } catch {
      return jsonResponse(request, { error: "Vault record corrupted" }, 500, "no-store", {}, env);
    }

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
    const ipLimit = checkRateLimit(`vault-write-ip:${clientIp}`, 20, 60000);
    const idLimit = checkRateLimit(`vault-write-id:${vaultId}`, 30, 60000);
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
    const existingRaw = await kv.get(kvKey);
    let nextVersion = 1;

    if (existingRaw) {
      let existing;
      try {
        existing = JSON.parse(existingRaw);
      } catch {
        return jsonResponse(request, { error: "Vault record corrupted" }, 500, "no-store", {}, env);
      }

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

    const updatedAt = new Date().toISOString();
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
    const ipLimit = checkRateLimit(`vault-write-ip:${clientIp}`, 20, 60000);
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

    const existingRaw = await kv.get(kvKey);
    if (!existingRaw) {
      return jsonResponse(request, { error: "Vault not found" }, 404, "no-store", {}, env);
    }

    const existing = JSON.parse(existingRaw);
    const incomingHash = await sha256Hex(writeToken);
    if (!timingSafeEqualHex(incomingHash, existing.writeTokenHash)) {
      return jsonResponse(request, { error: "Forbidden: invalid write token" }, 403, "no-store", {}, env);
    }

    await kv.delete(kvKey);
    return jsonResponse(request, { deleted: true }, 200, "no-store", {}, env);
  }

  return jsonResponse(request, { error: "Method not allowed" }, 405, "no-store", {}, env);
}
