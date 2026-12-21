# secnotes-2.0 — `/api/*` Contract Specification

This document defines the canonical HTTP API contract served by the Cloudflare Worker in Run 1 (`secnotes-2.0`) and targeted for parity by the Go single-binary & Docker backend in Run 2.

All endpoints are **same-origin** under `/api/*`, derive origins dynamically from the incoming request URL, and return strict security headers:

- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `Referrer-Policy: no-referrer`
- `Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()`
- `Strict-Transport-Security: max-age=31536000; includeSubDomains`
- `Vary: Origin`

CORS (`Access-Control-Allow-Origin`) is echoed **only** when the request `Origin` matches the request's own origin, `http(s)://localhost:*` / `127.0.0.1:*`, or optional `ALLOWED_ORIGINS`.

---

## 1. `GET /api/health`
Returns service readiness and boolean flags showing which optional upstream threat-intel keys are configured. **Never returns secret values.**

- **Cache-Control:** `no-store`
- **Status:** `200 OK`
```json
{
  "ok": true,
  "service": "secnotes-2.0",
  "origin": "https://secnotes.example.com",
  "endpoints": ["..."],
  "configured": {
    "kv": true,
    "otx": false,
    "threatfox": false,
    "urlhaus": false,
    "malwarebazaar": false,
    "virustotal": false,
    "abuseipdb": false,
    "ipinfo": false,
    "metadefender": false
  }
}
```

---

## 2. `GET /api/radar.json`
Returns the dynamic threat radar snapshot maintained by the staggered 30-minute cron batches (`0,30`, `5,35`, `10,40`).

- **Query params:** `?fresh=1` (rate-limited: 6/min per IP)
- **Shared Cache TTL:** `300s` (5 min) — L1 `caches.default` + L2 KV
- **Headers:** `X-SecNotes-Cache: HIT | MISS`, `X-SecNotes-Cache-Layer: edge | kv`
- **Status:** `200 OK`, `429 Too Many Requests`
```json
{
  "schemaVersion": 2,
  "generatedAt": "2026-12-19T23:30:00.000Z",
  "batches": {
    "vulnsAt": "...",
    "advisoriesAt": "...",
    "newsAt": "..."
  },
  "kev": {
    "catalogVersion": "...",
    "dateReleased": "...",
    "totalCount": 1250,
    "cutoff48h": "2026-12-17",
    "vulnerabilities": []
  },
  "criticalCves": { "count": 100, "cves": [] },
  "advisories": [],
  "secnews": { "items": [] },
  "breaches": { "stories": [], "victims": [] },
  "items": [],
  "cachedAt": "...",
  "cacheTtlSec": 300,
  "cacheHit": false
}
```

---

## 3. `GET /api/rss`
Generates a filtered RSS 2.0 XML feed from the live radar snapshot. Site links are derived dynamically from `request.url`.

- **Query params:**
  - `silence`: base64url JSON `{ "p": [], "v": [], "pr": [], "c": [] }` (packs, vendors, products, CVEs; max 4096 chars)
  - `minCvss`: float `0`–`10` (default `9.5`)
  - `include`: CSV of `kev,vendor,cert,cve` (default all)
- **Content-Type:** `application/rss+xml; charset=utf-8`
- **Cache-Control:** `public, max-age=600` (10 min)
- **Status:** `200 OK`

---

## 4. `GET /api/cve?id=CVE-YYYY-NNNN`
Live on-demand CVE deep-dive aggregating CVE.org CNA, NVD API 2.0, Shodan CVEDB, GHSA, FIRST EPSS, and (when keys are set) OTX + ThreatFox.

- **Validation:** `^CVE-\d{4}-\d{4,7}$` (`400 Bad Request` otherwise)
- **Query params:** `id` (or alias `cve`), optional `fresh=1` (rate-limited: 6/min per IP)
- **Shared Cache TTL:** `21600s` (6 hours) when clean & found; `300s` (5 min) when degraded
- **Status:** `200 OK`, `400 Bad Request`, `429 Too Many Requests`

---

## 5. `GET /api/cve-iocs?cve=CVE-YYYY-NNNN`
On-demand IOC lookup for a single CVE (AlienVault OTX + abuse.ch ThreatFox). **Never invoked by background radar cron.**

- **Validation:** `^CVE-\d{4}-\d{4,7}$` (`400 Bad Request` otherwise)
- **Shared Cache TTL:** `21600s` (6 hours); `300s` if degraded
- **Status:** `200 OK`, `400 Bad Request`, `429 Too Many Requests`
```json
{
  "cve": "CVE-2024-1709",
  "sources": ["AlienVault OTX (Live)"],
  "degraded": [],
  "ips": [],
  "domains": [],
  "hashes": []
}
```

---

## 6. `GET /api/intel?q=<indicator>`
Unified IOC triage for IPv4/IPv6, domains, URLs, and MD5/SHA-1/SHA-256 hashes (supports defanged input like `hxxps://evil[.]example`).

- **Validation:** Strict regexes; rejects CRLF, userinfo URLs, non-FQDN/internal hosts. RFC1918/loopback IPs return `{ private: true }` with **zero** outbound lookups and `cacheTtlSec: 0`.
- **Shared Cache TTL:**
  - IPs & URLs: `21600s` (6 hours; degraded `600s`)
  - Hashes & Domains: `86400s` (24 hours; degraded `7200s`)
- **Upstream API-Key Leak Prevention:** Hardcoded host allowlist + `redirect: "manual"` on **all** authenticated upstream calls; 3xx redirects are blocked; raw upstream error bodies/headers are never echoed.
- **Status:** `200 OK`, `400 Bad Request`, `429 Too Many Requests`

---

## 7. `GET /api/certs?domain=<domain>`
Certificate Transparency (`crt.sh`), HTTPS security headers probe (strictly public FQDN, `redirect: "manual"`, zero auth headers), and lookalike domain DoH resolution.

- **Validation:** Strict public FQDN check (blocks IP literals, `localhost`, `.local`, `.internal`, `.arpa`)
- **Shared Cache TTL:** `43200s` (12 hours; degraded `300s`)
- **Status:** `200 OK`, `400 Bad Request`, `429 Too Many Requests`

---

## 8. Zero-Knowledge E2EE Team Sync Vault (`/api/vault/:id`)

### Cryptographic Key Derivation (Client-Only, Web Crypto API)
1. Client generates random 256-bit secret: `Team Sync Key = "sn2-rw-" + base64url(32 random bytes)`.
2. `HKDF-SHA256` with salt `"secnotes-2.0-e2ee-vault-salt-v1"` derives three independent 256-bit outputs:
   - `info = "secnotes-v1:vault-id"` → `vaultId` (64 lowercase hex chars, URL path parameter)
   - `info = "secnotes-v1:write-token"` → `writeToken` (64 lowercase hex chars, sent in `X-Vault-Write-Token`; server stores **only** `SHA-256(writeToken)` and compares in constant time)
   - `info = "secnotes-v1:aes-256-gcm-key"` → `encKey` (`AES-256-GCM`, **never leaves the client**)
3. **Read-Only TV Key:** `"sn2-ro-" + vaultId + "." + base64url(rawEncKey)` — allows `GET` + decrypt only; cannot `PUT` or `DELETE`.
4. **Encryption:** Fresh random 96-bit (12-byte) IV per write, `AES-256-GCM` with 128-bit tag, AAD = UTF-8 `"secnotes-v1:<vaultId>:<nextVersion>"`.
5. **Conflict Merge:** LWW-Element-Set per item (`{ hidden: boolean, updatedAt: number, label?, reason?, title?, vendor? }`). Ties break deterministically with `hidden: true` winning.

### Server Constraints
- Max request body: **32,768 bytes (32 KB)** → `413 Payload Too Large`
- Inactivity TTL: **90 days (`7,776,000s`)**, refreshed on every successful `PUT` and automatically on `GET` once a vault is ≥7 days since its last write or read-touch
- Rate limits: writes `30/min` per IP & `45/min` per `vaultId`; reads `90/min` per IP
- `Cache-Control: no-store` on all vault responses

### `GET /api/vault/:id`
- **Headers:** Optional `If-None-Match: "<etag>"`
- **Responses:**
  - `200 OK`: `{ version, etag, iv, ciphertext, updatedAt }` + `ETag: "<etag>"` (never exposes `writeTokenHash`)
  - `304 Not Modified`: Empty body + `ETag: "<etag>"`
  - `400 Bad Request`: Invalid `vaultId` format
  - `404 Not Found`: Vault does not exist or expired
  - `429 Too Many Requests`

### `PUT /api/vault/:id`
- **Headers:** `Content-Type: application/json`, `X-Vault-Write-Token: <64-hex>`
- **Body:** `{ "expectedVersion": 0, "iv": "<16-char-b64url>", "ciphertext": "<b64url>" }`
- **Responses:**
  - `200 OK`: `{ version, etag, updatedAt }` + `ETag: "<etag>"`
  - `400 Bad Request`: Invalid envelope/IV/ciphertext/version
  - `401 Unauthorized`: Missing or malformed `X-Vault-Write-Token`
  - `403 Forbidden`: `SHA-256(writeToken)` mismatch (constant-time compare)
  - `409 Conflict`: `expectedVersion !== currentVersion`; returns latest `{ error, version, etag, iv, ciphertext, updatedAt }` so client can decrypt, LWW-merge, re-encrypt with a fresh IV, and retry
  - `413 Payload Too Large`: Body exceeds 32 KB
  - `429 Too Many Requests`

### `DELETE /api/vault/:id`
Used by the client's **"Rotate Team Key"** flow to revoke access after migrating to a new vault.
- **Headers:** `X-Vault-Write-Token: <64-hex>`
- **Responses:**
  - `200 OK`: `{ "deleted": true }`
  - `401 Unauthorized`, `403 Forbidden`, `404 Not Found`, `429 Too Many Requests`
