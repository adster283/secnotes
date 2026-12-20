# Security Policy & Honest Threat Model

`secnotes-2.0` is built for security teams who want a self-hosted threat radar and SOC workbench with strong, verifiable security defaults — and clear honesty about what those controls can and cannot protect against.

---

## Honest Threat Model for Zero-Knowledge E2EE Team Sync

### What E2EE protects against
- **Passive storage exposure:** If Cloudflare KV (or a future Run 2 storage backend) is read or exported, an attacker only obtains opaque `AES-256-GCM` ciphertexts, random 96-bit IVs, version numbers, and `SHA-256(writeToken)` hashes. Your team's silenced vendors, products, packs, and verified CVE decisions remain confidential.
- **Unauthorized writes from read-only wallboards:** TV dashboards only receive a `sn2-ro-` key (`vaultId` + `encKey`), never `writeToken`. A compromised wallboard cannot tamper with or delete team rules.
- **Write-token theft from storage:** The server never stores the raw `writeToken` and checks `SHA-256(writeToken)` using constant-time comparison.
- **Tampering & replay:** Every write binds `secnotes-v1:<vaultId>:<version>` as AES-GCM Additional Authenticated Data (AAD) and uses a fresh random 96-bit IV. Any modification of ciphertext, IV, or version fails decryption in the browser.

### What E2EE *cannot* protect against
- **Compromised client device or browser extension:** Because encryption/decryption happens in the analyst's browser, malware or a malicious extension running on that device can read the Team Sync Key from `localStorage`.
- **Malicious or compromised hosting server serving tampered JavaScript:** In any web-based E2EE app, if the origin server itself is compromised and serves modified JS, it could steal keys entered by clients. Mitigations: restrict Cloudflare/GitHub deploy permissions, enable branch protection & 2FA, and review changes via CodeQL/PRs.
- **Metadata leakage:** The server can observe vault IDs (random HKDF output), approximate ciphertext size (<= 32 KB), write frequency, and client IPs (for rate limiting). Do **not** store PII or classified incident details in Silence Rules.
- **Offboarding an analyst who already read the key:** Removing an analyst requires clicking **Rotate Team Key**, which creates a fresh vault under a new 256-bit key and deletes the old vault. It cannot erase rules the analyst already decrypted before offboarding.

---

## Hardening Baseline

- **Strict CSP & Zero CDN JS:** `script-src 'self'` with zero inline scripts and zero `cdn.jsdelivr.net`. Mermaid is self-hosted and SRI-fingerprinted.
- **XSS Elimination:** Untrusted feed, CVE, email, and API data is rendered exclusively via `window.SecDOM` (`createElement` / `textContent` / URL protocol allowlisting). CI fails if `.innerHTML`, `.outerHTML`, `insertAdjacentHTML`, or `document.write` appears in `assets/js/` (excluding `vendor/`).
- **API-Key Leak & SSRF Prevention:**
  - Hardcoded upstream host allowlist (`ALLOWED_UPSTREAM_HOSTS`).
  - `redirect: "manual"` enforced on **all** authenticated upstream calls (3xx responses are rejected immediately so API keys never follow redirects).
  - Strict input validation blocking private/loopback/metadata IPs, userinfo URLs, CRLF, and non-FQDN hosts.
  - Raw upstream error bodies and headers are never echoed back to callers.
- **Abuse Controls:** Per-IP sliding-window rate limits, `?fresh=1` bypass rate limits, 32 KB vault payload cap (`413`), and 90-day inactivity TTL on vaults.
- **No Telemetry:** Zero analytics scripts, cookies, user accounts, or tracking pixels.

---

## Self-Hosted Go Binary & Container Hardening

- **Zero Third-Party Go Runtime Dependencies:** `cmd/secnotes` uses the Go standard library only (`go.mod` contains no `require` entries), dramatically reducing supply-chain risk.
- **Embedded Static Assets (`embed.FS`):** Hugo `public/` is compiled into the binary; `/_headers`, path traversal (`..`), NUL bytes, and `/debug/*` (including pprof) are explicitly rejected with `404`.
- **Outbound SSRF & Redirect Defense:**
  - Hardcoded upstream host allowlist + DNS-rebinding-safe `DialContext` rejecting private, loopback, link-local/metadata, CGNAT, multicast, and reserved IPs.
  - `CheckRedirect` unconditionally returns an error on all upstream HTTP calls so API keys never follow 3xx redirects.
  - Every outbound request uses `context.WithTimeout` and `io.LimitReader` response caps.
- **Atomic Encrypted Vault Storage:** Vault blobs persist to `/data/vaults/<64-hex>.json` via temp-file + `0600` chmod + `fsync` + atomic rename, enforcing the 32 KB limit (`413`), constant-time `SHA-256(writeToken)` comparison (`403`), optimistic locking (`409`), and 90-day inactivity cleanup.
- **Hardened Container Image:** Multi-stage build targeting `gcr.io/distroless/static-debian12:nonroot` (CA certs, non-root UID `65532`, zero shell, zero package manager). `compose.yml` enforces `read_only: true`, `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]`, and a single `/data` volume.
- **Continuous Scanning:** CI runs `go vet`, `go test -race`, `govulncheck`, zero-dependency verification on `go.mod`, and Trivy container scanning (`CRITICAL`/`HIGH`).

---

## Ongoing Maintenance

See [`SECURITY-MAINTENANCE.md`](SECURITY-MAINTENANCE.md) for the complete dependency inventory, Dependabot/CI controls, weekly/monthly/quarterly update checklists, Docker rebuild commands, API key rotation, and hosting-specific hardening guide.

---

## Reporting a Vulnerability

Please report security issues privately through GitHub Security Advisories on your repository (do not open public issues with exploit details or real API keys).
