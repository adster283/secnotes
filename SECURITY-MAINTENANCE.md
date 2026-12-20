# Security Maintenance Guide (`secnotes-2.0`)

This guide explains what needs to be maintained to keep `secnotes-2.0` secure while hosted — whether deployed on **Cloudflare Workers** or self-hosted via **Docker / Go single binary** (Railway, Render, VPS, or homelab).

---

## 1. Runtime vs. Build-Time Dependency Inventory

`secnotes-2.0` is intentionally designed with a minimal runtime dependency footprint so there are very few libraries to patch:

| Layer | Component | Runtime or Build-Time | Where Pinned | How to Update |
| --- | --- | --- | --- | --- |
| **Go Backend** | Go standard library only (`go.mod` has **zero** `require` entries) | Runtime + Build | `go.mod`, `Dockerfile` (`golang:1.24-alpine`), `.github/workflows/security.yml` | Bump Go minor/patch version for stdlib CVE fixes (re-run `govulncheck ./...` & `go test -race ./...`). |
| **Container Runtime** | `gcr.io/distroless/static-debian12:nonroot` (includes OS CA certs) | Runtime | `Dockerfile` | Rebuild with `docker compose build --pull --no-cache` to pull patched base image & CA certificates. |
| **Hugo Builder** | `hugo_extended` | Build-Time only | `Dockerfile` (`ARG HUGO_VERSION`), `.github/workflows/security.yml` | Update `HUGO_VERSION` in both files and run `hugo --gc --minify --cleanDestinationDir`. |
| **Stage 1 OS** | `debian:bookworm-slim` (glibc for `hugo_extended`) | Build-Time only | `Dockerfile` | Refreshed on `--pull` rebuilds; never shipped in final image. |
| **Cloudflare Worker** | Pure ES modules (`worker/*.js`, zero runtime npm packages) | Runtime | `wrangler.toml` (`compatibility_date`) | Periodically advance `compatibility_date`, run `npm test`, and test `wrangler deploy --dry-run`. |
| **Frontend JS** | Vanilla JS (`assets/js/*.js`) + vendored Mermaid (`assets/js/vendor/mermaid.min.js`) | Runtime (browser) | `package.json`, `assets/js/vendor/mermaid.min.js` | See **Updating Vendored Mermaid** below. |
| **npm Dev Tooling** | `vitest`, `wrangler`, `mermaid` | Build / Test only | `package.json`, `package-lock.json` | Update via Dependabot PRs or `npm update`, then run `npm test`. |

### Updating Vendored Mermaid Safely
Mermaid is self-hosted (`script-src 'self'`, zero external CDN) and SRI-fingerprinted automatically by Hugo:
1. Update `mermaid` in `package.json` (`npm install -D mermaid@latest`).
2. Copy the fresh browser bundle from `node_modules/mermaid/dist/mermaid.min.js` to `assets/js/vendor/mermaid.min.js`.
3. Rebuild with `hugo --gc --minify --cleanDestinationDir` (regenerates SRI `sha256` integrity hash).
4. Verify a guide page with a Mermaid diagram renders cleanly with zero CSP console errors.

---

## 2. Automated Security Controls Already Configured

- **Dependabot (`.github/dependabot.yml`):** Weekly update PRs across all 4 ecosystems:
  - `github-actions`
  - `npm`
  - `gomod`
  - `docker`
- **CI Security Workflow (`.github/workflows/security.yml`):** Runs on every push/PR to `main`:
  - **CodeQL** (`javascript-typescript`, `security-extended` queries).
  - **Static Security Audit:** Fails CI if unsafe DOM sinks (`.innerHTML`, `.outerHTML`, `insertAdjacentHTML`, `document.write`) appear in `assets/js/` (excluding `vendor/`), if `cdn.jsdelivr.net` is referenced, or if legacy hardcoded origins appear.
  - **Vitest (`npm test`)** + Hugo build + Wrangler bundle dry-run.
  - **Go Checks:** Verifies zero `require` lines in `go.mod`, runs `go vet ./...`, `go test -race ./...`, static `CGO_ENABLED=0` build, and `govulncheck ./...`.
  - **Container Scan:** Builds `Dockerfile` and runs **Trivy** (`CRITICAL,HIGH`, `ignore-unfixed: true`).

---

## 3. Recommended Maintenance Schedule

### Weekly
- Review and merge green **Dependabot** PRs (`github-actions`, `npm`, `gomod`, `docker`).
- Confirm GitHub Actions **Security & Build Checks** (CodeQL, `govulncheck`, Trivy) are green on `main`.
- Check GitHub **Security** tab for any new Dependabot or CodeQL alerts.

### Monthly
- **Self-Hosted Docker:** Rebuild & redeploy to pick up fresh Go stdlib patches and updated Debian/Distroless CA certificates:
  ```bash
  docker compose build --pull --no-cache && docker compose up -d
  ```
- **Verify Live Headers & CSP:** Confirm `Content-Security-Policy`, `Strict-Transport-Security`, `X-Frame-Options: DENY`, and `X-Content-Type-Options: nosniff` are present on both HTML and `/api/health`. Confirm HTML returns `Cache-Control: no-cache` so browsers always pick up newly fingerprinted JS/CSS bundles.
- **Check `/api/health`:** Confirm only expected threat-intel integrations show `true` and zero errors occur in container/Worker logs.

### Quarterly
- **Rotate Optional Threat-Intel API Keys:** Rotate `OTX_API_KEY`, `ABUSECH_AUTH_KEY`, `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`, `IPINFO_TOKEN`, and `METADEFENDER_API_KEY` in Cloudflare Worker secrets or your host `.env` (never commit `.env`).
- **Bump `HUGO_VERSION` and Go patch version** if newer stable releases are available (`Dockerfile` + `.github/workflows/security.yml`).
- **Test Encrypted Vault Backups (Self-Hosted):** Verify `/data/vaults` backup and restore works cleanly (note: files contain opaque AES-256-GCM ciphertext only; no encryption keys exist on the server).
- **Advance `compatibility_date`** in `wrangler.toml` after reviewing Cloudflare Workers changelog notes.

### On Analyst Offboarding (or Suspected Key Exposure)
- Open **Silence Noise / Team Sync** on the dashboard and click **🔄 Rotate Key**. This generates a fresh 256-bit Team Sync Key (`sn2-rw-...`), migrates your rules to a new vault, and deletes the old vault.
- Redistribute the new **Read-Only TV Link** (`sn2-ro-...`) to wallboards.
- If a threat-intel API key or GitHub PAT was ever pasted into chat, logs, or a commit, **revoke and regenerate it immediately** at the provider.

---

## 4. Hosting-Specific Hardening Checklist

### Cloudflare Workers Deployment
- Enable **2FA / passkeys** and **branch protection** on your GitHub repo (`main` requires passing CI before merge).
- Store all API keys exclusively via **Workers Settings → Variables and Secrets** (encrypted) or `npx wrangler secret put <NAME>`.
- Restrict Cloudflare dashboard API tokens to least-privilege (Workers deploy scope only).
- Ensure `static/_headers` retains strict CSP (`script-src 'self'`, `object-src 'none'`, `frame-ancestors 'none'`) and HSTS.

### Self-Hosted Docker / Railway / Render
- Always terminate **HTTPS** at your reverse proxy (Caddy, Nginx, Traefik, Cloudflare Tunnel, Railway, or Render).
- Set `TRUST_PROXY=true` in `.env` **only** when directly behind a trusted reverse proxy (prevents client IP spoofing against rate limiters).
- Restrict host `.env` file permissions (`chmod 600 .env`) and verify `.env` stays gitignored.
- Keep `compose.yml` hardening intact: `read_only: true`, `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]`, non-root UID `65532:65532`, and a single `/data` volume.
- Never expose `/data` or container ports directly to the public internet without a TLS-terminating proxy/firewall.
- Confirm `/debug/pprof` returns `404` (disabled by design in `internal/server/server.go`).

---

## 5. Content Security Policy (CSP) & Asset Integrity Rules

Whenever you add a new live feature or external API:
- **Prefer proxying through `/api/*`** so browser `connect-src` stays tight and API keys never touch the browser.
- Only add a domain to CSP `connect-src` (in **both** `layouts/_default/baseof.html` and `static/_headers`, plus `internal/security/security.go` if applicable) when direct browser calls are strictly required and read-only/public (e.g. `cloudflare-dns.com`, `rdap.org`, `api.first.org`).
- Always render untrusted API, feed, CVE, or user data via `window.SecDOM` — never `innerHTML`, `outerHTML`, `insertAdjacentHTML`, or `document.write`.
- Keep all local scripts/styles processed through Hugo `| minify | fingerprint` so SRI integrity hashes update automatically on every build.
