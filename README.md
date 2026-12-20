# ~/secnotes 2.0 — 1-Click Cloudflare Threat Radar & E2EE SOC Workbench

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/adster283/secnotes-2.0)

*(If you fork this repo, replace the repository URL in the button link above with your own fork URL.)*

`secnotes-2.0` is a self-hosted, privacy-first Security Operations Center (SOC) workbench, live threat radar, Defender/Sentinel KQL builder, and analyst toolkit — designed to deploy directly to **Cloudflare Workers (Static Assets + KV + Cron Triggers)** in **one click**, with **$0/month Free-tier compatibility** and **zero GitHub Actions required after deploy**.

---

## Key Features

- **True 1-Click Cloudflare Deploy:** Hugo builds once into `./public`; Cloudflare serves static assets and runs the same-origin `/api/*` Worker, KV store, and staggered 30-minute crons together.
- **Zero Hardcoded Origins:** Works out of the box on both free `*.workers.dev` subdomains and custom domains with zero code edits.
- **Staggered 30-Min Radar Cron (Free $0 & Paid $5/mo Compatible):**
  - `0,30 * * * *` — Core vulnerabilities (CISA KEV, ENISA EUVD, NVD 2.0, GHSA, FIRST EPSS)
  - `5,35 * * * *` — 26 Vendor PSIRT & National CERT feeds with KV-persisted `If-None-Match` / `If-Modified-Since` conditional GETs (`304 Not Modified`)
  - `10,40 * * * *` — Security News RSS & Ransomware.live recent victims
  - **Zero background IOC enrichment** — IOCs are fetched strictly on demand.
- **Shared Two-Tier Edge Caching:** L1 (`caches.default`) + L2 (`SECNOTES_KV`) so 3–5 analysts querying the same indicator trigger only **1 upstream API call**:
  - `/api/radar.json` (5m), `/api/rss` (10m), `/api/cve` (6h), `/api/intel` (6h IPs/URLs, 24h hashes/domains), `/api/certs` (12h), with rate-limited `?fresh=1`.
- **Zero-Knowledge E2EE Team Sync (`/api/vault/:id`):**
  - Browser-native **Web Crypto API** only (`HKDF-SHA256` + `AES-256-GCM` + fresh 96-bit IV + AAD).
  - Share a **Team Sync Key** (`sn2-rw-...`) for read/write or a **Read-Only TV Key** (`sn2-ro-...` / `/?tv=1#tvkey=...`) for wallboards.
  - Deterministic LWW-Element-Set merge on `409 Conflict`, `If-None-Match` (`304`) polling every 60s + tab focus, **Rotate Team Key** offboarding flow, 32 KB max (`413`), 90-day inactivity TTL.
- **Hardened Security Baseline:**
  - Self-hosted, SRI-fingerprinted Mermaid (`script-src 'self'`, zero `cdn.jsdelivr.net`, zero inline scripts).
  - Zero `innerHTML` sinks across `assets/js/` (all dynamic DOM uses safe `window.SecDOM`).
  - Hardcoded upstream host allowlist, forced `redirect: "manual"` on all authenticated upstream calls, strict regex input validation, sanitized errors.
- **Full Workbench Included:** All guides, KQL Builder, KQL templates, 7 analyst tools (4 local-only, 3 live), TV Mode, Flash Banner, Silence Studio, and `⌘K` Command Palette.

---

## Deploying to Cloudflare

### 1-Click Deploy (Recommended)
1. Click **Deploy to Cloudflare** at the top of this README.
2. Cloudflare automatically clones the repo, creates your `SECNOTES_KV` namespace (auto-provisioned from `wrangler.toml`), builds Hugo (`hugo --gc --minify`), and deploys both static assets and the Worker.
3. Visit your generated `https://secnotes.<your-subdomain>.workers.dev` URL!

### Free `*.workers.dev` vs. Custom Domain
- **Free `*.workers.dev`:** Works immediately with zero configuration. All `/api/*` calls, RSS links, and CORS checks derive their origin dynamically from `request.url`.
- **Custom Domain:** In the Cloudflare Dashboard, open **Workers & Pages → secnotes → Settings → Domains & Routes → Add Custom Domain** (e.g. `radar.yourorg.com`). No code changes or rebuilds required.

### Optional Threat-Intel API Keys (All Fail-Safe)
Every key is optional — skip any key and `secnotes-2.0` falls back cleanly to public feeds (`ipwho.is`, DoH, RDAP, Shodan InternetDB, GreyNoise Community) and direct 1-click triage links.

| Secret Name | Free Signup | Powers |
| --- | --- | --- |
| `OTX_API_KEY` | [otx.alienvault.com](https://otx.alienvault.com/) | CVE IOCs & threat pulses |
| `ABUSECH_AUTH_KEY` | [auth.abuse.ch](https://auth.abuse.ch/) | ThreatFox, URLhaus & MalwareBazaar |
| `VIRUSTOTAL_API_KEY` | [virustotal.com](https://www.virustotal.com/) | Multi-AV detections |
| `ABUSEIPDB_API_KEY` | [abuseipdb.com/account/api](https://www.abuseipdb.com/account/api) | IP abuse confidence & reports |
| `IPINFO_TOKEN` | [ipinfo.io/signup](https://ipinfo.io/signup) | Geo/ASN (auto-backup: `ipwho.is`) |
| `METADEFENDER_API_KEY` | [metadefender.opswat.com](https://metadefender.opswat.com/) | Tier-2 multi-AV hash backup |

Add secrets via Dashboard (**Settings → Variables and Secrets**) or CLI:
```bash
npx wrangler secret put VIRUSTOTAL_API_KEY
npx wrangler secret put ABUSECH_AUTH_KEY
```

---

## E2EE Team Sync Quick Guide

1. Open **Silence Noise / Team Sync** on the homepage.
2. Click **+ Create Team Vault** → copies your secret **Team Sync Key** (`sn2-rw-...`). Share it with teammates via your password manager.
3. Click **📺 Copy TV Link** → copies a **Read-Only TV Wallboard** URL (`/?tv=1#tvkey=sn2-ro-...`). The fragment is stripped from the browser URL bar immediately on load and cannot modify or delete rules.
4. When offboarding an analyst, click **🔄 Rotate Key** → creates a new encrypted vault, migrates rules, and deletes the old vault.

---

## Self-Hosting (Docker & Pure-Stdlib Go Single Binary)

`secnotes-2.0` ships a **zero-dependency Go single binary** (`cmd/secnotes`) that embeds the compiled Hugo `public/` static site via `embed.FS` and provides full `/api/*` parity with the Cloudflare Worker (in-process 30-minute conditional-GET radar fetcher, bounded LRU/TTL cache, and file-backed encrypted E2EE vaults in `/data/vaults`).

### Self-Hosted Production (`compose.yml`)
Runs on a minimal non-root distroless image (`UID 65532`, zero shell, zero package manager) with `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, and a single `/data` volume:

```bash
cp .env.example .env          # add optional API keys (gitignored)
docker compose up -d --build  # starts hardened container on :8080
```

Set `TRUST_PROXY=true` in `.env` **only** when running behind a trusted reverse proxy (Nginx, Caddy, Traefik, Cloudflare Tunnel, Railway, or Render).

### Local Docker Dev / Staging Workflow (`compose.dev.yml`)
Test changes and real API keys locally end-to-end before pushing to Cloudflare or production:

```bash
cp .env.example .env                                            # gitignored secrets
docker compose -f compose.yml -f compose.dev.yml up --build     # binds 127.0.0.1:8080 with dev logs
```

Quick smoke checks:
```bash
curl -fsS http://127.0.0.1:8080/api/health
curl -fsS http://127.0.0.1:8080/api/radar.json | head -c 300
```

### Deploying to Railway or Render
Both platforms build directly from the repository `Dockerfile`:
1. Create a new service pointing to your `secnotes-2.0` repository (Dockerfile auto-detected).
2. Mount a persistent volume at `/data` (stores encrypted E2EE team sync vaults).
3. Add optional threat-intel API keys (`OTX_API_KEY`, `ABUSECH_AUTH_KEY`, `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`, `IPINFO_TOKEN`, `METADEFENDER_API_KEY`) and set `TRUST_PROXY=true`.
4. Configure the platform health check path to `/api/health`. (`PORT` is honored automatically.)

---

## Local Development & Verification

```bash
# Install dependencies (add --no-bin-links on NTFS/9p mounts if needed)
npm install

# Run Cloudflare Worker automated test suite (Web Crypto E2EE, Vault API, SSRF, Caching, Cron/RSS)
npm test

# Build Hugo static site + dry-run Cloudflare Worker bundle
npm run dry-run

# Optional local Worker + Static Assets dev server (copy .env.example to .dev.vars first)
npm run dev

# Build & test the pure-stdlib Go single binary (after `hugo --gc --minify`)
hugo --gc --minify
go vet ./...
go test -race ./...
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o secnotes ./cmd/secnotes
```

See [`docs/api-contract.md`](docs/api-contract.md) for the complete `/api/*` contract (shared by both Cloudflare Worker and Go single-binary/Docker), [`SECURITY.md`](SECURITY.md) for the threat model, and [`SECURITY-MAINTENANCE.md`](SECURITY-MAINTENANCE.md) for ongoing security patching and hosting maintenance checklists.
