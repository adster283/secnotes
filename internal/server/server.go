package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/adster283/secnotes-2.0/internal/cache"
	"github.com/adster283/secnotes-2.0/internal/config"
	"github.com/adster283/secnotes-2.0/internal/intel"
	"github.com/adster283/secnotes-2.0/internal/radar"
	"github.com/adster283/secnotes-2.0/internal/security"
	"github.com/adster283/secnotes-2.0/internal/vault"
)

const RadarCacheKey = "/api/radar.json"

// Server wires together the embedded static site and all /api/* handlers.
type Server struct {
	cfg      config.Config
	publicFS fs.FS
	cache    *cache.Cache
	limiter  *security.RateLimiter
	vaults   *vault.Store
	radar    *radar.Manager
	intel    *intel.Handler
	handler  http.Handler
}

// New builds a hardened HTTP Server using an explicit http.ServeMux (no DefaultServeMux, no pprof).
func New(cfg config.Config, publicFS fs.FS, c *cache.Cache, limiter *security.RateLimiter, v *vault.Store, rm *radar.Manager, ih *intel.Handler) *Server {
	if c == nil {
		c = cache.New(cache.DefaultMaxEntries, cache.DefaultMaxBytes)
	}
	if limiter == nil {
		limiter = security.NewRateLimiter()
	}
	s := &Server{
		cfg:      cfg,
		publicFS: publicFS,
		cache:    c,
		limiter:  limiter,
		vaults:   v,
		radar:    rm,
		intel:    ih,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", s.route)
	s.handler = s.recoverMiddleware(s.logMiddleware(mux))
	return s
}

// Handler returns the root http.Handler.
func (s *Server) Handler() http.Handler {
	return s.handler
}

func (s *Server) recoverMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				if s.cfg.DevLog {
					log.Printf("panic handling %s %s: %v", r.Method, r.URL.Path, rec)
				}
				if strings.HasPrefix(r.URL.Path, "/api/") {
					security.WriteJSON(w, r, http.StatusInternalServerError, map[string]any{"error": "Internal proxy error"}, "no-store", nil, s.cfg.AllowedOrigins, s.cfg.TrustProxy)
					return
				}
				security.WriteStaticSecurityHeaders(w)
				http.Error(w, "Internal server error", http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func (s *Server) logMiddleware(next http.Handler) http.Handler {
	if !s.cfg.DevLog {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		next.ServeHTTP(w, r)
		log.Printf("%s %s (%s)", r.Method, r.URL.Path, time.Since(start).Round(time.Millisecond))
	})
}

func (s *Server) route(w http.ResponseWriter, r *http.Request) {
	reqPath := r.URL.Path

	// Never expose Go debug endpoints.
	if strings.HasPrefix(reqPath, "/debug/") {
		security.WriteStaticSecurityHeaders(w)
		http.NotFound(w, r)
		return
	}

	// Non-API requests serve the embedded Hugo public/ static site.
	if !strings.HasPrefix(reqPath, "/api/") {
		s.serveStatic(w, r)
		return
	}

	// Strict dynamic origin validation for /api/*.
	if r.Method == http.MethodOptions {
		if !security.IsOriginAllowed(r, s.cfg.AllowedOrigins, s.cfg.TrustProxy) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		security.WriteSecurityHeaders(w, r, "no-store", nil, s.cfg.AllowedOrigins, s.cfg.TrustProxy)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if !security.IsOriginAllowed(r, s.cfg.AllowedOrigins, s.cfg.TrustProxy) {
		security.WriteJSON(w, r, http.StatusForbidden, map[string]any{"error": "Origin not allowed"}, "no-store", nil, s.cfg.AllowedOrigins, s.cfg.TrustProxy)
		return
	}

	// 1. Health endpoint (never leaks secret values).
	if r.Method == http.MethodGet && reqPath == "/api/health" {
		security.WriteJSON(w, r, http.StatusOK, map[string]any{
			"ok":      true,
			"service": "secnotes-2.0",
			"origin":  security.RequestOrigin(r, s.cfg.TrustProxy),
			"endpoints": []string{
				"/api/health",
				"/api/radar.json",
				"/api/rss?silence=<b64>&minCvss=9.5&include=kev,vendor,cert,cve",
				"/api/cve?id=CVE-YYYY-NNNN",
				"/api/cve-iocs?cve=CVE-YYYY-NNNN",
				"/api/intel?q=<ip|domain|url|hash>",
				"/api/certs?domain=<domain>",
				"/api/vault/:id",
			},
			"configured": map[string]bool{
				"kv":            s.vaults != nil,
				"vaultStorage":  s.vaults != nil,
				"otx":           s.cfg.OTXAPIKey != "",
				"threatfox":     s.cfg.AbuseCHAuthKey != "",
				"urlhaus":       s.cfg.AbuseCHAuthKey != "",
				"malwarebazaar": s.cfg.AbuseCHAuthKey != "",
				"virustotal":    s.cfg.VirusTotalAPIKey != "",
				"abuseipdb":     s.cfg.AbuseIPDBAPIKey != "",
				"ipinfo":        s.cfg.IPInfoToken != "",
				"metadefender":  s.cfg.MetaDefenderAPIKey != "",
			},
		}, "no-store", nil, s.cfg.AllowedOrigins, s.cfg.TrustProxy)
		return
	}

	// 2. Zero-Knowledge E2EE Vault API (/api/vault/:id).
	if strings.HasPrefix(reqPath, "/api/vault/") {
		if s.vaults == nil {
			security.WriteJSON(w, r, http.StatusServiceUnavailable, map[string]any{"error": "Vault storage not configured"}, "no-store", nil, s.cfg.AllowedOrigins, s.cfg.TrustProxy)
			return
		}
		vaultID := strings.TrimSpace(strings.TrimPrefix(reqPath, "/api/vault/"))
		s.vaults.ServeVault(w, r, vaultID)
		return
	}

	// Remaining /api/* endpoints are GET-only.
	if r.Method != http.MethodGet {
		security.WriteJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"error": "Method not allowed"}, "no-store", nil, s.cfg.AllowedOrigins, s.cfg.TrustProxy)
		return
	}

	q := r.URL.Query()

	// 3. Dynamic Threat Radar Snapshot (/api/radar.json).
	if reqPath == "/api/radar.json" {
		s.serveCachedJSON(w, r, RadarCacheKey, true, func(ctx context.Context) (int, map[string]any) {
			snap := s.radar.GetSnapshot(ctx)
			var m map[string]any
			b, err := json.Marshal(snap)
			if err != nil {
				return http.StatusInternalServerError, map[string]any{"error": "Internal proxy error"}
			}
			_ = json.Unmarshal(b, &m)
			return http.StatusOK, m
		}, func(map[string]any) time.Duration {
			return cache.TTLRadarJSON
		})
		return
	}

	// 4. Dynamic Curated RSS 2.0 Feed (/api/rss).
	if reqPath == "/api/rss" || reqPath == "/api/rss.xml" {
		s.radar.HandleCuratedRSS(w, r, s.cfg.AllowedOrigins, s.cfg.TrustProxy)
		return
	}

	// 5. Live Any-CVE Deep-Dive (/api/cve?id=CVE-YYYY-NNNN).
	if reqPath == "/api/cve" {
		rawID := strings.ToUpper(strings.TrimSpace(q.Get("id")))
		if rawID == "" {
			rawID = strings.ToUpper(strings.TrimSpace(q.Get("cve")))
		}
		cacheKey := "/api/cve?id=" + url.QueryEscape(rawID)
		s.serveCachedJSON(w, r, cacheKey, true, func(ctx context.Context) (int, map[string]any) {
			return s.intel.HandleCVEDetail(ctx, rawID)
		}, func(b map[string]any) time.Duration {
			found, _ := b["found"].(bool)
			deg, _ := b["degraded"].([]string)
			if found && len(deg) == 0 {
				return cache.TTLCVEDetail
			}
			return cache.TTLDegradedShort
		})
		return
	}

	// 6. On-demand CVE -> IOCs (/api/cve-iocs?cve=CVE-YYYY-NNNN).
	if reqPath == "/api/cve-iocs" {
		rawCVE := strings.ToUpper(strings.TrimSpace(q.Get("cve")))
		if rawCVE == "" {
			rawCVE = strings.ToUpper(strings.TrimSpace(q.Get("id")))
		}
		cacheKey := "/api/cve-iocs?cve=" + url.QueryEscape(rawCVE)
		s.serveCachedJSON(w, r, cacheKey, true, func(ctx context.Context) (int, map[string]any) {
			return s.intel.HandleCVEIOCs(ctx, rawCVE)
		}, func(b map[string]any) time.Duration {
			deg, _ := b["degraded"].([]string)
			if len(deg) == 0 {
				return cache.TTLCVEIOCs
			}
			return cache.TTLDegradedShort
		})
		return
	}

	// 7. Unified IP / Domain / URL / Hash Triage (/api/intel?q=...).
	if reqPath == "/api/intel" {
		rawQ := strings.TrimSpace(q.Get("q"))
		parsed := intel.ClassifyIntelInput(rawQ)
		canonical := strings.ToLower(rawQ)
		if len(canonical) > 128 {
			canonical = canonical[:128]
		}
		if parsed != nil {
			canonical = parsed.Type + ":" + parsed.Query
		}
		cacheKey := "/api/intel?q=" + url.QueryEscape(canonical)
		s.serveCachedJSON(w, r, cacheKey, true, func(ctx context.Context) (int, map[string]any) {
			return s.intel.HandleIntelLookup(ctx, rawQ)
		}, func(b map[string]any) time.Duration {
			if priv, _ := b["private"].(bool); priv {
				return 0
			}
			deg, _ := b["degraded"].([]string)
			degraded := len(deg) > 0
			indType, _ := b["type"].(string)
			if indType == "hash" || indType == "domain" {
				if degraded {
					return cache.TTLDegradedHash
				}
				return cache.TTLIntelHashDom
			}
			if degraded {
				return cache.TTLDegradedShort * 2
			}
			return cache.TTLIntelIPURL
		})
		return
	}

	// 8. CT Logs, Security Headers & Lookalike Recon (/api/certs?domain=...).
	if reqPath == "/api/certs" {
		rawDom := strings.ToLower(strings.TrimSpace(q.Get("domain")))
		cacheKey := "/api/certs?domain=" + url.QueryEscape(rawDom)
		s.serveCachedJSON(w, r, cacheKey, true, func(ctx context.Context) (int, map[string]any) {
			return s.intel.HandleCertRecon(ctx, rawDom)
		}, func(b map[string]any) time.Duration {
			deg, _ := b["degraded"].([]string)
			if len(deg) == 0 {
				return cache.TTLCerts
			}
			return cache.TTLDegradedShort
		})
		return
	}

	security.WriteJSON(w, r, http.StatusNotFound, map[string]any{"error": "API route not found"}, "no-store", nil, s.cfg.AllowedOrigins, s.cfg.TrustProxy)
}

func (s *Server) serveCachedJSON(
	w http.ResponseWriter,
	r *http.Request,
	cacheKey string,
	freshAllowed bool,
	computeFn func(ctx context.Context) (int, map[string]any),
	ttlChooser func(body map[string]any) time.Duration,
) {
	clientIP := security.ClientIP(r, s.cfg.TrustProxy)
	wantFresh := freshAllowed && r.URL.Query().Get("fresh") == "1"

	if !wantFresh {
		if raw, ttlSec, ok := s.cache.Get(cacheKey); ok {
			var hit map[string]any
			if err := json.Unmarshal(raw, &hit); err == nil {
				hit["cacheHit"] = true
				hit["cacheLayer"] = "memory"
				cc := fmt.Sprintf("public, max-age=%d", ttlSec)
				security.WriteJSON(w, r, http.StatusOK, hit, cc, map[string]string{
					"X-SecNotes-Cache":       "HIT",
					"X-SecNotes-Cache-Layer": "memory",
				}, s.cfg.AllowedOrigins, s.cfg.TrustProxy)
				return
			}
		}
	} else {
		allowed, retry := s.limiter.Allow("fresh:"+clientIP, 6, time.Minute)
		if !allowed {
			security.WriteJSON(w, r, http.StatusTooManyRequests, map[string]any{
				"error":      "Refresh rate limit exceeded — please wait before forcing a fresh fetch.",
				"retryAfter": retry,
			}, "no-store", map[string]string{"Retry-After": security.RetryAfterHeader(retry)}, s.cfg.AllowedOrigins, s.cfg.TrustProxy)
			return
		}
	}

	allowed, retry := s.limiter.Allow("miss:"+clientIP, 45, time.Minute)
	if !allowed {
		security.WriteJSON(w, r, http.StatusTooManyRequests, map[string]any{
			"error":      "Rate limit exceeded. Please wait briefly and try again.",
			"retryAfter": retry,
		}, "no-store", map[string]string{"Retry-After": security.RetryAfterHeader(retry)}, s.cfg.AllowedOrigins, s.cfg.TrustProxy)
		return
	}

	reqCtx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()

	status, body := computeFn(reqCtx)
	if status != http.StatusOK || body == nil {
		if body == nil {
			body = map[string]any{"error": "Lookup failed"}
		}
		security.WriteJSON(w, r, status, body, "no-store", nil, s.cfg.AllowedOrigins, s.cfg.TrustProxy)
		return
	}

	ttl := ttlChooser(body)
	ttlSec := int(ttl / time.Second)
	if ttlSec < 0 {
		ttlSec = 0
	}
	body["cachedAt"] = time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	body["cacheTtlSec"] = ttlSec
	body["cacheHit"] = false

	encoded, err := json.Marshal(body)
	if err != nil {
		security.WriteJSON(w, r, http.StatusInternalServerError, map[string]any{"error": "Internal proxy error"}, "no-store", nil, s.cfg.AllowedOrigins, s.cfg.TrustProxy)
		return
	}

	cc := "no-store"
	if ttl > 0 {
		s.cache.Set(cacheKey, encoded, ttl)
		cc = fmt.Sprintf("public, max-age=%d", ttlSec)
	}

	security.WriteRawJSON(w, r, http.StatusOK, encoded, cc, map[string]string{
		"X-SecNotes-Cache": "MISS",
	}, s.cfg.AllowedOrigins, s.cfg.TrustProxy)
}

func (s *Server) serveStatic(w http.ResponseWriter, r *http.Request) {
	security.WriteStaticSecurityHeaders(w)
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	rawPath := r.URL.Path
	if strings.ContainsRune(rawPath, 0) || strings.Contains(rawPath, "..") || strings.Contains(rawPath, `\`) {
		http.NotFound(w, r)
		return
	}
	cleaned := path.Clean("/" + rawPath)
	if cleaned == "/_headers" || strings.HasPrefix(cleaned, "/_headers/") {
		http.NotFound(w, r)
		return
	}
	if s.publicFS == nil {
		http.NotFound(w, r)
		return
	}
	// Prevent stale HTML from pinning older fingerprinted JS/CSS bundles across deploys.
	if strings.HasSuffix(cleaned, "/") || strings.HasSuffix(cleaned, ".html") {
		w.Header().Set("Cache-Control", "no-cache")
	} else if (strings.HasSuffix(cleaned, ".js") || strings.HasSuffix(cleaned, ".css")) && strings.Contains(cleaned, ".min.") {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	}
	http.FileServer(http.FS(s.publicFS)).ServeHTTP(w, r)
}
