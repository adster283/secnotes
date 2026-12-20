package security

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultUpstreamTimeout is the default timeout for outbound API calls.
	DefaultUpstreamTimeout = 6 * time.Second
	// DefaultMaxJSONBytes caps JSON upstream responses at 2 MB.
	DefaultMaxJSONBytes int64 = 2 * 1024 * 1024
	// DefaultMaxTextBytes caps text/feed upstream responses at 512 KB.
	DefaultMaxTextBytes int64 = 512 * 1024

	// StaticCSP matches static/_headers from Run 1.
	StaticCSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data: https:; connect-src 'self' https://cloudflare-dns.com https://rdap.org https://api.first.org https://api.github.com https://raw.githubusercontent.com https://cveawg.mitre.org; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
)

var (
	// ErrRedirectBlocked is returned by CheckRedirect to prevent following 3xx responses.
	ErrRedirectBlocked = errors.New("redirect_blocked")
	// ErrPrivateDestination is returned when a DNS lookup resolves to a private/reserved IP.
	ErrPrivateDestination = errors.New("private_destination_denied")

	CVERegex        = regexp.MustCompile(`(?i)^CVE-\d{4}-\d{4,7}$`)
	DomainRegex     = regexp.MustCompile(`(?i)^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
	MD5Regex        = regexp.MustCompile(`(?i)^[a-f0-9]{32}$`)
	SHA1Regex       = regexp.MustCompile(`(?i)^[a-f0-9]{40}$`)
	SHA256Regex     = regexp.MustCompile(`(?i)^[a-f0-9]{64}$`)
	VaultIDRegex    = regexp.MustCompile(`^[a-f0-9]{64}$`)
	WriteTokenRegex = regexp.MustCompile(`^[a-f0-9]{64}$`)
	B64URLRegex     = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
)

// AllowedUpstreamHosts matches worker/security.js ALLOWED_UPSTREAM_HOSTS exactly.
var AllowedUpstreamHosts = map[string]struct{}{
	// Threat intel & CVE APIs
	"otx.alienvault.com":      {},
	"threatfox-api.abuse.ch":  {},
	"urlhaus-api.abuse.ch":    {},
	"mb-api.abuse.ch":         {},
	"www.virustotal.com":      {},
	"api.abuseipdb.com":       {},
	"ipinfo.io":               {},
	"api.ipinfo.io":           {},
	"ipwho.is":                {},
	"api.metadefender.com":    {},
	"urlscan.io":              {},
	"internetdb.shodan.io":    {},
	"cvedb.shodan.io":         {},
	"api.greynoise.io":        {},
	"cloudflare-dns.com":      {},
	"rdap.org":                {},
	"cveawg.mitre.org":        {},
	"services.nvd.nist.gov":   {},
	"api.github.com":          {},
	"raw.githubusercontent.com": {},
	"api.first.org":           {},
	"crt.sh":                  {},
	// Radar & KEV feeds
	"www.cisa.gov":                 {},
	"euvdservices.enisa.europa.eu": {},
	"vulnerability.circl.lu":       {},
	"cve.circl.lu":                 {},
	"api.ransomware.live":          {},
	// Security News & Breach RSS feeds
	"feeds.feedburner.com":     {},
	"www.bleepingcomputer.com": {},
	"databreaches.net":         {},
	"therecord.media":          {},
	"msrc.microsoft.com":       {},
	// Vendor PSIRTs & National CERTs
	"www.ncsc.govt.nz":              {},
	"sec.cloudapps.cisco.com":       {},
	"filestore.fortinet.com":        {},
	"security.paloaltonetworks.com": {},
	"psirtapi.global.sonicwall.com": {},
	"supportportal.juniper.net":     {},
	"support.citrix.com":            {},
	"www.ivanti.com":                {},
	"community.ui.com":              {},
	"api.msrc.microsoft.com":        {},
	"www.veeam.com":                 {},
	"blog.cloudflare.com":           {},
	"aws.amazon.com":                {},
	"cloud.google.com":              {},
	"support.hpe.com":               {},
	"access.redhat.com":             {},
	"www.oracle.com":                {},
	"ubuntu.com":                    {},
	"www.debian.org":                {},
	"www.qnap.com":                  {},
	"www.synology.com":              {},
	"www.zerodayinitiative.com":     {},
	"cert.europa.eu":                {},
	"www.cert.ssi.gouv.fr":          {},
}

var reservedPrefixes = mustParsePrefixes(
	"0.0.0.0/8",
	"10.0.0.0/8",
	"100.64.0.0/10",
	"127.0.0.0/8",
	"169.254.0.0/16",
	"172.16.0.0/12",
	"192.0.0.0/24",
	"192.0.2.0/24",
	"192.168.0.0/16",
	"198.18.0.0/15",
	"198.51.100.0/24",
	"203.0.113.0/24",
	"224.0.0.0/4",
	"240.0.0.0/4",
	"::/128",
	"::1/128",
	"fc00::/7",
	"fe80::/10",
	"ff00::/8",
	"2001:db8::/32",
)

func mustParsePrefixes(cidrs ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}

// IsPrivateAddr returns true for loopback, RFC1918, link-local, CGNAT, multicast,
// unspecified, ULA, documentation, and IPv4-mapped IPv6 addresses pointing at reserved space.
func IsPrivateAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	if addr.Is4In6() {
		addr = addr.Unmap()
	}
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return true
	}
	for _, p := range reservedPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// IsPrivateIP checks whether a raw IP string is private, reserved, or invalid.
func IsPrivateIP(raw string) bool {
	s := strings.TrimSpace(strings.ToLower(raw))
	if s == "" {
		return true
	}
	if strings.HasPrefix(s, "::ffff:") {
		return true
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return true
	}
	return IsPrivateAddr(addr)
}

// IsIPv4 reports whether raw is a valid IPv4 address literal.
func IsIPv4(raw string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	return err == nil && addr.Is4()
}

// IsIPv6 reports whether raw is a valid IPv6 address literal.
func IsIPv6(raw string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	return err == nil && addr.Is6() && !addr.Is4In6()
}

// IsValidPublicDomain validates that raw is a public FQDN and not an IP or internal domain.
func IsValidPublicDomain(raw string) bool {
	d := strings.TrimSpace(strings.ToLower(raw))
	if len(d) < 3 || len(d) > 253 {
		return false
	}
	if !DomainRegex.MatchString(d) {
		return false
	}
	if _, err := netip.ParseAddr(d); err == nil {
		return false
	}
	if d == "localhost" ||
		strings.HasSuffix(d, ".localhost") ||
		strings.HasSuffix(d, ".local") ||
		strings.HasSuffix(d, ".internal") ||
		strings.HasSuffix(d, ".arpa") {
		return false
	}
	return true
}

// AssertAllowedUpstreamURL validates HTTPS, no userinfo, port 443/empty, non-IP, and allowlisted host.
func AssertAllowedUpstreamURL(rawURL string) (*url.URL, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return nil, errors.New("invalid_upstream_url")
	}
	if parsed.Scheme != "https" {
		return nil, errors.New("upstream_protocol_denied")
	}
	if parsed.User != nil {
		return nil, errors.New("upstream_userinfo_denied")
	}
	if port := parsed.Port(); port != "" && port != "443" {
		return nil, errors.New("upstream_port_denied")
	}
	host := strings.ToLower(parsed.Hostname())
	if host == "" || strings.Contains(host, "[") || strings.Contains(host, "]") {
		return nil, errors.New("upstream_ip_denied")
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return nil, errors.New("upstream_ip_denied")
	}
	if _, ok := AllowedUpstreamHosts[host]; !ok {
		return nil, errors.New("upstream_host_not_allowed")
	}
	return parsed, nil
}

// AssertSafePublicDomainProbe validates a public domain for unauthenticated HTTPS header probing.
func AssertSafePublicDomainProbe(domain string) (*url.URL, error) {
	clean := strings.TrimSpace(strings.ToLower(domain))
	if !IsValidPublicDomain(clean) {
		return nil, errors.New("invalid_probe_domain")
	}
	parsed, err := url.Parse("https://" + clean + "/")
	if err != nil {
		return nil, errors.New("invalid_probe_url")
	}
	if parsed.Scheme != "https" || parsed.Port() != "" || parsed.User != nil {
		return nil, errors.New("invalid_probe_url")
	}
	if strings.ToLower(parsed.Hostname()) != clean {
		return nil, errors.New("probe_hostname_mismatch")
	}
	return parsed, nil
}

// SafeClient enforces upstream host allowlisting, DNS-rebinding-safe dialing,
// disabled HTTP redirects (CheckRedirect), timeouts, and bounded response reads.
type SafeClient struct {
	httpClient *http.Client
}

// NewSafeClient returns a hardened SafeClient using a DNS-rebinding-safe DialContext.
func NewSafeClient() *SafeClient {
	dialer := &net.Dialer{
		Timeout:   3 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	transport := &http.Transport{
		Proxy:                 nil, // never silently follow ambient proxy vars for allowlisted hosts
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   10,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		ResponseHeaderTimeout: 8 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			// Reject literal private IPs directly.
			if ip, err := netip.ParseAddr(host); err == nil {
				if IsPrivateAddr(ip) {
					return nil, ErrPrivateDestination
				}
				return dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			}
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, err
			}
			if len(ips) == 0 {
				return nil, errors.New("dns_no_records")
			}
			// Verify EVERY resolved address is public before connecting, and prefer IPv4 first
			// so IPv4-only Docker bridge networks never wait on IPv6 SYN timeouts.
			v4 := make([]netip.Addr, 0, len(ips))
			v6 := make([]netip.Addr, 0, len(ips))
			for _, ipAddr := range ips {
				a, ok := netip.AddrFromSlice(ipAddr.IP)
				if !ok || IsPrivateAddr(a) {
					return nil, ErrPrivateDestination
				}
				u := a.Unmap()
				if u.Is4() {
					v4 = append(v4, u)
				} else {
					v6 = append(v6, u)
				}
			}
			validated := append(v4, v6...)
			var lastErr error
			for _, a := range validated {
				conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(a.String(), port))
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			return nil, lastErr
		},
	}
	return NewSafeClientWithTransport(transport)
}

// NewSafeClientWithTransport builds a SafeClient around a custom RoundTripper (used in unit tests).
// Host allowlisting and CheckRedirect remain unconditionally enforced.
func NewSafeClientWithTransport(rt http.RoundTripper) *SafeClient {
	return &SafeClient{
		httpClient: &http.Client{
			Transport: rt,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return ErrRedirectBlocked
			},
		},
	}
}

// FetchConfig tunes a single outbound call.
type FetchConfig struct {
	Timeout           time.Duration
	Authenticated     bool
	PublicDomainProbe bool
	MaxBytes          int64
}

// FetchResult holds a sanitized response summary from SafeClient.
type FetchResult struct {
	OK           bool
	NotModified  bool
	Status       int
	Error        string
	Body         []byte
	Headers      http.Header
	ETag         string
	LastModified string
}

// Fetch executes a hardened HTTP request and returns bounded body bytes + status.
// Raw upstream error bodies are never placed in Error.
func (c *SafeClient) Fetch(ctx context.Context, method, rawURL string, headers map[string]string, body io.Reader, cfg FetchConfig) FetchResult {
	var (
		safeURL *url.URL
		err     error
	)
	if cfg.PublicDomainProbe {
		if cfg.Authenticated {
			return FetchResult{Error: "auth_probe_denied"}
		}
		u, parseErr := url.Parse(rawURL)
		if parseErr != nil {
			return FetchResult{Error: "invalid_probe_url"}
		}
		safeURL, err = AssertSafePublicDomainProbe(u.Hostname())
	} else {
		safeURL, err = AssertAllowedUpstreamURL(rawURL)
	}
	if err != nil {
		return FetchResult{Error: err.Error()}
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultUpstreamTimeout
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if method == "" {
		method = http.MethodGet
	}
	req, err := http.NewRequestWithContext(reqCtx, method, safeURL.String(), body)
	if err != nil {
		return FetchResult{Error: "request_build_failed"}
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		if errors.Is(err, ErrRedirectBlocked) {
			status := 0
			if resp != nil {
				status = resp.StatusCode
				_ = resp.Body.Close()
			}
			return FetchResult{Status: status, Error: "redirect_blocked"}
		}
		if errors.Is(reqCtx.Err(), context.DeadlineExceeded) {
			return FetchResult{Error: "timeout"}
		}
		return FetchResult{Error: "network"}
	}
	defer resp.Body.Close()

	// Extra guard in case a custom RoundTripper returns a 3xx without triggering CheckRedirect.
	if resp.StatusCode == http.StatusNotModified {
		return FetchResult{
			NotModified:  true,
			Status:       http.StatusNotModified,
			ETag:         resp.Header.Get("ETag"),
			LastModified: resp.Header.Get("Last-Modified"),
		}
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return FetchResult{Status: resp.StatusCode, Error: "redirect_blocked"}
	}

	maxBytes := cfg.MaxBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxJSONBytes
	}

	// Never echo raw upstream error bodies.
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return FetchResult{
			Status: resp.StatusCode,
			Error:  fmt.Sprintf("http_%d", resp.StatusCode),
		}
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes))
	if err != nil {
		if errors.Is(reqCtx.Err(), context.DeadlineExceeded) {
			return FetchResult{Status: resp.StatusCode, Error: "timeout"}
		}
		return FetchResult{Status: resp.StatusCode, Error: "read_error"}
	}

	return FetchResult{
		OK:           true,
		Status:       resp.StatusCode,
		Body:         data,
		Headers:      resp.Header.Clone(),
		ETag:         resp.Header.Get("ETag"),
		LastModified: resp.Header.Get("Last-Modified"),
	}
}

// FetchJSON calls Fetch and unmarshals the JSON body into out when HTTP 2xx.
func (c *SafeClient) FetchJSON(ctx context.Context, method, rawURL string, headers map[string]string, body io.Reader, out any, cfg FetchConfig) FetchResult {
	res := c.Fetch(ctx, method, rawURL, headers, body, cfg)
	if !res.OK {
		return res
	}
	if out != nil {
		if err := json.Unmarshal(res.Body, out); err != nil {
			res.OK = false
			res.Error = "invalid_json"
			res.Body = nil
		}
	}
	return res
}

// FetchText calls Fetch with DefaultMaxTextBytes (if unset) and preserves 304 metadata.
func (c *SafeClient) FetchText(ctx context.Context, rawURL string, headers map[string]string, cfg FetchConfig) FetchResult {
	if cfg.MaxBytes <= 0 {
		cfg.MaxBytes = DefaultMaxTextBytes
	}
	return c.Fetch(ctx, http.MethodGet, rawURL, headers, nil, cfg)
}

// ============================================================================
// Origin, CORS & Security Response Headers
// ============================================================================

// RequestOrigin derives the dynamic request origin (scheme://host) without hardcoded domains.
func RequestOrigin(r *http.Request, trustProxy bool) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if trustProxy {
		if proto := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0])); proto == "https" || proto == "http" {
			scheme = proto
		}
	}
	host := strings.TrimSpace(r.Host)
	if host == "" {
		host = "localhost"
	}
	return scheme + "://" + host
}

// IsLocalDevOrigin reports whether origin points at localhost or 127.0.0.1 over http/https.
func IsLocalDevOrigin(origin string) bool {
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	h := strings.ToLower(u.Hostname())
	return h == "localhost" || h == "127.0.0.1"
}

// IsOriginAllowed enforces dynamic same-origin + localhost + ALLOWED_ORIGINS checks.
func IsOriginAllowed(r *http.Request, allowedOrigins map[string]struct{}, trustProxy bool) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	if origin == RequestOrigin(r, trustProxy) {
		return true
	}
	if IsLocalDevOrigin(origin) {
		return true
	}
	_, ok := allowedOrigins[origin]
	return ok
}

// WriteSecurityHeaders sets docs/api-contract.md security headers and conditional CORS headers.
func WriteSecurityHeaders(w http.ResponseWriter, r *http.Request, cacheControl string, extra map[string]string, allowedOrigins map[string]struct{}, trustProxy bool) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
	h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
	if cacheControl != "" {
		h.Set("Cache-Control", cacheControl)
	}
	h.Set("Vary", "Origin")

	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin != "" {
		allow := origin == RequestOrigin(r, trustProxy) || IsLocalDevOrigin(origin)
		if !allow {
			_, allow = allowedOrigins[origin]
		}
		if allow {
			h.Set("Access-Control-Allow-Origin", origin)
			h.Set("Access-Control-Allow-Methods", "GET, PUT, DELETE, OPTIONS")
			h.Set("Access-Control-Allow-Headers", "Accept, Content-Type, If-None-Match, X-Vault-Write-Token")
			h.Set("Access-Control-Expose-Headers", "ETag, X-SecNotes-Cache, Retry-After")
		}
	}

	for k, v := range extra {
		h.Set(k, v)
	}
}

// WriteStaticSecurityHeaders sets the strict static asset headers from static/_headers.
func WriteStaticSecurityHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
	h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
	h.Set("Content-Security-Policy", StaticCSP)
}

// WriteJSON serializes payload as JSON with strict security headers.
func WriteJSON(w http.ResponseWriter, r *http.Request, status int, payload any, cacheControl string, extra map[string]string, allowedOrigins map[string]struct{}, trustProxy bool) {
	data, err := json.Marshal(payload)
	if err != nil {
		status = http.StatusInternalServerError
		data = []byte(`{"error":"Internal proxy error"}`)
	}
	WriteRawJSON(w, r, status, data, cacheControl, extra, allowedOrigins, trustProxy)
}

// WriteRawJSON writes pre-encoded JSON bytes with strict security headers.
func WriteRawJSON(w http.ResponseWriter, r *http.Request, status int, data []byte, cacheControl string, extra map[string]string, allowedOrigins map[string]struct{}, trustProxy bool) {
	WriteSecurityHeaders(w, r, cacheControl, extra, allowedOrigins, trustProxy)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(data)
}

// ============================================================================
// Crypto & Sliding-Window Rate Limiter
// ============================================================================

// SHA256Hex returns the lowercase hex-encoded SHA-256 digest of s.
func SHA256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// TimingSafeEqualHex compares two non-empty hex strings in constant time.
func TimingSafeEqualHex(a, b string) bool {
	if len(a) == 0 || len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

type rateBucket struct {
	count   int
	resetAt time.Time
}

// RateLimiter is a thread-safe fixed-window rate limiter matching worker/security.js.
type RateLimiter struct {
	mu      sync.Mutex
	buckets map[string]rateBucket
	now     func() time.Time
}

// NewRateLimiter constructs a new RateLimiter.
func NewRateLimiter() *RateLimiter {
	return &RateLimiter{
		buckets: make(map[string]rateBucket),
		now:     time.Now,
	}
}

// Allow checks and increments the bucket for key.
func (rl *RateLimiter) Allow(key string, maxReq int, window time.Duration) (bool, int) {
	now := rl.now()
	rl.mu.Lock()
	defer rl.mu.Unlock()

	if len(rl.buckets) > 1000 {
		for k, v := range rl.buckets {
			if !now.Before(v.resetAt) {
				delete(rl.buckets, k)
			}
		}
	}

	b, ok := rl.buckets[key]
	if !ok || !now.Before(b.resetAt) {
		rl.buckets[key] = rateBucket{count: 1, resetAt: now.Add(window)}
		return true, 0
	}
	if b.count >= maxReq {
		secs := int(math.Ceil(b.resetAt.Sub(now).Seconds()))
		if secs < 1 {
			secs = 1
		}
		return false, secs
	}
	b.count++
	rl.buckets[key] = b
	return true, 0
}

// Reset clears all rate-limit buckets (useful in tests).
func (rl *RateLimiter) Reset() {
	rl.mu.Lock()
	clear(rl.buckets)
	rl.mu.Unlock()
}

// ClientIP returns the connecting client IP, honoring proxy headers only when trustProxy is true.
func ClientIP(r *http.Request, trustProxy bool) string {
	if trustProxy {
		if ip := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); ip != "" {
			return ip
		}
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			first := strings.TrimSpace(strings.Split(xff, ",")[0])
			if first != "" {
				return first
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && host != "" {
		return host
	}
	if r.RemoteAddr != "" {
		return r.RemoteAddr
	}
	return "anon"
}

// RetryAfterHeader formats a Retry-After header value in seconds.
func RetryAfterHeader(secs int) string {
	if secs < 1 {
		secs = 1
	}
	return strconv.Itoa(secs)
}
