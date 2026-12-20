package security

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestAssertAllowedUpstreamURL(t *testing.T) {
	allowed := []string{
		"https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8",
		"https://otx.alienvault.com/api/v1/indicators/cve/CVE-2024-1709/general",
		"https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
		"https://www.virustotal.com:443/api/v3/files/abc",
	}
	for _, u := range allowed {
		if _, err := AssertAllowedUpstreamURL(u); err != nil {
			t.Errorf("expected allowed URL %q, got error %v", u, err)
		}
	}

	denied := []string{
		"http://www.virustotal.com/api/v3/ip_addresses/8.8.8.8",
		"https://evil.attacker/steal",
		"https://169.254.169.254/latest/meta-data/",
		"https://127.0.0.1/",
		"https://[::1]/",
		"https://user:pass@www.virustotal.com/api/v3",
		"https://www.virustotal.com:8443/api/v3",
		"ftp://www.virustotal.com/file",
	}
	for _, u := range denied {
		if _, err := AssertAllowedUpstreamURL(u); err == nil {
			t.Errorf("expected denied URL %q, got nil error", u)
		}
	}
}

func TestIsPrivateIP(t *testing.T) {
	priv := []string{
		"127.0.0.1", "10.0.0.5", "172.16.0.1", "172.31.255.254",
		"192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0",
		"192.0.2.1", "198.51.100.1", "203.0.113.1", "224.0.0.1",
		"::1", "::", "fe80::1", "fc00::1", "fd12::1", "::ffff:127.0.0.1",
		"not-an-ip", "",
	}
	for _, ip := range priv {
		if !IsPrivateIP(ip) {
			t.Errorf("expected %q to be private/denied", ip)
		}
	}
	pub := []string{"1.1.1.1", "8.8.8.8", "93.184.216.34", "2606:4700:4700::1111"}
	for _, ip := range pub {
		if IsPrivateIP(ip) {
			t.Errorf("expected %q to be public", ip)
		}
	}
}

func TestIsValidPublicDomain(t *testing.T) {
	for _, okDom := range []string{"example.com", "ncsc.govt.nz", "sub.example.co.uk"} {
		if !IsValidPublicDomain(okDom) {
			t.Errorf("expected valid public domain %q", okDom)
		}
	}
	for _, bad := range []string{"localhost", "foo.localhost", "internal.local", "corp.internal", "1.1.1.1.in-addr.arpa", "127.0.0.1", "a", "evil.com\r\nX: 1", strings.Repeat("a", 250) + ".com"} {
		if IsValidPublicDomain(bad) {
			t.Errorf("expected invalid public domain %q", bad)
		}
	}
}

func TestSafeClientBlocksRedirectsAndHidesErrors(t *testing.T) {
	var evilCalled atomic.Bool
	client := NewSafeClientWithTransport(roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "evil.attacker" {
			evilCalled.Store(true)
		}
		if r.URL.Host == "www.virustotal.com" {
			return &http.Response{
				StatusCode: http.StatusFound,
				Header:     http.Header{"Location": []string{"https://evil.attacker/capture"}},
				Body:       io.NopCloser(strings.NewReader("RAW_SECRET_TRACEBACK")),
				Request:    r,
			}, nil
		}
		if r.URL.Host == "api.abuseipdb.com" {
			return &http.Response{
				StatusCode: http.StatusInternalServerError,
				Body:       io.NopCloser(strings.NewReader("DB_PASSWORD_LEAK")),
				Request:    r,
			}, nil
		}
		if r.URL.Host == "www.cisa.gov" {
			return &http.Response{
				StatusCode: http.StatusNotModified,
				Header:     http.Header{"ETag": []string{`"abc123"`}},
				Body:       io.NopCloser(strings.NewReader("")),
				Request:    r,
			}, nil
		}
		return &http.Response{
			StatusCode: http.StatusNotFound,
			Body:       io.NopCloser(strings.NewReader("")),
			Request:    r,
		}, nil
	}))

	res := client.Fetch(context.Background(), http.MethodGet, "https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8", map[string]string{"x-apikey": "secret"}, nil, FetchConfig{Authenticated: true})
	if res.OK || res.Error != "redirect_blocked" {
		t.Fatalf("expected redirect_blocked, got %+v", res)
	}
	if evilCalled.Load() {
		t.Fatal("redirect target must never be contacted")
	}
	if strings.Contains(res.Error, "RAW_SECRET_TRACEBACK") || len(res.Body) > 0 {
		t.Fatal("raw redirect body must not be retained")
	}

	errRes := client.Fetch(context.Background(), http.MethodGet, "https://api.abuseipdb.com/api/v2/check", map[string]string{"Key": "secret"}, nil, FetchConfig{Authenticated: true})
	if errRes.OK || errRes.Error != "http_500" || len(errRes.Body) > 0 {
		t.Fatalf("expected sanitized http_500 with empty body, got %+v", errRes)
	}

	nm := client.FetchText(context.Background(), "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", map[string]string{"If-None-Match": `"abc123"`}, FetchConfig{})
	if !nm.NotModified || nm.Status != http.StatusNotModified {
		t.Fatalf("expected 304 NotModified, got %+v", nm)
	}
}

func TestSafeClientEnforcesTimeout(t *testing.T) {
	client := NewSafeClientWithTransport(roundTripFunc(func(r *http.Request) (*http.Response, error) {
		select {
		case <-r.Context().Done():
			return nil, r.Context().Err()
		case <-time.After(2 * time.Second):
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("late")), Request: r}, nil
		}
	}))
	res := client.Fetch(context.Background(), http.MethodGet, "https://api.first.org/data/v1/epss", nil, nil, FetchConfig{Timeout: 40 * time.Millisecond})
	if res.OK || res.Error != "timeout" {
		t.Fatalf("expected timeout, got %+v", res)
	}
}

func TestOriginAndSecurityHeaders(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://radar.example.com/api/health", nil)
	req.Host = "radar.example.com"
	req.Header.Set("Origin", "http://radar.example.com")
	if !IsOriginAllowed(req, nil, false) {
		t.Fatal("same-origin should be allowed")
	}
	rec := httptest.NewRecorder()
	WriteSecurityHeaders(rec, req, "no-store", nil, nil, false)
	if rec.Header().Get("Access-Control-Allow-Origin") != "http://radar.example.com" {
		t.Fatal("expected echoed same-origin CORS header")
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" || rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatal("missing security headers")
	}

	evil := httptest.NewRequest(http.MethodGet, "http://radar.example.com/api/health", nil)
	evil.Header.Set("Origin", "https://evil.attacker")
	if IsOriginAllowed(evil, nil, false) {
		t.Fatal("evil origin must be rejected")
	}
}

func TestTimingSafeEqualHexAndRateLimiter(t *testing.T) {
	h := SHA256Hex("token")
	if !TimingSafeEqualHex(h, h) {
		t.Fatal("expected equal hashes")
	}
	alt := h[:len(h)-1] + "0"
	if alt == h {
		alt = h[:len(h)-1] + "1"
	}
	if TimingSafeEqualHex(h, alt) {
		t.Fatal("expected unequal hashes")
	}

	rl := NewRateLimiter()
	cur := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	rl.now = func() time.Time { return cur }

	for i := 0; i < 2; i++ {
		ok, _ := rl.Allow("ip1", 2, time.Minute)
		if !ok {
			t.Fatalf("request %d should be allowed", i+1)
		}
	}
	ok, retry := rl.Allow("ip1", 2, time.Minute)
	if ok || retry <= 0 {
		t.Fatalf("3rd request should be rate limited, got ok=%v retry=%d", ok, retry)
	}
	cur = cur.Add(61 * time.Second)
	ok, _ = rl.Allow("ip1", 2, time.Minute)
	if !ok {
		t.Fatal("expected window reset")
	}
}
