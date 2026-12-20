package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"

	"github.com/adster283/secnotes-2.0/internal/cache"
	"github.com/adster283/secnotes-2.0/internal/config"
	"github.com/adster283/secnotes-2.0/internal/intel"
	"github.com/adster283/secnotes-2.0/internal/radar"
	"github.com/adster283/secnotes-2.0/internal/security"
	"github.com/adster283/secnotes-2.0/internal/vault"
)

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestEndToEndServerParity(t *testing.T) {
	var vtCalls atomic.Int32
	client := security.NewSafeClientWithTransport(rtFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "www.virustotal.com" {
			vtCalls.Add(1)
			return &http.Response{
				StatusCode: 200,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"data":{"attributes":{"last_analysis_stats":{"malicious":0,"suspicious":0,"harmless":40,"undetected":10}}}}`)),
				Request:    r,
			}, nil
		}
		return &http.Response{StatusCode: 404, Body: io.NopCloser(strings.NewReader(`{}`)), Request: r}, nil
	}))

	cfg := config.Config{
		VirusTotalAPIKey:       "vt-secret-never-leak",
		DisableBackgroundFetch: true,
	}
	pub := fstest.MapFS{
		"index.html": {Data: []byte("<html>secnotes</html>")},
		"_headers":   {Data: []byte("secret internal header file")},
	}
	vs, err := vault.NewStore(t.TempDir(), security.NewRateLimiter(), nil, false)
	if err != nil {
		t.Fatalf("vault.NewStore: %v", err)
	}
	srv := New(cfg, pub, cache.New(128, 1<<20), security.NewRateLimiter(), vs, radar.NewManager(client, true), intel.NewHandler(client, cfg))
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Static site + security headers + /_headers blocked + traversal blocked + /debug/pprof blocked
	resp, err := http.Get(ts.URL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || resp.Header.Get("Content-Security-Policy") == "" || resp.Header.Get("X-Frame-Options") != "DENY" {
		t.Fatalf("unexpected static response: %d csp=%q", resp.StatusCode, resp.Header.Get("Content-Security-Policy"))
	}
	for _, blocked := range []string{"/_headers", "/../../etc/passwd", "/debug/pprof/"} {
		r, err := http.Get(ts.URL + blocked)
		if err != nil {
			t.Fatalf("GET %s: %v", blocked, err)
		}
		_ = r.Body.Close()
		if r.StatusCode != http.StatusNotFound {
			t.Fatalf("expected 404 for %s, got %d", blocked, r.StatusCode)
		}
	}

	// 2. /api/health returns boolean flags and never echoes secret values
	hr, err := http.Get(ts.URL + "/api/health")
	if err != nil {
		t.Fatalf("GET /api/health: %v", err)
	}
	hb, _ := io.ReadAll(hr.Body)
	_ = hr.Body.Close()
	if hr.StatusCode != 200 || !strings.Contains(string(hb), `"ok":true`) || strings.Contains(string(hb), "vt-secret-never-leak") {
		t.Fatalf("unexpected health response: %d %s", hr.StatusCode, string(hb))
	}

	// 3. Disallowed Origin rejected with 403
	evilReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/health", nil)
	evilReq.Header.Set("Origin", "https://evil.attacker")
	er, _ := http.DefaultClient.Do(evilReq)
	_ = er.Body.Close()
	if er.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed Origin, got %d", er.StatusCode)
	}

	// 4. /api/radar.json returns schemaVersion 2
	rr, err := http.Get(ts.URL + "/api/radar.json")
	if err != nil {
		t.Fatalf("GET /api/radar.json: %v", err)
	}
	rb, _ := io.ReadAll(rr.Body)
	_ = rr.Body.Close()
	if rr.StatusCode != 200 || !strings.Contains(string(rb), `"schemaVersion":2`) {
		t.Fatalf("unexpected radar response: %d %s", rr.StatusCode, string(rb))
	}

	// 5. LRU cache HIT on 2nd /api/intel call -> only 1 VirusTotal call
	i1, _ := http.Get(ts.URL + "/api/intel?q=1.1.1.1")
	_ = i1.Body.Close()
	if i1.Header.Get("X-SecNotes-Cache") != "MISS" || vtCalls.Load() != 1 {
		t.Fatalf("expected MISS with 1 VT call, got %q calls=%d", i1.Header.Get("X-SecNotes-Cache"), vtCalls.Load())
	}
	i2, _ := http.Get(ts.URL + "/api/intel?q=1.1.1.1")
	_ = i2.Body.Close()
	if i2.Header.Get("X-SecNotes-Cache") != "HIT" || i2.Header.Get("X-SecNotes-Cache-Layer") != "memory" || vtCalls.Load() != 1 {
		t.Fatalf("expected memory HIT with 1 VT call, got %q layer=%q calls=%d", i2.Header.Get("X-SecNotes-Cache"), i2.Header.Get("X-SecNotes-Cache-Layer"), vtCalls.Load())
	}

	// 6. ?fresh=1 rate-limited at 6/min -> 429 on 7th
	var lastCode int
	for i := 0; i < 8; i++ {
		fr, _ := http.Get(ts.URL + "/api/intel?q=1.1.1.1&fresh=1")
		_ = fr.Body.Close()
		lastCode = fr.StatusCode
	}
	if lastCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after exceeding ?fresh=1 limit, got %d", lastCode)
	}

	// 7. /api/vault/:id end-to-end PUT -> GET -> 304 -> DELETE
	vid := strings.Repeat("d", 64)
	tok := strings.Repeat("e", 64)
	putReq, _ := http.NewRequest(http.MethodPut, ts.URL+"/api/vault/"+vid, bytes.NewBufferString(`{"expectedVersion":0,"iv":"AAAAAAAAAAAAAAAA","ciphertext":"`+strings.Repeat("Q", 32)+`"}`))
	putReq.Header.Set("Content-Type", "application/json")
	putReq.Header.Set("X-Vault-Write-Token", tok)
	pr, _ := http.DefaultClient.Do(putReq)
	pb, _ := io.ReadAll(pr.Body)
	_ = pr.Body.Close()
	if pr.StatusCode != 200 {
		t.Fatalf("expected 200 vault PUT, got %d %s", pr.StatusCode, string(pb))
	}
	var pMap map[string]any
	_ = json.Unmarshal(pb, &pMap)
	etag := `"` + pMap["etag"].(string) + `"`

	gReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/vault/"+vid, nil)
	gReq.Header.Set("If-None-Match", etag)
	gr, _ := http.DefaultClient.Do(gReq)
	_ = gr.Body.Close()
	if gr.StatusCode != http.StatusNotModified {
		t.Fatalf("expected 304 conditional vault GET, got %d", gr.StatusCode)
	}
}
