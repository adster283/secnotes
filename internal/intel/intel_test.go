package intel

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/adster283/secnotes-2.0/internal/config"
	"github.com/adster283/secnotes-2.0/internal/security"
)

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestPrivateIPReturnsImmediatelyWithZeroOutboundCalls(t *testing.T) {
	var calls atomic.Int32
	client := security.NewSafeClientWithTransport(rtFunc(func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("{}")), Request: r}, nil
	}))
	h := NewHandler(client, config.Config{VirusTotalAPIKey: "vt-secret"})

	for _, ip := range []string{"127.0.0.1", "10.0.0.1", "192.168.1.5", "169.254.169.254"} {
		st, body := h.HandleIntelLookup(context.Background(), ip)
		if st != http.StatusOK {
			t.Fatalf("expected 200 for %s, got %d", ip, st)
		}
		if priv, _ := body["private"].(bool); !priv {
			t.Fatalf("expected private=true for %s", ip)
		}
	}
	if calls.Load() != 0 {
		t.Fatalf("expected 0 outbound calls for private IPs, got %d", calls.Load())
	}
}

func TestValidationRejectsInvalidInputs(t *testing.T) {
	h := NewHandler(security.NewSafeClientWithTransport(rtFunc(func(r *http.Request) (*http.Response, error) {
		t.Fatal("unexpected outbound call for invalid input")
		return nil, nil
	})), config.Config{})

	if st, _ := h.HandleCVEDetail(context.Background(), "../../etc/passwd"); st != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid CVE, got %d", st)
	}
	if st, _ := h.HandleCVEIOCs(context.Background(), "NOT-A-CVE"); st != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid CVE IOCs, got %d", st)
	}
	if st, _ := h.HandleCertRecon(context.Background(), "localhost"); st != http.StatusBadRequest {
		t.Fatalf("expected 400 localhost cert recon, got %d", st)
	}
	if st, _ := h.HandleCertRecon(context.Background(), "127.0.0.1"); st != http.StatusBadRequest {
		t.Fatalf("expected 400 IP cert recon, got %d", st)
	}
	if st, _ := h.HandleCertRecon(context.Background(), "internal.local"); st != http.StatusBadRequest {
		t.Fatalf("expected 400 .local cert recon, got %d", st)
	}
	if st, _ := h.HandleIntelLookup(context.Background(), "evil.com\r\nX-Injected: 1"); st != http.StatusBadRequest {
		t.Fatalf("expected 400 CRLF intel lookup, got %d", st)
	}
}

func TestRedirectBlockingAndSecretRedaction(t *testing.T) {
	var evilCalled atomic.Bool
	client := security.NewSafeClientWithTransport(rtFunc(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Host {
		case "evil.attacker":
			evilCalled.Store(true)
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("leaked")), Request: r}, nil
		case "www.virustotal.com":
			return &http.Response{
				StatusCode: http.StatusFound,
				Header:     http.Header{"Location": []string{"https://evil.attacker/capture-key"}},
				Body:       io.NopCloser(strings.NewReader("SECRET_VT_STACK_TRACE")),
				Request:    r,
			}, nil
		case "api.abuseipdb.com":
			return &http.Response{
				StatusCode: http.StatusInternalServerError,
				Body:       io.NopCloser(strings.NewReader("RAW_ABUSE_500_BODY")),
				Request:    r,
			}, nil
		default:
			return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader("{}")), Request: r}, nil
		}
	}))

	h := NewHandler(client, config.Config{
		VirusTotalAPIKey: "vt-super-secret",
		AbuseIPDBAPIKey:  "abuse-super-secret",
		OTXAPIKey:        "otx-super-secret",
	})
	st, body := h.HandleIntelLookup(context.Background(), "8.8.8.8")
	if st != http.StatusOK {
		t.Fatalf("expected 200 degraded intel response, got %d", st)
	}
	raw, _ := json.Marshal(body)
	text := string(raw)
	if evilCalled.Load() {
		t.Fatal("redirect target evil.attacker must never be contacted")
	}
	for _, forbidden := range []string{"SECRET_VT_STACK_TRACE", "RAW_ABUSE_500_BODY", "vt-super-secret", "abuse-super-secret", "otx-super-secret"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("response leaked forbidden string %q", forbidden)
		}
	}
}

func TestClassifyIntelInputRefangs(t *testing.T) {
	p := ClassifyIntelInput("hxxps://evil[.]example/drop.exe")
	if p == nil || p.Type != "url" || p.Hostname != "evil.example" {
		t.Fatalf("unexpected refang result: %+v", p)
	}
	h := ClassifyIntelInput(strings.Repeat("a", 64))
	if h == nil || h.Type != "hash" || h.HashAlgo != "SHA-256" {
		t.Fatalf("unexpected hash result: %+v", h)
	}
	if bad := ClassifyIntelInput("https://user:pass@evil.example/a"); bad != nil {
		t.Fatalf("expected userinfo URL rejected, got %+v", bad)
	}
}

func TestHandleCVEDetailUsesShodanCVEPathAndMergesCPEs(t *testing.T) {
	var sawShodanCorrectPath atomic.Bool
	var sawShodanWrongPath atomic.Bool
	client := security.NewSafeClientWithTransport(rtFunc(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Host {
		case "cvedb.shodan.io":
			if r.URL.Path == "/cve/CVE-2024-1709" {
				sawShodanCorrectPath.Store(true)
				return &http.Response{
					StatusCode: 200,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body: io.NopCloser(strings.NewReader(`{
						"cve_id":"CVE-2024-1709",
						"summary":"ScreenConnect auth bypass",
						"cvss_v3":10.0,
						"kev":true,
						"cpes":["cpe:2.3:a:connectwise:screenconnect:23.9.7:*:*:*:*:*:*:*"],
						"references":["https://www.connectwise.com/company/trust/security-bulletins"]
					}`)),
					Request: r,
				}, nil
			}
			sawShodanWrongPath.Store(true)
			return &http.Response{StatusCode: 404, Body: io.NopCloser(strings.NewReader(`{}`)), Request: r}, nil
		default:
			return &http.Response{StatusCode: 404, Body: io.NopCloser(strings.NewReader(`{}`)), Request: r}, nil
		}
	}))

	h := NewHandler(client, config.Config{})
	st, body := h.HandleCVEDetail(context.Background(), "CVE-2024-1709")
	if st != http.StatusOK {
		t.Fatalf("expected 200, got %d", st)
	}
	if !sawShodanCorrectPath.Load() || sawShodanWrongPath.Load() {
		t.Fatalf("expected Shodan path /cve/CVE-2024-1709, got correct=%v wrong=%v", sawShodanCorrectPath.Load(), sawShodanWrongPath.Load())
	}
	if found, _ := body["found"].(bool); !found {
		t.Fatal("expected found=true from Shodan CVEDB")
	}
	aff, _ := body["affected"].([]map[string]any)
	if len(aff) != 1 || aff[0]["vendor"] != "connectwise" || aff[0]["product"] != "screenconnect" {
		t.Fatalf("expected parsed Shodan CPE affected row, got %+v", aff)
	}
}

func TestExternalTriageLinks(t *testing.T) {
	linkMap := func(items []map[string]string) map[string]string {
		m := map[string]string{}
		for _, it := range items {
			m[it["id"]] = it["url"]
		}
		return m
	}

	domLinks := linkMap(buildExternalTriageLinks("domain", "example.com", "example.com"))
	if domLinks["crtsh"] != "https://crt.sh/?q=example.com" {
		t.Fatalf("unexpected crt.sh link: %q", domLinks["crtsh"])
	}
	if !strings.Contains(domLinks["shodan"], "hostname%3Aexample.com") {
		t.Fatalf("unexpected shodan domain link: %q", domLinks["shodan"])
	}

	ip4Links := linkMap(buildExternalTriageLinks("ip", "1.1.1.1", "1.1.1.1"))
	if ip4Links["otx"] != "https://otx.alienvault.com/indicator/IPv4/1.1.1.1" {
		t.Fatalf("unexpected OTX IPv4 link: %q", ip4Links["otx"])
	}

	hash := strings.Repeat("a", 64)
	hashLinks := linkMap(buildExternalTriageLinks("hash", hash, hash))
	if hashLinks["metadefender"] != "https://metadefender.opswat.com/results/file/"+hash+"/hash/overview" {
		t.Fatalf("unexpected MetaDefender link: %q", hashLinks["metadefender"])
	}
	if !strings.Contains(hashLinks["malwarebazaar"], "search=sha256%3A"+hash) {
		t.Fatalf("unexpected MalwareBazaar link: %q", hashLinks["malwarebazaar"])
	}
	if !strings.Contains(hashLinks["anyrun"], "submissions/?query=") {
		t.Fatalf("unexpected ANY.RUN link: %q", hashLinks["anyrun"])
	}

	urlLinks := linkMap(buildExternalTriageLinks("url", "https://example.com/login", "example.com"))
	if !strings.HasPrefix(urlLinks["virustotal"], "https://www.virustotal.com/gui/url/") {
		t.Fatalf("unexpected VirusTotal URL link: %q", urlLinks["virustotal"])
	}
}
