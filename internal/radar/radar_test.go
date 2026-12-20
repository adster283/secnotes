package radar

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/adster283/secnotes-2.0/internal/classify"
	"github.com/adster283/secnotes-2.0/internal/security"
)

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestParseRSSAndAtom(t *testing.T) {
	rss := `<?xml version="1.0"?><rss version="2.0"><channel><item><title>Cisco Advisory</title><link>https://sec.cloudapps.cisco.com/adv/1</link><description><![CDATA[<b>CVE-2026-1001</b> CVSS: 9.8]]></description><pubDate>Mon, 20 Dec 2026 00:00:00 GMT</pubDate></item></channel></rss>`
	items := ParseRSSAtomItems([]byte(rss), 5)
	if len(items) != 1 || items[0].Title != "Cisco Advisory" || !strings.Contains(items[0].Summary, "CVE-2026-1001") {
		t.Fatalf("unexpected RSS parse result: %+v", items)
	}

	atom := `<?xml version="1.0"?><feed xmlns="http://www.w3.org/2005/Atom"><entry><title>CERT-Bund Alert</title><link href="https://vulnerability.circl.lu/1"/><summary>Critical flaw</summary><updated>2026-12-20T01:00:00Z</updated></entry></feed>`
	aItems := ParseRSSAtomItems([]byte(atom), 5)
	if len(aItems) != 1 || aItems[0].Link != "https://vulnerability.circl.lu/1" {
		t.Fatalf("unexpected Atom parse result: %+v", aItems)
	}
}

func TestConditionalGET(t *testing.T) {
	var calls atomic.Int32
	var sawINM atomic.Bool
	client := security.NewSafeClientWithTransport(rtFunc(func(r *http.Request) (*http.Response, error) {
		n := calls.Add(1)
		if n == 1 {
			xml := `<rss><channel><item><title>Feed Item 1</title><link>https://sec.cloudapps.cisco.com/1</link><pubDate>Mon, 20 Dec 2026 00:00:00 GMT</pubDate></item></channel></rss>`
			hdr := make(http.Header)
			hdr.Set("ETag", `"etag-v1"`)
			hdr.Set("Last-Modified", "Mon, 20 Dec 2026 00:00:00 GMT")
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     hdr,
				Body:       io.NopCloser(strings.NewReader(xml)),
				Request:    r,
			}, nil
		}
		if r.Header.Get("If-None-Match") == `"etag-v1"` {
			sawINM.Store(true)
			return &http.Response{StatusCode: http.StatusNotModified, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
		}
		return &http.Response{StatusCode: http.StatusInternalServerError, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
	}))

	mgr := NewManager(client, true)
	st1, items1 := mgr.FetchConditionalFeed(context.Background(), "cisco", "https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml", 5, 2*time.Second)
	if st1 != "updated" || len(items1) != 1 {
		t.Fatalf("expected updated with 1 item, got %s %+v", st1, items1)
	}

	st2, items2 := mgr.FetchConditionalFeed(context.Background(), "cisco", "https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml", 5, 2*time.Second)
	if st2 != "not_modified" || !sawINM.Load() || len(items2) != 1 {
		t.Fatalf("expected not_modified preserving 1 item, got %s sawINM=%v %+v", st2, sawINM.Load(), items2)
	}
}

func TestCuratedRSSFiltering(t *testing.T) {
	mgr := NewManager(nil, true)
	mgr.snapshot = &Snapshot{
		SchemaVersion: 2,
		GeneratedAt:   "2026-12-20T00:00:00.000Z",
		Items: []UnifiedItem{
			{Kind: "cve", ID: "CVE-2026-0001", Source: "NVD", Vendor: "Cisco", Product: "ASA", Title: "Cisco ASA RCE", Summary: "Critical Cisco ASA flaw", CVSSScore: 9.8, PublishedAt: "2026-12-20T00:00:00.000Z", URL: "https://nvd.nist.gov/vuln/detail/CVE-2026-0001"},
			{Kind: "cve", ID: "CVE-2026-0002", Source: "NVD", Vendor: "WordPress", Product: "Plugin", Title: "WordPress XSS", Summary: "WordPress plugin flaw", CVSSScore: 9.6, PublishedAt: "2026-12-20T00:00:00.000Z", URL: "https://nvd.nist.gov/vuln/detail/CVE-2026-0002"},
			{Kind: "cve", ID: "CVE-2026-0003", Source: "NVD", Vendor: "Oracle", Product: "WebLogic", Title: "Oracle Medium", Summary: "Lower CVSS", CVSSScore: 7.5, PublishedAt: "2026-12-20T00:00:00.000Z", URL: "https://nvd.nist.gov/vuln/detail/CVE-2026-0003"},
		},
	}

	silenceJSON, _ := json.Marshal(map[string]any{"p": []string{"cms-plugins"}, "v": []string{}, "pr": []string{}, "c": []string{}})
	tok := base64.RawURLEncoding.EncodeToString(silenceJSON)

	req := httptest.NewRequest(http.MethodGet, "https://radar.acme.example/api/rss?minCvss=9.5&silence="+tok, nil)
	req.Host = "radar.acme.example"
	rec := httptest.NewRecorder()
	mgr.HandleCuratedRSS(rec, req, nil, false)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if !strings.Contains(rec.Header().Get("Content-Type"), "application/rss+xml") {
		t.Fatalf("unexpected Content-Type: %q", rec.Header().Get("Content-Type"))
	}
	body := rec.Body.String()
	if !strings.Contains(body, "CVE-2026-0001") {
		t.Fatal("expected CVE-2026-0001 in RSS output")
	}
	if strings.Contains(body, "CVE-2026-0002") {
		t.Fatal("expected silenced WordPress CVE-2026-0002 excluded")
	}
	if strings.Contains(body, "CVE-2026-0003") {
		t.Fatal("expected below-minCvss CVE-2026-0003 excluded")
	}
	if !strings.Contains(body, "<link>https://radar.acme.example/</link>") {
		t.Fatalf("expected dynamic origin link in RSS output, got: %s", body)
	}
}

func TestCISARollupAndGranularUntaggedRSS(t *testing.T) {
	if !IsCISAMetaRollup("cisa-adv", "CISA Releases Ten Industrial Control Systems Advisories") {
		t.Fatal("expected rollup filtered")
	}
	if !IsCISAMetaRollup("cisa-adv", "CISA Adds One Known Exploited Vulnerability to Catalog") {
		t.Fatal("expected KEV rollup filtered")
	}
	if IsCISAMetaRollup("cisa-adv", "ICSA-26-010-01: Siemens SIMATIC S7-1500") {
		t.Fatal("expected specific ICSA advisory kept")
	}

	mgr := NewManager(nil, true)
	mgr.snapshot = &Snapshot{
		SchemaVersion: 2,
		GeneratedAt:   "2026-12-20T00:00:00.000Z",
		Items: []UnifiedItem{
			{Kind: "vendor", ID: "USN-9999-1", Source: "Ubuntu", Vendor: "Ubuntu", Title: "USN-9999-1: Ubuntu OpenSSL", PublishedAt: "2026-12-20T00:00:00.000Z", URL: "https://ubuntu.com/security/notices/USN-9999-1"},
			{Kind: "vendor", ID: "RHSA-2026:9999", Source: "Red Hat", Vendor: "Red Hat", Title: "RHSA-2026:9999: Red Hat OpenSSL", PublishedAt: "2026-12-20T00:00:00.000Z", URL: "https://access.redhat.com/errata/RHSA-2026:9999"},
			{Kind: "cve", ID: "CVE-2026-7777", Source: "NVD", Vendor: "", Product: "", Title: "Untagged CVE", CVSSScore: 9.8, PublishedAt: "2026-12-20T00:00:00.000Z", URL: "https://nvd.nist.gov/vuln/detail/CVE-2026-7777"},
		},
	}

	silenceJSON, _ := json.Marshal(map[string]any{"p": []string{"linux-distros:ubuntu", "untagged"}, "v": []string{}, "pr": []string{}, "c": []string{}})
	tok := base64.RawURLEncoding.EncodeToString(silenceJSON)

	req := httptest.NewRequest(http.MethodGet, "https://radar.acme.example/api/rss?minCvss=9.0&silence="+tok, nil)
	req.Host = "radar.acme.example"
	rec := httptest.NewRecorder()
	mgr.HandleCuratedRSS(rec, req, nil, false)

	body := rec.Body.String()
	if strings.Contains(body, "USN-9999-1") {
		t.Fatal("expected Ubuntu USN silenced by linux-distros:ubuntu")
	}
	if !strings.Contains(body, "RHSA-2026:9999") {
		t.Fatal("expected Red Hat RHSA kept when only Ubuntu is silenced")
	}
	if strings.Contains(body, "CVE-2026-7777") {
		t.Fatal("expected untagged CVE hidden by untagged pack")
	}
}

func TestHPEClassificationAndRHSAExtraction(t *testing.T) {
	netMeta := classify.ClassifyRadarItem("HPE", "", "HPESBNW04999: HPE Aruba Networking ClearPass Policy Manager", "Remote code execution in ClearPass.")
	if netMeta.Vendor != "HPE Networking" || netMeta.Product != "Aruba ClearPass" || netMeta.InfraTier != "net" {
		t.Fatalf("unexpected HPE Networking meta: %+v", netMeta)
	}

	srvMeta := classify.ClassifyRadarItem("HPE", "", "HPESBHF04998: HPE ProLiant Gen11 iLO 6 Security Bulletin", "Firmware flaw in ProLiant server.")
	if srvMeta.Vendor != "HPE Servers" || srvMeta.Product != "ProLiant / iLO" {
		t.Fatalf("unexpected HPE Servers meta: %+v", srvMeta)
	}

	rhMeta := classify.ClassifyRadarItem("Red Hat", "", "RHSA-2026:1234: Important: php:8.2 security update", "An update for the php:8.2 module is now available.")
	if rhMeta.Vendor != "Red Hat" || rhMeta.Product != "PHP 8.2" {
		t.Fatalf("unexpected Red Hat RHSA meta: %+v", rhMeta)
	}

	linkpi := classify.ClassifyRadarItem("", "", "CVE-2026-155911 LinkPi ENC1 PHP CGI command injection", "Affects LinkPi ENC1.")
	if linkpi.Vendor != "LinkPi" || linkpi.Product != "ENC Encoder" {
		t.Fatalf("unexpected LinkPi meta: %+v", linkpi)
	}

	zitadel := classify.ClassifyRadarItem("", "", "", "A vulnerability in ZITADEL 4.2.0 allows privilege escalation.")
	if zitadel.Vendor != "ZITADEL" {
		t.Fatalf("expected ZITADEL without version, got %q", zitadel.Vendor)
	}

	// Independent RSS silencing of HPE Networking vs HPE Servers
	mgr := NewManager(nil, true)
	mgr.mu.Lock()
	mgr.snapshot = &Snapshot{
		SchemaVersion: 2,
		GeneratedAt:   "2026-12-20T00:00:00.000Z",
		Items: []UnifiedItem{
			{Kind: "vendor", ID: "HPE-NET-1", Source: "HPE", Vendor: "HPE Networking", Product: "Aruba ClearPass", Title: "HPE Aruba ClearPass Update", PublishedAt: "2026-12-20T00:00:00.000Z", URL: "https://support.hpe.com/1"},
			{Kind: "vendor", ID: "HPE-SRV-1", Source: "HPE", Vendor: "HPE Servers", Product: "ProLiant / iLO", Title: "HPE ProLiant iLO Update", PublishedAt: "2026-12-20T00:00:00.000Z", URL: "https://support.hpe.com/2"},
		},
	}
	mgr.mu.Unlock()

	silenceTok := base64.RawURLEncoding.EncodeToString([]byte(`{"p":[],"v":["HPE Networking"],"pr":[],"c":[]}`))
	req := httptest.NewRequest(http.MethodGet, "https://radar.acme.example/api/rss?silence="+silenceTok, nil)
	rec := httptest.NewRecorder()
	mgr.HandleCuratedRSS(rec, req, nil, false)
	body := rec.Body.String()
	if strings.Contains(body, "HPE-NET-1") {
		t.Fatal("expected HPE Networking advisory silenced")
	}
	if !strings.Contains(body, "HPE-SRV-1") {
		t.Fatal("expected HPE Servers advisory kept")
	}
}
