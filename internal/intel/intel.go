package intel

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/adster283/secnotes-2.0/internal/config"
	"github.com/adster283/secnotes-2.0/internal/security"
)

// Handler serves /api/cve, /api/cve-iocs, /api/intel, and /api/certs.
type Handler struct {
	client *security.SafeClient
	cfg    config.Config
}

// NewHandler creates an intel Handler backed by SafeClient and optional API keys.
func NewHandler(client *security.SafeClient, cfg config.Config) *Handler {
	if client == nil {
		client = security.NewSafeClient()
	}
	return &Handler{client: client, cfg: cfg}
}

// ParsedInput holds a validated and normalized indicator from ClassifyIntelInput.
type ParsedInput struct {
	Type     string // hash | url | ip | domain
	HashAlgo string
	Query    string
	Hostname string
}

var (
	portSuffixRe = regexp.MustCompile(`:\d+$`)
	schemeRe     = regexp.MustCompile(`(?i)^https?://`)
	hxxpsRe      = regexp.MustCompile(`(?i)^hxxps://`)
	hxxpRe       = regexp.MustCompile(`(?i)^hxxp://`)
	hexIDRe      = regexp.MustCompile(`(?i)^[a-f0-9]+$`)
	asnPrefixRe  = regexp.MustCompile(`(?i)^(AS\d+)\s*(.*)$`)
	issuerOrgRe  = regexp.MustCompile(`(?i)O=([^,]+)`)
	popularValRe = regexp.MustCompile(`(?i)alexa|majestic|akamai|whitelist|top|cisco|umbrella|tranco`)
)

var popularDomains = map[string]struct{}{
	"google.com": {}, "youtube.com": {}, "facebook.com": {}, "microsoft.com": {}, "apple.com": {},
	"amazon.com": {}, "cloudflare.com": {}, "github.com": {}, "githubusercontent.com": {},
	"linkedin.com": {}, "wikipedia.org": {}, "reddit.com": {}, "instagram.com": {}, "whatsapp.com": {},
	"netflix.com": {}, "office.com": {}, "office365.com": {}, "live.com": {}, "outlook.com": {},
	"microsoftonline.com": {}, "windows.net": {}, "azure.com": {}, "amazonaws.com": {},
	"cloudfront.net": {}, "akamai.net": {}, "akamaiedge.net": {}, "fastly.net": {}, "googleapis.com": {},
	"gstatic.com": {}, "googlevideo.com": {}, "gmail.com": {}, "yahoo.com": {}, "bing.com": {},
	"x.com": {}, "twitter.com": {}, "tiktok.com": {}, "zoom.us": {}, "slack.com": {}, "discord.com": {},
	"dropbox.com": {}, "salesforce.com": {}, "adobe.com": {}, "oracle.com": {}, "cisco.com": {},
	"okta.com": {}, "atlassian.com": {}, "stripe.com": {}, "paypal.com": {}, "shopify.com": {},
	"mozilla.org": {}, "wordpress.org": {}, "npmjs.org": {}, "pypi.org": {}, "docker.com": {},
	"ubuntu.com": {}, "debian.org": {}, "redhat.com": {}, "nist.gov": {}, "cisa.gov": {}, "govt.nz": {},
	"trademe.co.nz": {}, "stuff.co.nz": {}, "nzherald.co.nz": {}, "xero.com": {}, "spark.co.nz": {},
}

var abuseIPDBCategories = map[int]string{
	3: "Fraud Orders", 4: "DDoS Attack", 5: "FTP Brute-Force", 6: "Ping of Death",
	7: "Phishing", 8: "Fraud VoIP", 9: "Open Proxy", 10: "Web Spam", 11: "Email Spam",
	12: "Blog Spam", 13: "VPN IP", 14: "Port Scan", 15: "Hacking", 16: "SQL Injection",
	17: "Spoofing", 18: "Brute-Force", 19: "Bad Web Bot", 20: "Exploited Host",
	21: "Web App Attack", 22: "SSH", 23: "IoT Targeted",
}

var multiTLDs = map[string]struct{}{
	"co.nz": {}, "org.nz": {}, "govt.nz": {}, "net.nz": {}, "ac.nz": {},
	"co.uk": {}, "org.uk": {}, "gov.uk": {}, "com.au": {}, "net.au": {},
	"org.au": {}, "gov.au": {}, "co.jp": {}, "com.br": {},
}

// ClassifyIntelInput refangs and strictly validates an IP, domain, URL, or file hash.
func ClassifyIntelInput(raw string) *ParsedInput {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > 2048 || strings.ContainsAny(trimmed, "\r\n\x00") {
		return nil
	}
	refanged := hxxpsRe.ReplaceAllString(trimmed, "https://")
	refanged = hxxpRe.ReplaceAllString(refanged, "http://")
	refanged = strings.ReplaceAll(refanged, "[.]", ".")
	refanged = strings.ReplaceAll(refanged, "(.)", ".")
	refanged = strings.ReplaceAll(refanged, "{.}", ".")

	hexOnly := strings.Join(strings.Fields(refanged), "")
	switch {
	case security.SHA256Regex.MatchString(hexOnly):
		return &ParsedInput{Type: "hash", HashAlgo: "SHA-256", Query: strings.ToLower(hexOnly)}
	case security.SHA1Regex.MatchString(hexOnly):
		return &ParsedInput{Type: "hash", HashAlgo: "SHA-1", Query: strings.ToLower(hexOnly)}
	case security.MD5Regex.MatchString(hexOnly):
		return &ParsedInput{Type: "hash", HashAlgo: "MD5", Query: strings.ToLower(hexOnly)}
	}

	if schemeRe.MatchString(refanged) {
		u, err := url.Parse(refanged)
		if err != nil || u.User != nil {
			return nil
		}
		host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
		hasPathOrQuery := (u.Path != "" && u.Path != "/") || u.RawQuery != ""
		if hasPathOrQuery && (security.IsValidPublicDomain(host) || (security.IsIPv4(host) && !security.IsPrivateIP(host))) {
			return &ParsedInput{Type: "url", Query: u.String(), Hostname: host}
		}
		if security.IsIPv4(host) {
			return &ParsedInput{Type: "ip", Query: host, Hostname: host}
		}
		if security.IsValidPublicDomain(host) {
			return &ParsedInput{Type: "domain", Query: host, Hostname: host}
		}
		return nil
	}

	cleaned := schemeRe.ReplaceAllString(refanged, "")
	cleaned = strings.Split(cleaned, "/")[0]
	cleaned = strings.Split(cleaned, "?")[0]
	cleaned = strings.Split(cleaned, "#")[0]
	cleaned = portSuffixRe.ReplaceAllString(cleaned, "")
	cleaned = strings.TrimSuffix(strings.ToLower(cleaned), ".")

	if security.IsIPv4(cleaned) || security.IsIPv6(cleaned) {
		return &ParsedInput{Type: "ip", Query: cleaned, Hostname: cleaned}
	}
	if security.IsValidPublicDomain(cleaned) {
		return &ParsedInput{Type: "domain", Query: cleaned, Hostname: cleaned}
	}
	return nil
}

// ============================================================================
// Shared Helpers
// ============================================================================

func getRegistrableDomain(domain string) string {
	parts := strings.Split(strings.ToLower(domain), ".")
	clean := make([]string, 0, len(parts))
	for _, p := range parts {
		if p != "" {
			clean = append(clean, p)
		}
	}
	if len(clean) <= 2 {
		return strings.Join(clean, ".")
	}
	last2 := strings.Join(clean[len(clean)-2:], ".")
	if _, ok := multiTLDs[last2]; ok && len(clean) >= 3 {
		return strings.Join(clean[len(clean)-3:], ".")
	}
	return last2
}

func countryFlag(code string) string {
	if len(code) != 2 {
		return ""
	}
	u := strings.ToUpper(code)
	if u[0] < 'A' || u[0] > 'Z' || u[1] < 'A' || u[1] > 'Z' {
		return ""
	}
	return string([]rune{rune(0x1F1E6 + int(u[0]-'A')), rune(0x1F1E6 + int(u[1]-'A'))})
}

func safeStatusNote(provider string, status int) string {
	switch status {
	case 429:
		return provider + " rate limit hit — open directly or rely on backup feeds."
	case 0:
		return provider + " request timed out or was blocked."
	default:
		return provider + " temporarily unavailable."
	}
}

func (h *Handler) dohQuery(ctx context.Context, name, qtype string) []string {
	var out struct {
		Answer []struct {
			Data string `json:"data"`
		} `json:"Answer"`
	}
	u := "https://cloudflare-dns.com/dns-query?name=" + url.QueryEscape(name) + "&type=" + url.QueryEscape(qtype)
	r := h.client.FetchJSON(ctx, http.MethodGet, u, map[string]string{"Accept": "application/dns-json"}, nil, &out, security.FetchConfig{Timeout: 4 * time.Second})
	if !r.OK {
		return []string{}
	}
	vals := make([]string, 0, len(out.Answer))
	for _, a := range out.Answer {
		v := strings.TrimSpace(strings.Trim(a.Data, `"`))
		if v != "" {
			vals = append(vals, v)
		}
	}
	return vals
}

func hashPrefixQuery(hash string) string {
	h := strings.ToLower(strings.TrimSpace(hash))
	switch len(h) {
	case 64:
		return "sha256:" + h
	case 40:
		return "sha1:" + h
	case 32:
		return "md5:" + h
	default:
		return h
	}
}

func buildExternalTriageLinks(indType, indicator, hostname string) []map[string]string {
	enc := url.QueryEscape(indicator)
	host := hostname
	if host == "" {
		host = indicator
	}
	encHost := url.QueryEscape(host)
	if indType == "hash" {
		mbQ := url.QueryEscape(hashPrefixQuery(indicator))
		return []map[string]string{
			{"id": "virustotal", "name": "VirusTotal", "url": "https://www.virustotal.com/gui/file/" + enc, "kind": "Multi-AV"},
			{"id": "malwarebazaar", "name": "MalwareBazaar", "url": "https://bazaar.abuse.ch/browse.php?search=" + mbQ, "kind": "Samples"},
			{"id": "metadefender", "name": "MetaDefender", "url": "https://metadefender.opswat.com/results/file/" + enc + "/hash/overview", "kind": "Multi-AV"},
			{"id": "joesandbox", "name": "Joe Sandbox", "url": "https://www.joesandbox.com/search?q=" + enc, "kind": "Sandbox"},
			{"id": "hybridanalysis", "name": "Hybrid Analysis", "url": "https://www.hybrid-analysis.com/search?query=" + enc, "kind": "Sandbox"},
			{"id": "anyrun", "name": "ANY.RUN", "url": "https://app.any.run/submissions/?query=" + url.QueryEscape("#filehash:"+indicator), "kind": "Sandbox"},
			{"id": "otx", "name": "AlienVault OTX", "url": "https://otx.alienvault.com/indicator/file/" + enc, "kind": "Threat Intel"},
		}
	}
	if indType == "ip" {
		otxType := "IPv4"
		if strings.Contains(indicator, ":") {
			otxType = "IPv6"
		}
		return []map[string]string{
			{"id": "ipinfo", "name": "IPinfo", "url": "https://ipinfo.io/" + enc, "kind": "Geo / ASN"},
			{"id": "abuseipdb", "name": "AbuseIPDB", "url": "https://www.abuseipdb.com/check/" + enc, "kind": "Reputation"},
			{"id": "virustotal", "name": "VirusTotal", "url": "https://www.virustotal.com/gui/ip-address/" + enc, "kind": "Multi-Engine"},
			{"id": "greynoise", "name": "GreyNoise", "url": "https://viz.greynoise.io/ip/" + enc, "kind": "Scanner / RIOT"},
			{"id": "shodan", "name": "Shodan", "url": "https://www.shodan.io/host/" + enc, "kind": "Ports / CVEs"},
			{"id": "urlscan", "name": "URLScan.io", "url": "https://urlscan.io/search/#ip:" + enc, "kind": "Web Scans"},
			{"id": "talos", "name": "Cisco Talos", "url": "https://talosintelligence.com/reputation_center/lookup?search=" + enc, "kind": "Reputation"},
			{"id": "otx", "name": "AlienVault OTX", "url": "https://otx.alienvault.com/indicator/" + otxType + "/" + enc, "kind": "Threat Intel"},
		}
	}
	vtURL := "https://www.virustotal.com/gui/domain/" + encHost
	if indType == "url" {
		vtURL = "https://www.virustotal.com/gui/url/" + security.SHA256Hex(indicator)
	}
	return []map[string]string{
		{"id": "virustotal", "name": "VirusTotal", "url": vtURL, "kind": "Multi-Engine"},
		{"id": "urlscan", "name": "URLScan.io", "url": "https://urlscan.io/search/#domain:" + encHost, "kind": "Screenshots"},
		{"id": "otx", "name": "AlienVault OTX", "url": "https://otx.alienvault.com/indicator/domain/" + encHost, "kind": "Threat Intel"},
		{"id": "urlhaus", "name": "URLhaus", "url": "https://urlhaus.abuse.ch/browse.php?search=" + encHost, "kind": "Malware URLs"},
		{"id": "shodan", "name": "Shodan", "url": "https://www.shodan.io/search?query=" + url.QueryEscape("hostname:"+host), "kind": "Exposed Hosts"},
		{"id": "talos", "name": "Cisco Talos", "url": "https://talosintelligence.com/reputation_center/lookup?search=" + encHost, "kind": "Reputation"},
		{"id": "crtsh", "name": "crt.sh CT", "url": "https://crt.sh/?q=" + encHost, "kind": "Certificates"},
	}
}

// ============================================================================
// CVE -> IOCs (/api/cve-iocs?cve=CVE-YYYY-NNNN)
// ============================================================================

type cveIOCResult struct {
	source         string
	status         string // ok | unconfigured | degraded
	ips            map[string]struct{}
	domains        map[string]struct{}
	hashes         map[string]struct{}
	adversaries    map[string]struct{}
	malware        map[string]struct{}
	attackIDs      map[string]struct{}
	pulseSummaries []map[string]string
	pulseCount     int
}

func newCVEIOCResult(source string) cveIOCResult {
	return cveIOCResult{
		source:         source,
		status:         "unconfigured",
		ips:            map[string]struct{}{},
		domains:        map[string]struct{}{},
		hashes:         map[string]struct{}{},
		adversaries:    map[string]struct{}{},
		malware:        map[string]struct{}{},
		attackIDs:      map[string]struct{}{},
		pulseSummaries: []map[string]string{},
	}
}

func (h *Handler) queryOTXCVE(ctx context.Context, cve string) cveIOCResult {
	res := newCVEIOCResult("AlienVault OTX")
	if h.cfg.OTXAPIKey == "" {
		return res
	}
	headers := map[string]string{"X-OTX-API-KEY": h.cfg.OTXAPIKey, "Accept": "application/json"}
	var general struct {
		PulseInfo struct {
			Count  int `json:"count"`
			Pulses []struct {
				ID              string `json:"id"`
				Name            string `json:"name"`
				Adversary       string `json:"adversary"`
				Created         string `json:"created"`
				MalwareFamilies []any  `json:"malware_families"`
				AttackIDs       []any  `json:"attack_ids"`
			} `json:"pulses"`
		} `json:"pulse_info"`
	}
	r := h.client.FetchJSON(ctx, http.MethodGet, "https://otx.alienvault.com/api/v1/indicators/cve/"+url.PathEscape(cve)+"/general", headers, nil, &general, security.FetchConfig{Timeout: security.DefaultUpstreamTimeout, Authenticated: true})
	if !r.OK {
		res.status = "degraded"
		return res
	}
	res.status = "ok"
	res.source = "AlienVault OTX (Live)"
	res.pulseCount = general.PulseInfo.Count
	if res.pulseCount == 0 {
		res.pulseCount = len(general.PulseInfo.Pulses)
	}
	pulses := general.PulseInfo.Pulses
	if len(pulses) > 6 {
		pulses = pulses[:6]
	}
	for _, p := range pulses {
		if adv := strings.TrimSpace(p.Adversary); adv != "" {
			res.adversaries[adv] = struct{}{}
		}
		for _, mf := range p.MalwareFamilies {
			name := anyName(mf, "display_name", "id")
			if name != "" {
				res.malware[name] = struct{}{}
			}
		}
		for _, aid := range p.AttackIDs {
			id := strings.ToUpper(anyName(aid, "id", "display_name"))
			if len(id) >= 5 && id[0] == 'T' {
				res.attackIDs[id] = struct{}{}
			}
		}
		if p.ID != "" && p.Name != "" {
			created := p.Created
			if len(created) > 10 {
				created = created[:10]
			}
			res.pulseSummaries = append(res.pulseSummaries, map[string]string{
				"id":        p.ID,
				"name":      strings.TrimSpace(p.Name),
				"url":       "https://otx.alienvault.com/pulse/" + url.PathEscape(p.ID),
				"adversary": strings.TrimSpace(p.Adversary),
				"created":   created,
			})
		}
	}

	limit := len(pulses)
	if limit > 5 {
		limit = 5
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i := 0; i < limit; i++ {
		pid := pulses[i].ID
		if !hexIDRe.MatchString(pid) {
			continue
		}
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			var pd struct {
				Results []struct {
					Type      string `json:"type"`
					Indicator string `json:"indicator"`
				} `json:"results"`
			}
			pr := h.client.FetchJSON(ctx, http.MethodGet, "https://otx.alienvault.com/api/v1/pulses/"+url.PathEscape(id)+"/indicators?limit=40", headers, nil, &pd, security.FetchConfig{Timeout: 4 * time.Second, Authenticated: true})
			if !pr.OK {
				return
			}
			mu.Lock()
			defer mu.Unlock()
			for _, ind := range pd.Results {
				v := strings.TrimSpace(ind.Indicator)
				if v == "" {
					continue
				}
				switch ind.Type {
				case "IPv4", "IPv6":
					res.ips[v] = struct{}{}
				case "domain", "hostname", "URL":
					res.domains[v] = struct{}{}
				case "FileHash-SHA256", "FileHash-SHA1", "FileHash-MD5":
					res.hashes[strings.ToLower(v)] = struct{}{}
				}
			}
		}(pid)
	}
	wg.Wait()
	return res
}

func (h *Handler) queryThreatFoxCVE(ctx context.Context, cve string) cveIOCResult {
	res := newCVEIOCResult("ThreatFox")
	if h.cfg.AbuseCHAuthKey == "" {
		return res
	}
	payload, _ := json.Marshal(map[string]any{"query": "taginfo", "tag": cve, "limit": 40})
	var out struct {
		QueryStatus string `json:"query_status"`
		Data        []struct {
			IOC              string `json:"ioc"`
			IOCType          string `json:"ioc_type"`
			MalwarePrintable string `json:"malware_printable"`
		} `json:"data"`
	}
	r := h.client.FetchJSON(ctx, http.MethodPost, "https://threatfox-api.abuse.ch/api/v1/", map[string]string{
		"Auth-Key":     h.cfg.AbuseCHAuthKey,
		"Content-Type": "application/json",
		"Accept":       "application/json",
	}, bytes.NewReader(payload), &out, security.FetchConfig{Timeout: security.DefaultUpstreamTimeout, Authenticated: true})
	if !r.OK || (out.QueryStatus != "" && out.QueryStatus != "ok" && out.QueryStatus != "no_result") {
		res.status = "degraded"
		return res
	}
	res.status = "ok"
	res.source = "ThreatFox (Live)"
	for _, row := range out.Data {
		raw := strings.TrimSpace(row.IOC)
		if raw == "" {
			continue
		}
		if row.MalwarePrintable != "" && row.MalwarePrintable != "Unknown malware" {
			res.malware[strings.TrimSpace(row.MalwarePrintable)] = struct{}{}
		}
		switch row.IOCType {
		case "ip:port", "ip":
			res.ips[strings.Split(raw, ":")[0]] = struct{}{}
		case "domain", "url":
			res.domains[raw] = struct{}{}
		case "sha256_hash", "sha1_hash", "md5_hash":
			res.hashes[strings.ToLower(raw)] = struct{}{}
		}
	}
	return res
}

// HandleCVEIOCs returns on-demand IOCs for a single CVE (never invoked by background radar).
func (h *Handler) HandleCVEIOCs(ctx context.Context, rawCVE string) (int, map[string]any) {
	upper := strings.ToUpper(strings.TrimSpace(rawCVE))
	if !security.CVERegex.MatchString(upper) {
		return http.StatusBadRequest, map[string]any{
			"error":   "Invalid CVE format",
			"ips":     []string{},
			"domains": []string{},
			"hashes":  []string{},
			"sources": []string{},
		}
	}
	var otxRes, tfRes cveIOCResult
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); otxRes = h.queryOTXCVE(ctx, upper) }()
	go func() { defer wg.Done(); tfRes = h.queryThreatFoxCVE(ctx, upper) }()
	wg.Wait()

	ips := map[string]struct{}{}
	domains := map[string]struct{}{}
	hashes := map[string]struct{}{}
	sources := []string{}
	degraded := []string{}

	for _, r := range []cveIOCResult{otxRes, tfRes} {
		if r.status == "degraded" {
			degraded = append(degraded, r.source)
			continue
		}
		mergeSet(ips, r.ips)
		mergeSet(domains, r.domains)
		mergeSet(hashes, r.hashes)
		if r.status == "ok" && (len(r.ips) > 0 || len(r.domains) > 0 || len(r.hashes) > 0) {
			sources = append(sources, r.source)
		}
	}

	return http.StatusOK, map[string]any{
		"cve":      upper,
		"sources":  sources,
		"degraded": degraded,
		"ips":      sortedCap(ips, 40),
		"domains":  sortedCap(domains, 40),
		"hashes":   sortedCap(hashes, 40),
	}
}

// ============================================================================
// Unified Intel Lookup (/api/intel?q=<indicator>)
// ============================================================================

type providerResult struct {
	status      string
	data        map[string]any
	fallbackURL string
	note        string
}

func (h *Handler) queryVirusTotal(ctx context.Context, indType, indicator string) providerResult {
	enc := url.QueryEscape(indicator)
	fb := "https://www.virustotal.com/gui/domain/" + enc
	switch indType {
	case "hash":
		fb = "https://www.virustotal.com/gui/file/" + enc
	case "ip":
		fb = "https://www.virustotal.com/gui/ip-address/" + enc
	case "url":
		fb = "https://www.virustotal.com/gui/url/" + security.SHA256Hex(indicator)
	}
	if h.cfg.VirusTotalAPIKey == "" {
		return providerResult{status: "unconfigured", fallbackURL: fb, note: "Add VIRUSTOTAL_API_KEY secret for live multi-AV stats."}
	}
	endpoint := ""
	switch indType {
	case "ip":
		endpoint = "https://www.virustotal.com/api/v3/ip_addresses/" + url.PathEscape(indicator)
	case "domain":
		endpoint = "https://www.virustotal.com/api/v3/domains/" + url.PathEscape(indicator)
	case "hash":
		endpoint = "https://www.virustotal.com/api/v3/files/" + url.PathEscape(indicator)
	case "url":
		endpoint = "https://www.virustotal.com/api/v3/urls/" + base64.RawURLEncoding.EncodeToString([]byte(indicator))
	default:
		return providerResult{status: "degraded", fallbackURL: fb, note: "Unsupported indicator type."}
	}

	var out struct {
		Data struct {
			Attributes map[string]any `json:"attributes"`
		} `json:"data"`
	}
	r := h.client.FetchJSON(ctx, http.MethodGet, endpoint, map[string]string{
		"x-apikey": h.cfg.VirusTotalAPIKey,
		"Accept":   "application/json",
	}, nil, &out, security.FetchConfig{Timeout: security.DefaultUpstreamTimeout, Authenticated: true})
	if r.Status == 429 {
		return providerResult{status: "rate_limited", fallbackURL: fb, note: safeStatusNote("VirusTotal", 429)}
	}
	if r.Status == 404 {
		return providerResult{status: "not_found", fallbackURL: fb, note: "Not yet observed in VirusTotal."}
	}
	if !r.OK || out.Data.Attributes == nil {
		return providerResult{status: "degraded", fallbackURL: fb, note: safeStatusNote("VirusTotal", r.Status)}
	}

	a := out.Data.Attributes
	stats, _ := a["last_analysis_stats"].(map[string]any)
	mal := intFromMap(stats, "malicious")
	susp := intFromMap(stats, "suspicious")
	harm := intFromMap(stats, "harmless")
	undet := intFromMap(stats, "undetected")
	total := mal + susp + harm + undet

	flagged := []map[string]string{}
	if resMap, ok := a["last_analysis_results"].(map[string]any); ok {
		for eng, raw := range resMap {
			if len(flagged) >= 12 {
				break
			}
			vm, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			cat := strFromMap(vm, "category")
			resStr := strFromMap(vm, "result")
			if (cat == "malicious" || cat == "suspicious") && resStr != "" {
				flagged = append(flagged, map[string]string{"engine": eng, "category": cat, "result": resStr})
			}
		}
	}

	popularLabel := ""
	if ptc, ok := a["popular_threat_classification"].(map[string]any); ok {
		popularLabel = strFromMap(ptc, "suggested_threat_label")
	}
	asn := ""
	if n := intFromMap(a, "asn"); n > 0 {
		asn = fmt.Sprintf("AS%d", n)
	}
	firstSeen := ""
	if ts := int64FromMap(a, "first_submission_date"); ts > 0 {
		firstSeen = time.Unix(ts, 0).UTC().Format("2006-01-02")
	}
	lastAnalysis := ""
	if ts := int64FromMap(a, "last_analysis_date"); ts > 0 {
		lastAnalysis = time.Unix(ts, 0).UTC().Format("2006-01-02")
	}
	signer := ""
	if si, ok := a["signature_info"].(map[string]any); ok {
		signer = firstNonEmpty(strFromMap(si, "product"), strFromMap(si, "signers"))
	}

	return providerResult{
		status:      "ok",
		fallbackURL: fb,
		data: map[string]any{
			"malicious":      mal,
			"suspicious":     susp,
			"harmless":       harm,
			"undetected":     undet,
			"totalEngines":   total,
			"reputation":     a["reputation"],
			"popularLabel":   popularLabel,
			"categories":     uniqueMapStringVals(a["categories"], 6),
			"tags":           strSliceCap(a["tags"], 10),
			"asOwner":        strFromMap(a, "as_owner"),
			"asn":            asn,
			"country":        strFromMap(a, "country"),
			"meaningfulName": strFromMap(a, "meaningful_name"),
			"names":          strSliceCap(a["names"], 6),
			"fileType":       firstNonEmpty(strFromMap(a, "type_description"), strFromMap(a, "magic")),
			"fileSize":       a["size"],
			"sha256":         strFromMap(a, "sha256"),
			"sha1":           strFromMap(a, "sha1"),
			"md5":            strFromMap(a, "md5"),
			"signer":         signer,
			"firstSeen":      firstSeen,
			"lastAnalysis":   lastAnalysis,
			"flaggedEngines": flagged,
			"guiUrl":         fb,
		},
	}
}

func (h *Handler) queryAbuseIPDB(ctx context.Context, ip string) providerResult {
	fb := "https://www.abuseipdb.com/check/" + url.QueryEscape(ip)
	if h.cfg.AbuseIPDBAPIKey == "" {
		return providerResult{status: "unconfigured", fallbackURL: fb, note: "Add ABUSEIPDB_API_KEY secret for IP abuse confidence."}
	}
	var out struct {
		Data map[string]any `json:"data"`
	}
	r := h.client.FetchJSON(ctx, http.MethodGet, "https://api.abuseipdb.com/api/v2/check?ipAddress="+url.QueryEscape(ip)+"&maxAgeInDays=90&verbose", map[string]string{
		"Key":    h.cfg.AbuseIPDBAPIKey,
		"Accept": "application/json",
	}, nil, &out, security.FetchConfig{Timeout: security.DefaultUpstreamTimeout, Authenticated: true})
	if r.Status == 429 {
		return providerResult{status: "rate_limited", fallbackURL: fb, note: safeStatusNote("AbuseIPDB", 429)}
	}
	if !r.OK || out.Data == nil {
		return providerResult{status: "degraded", fallbackURL: fb, note: safeStatusNote("AbuseIPDB", r.Status)}
	}
	d := out.Data
	catCounts := map[string]int{}
	if reps, ok := d["reports"].([]any); ok {
		for i, rep := range reps {
			if i >= 50 {
				break
			}
			rm, ok := rep.(map[string]any)
			if !ok {
				continue
			}
			if cats, ok := rm["categories"].([]any); ok {
				for _, c := range cats {
					if f, ok := c.(float64); ok {
						name := abuseIPDBCategories[int(f)]
						if name == "" {
							name = fmt.Sprintf("Cat %d", int(f))
						}
						catCounts[name]++
					}
				}
			}
		}
	}
	type kv struct {
		k string
		v int
	}
	pairs := make([]kv, 0, len(catCounts))
	for k, v := range catCounts {
		pairs = append(pairs, kv{k, v})
	}
	sort.Slice(pairs, func(i, j int) bool { return pairs[i].v > pairs[j].v })
	topCats := make([]string, 0, 6)
	for i := 0; i < len(pairs) && i < 6; i++ {
		topCats = append(topCats, pairs[i].k)
	}
	return providerResult{
		status:      "ok",
		fallbackURL: fb,
		data: map[string]any{
			"confidenceScore":  intFromMap(d, "abuseConfidenceScore"),
			"totalReports":     intFromMap(d, "totalReports"),
			"numDistinctUsers": intFromMap(d, "numDistinctUsers"),
			"usageType":        strFromMap(d, "usageType"),
			"isp":              strFromMap(d, "isp"),
			"domain":           strFromMap(d, "domain"),
			"countryCode":      strFromMap(d, "countryCode"),
			"isTor":            boolFromMap(d, "isTor"),
			"isWhitelisted":    boolFromMap(d, "isWhitelisted"),
			"lastReportedAt":   strFromMap(d, "lastReportedAt"),
			"categories":       topCats,
			"guiUrl":           fb,
		},
	}
}

func (h *Handler) queryIPGeoASN(ctx context.Context, ip string) providerResult {
	fb := "https://ipinfo.io/" + url.QueryEscape(ip)
	status := "unconfigured"
	note := "IPINFO_TOKEN not configured — used free ipwho.is fallback automatically."
	if h.cfg.IPInfoToken != "" {
		status = "degraded"
		note = ""
		var d map[string]any
		r := h.client.FetchJSON(ctx, http.MethodGet, "https://ipinfo.io/"+url.PathEscape(ip)+"/json?token="+url.QueryEscape(h.cfg.IPInfoToken), map[string]string{"Accept": "application/json"}, nil, &d, security.FetchConfig{Timeout: 4500 * time.Millisecond, Authenticated: true})
		if r.OK && d != nil && !boolFromMap(d, "bogon") && (strFromMap(d, "country") != "" || strFromMap(d, "org") != "") {
			orgStr := strFromMap(d, "org")
			asn, org := "", orgStr
			if m := asnPrefixRe.FindStringSubmatch(orgStr); len(m) == 3 {
				asn = strings.ToUpper(m[1])
				org = firstNonEmpty(m[2], orgStr)
			}
			var priv any
			if pm, ok := d["privacy"].(map[string]any); ok {
				priv = map[string]any{
					"vpn":     boolFromMap(pm, "vpn"),
					"proxy":   boolFromMap(pm, "proxy"),
					"tor":     boolFromMap(pm, "tor"),
					"relay":   boolFromMap(pm, "relay"),
					"hosting": boolFromMap(pm, "hosting"),
					"service": strFromMap(pm, "service"),
				}
			}
			return providerResult{
				status:      "ok",
				fallbackURL: fb,
				data: map[string]any{
					"provider":     "IPinfo",
					"ip":           firstNonEmpty(strFromMap(d, "ip"), ip),
					"country":      strings.ToUpper(strFromMap(d, "country")),
					"countryName":  "",
					"region":       strFromMap(d, "region"),
					"city":         strFromMap(d, "city"),
					"asn":          asn,
					"org":          org,
					"hostname":     strFromMap(d, "hostname"),
					"anycast":      boolFromMap(d, "anycast"),
					"privacy":      priv,
					"fallbackUsed": false,
				},
			}
		}
		if r.Status == 429 {
			status = "rate_limited"
			note = "IPinfo rate limit hit — fell back to free ipwho.is automatically."
		}
	}

	var w map[string]any
	wr := h.client.FetchJSON(ctx, http.MethodGet, "https://ipwho.is/"+url.PathEscape(ip), map[string]string{"Accept": "application/json"}, nil, &w, security.FetchConfig{Timeout: 4500 * time.Millisecond})
	if wr.OK && w != nil && (w["success"] == nil || boolFromMap(w, "success")) {
		conn, _ := w["connection"].(map[string]any)
		asn := ""
		if n := intFromMap(conn, "asn"); n > 0 {
			asn = fmt.Sprintf("AS%d", n)
		}
		outStatus := "fallback_used"
		if status == "rate_limited" {
			outStatus = "rate_limited"
		}
		return providerResult{
			status:      outStatus,
			fallbackURL: fb,
			note:        note,
			data: map[string]any{
				"provider":     "ipwho.is (Auto Backup)",
				"ip":           firstNonEmpty(strFromMap(w, "ip"), ip),
				"country":      strings.ToUpper(strFromMap(w, "country_code")),
				"countryName":  strFromMap(w, "country"),
				"region":       strFromMap(w, "region"),
				"city":         strFromMap(w, "city"),
				"asn":          asn,
				"org":          firstNonEmpty(strFromMap(conn, "org"), strFromMap(conn, "isp")),
				"hostname":     strFromMap(conn, "domain"),
				"anycast":      false,
				"privacy":      nil,
				"fallbackUsed": true,
			},
		}
	}
	return providerResult{status: status, fallbackURL: fb, note: firstNonEmpty(note, "Geo/ASN lookup unavailable.")}
}

func (h *Handler) queryMetaDefender(ctx context.Context, hash string) providerResult {
	fb := "https://metadefender.opswat.com/results/file/" + url.QueryEscape(hash) + "/hash/overview"
	if h.cfg.MetaDefenderAPIKey == "" {
		return providerResult{status: "unconfigured", fallbackURL: fb, note: "Optional backup Multi-AV (add METADEFENDER_API_KEY)."}
	}
	var out map[string]any
	r := h.client.FetchJSON(ctx, http.MethodGet, "https://api.metadefender.com/v4/hash/"+url.PathEscape(hash), map[string]string{
		"apikey": h.cfg.MetaDefenderAPIKey,
		"Accept": "application/json",
	}, nil, &out, security.FetchConfig{Timeout: security.DefaultUpstreamTimeout, Authenticated: true})
	if r.Status == 429 {
		return providerResult{status: "rate_limited", fallbackURL: fb, note: safeStatusNote("MetaDefender", 429)}
	}
	if r.Status == 404 {
		return providerResult{status: "not_found", fallbackURL: fb, note: "Hash not found in MetaDefender."}
	}
	sr, ok := out["scan_results"].(map[string]any)
	if !r.OK || !ok {
		return providerResult{status: "degraded", fallbackURL: fb, note: safeStatusNote("MetaDefender", r.Status)}
	}
	fi, _ := out["file_info"].(map[string]any)
	scanTime := strFromMap(sr, "start_time")
	if len(scanTime) > 10 {
		scanTime = scanTime[:10]
	}
	return providerResult{
		status:      "ok",
		fallbackURL: fb,
		data: map[string]any{
			"detected":    intFromMap(sr, "total_detected_avs"),
			"totalAvs":    intFromMap(sr, "total_avs"),
			"threatName":  strFromMap(sr, "threat_name"),
			"fileType":    strFromMap(fi, "file_type_description"),
			"fileSize":    fi["file_size"],
			"displayName": strFromMap(fi, "display_name"),
			"scanTime":    scanTime,
			"guiUrl":      fb,
		},
	}
}

func (h *Handler) queryMalwareBazaar(ctx context.Context, hash string) providerResult {
	fb := "https://bazaar.abuse.ch/browse.php?search=" + url.QueryEscape(hashPrefixQuery(hash))
	if h.cfg.AbuseCHAuthKey == "" {
		return providerResult{status: "unconfigured", fallbackURL: fb, note: "Requires ABUSECH_AUTH_KEY secret."}
	}
	var out struct {
		QueryStatus string           `json:"query_status"`
		Data        []map[string]any `json:"data"`
	}
	body := "query=get_info&hash=" + url.QueryEscape(hash)
	r := h.client.FetchJSON(ctx, http.MethodPost, "https://mb-api.abuse.ch/api/v1/", map[string]string{
		"Auth-Key":     h.cfg.AbuseCHAuthKey,
		"Content-Type": "application/x-www-form-urlencoded",
		"Accept":       "application/json",
	}, strings.NewReader(body), &out, security.FetchConfig{Timeout: security.DefaultUpstreamTimeout, Authenticated: true})
	if r.Status == 429 {
		return providerResult{status: "rate_limited", fallbackURL: fb, note: safeStatusNote("MalwareBazaar", 429)}
	}
	if !r.OK {
		return providerResult{status: "degraded", fallbackURL: fb, note: safeStatusNote("MalwareBazaar", r.Status)}
	}
	if out.QueryStatus == "hash_not_found" || len(out.Data) == 0 {
		return providerResult{status: "not_found", fallbackURL: fb, note: "Not listed in MalwareBazaar."}
	}
	m := out.Data[0]
	yara := []string{}
	if rawY, ok := m["yara_rules"].([]any); ok {
		for _, item := range rawY {
			if len(yara) >= 6 {
				break
			}
			if ym, ok := item.(map[string]any); ok {
				if rn := strFromMap(ym, "rule_name"); rn != "" {
					yara = append(yara, rn)
				}
			}
		}
	}
	sha256Hash := strFromMap(m, "sha256_hash")
	guiURL := fb
	if sha256Hash != "" {
		guiURL = "https://bazaar.abuse.ch/sample/" + url.PathEscape(sha256Hash) + "/"
	}
	return providerResult{
		status:      "ok",
		fallbackURL: fb,
		data: map[string]any{
			"signature":      strFromMap(m, "signature"),
			"fileName":       strFromMap(m, "file_name"),
			"fileType":       firstNonEmpty(strFromMap(m, "file_type_mime"), strFromMap(m, "file_type")),
			"fileSize":       m["file_size"],
			"deliveryMethod": strFromMap(m, "delivery_method"),
			"firstSeen":      strFromMap(m, "first_seen"),
			"lastSeen":       strFromMap(m, "last_seen"),
			"reporter":       strFromMap(m, "reporter"),
			"tags":           strSliceCap(m["tags"], 10),
			"sha256":         sha256Hash,
			"sha1":           strFromMap(m, "sha1_hash"),
			"md5":            strFromMap(m, "md5_hash"),
			"yaraRules":      yara,
			"guiUrl":         guiURL,
		},
	}
}

func (h *Handler) queryURLScan(ctx context.Context, kind, value string) providerResult {
	field := "domain"
	if kind == "ip" {
		field = "ip"
	}
	q := field + ":" + value
	fb := "https://urlscan.io/search/#" + field + ":" + url.QueryEscape(value)
	var out struct {
		Total   int              `json:"total"`
		Results []map[string]any `json:"results"`
	}
	r := h.client.FetchJSON(ctx, http.MethodGet, "https://urlscan.io/api/v1/search/?q="+url.QueryEscape(q)+"&size=5", map[string]string{
		"Accept":     "application/json",
		"User-Agent": "secnotes-soc-worker/2.0",
	}, nil, &out, security.FetchConfig{Timeout: 5 * time.Second})
	if r.Status == 429 {
		return providerResult{status: "rate_limited", fallbackURL: fb, note: safeStatusNote("URLScan.io", 429)}
	}
	if !r.OK {
		return providerResult{status: "degraded", fallbackURL: fb}
	}
	malCount := 0
	scans := make([]map[string]any, 0, 5)
	for i, row := range out.Results {
		if i >= 5 {
			break
		}
		page, _ := row["page"].(map[string]any)
		task, _ := row["task"].(map[string]any)
		verdicts, _ := row["verdicts"].(map[string]any)
		overall, _ := verdicts["overall"].(map[string]any)
		score := intFromMap(overall, "score")
		mal := boolFromMap(overall, "malicious") || score > 0
		if mal {
			malCount++
		}
		tStr := strFromMap(task, "time")
		if len(tStr) > 10 {
			tStr = tStr[:10]
		}
		resURL := strFromMap(row, "result")
		if resURL != "" {
			resURL = strings.Replace(resURL, "/api/v1/result/", "/result/", 1)
		} else {
			resURL = fb
		}
		scans = append(scans, map[string]any{
			"url":       firstNonEmpty(strFromMap(page, "url"), strFromMap(task, "url")),
			"domain":    strFromMap(page, "domain"),
			"ip":        strFromMap(page, "ip"),
			"country":   strFromMap(page, "country"),
			"server":    strFromMap(page, "server"),
			"title":     strFromMap(page, "title"),
			"score":     score,
			"malicious": mal,
			"time":      tStr,
			"resultUrl": resURL,
		})
	}
	total := out.Total
	if total == 0 {
		total = len(out.Results)
	}
	return providerResult{
		status:      "ok",
		fallbackURL: fb,
		data: map[string]any{
			"total":          total,
			"maliciousCount": malCount,
			"recentScans":    scans,
			"guiUrl":         fb,
		},
	}
}

func parseRDAPSummary(rdap map[string]any, isIP bool) map[string]any {
	if rdap == nil {
		return nil
	}
	findEvent := func(action string) string {
		events, _ := rdap["events"].([]any)
		for _, ev := range events {
			em, ok := ev.(map[string]any)
			if ok && strings.EqualFold(strFromMap(em, "eventAction"), action) {
				return strFromMap(em, "eventDate")
			}
		}
		return ""
	}
	registrar := ""
	orgName := strFromMap(rdap, "name")
	abuseEmail := ""
	extractVcard := func(ent map[string]any, field string) string {
		va, _ := ent["vcardArray"].([]any)
		if len(va) < 2 {
			return ""
		}
		rows, _ := va[1].([]any)
		for _, raw := range rows {
			arr, _ := raw.([]any)
			if len(arr) >= 4 {
				k, _ := arr[0].(string)
				v, _ := arr[3].(string)
				if k == field && v != "" {
					return strings.TrimSpace(v)
				}
			}
		}
		return ""
	}
	if entities, ok := rdap["entities"].([]any); ok {
		for _, raw := range entities {
			ent, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			roles := strSliceCap(ent["roles"], 10)
			fn := extractVcard(ent, "fn")
			email := extractVcard(ent, "email")
			for _, role := range roles {
				lr := strings.ToLower(role)
				if lr == "registrar" && fn != "" && registrar == "" {
					registrar = fn
				}
				if (lr == "registrant" || lr == "administrative" || lr == "technical") && fn != "" && orgName == "" {
					orgName = fn
				}
				if lr == "abuse" && email != "" && abuseEmail == "" {
					abuseEmail = email
				}
			}
		}
	}
	created := findEvent("registration")
	var ageDays any
	if created != "" {
		if t, err := time.Parse(time.RFC3339, created); err == nil {
			d := int(time.Since(t).Hours() / 24)
			if d < 0 {
				d = 0
			}
			ageDays = d
		}
	}
	cidr := ""
	if isIP {
		if cidrs, ok := rdap["cidr0_cidrs"].([]any); ok && len(cidrs) > 0 {
			if cm, ok := cidrs[0].(map[string]any); ok {
				prefix := firstNonEmpty(strFromMap(cm, "v4prefix"), strFromMap(cm, "v6prefix"))
				if prefix != "" {
					cidr = fmt.Sprintf("%s/%d", prefix, intFromMap(cm, "length"))
				}
			}
		}
		if cidr == "" && strFromMap(rdap, "startAddress") != "" && strFromMap(rdap, "endAddress") != "" {
			cidr = strFromMap(rdap, "startAddress") + " - " + strFromMap(rdap, "endAddress")
		}
	}
	nameservers := []string{}
	if nss, ok := rdap["nameservers"].([]any); ok {
		for _, raw := range nss {
			if len(nameservers) >= 6 {
				break
			}
			if nm, ok := raw.(map[string]any); ok {
				if ldh := strFromMap(nm, "ldhName"); ldh != "" {
					nameservers = append(nameservers, ldh)
				}
			}
		}
	}
	return map[string]any{
		"name":        orgName,
		"registrar":   registrar,
		"country":     strings.ToUpper(strFromMap(rdap, "country")),
		"handle":      strFromMap(rdap, "handle"),
		"cidr":        cidr,
		"created":     created,
		"expires":     findEvent("expiration"),
		"updated":     findEvent("last changed"),
		"ageDays":     ageDays,
		"abuseEmail":  abuseEmail,
		"status":      strSliceCap(rdap["status"], 6),
		"nameservers": nameservers,
	}
}

// HandleIntelLookup implements /api/intel?q=<indicator>.
func (h *Handler) HandleIntelLookup(ctx context.Context, rawQuery string) (int, map[string]any) {
	parsed := ClassifyIntelInput(rawQuery)
	if parsed == nil {
		return http.StatusBadRequest, map[string]any{
			"error": "Enter a valid public IP address, domain, URL, or MD5 / SHA-1 / SHA-256 file hash.",
		}
	}

	cleaned := parsed.Query
	indType := parsed.Type
	hostname := parsed.Hostname
	extLinks := buildExternalTriageLinks(indType, cleaned, hostname)

	// Private / RFC1918 / loopback IPs return immediately with ZERO outbound lookups.
	if indType == "ip" && security.IsPrivateIP(cleaned) {
		return http.StatusOK, map[string]any{
			"query":         cleaned,
			"type":          "ip",
			"private":       true,
			"tags":          []map[string]string{{"label": "🏠 Private / RFC1918 IP", "tone": "cyan", "detail": "Internal or reserved address — no external lookup was performed."}},
			"sources":       []string{},
			"degraded":      []string{},
			"sourceStatus":  map[string]any{},
			"externalLinks": extLinks,
		}
	}

	if indType == "hash" {
		return h.handleIntelHash(ctx, cleaned, parsed.HashAlgo, extLinks)
	}
	return h.handleIntelIPDomainURL(ctx, indType, cleaned, hostname, extLinks)
}

func (h *Handler) handleIntelHash(ctx context.Context, hash, algo string, extLinks []map[string]string) (int, map[string]any) {
	var (
		vtRes, mdRes, mbRes providerResult
		tfOK, tfSkip        bool
		tfStatus            int
		tfData              map[string]any
		otxOK, otxSkip      bool
		otxStatus           int
		otxData             map[string]any
	)
	var wg sync.WaitGroup
	wg.Add(5)
	go func() { defer wg.Done(); vtRes = h.queryVirusTotal(ctx, "hash", hash) }()
	go func() { defer wg.Done(); mdRes = h.queryMetaDefender(ctx, hash) }()
	go func() { defer wg.Done(); mbRes = h.queryMalwareBazaar(ctx, hash) }()
	go func() {
		defer wg.Done()
		if h.cfg.AbuseCHAuthKey == "" {
			tfSkip = true
			return
		}
		payload, _ := json.Marshal(map[string]any{"query": "search_hash", "hash": hash})
		r := h.client.FetchJSON(ctx, http.MethodPost, "https://threatfox-api.abuse.ch/api/v1/", map[string]string{
			"Auth-Key": h.cfg.AbuseCHAuthKey, "Content-Type": "application/json", "Accept": "application/json",
		}, bytes.NewReader(payload), &tfData, security.FetchConfig{Timeout: security.DefaultUpstreamTimeout, Authenticated: true})
		tfOK, tfStatus = r.OK, r.Status
	}()
	go func() {
		defer wg.Done()
		if h.cfg.OTXAPIKey == "" {
			otxSkip = true
			return
		}
		r := h.client.FetchJSON(ctx, http.MethodGet, "https://otx.alienvault.com/api/v1/indicators/file/"+url.PathEscape(hash)+"/general", map[string]string{
			"X-OTX-API-KEY": h.cfg.OTXAPIKey, "Accept": "application/json",
		}, nil, &otxData, security.FetchConfig{Timeout: security.DefaultUpstreamTimeout, Authenticated: true})
		otxOK, otxStatus = r.OK, r.Status
	}()
	wg.Wait()

	sources := []string{}
	degraded := []string{}
	tags := []map[string]string{}
	sourceStatus := map[string]any{
		"virustotal":    map[string]any{"name": "VirusTotal", "status": vtRes.status, "note": vtRes.note, "fallbackUrl": vtRes.fallbackURL},
		"metadefender":  map[string]any{"name": "OPSWAT MetaDefender", "status": mdRes.status, "note": mdRes.note, "fallbackUrl": mdRes.fallbackURL},
		"malwarebazaar": map[string]any{"name": "MalwareBazaar", "status": mbRes.status, "note": mbRes.note, "fallbackUrl": mbRes.fallbackURL},
	}

	if vtRes.status == "ok" {
		sources = append(sources, "VirusTotal")
	} else if vtRes.status == "rate_limited" {
		degraded = append(degraded, "VirusTotal (429)")
	} else if vtRes.status == "degraded" {
		degraded = append(degraded, "VirusTotal")
	}
	if mdRes.status == "ok" {
		sources = append(sources, "OPSWAT MetaDefender")
	} else if mdRes.status == "rate_limited" {
		degraded = append(degraded, "MetaDefender (429)")
	} else if mdRes.status == "degraded" {
		degraded = append(degraded, "MetaDefender")
	}
	if mbRes.status == "ok" || mbRes.status == "not_found" {
		sources = append(sources, "MalwareBazaar")
	} else if mbRes.status == "rate_limited" || mbRes.status == "degraded" {
		degraded = append(degraded, "MalwareBazaar")
	}

	tfMatches := []map[string]any{}
	if tfOK && tfData != nil {
		sources = append(sources, "ThreatFox")
		sourceStatus["threatfox"] = map[string]any{"name": "ThreatFox", "status": "ok", "note": "", "fallbackUrl": "https://threatfox.abuse.ch/browse.php?search=" + url.QueryEscape(hash)}
		tfMatches = extractThreatFoxMatches(tfData)
	} else if !tfSkip {
		degraded = append(degraded, "ThreatFox")
		st := "degraded"
		if tfStatus == 429 {
			st = "rate_limited"
		}
		sourceStatus["threatfox"] = map[string]any{"name": "ThreatFox", "status": st, "note": safeStatusNote("ThreatFox", tfStatus), "fallbackUrl": "https://threatfox.abuse.ch/browse.php?search=" + url.QueryEscape(hash)}
	}

	var otxSummary map[string]any
	if otxOK && otxData != nil {
		sources = append(sources, "AlienVault OTX")
		sourceStatus["otx"] = map[string]any{"name": "AlienVault OTX", "status": "ok", "note": "", "fallbackUrl": "https://otx.alienvault.com/indicator/file/" + url.QueryEscape(hash)}
		otxSummary, _ = parseOTXSummary(otxData)
	} else if !otxSkip {
		degraded = append(degraded, "AlienVault OTX")
		st := "degraded"
		if otxStatus == 429 {
			st = "rate_limited"
		}
		sourceStatus["otx"] = map[string]any{"name": "AlienVault OTX", "status": st, "note": safeStatusNote("AlienVault OTX", otxStatus), "fallbackUrl": "https://otx.alienvault.com/indicator/file/" + url.QueryEscape(hash)}
	}

	tags = append(tags, map[string]string{"label": "🔑 " + algo + " Hash", "tone": "cyan", "detail": "File hash lookup — raw file never leaves your browser"})
	if vtRes.data != nil {
		mal := intFromMap(vtRes.data, "malicious")
		susp := intFromMap(vtRes.data, "suspicious")
		tot := intFromMap(vtRes.data, "totalEngines")
		pop := strFromMap(vtRes.data, "popularLabel")
		switch {
		case mal >= 5:
			tags = append(tags, map[string]string{"label": fmt.Sprintf("🔴 VirusTotal %d/%d Malicious", mal, tot), "tone": "danger", "detail": firstNonEmpty(pop, "High multi-AV detection consensus")})
		case mal > 0 || susp > 0:
			tags = append(tags, map[string]string{"label": fmt.Sprintf("🟠 VirusTotal %d Mal / %d Susp", mal, susp), "tone": "warn", "detail": firstNonEmpty(pop, "Partial AV detections")})
		default:
			tags = append(tags, map[string]string{"label": fmt.Sprintf("🟢 VirusTotal 0/%d Clean", tot), "tone": "ok", "detail": "Zero AV detections on VirusTotal"})
		}
	}
	if mdRes.data != nil {
		det := intFromMap(mdRes.data, "detected")
		tot := intFromMap(mdRes.data, "totalAvs")
		tone, icon := "ok", "🟢"
		if det >= 3 {
			tone, icon = "danger", "🔴"
		} else if det > 0 {
			tone, icon = "warn", "🟠"
		}
		tags = append(tags, map[string]string{"label": fmt.Sprintf("%s MetaDefender %d/%d", icon, det, tot), "tone": tone, "detail": firstNonEmpty(strFromMap(mdRes.data, "threatName"), "OPSWAT multi-AV backup scan")})
	}
	if mbRes.data != nil {
		sig := firstNonEmpty(strFromMap(mbRes.data, "signature"), "Known Malware")
		tags = append(tags, map[string]string{"label": "🔴 MalwareBazaar (" + sig + ")", "tone": "danger", "detail": "Seen in abuse.ch MalwareBazaar"})
	}
	if len(tfMatches) > 0 {
		tags = append(tags, map[string]string{"label": "🔴 ThreatFox (" + firstNonEmpty(strFromMap(tfMatches[0], "malware"), "IOC Match") + ")", "tone": "danger", "detail": fmt.Sprintf("%d ThreatFox IOC record(s)", len(tfMatches))})
	}
	if otxSummary != nil && intFromMap(otxSummary, "pulseCount") > 0 {
		pc := intFromMap(otxSummary, "pulseCount")
		tone, icon := "warn", "🟠"
		if pc >= 3 {
			tone, icon = "danger", "🔴"
		}
		tags = append(tags, map[string]string{"label": fmt.Sprintf("%s OTX (%d Pulses)", icon, pc), "tone": tone, "detail": "Referenced in OTX pulses"})
	}
	if !hasAlertTag(tags) && len(sources) > 0 {
		tags = append([]map[string]string{{"label": "✅ No Known Malware Hits", "tone": "ok", "detail": "No positive detections across active feeds"}}, tags...)
	}

	return http.StatusOK, map[string]any{
		"query":         hash,
		"type":          "hash",
		"hashAlgo":      algo,
		"tags":          tags,
		"sources":       sources,
		"degraded":      degraded,
		"sourceStatus":  sourceStatus,
		"externalLinks": extLinks,
		"virustotal":    nilIfEmpty(vtRes.data),
		"metadefender":  nilIfEmpty(mdRes.data),
		"malwarebazaar": nilIfEmpty(mbRes.data),
		"threatfox":     tfMatches,
		"otx":           nilIfEmpty(otxSummary),
	}
}

func (h *Handler) handleIntelIPDomainURL(ctx context.Context, indType, cleaned, hostname string, extLinks []map[string]string) (int, map[string]any) {
	isIP := indType == "ip"
	isIPv4 := isIP && security.IsIPv4(cleaned)
	isDomainOrURL := indType == "domain" || indType == "url"
	hostTarget := hostname
	if !isDomainOrURL {
		hostTarget = cleaned
	}
	rootDomain := ""
	if isDomainOrURL && security.DomainRegex.MatchString(hostTarget) {
		rootDomain = getRegistrableDomain(hostTarget)
	}

	var (
		vtRes, abuseRes, ipinfoRes, urlscanRes providerResult
		otxOK, otxSkip                         bool
		otxData                                map[string]any
		tfOK, tfSkip                           bool
		tfData                                 map[string]any
		uhOK, uhSkip                           bool
		uhData                                 map[string]any
		rdapOK                                 bool
		rdapData                               map[string]any
		shodanOK                               bool
		shodanData                             map[string]any
		gnOK                                   bool
		gnStatus                               int
		gnData                                 map[string]any
		dnsA, dnsAAAA, dnsMX, dnsPTR           []string
	)
	dnsA, dnsAAAA, dnsMX, dnsPTR = []string{}, []string{}, []string{}, []string{}

	var wg sync.WaitGroup
	wg.Add(14)
	go func() { defer wg.Done(); vtRes = h.queryVirusTotal(ctx, indType, cleaned) }()
	go func() {
		defer wg.Done()
		if isIP {
			abuseRes = h.queryAbuseIPDB(ctx, cleaned)
		} else {
			abuseRes = providerResult{status: "skipped"}
		}
	}()
	go func() {
		defer wg.Done()
		if isIP {
			ipinfoRes = h.queryIPGeoASN(ctx, cleaned)
		} else {
			ipinfoRes = providerResult{status: "skipped"}
		}
	}()
	go func() {
		defer wg.Done()
		k := "domain"
		if isIP {
			k = "ip"
		}
		urlscanRes = h.queryURLScan(ctx, k, hostTarget)
	}()
	go func() {
		defer wg.Done()
		if h.cfg.OTXAPIKey == "" {
			otxSkip = true
			return
		}
		kind := "domain"
		if isIP {
			if isIPv4 {
				kind = "IPv4"
			} else {
				kind = "IPv6"
			}
		}
		r := h.client.FetchJSON(ctx, http.MethodGet, "https://otx.alienvault.com/api/v1/indicators/"+kind+"/"+url.PathEscape(hostTarget)+"/general", map[string]string{
			"X-OTX-API-KEY": h.cfg.OTXAPIKey, "Accept": "application/json",
		}, nil, &otxData, security.FetchConfig{Timeout: security.DefaultUpstreamTimeout, Authenticated: true})
		otxOK = r.OK
	}()
	go func() {
		defer wg.Done()
		if h.cfg.AbuseCHAuthKey == "" {
			tfSkip = true
			return
		}
		payload, _ := json.Marshal(map[string]any{"query": "search_ioc", "search_term": hostTarget})
		r := h.client.FetchJSON(ctx, http.MethodPost, "https://threatfox-api.abuse.ch/api/v1/", map[string]string{
			"Auth-Key": h.cfg.AbuseCHAuthKey, "Content-Type": "application/json", "Accept": "application/json",
		}, bytes.NewReader(payload), &tfData, security.FetchConfig{Timeout: security.DefaultUpstreamTimeout, Authenticated: true})
		tfOK = r.OK
	}()
	go func() {
		defer wg.Done()
		if h.cfg.AbuseCHAuthKey == "" {
			uhSkip = true
			return
		}
		r := h.client.FetchJSON(ctx, http.MethodPost, "https://urlhaus-api.abuse.ch/v1/host/", map[string]string{
			"Auth-Key": h.cfg.AbuseCHAuthKey, "Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json",
		}, strings.NewReader("host="+url.QueryEscape(hostTarget)), &uhData, security.FetchConfig{Timeout: security.DefaultUpstreamTimeout, Authenticated: true})
		uhOK = r.OK
	}()
	go func() {
		defer wg.Done()
		rdapURL := "https://rdap.org/domain/" + url.PathEscape(firstNonEmpty(rootDomain, hostTarget))
		if isIP {
			rdapURL = "https://rdap.org/ip/" + url.PathEscape(cleaned)
		}
		r := h.client.FetchJSON(ctx, http.MethodGet, rdapURL, map[string]string{"Accept": "application/rdap+json, application/json"}, nil, &rdapData, security.FetchConfig{Timeout: security.DefaultUpstreamTimeout})
		rdapOK = r.OK
	}()
	go func() {
		defer wg.Done()
		if !isIPv4 {
			return
		}
		r := h.client.FetchJSON(ctx, http.MethodGet, "https://internetdb.shodan.io/"+url.PathEscape(cleaned), map[string]string{"Accept": "application/json"}, nil, &shodanData, security.FetchConfig{Timeout: 4500 * time.Millisecond})
		shodanOK = r.OK
	}()
	go func() {
		defer wg.Done()
		if !isIPv4 {
			return
		}
		r := h.client.FetchJSON(ctx, http.MethodGet, "https://api.greynoise.io/v3/community/"+url.PathEscape(cleaned), map[string]string{"Accept": "application/json", "User-Agent": "secnotes-soc-worker/2.0"}, nil, &gnData, security.FetchConfig{Timeout: 4500 * time.Millisecond})
		gnOK, gnStatus = r.OK, r.Status
	}()
	go func() {
		defer wg.Done()
		if isDomainOrURL && security.DomainRegex.MatchString(hostTarget) {
			dnsA = h.dohQuery(ctx, hostTarget, "A")
		}
	}()
	go func() {
		defer wg.Done()
		if isDomainOrURL && security.DomainRegex.MatchString(hostTarget) {
			dnsAAAA = h.dohQuery(ctx, hostTarget, "AAAA")
		}
	}()
	go func() {
		defer wg.Done()
		if isDomainOrURL && security.DomainRegex.MatchString(hostTarget) {
			dnsMX = h.dohQuery(ctx, hostTarget, "MX")
		}
	}()
	go func() {
		defer wg.Done()
		if isIPv4 {
			parts := strings.Split(cleaned, ".")
			rev := fmt.Sprintf("%s.%s.%s.%s.in-addr.arpa", parts[3], parts[2], parts[1], parts[0])
			dnsPTR = h.dohQuery(ctx, rev, "PTR")
		}
	}()
	wg.Wait()

	resolvedIPs := make([]string, 0, len(dnsA))
	for _, ip := range dnsA {
		if security.IsIPv4(ip) && !security.IsPrivateIP(ip) {
			resolvedIPs = append(resolvedIPs, ip)
		}
	}

	var hostShodan, hostRdap, hostGeo map[string]any
	if isDomainOrURL && len(resolvedIPs) > 0 {
		targetIP := resolvedIPs[0]
		var w2 sync.WaitGroup
		w2.Add(3)
		go func() {
			defer wgDummy()
			defer w2.Done()
			var sd map[string]any
			if r := h.client.FetchJSON(ctx, http.MethodGet, "https://internetdb.shodan.io/"+url.PathEscape(targetIP), map[string]string{"Accept": "application/json"}, nil, &sd, security.FetchConfig{Timeout: 3500 * time.Millisecond}); r.OK {
				hostShodan = sd
			}
		}()
		go func() {
			defer w2.Done()
			var rd map[string]any
			if r := h.client.FetchJSON(ctx, http.MethodGet, "https://rdap.org/ip/"+url.PathEscape(targetIP), map[string]string{"Accept": "application/rdap+json, application/json"}, nil, &rd, security.FetchConfig{Timeout: 3500 * time.Millisecond}); r.OK {
				hostRdap = parseRDAPSummary(rd, true)
			}
		}()
		go func() {
			defer w2.Done()
			hostGeo = h.queryIPGeoASN(ctx, targetIP).data
		}()
		w2.Wait()
	}

	sources := []string{}
	degraded := []string{}
	tags := []map[string]string{}
	sourceStatus := map[string]any{
		"virustotal": map[string]any{"name": "VirusTotal", "status": vtRes.status, "note": vtRes.note, "fallbackUrl": vtRes.fallbackURL},
		"urlscan":    map[string]any{"name": "URLScan.io", "status": urlscanRes.status, "note": urlscanRes.note, "fallbackUrl": urlscanRes.fallbackURL},
	}

	if vtRes.status == "ok" && vtRes.data != nil {
		sources = append(sources, "VirusTotal")
	} else if vtRes.status == "rate_limited" {
		degraded = append(degraded, "VirusTotal (429)")
	} else if vtRes.status == "degraded" {
		degraded = append(degraded, "VirusTotal")
	}

	if isIP {
		sourceStatus["abuseipdb"] = map[string]any{"name": "AbuseIPDB", "status": abuseRes.status, "note": abuseRes.note, "fallbackUrl": abuseRes.fallbackURL}
		if abuseRes.status == "ok" && abuseRes.data != nil {
			sources = append(sources, "AbuseIPDB")
		} else if abuseRes.status == "rate_limited" {
			degraded = append(degraded, "AbuseIPDB (429)")
		} else if abuseRes.status == "degraded" {
			degraded = append(degraded, "AbuseIPDB")
		}
	}

	geoInfo := hostGeo
	if isIP {
		geoInfo = ipinfoRes.data
		provName := "IPinfo"
		if geoInfo != nil {
			provName = firstNonEmpty(strFromMap(geoInfo, "provider"), "IPinfo")
		}
		sourceStatus["ipinfo"] = map[string]any{"name": provName, "status": ipinfoRes.status, "note": ipinfoRes.note, "fallbackUrl": ipinfoRes.fallbackURL}
		if geoInfo != nil {
			sources = append(sources, provName)
		} else if ipinfoRes.status == "rate_limited" {
			degraded = append(degraded, "IPinfo (429)")
		}
	} else if geoInfo != nil {
		sources = append(sources, strFromMap(geoInfo, "provider"))
	}

	if urlscanRes.status == "ok" && urlscanRes.data != nil {
		sources = append(sources, "URLScan.io")
	} else if urlscanRes.status == "rate_limited" {
		degraded = append(degraded, "URLScan (429)")
	}

	var rdapInfo map[string]any
	if rdapOK && rdapData != nil {
		rdapInfo = parseRDAPSummary(rdapData, isIP)
		if rdapInfo != nil {
			sources = append(sources, "RDAP")
		}
	} else {
		degraded = append(degraded, "RDAP")
	}

	var otxSummary map[string]any
	otxPopular := false
	if otxOK && otxData != nil {
		sources = append(sources, "AlienVault OTX")
		otxSummary, otxPopular = parseOTXSummary(otxData)
	} else if !otxSkip {
		degraded = append(degraded, "AlienVault OTX")
	}

	tfMatches := []map[string]any{}
	if tfOK && tfData != nil {
		sources = append(sources, "ThreatFox")
		tfMatches = extractThreatFoxMatches(tfData)
	} else if !tfSkip {
		degraded = append(degraded, "ThreatFox")
	}

	var uhSummary map[string]any
	if uhOK && uhData != nil {
		sources = append(sources, "URLhaus")
		rawURLs, _ := uhData["urls"].([]any)
		recent := make([]map[string]any, 0, 6)
		for i, ru := range rawURLs {
			if i >= 6 {
				break
			}
			if um, ok := ru.(map[string]any); ok {
				recent = append(recent, map[string]any{
					"url":       strFromMap(um, "url"),
					"status":    strFromMap(um, "url_status"),
					"threat":    strFromMap(um, "threat"),
					"dateAdded": strFromMap(um, "date_added"),
					"tags":      strSliceCap(um["tags"], 4),
				})
			}
		}
		cnt := intFromMap(uhData, "url_count")
		if cnt == 0 {
			cnt = len(rawURLs)
		}
		uhSummary = map[string]any{
			"status":     strFromMap(uhData, "query_status"),
			"urlCount":   cnt,
			"blacklists": uhData["blacklists"],
			"recentUrls": recent,
		}
	} else if !uhSkip {
		degraded = append(degraded, "URLhaus")
	}

	shodanRaw := hostShodan
	if isIP && shodanOK {
		shodanRaw = shodanData
	}
	var shodanSummary map[string]any
	if shodanRaw != nil {
		shIP := strFromMap(shodanRaw, "ip")
		if shIP == "" {
			if isIP {
				shIP = cleaned
			} else if len(resolvedIPs) > 0 {
				shIP = resolvedIPs[0]
			}
		}
		shodanSummary = map[string]any{
			"ip":        shIP,
			"ports":     anySliceCap(shodanRaw["ports"], 20),
			"vulns":     strSliceCap(shodanRaw["vulns"], 15),
			"tags":      strSliceCap(shodanRaw["tags"], 10),
			"hostnames": strSliceCap(shodanRaw["hostnames"], 8),
			"cpes":      strSliceCap(shodanRaw["cpes"], 8),
		}
		sources = append(sources, "Shodan InternetDB")
	}

	var gnSummary map[string]any
	if isIPv4 && gnOK && gnData != nil {
		sources = append(sources, "GreyNoise")
		gnSummary = map[string]any{
			"noise":          boolFromMap(gnData, "noise"),
			"riot":           boolFromMap(gnData, "riot"),
			"classification": firstNonEmpty(strFromMap(gnData, "classification"), "unknown"),
			"name":           strFromMap(gnData, "name"),
			"lastSeen":       strFromMap(gnData, "last_seen"),
			"message":        strFromMap(gnData, "message"),
			"link":           strFromMap(gnData, "link"),
		}
	} else if isIPv4 && gnStatus == 429 {
		sourceStatus["greynoise"] = map[string]any{"name": "GreyNoise", "status": "rate_limited", "note": safeStatusNote("GreyNoise", 429), "fallbackUrl": "https://viz.greynoise.io/ip/" + url.QueryEscape(cleaned)}
		degraded = append(degraded, "GreyNoise (429)")
	}

	_, popHost := popularDomains[hostTarget]
	_, popRoot := popularDomains[rootDomain]
	isPopular := isDomainOrURL && (popHost || popRoot || otxPopular)
	if isPopular {
		tags = append(tags, map[string]string{"label": "⭐ Popular Site", "tone": "ok", "detail": "Recognized top/allowlisted domain"})
	}
	if gnSummary != nil && boolFromMap(gnSummary, "riot") {
		tags = append(tags, map[string]string{"label": "🟢 Known Benign Service (" + firstNonEmpty(strFromMap(gnSummary, "name"), "GreyNoise RIOT") + ")", "tone": "ok", "detail": "Verified common service"})
	}
	if vtRes.data != nil {
		mal := intFromMap(vtRes.data, "malicious")
		susp := intFromMap(vtRes.data, "suspicious")
		tot := intFromMap(vtRes.data, "totalEngines")
		switch {
		case mal >= 3:
			tags = append(tags, map[string]string{"label": fmt.Sprintf("🔴 VirusTotal %d/%d Malicious", mal, tot), "tone": "danger", "detail": "Flagged malicious by multiple engines"})
		case mal > 0 || susp > 0:
			tags = append(tags, map[string]string{"label": fmt.Sprintf("🟠 VirusTotal %d Mal / %d Susp", mal, susp), "tone": "warn", "detail": "Low-count detection"})
		case tot > 0:
			tags = append(tags, map[string]string{"label": fmt.Sprintf("🟢 VirusTotal 0/%d", tot), "tone": "ok", "detail": "Zero detections"})
		}
	}
	if abuseRes.data != nil {
		sc := intFromMap(abuseRes.data, "confidenceScore")
		reps := intFromMap(abuseRes.data, "totalReports")
		switch {
		case sc >= 50:
			tags = append(tags, map[string]string{"label": fmt.Sprintf("🔴 AbuseIPDB %d%% (%d reports)", sc, reps), "tone": "danger", "detail": "Multiple abuse reports"})
		case sc >= 10 || reps > 0:
			tags = append(tags, map[string]string{"label": fmt.Sprintf("🟠 AbuseIPDB %d%% (%d reports)", sc, reps), "tone": "warn", "detail": "Recent reports"})
		default:
			tags = append(tags, map[string]string{"label": "🟢 AbuseIPDB 0% Clean", "tone": "ok", "detail": "No recent abuse reports (90d)"})
		}
		if boolFromMap(abuseRes.data, "isTor") {
			tags = append(tags, map[string]string{"label": "🧅 Tor Exit Node (AbuseIPDB)", "tone": "warn", "detail": "Tor infrastructure"})
		}
	}
	if len(tfMatches) > 0 {
		tags = append(tags, map[string]string{"label": "🔴 ThreatFox Match (" + firstNonEmpty(strFromMap(tfMatches[0], "malware"), "Malware IOC") + ")", "tone": "danger", "detail": fmt.Sprintf("%d active IOC record(s)", len(tfMatches))})
	}
	if uhSummary != nil && intFromMap(uhSummary, "urlCount") > 0 {
		tags = append(tags, map[string]string{"label": fmt.Sprintf("🔴 URLhaus (%d Malicious URLs)", intFromMap(uhSummary, "urlCount")), "tone": "danger", "detail": "Host seen serving malware"})
	}
	if urlscanRes.data != nil && intFromMap(urlscanRes.data, "maliciousCount") > 0 {
		tags = append(tags, map[string]string{"label": fmt.Sprintf("🔴 URLScan (%d Malicious Scans)", intFromMap(urlscanRes.data, "maliciousCount")), "tone": "danger", "detail": "Malicious verdict(s) on URLScan"})
	}
	if otxSummary != nil && intFromMap(otxSummary, "pulseCount") > 0 && !isPopular && (gnSummary == nil || !boolFromMap(gnSummary, "riot")) {
		pc := intFromMap(otxSummary, "pulseCount")
		tone, icon := "warn", "🟠"
		if pc >= 5 {
			tone, icon = "danger", "🔴"
		}
		tags = append(tags, map[string]string{"label": fmt.Sprintf("%s OTX (%d Pulses)", icon, pc), "tone": tone, "detail": "Referenced in OTX pulses"})
	}
	if cc := strings.ToUpper(firstNonEmpty(
		strFromMap(geoInfo, "country"),
		strFromMap(abuseRes.data, "countryCode"),
		strFromMap(vtRes.data, "country"),
		strFromMap(otxSummary, "country"),
		strFromMap(rdapInfo, "country"),
		strFromMap(hostRdap, "country"),
	)); cc != "" {
		city := strFromMap(geoInfo, "city")
		lbl := countryFlag(cc) + " "
		if city != "" {
			lbl += city + ", "
		}
		lbl += cc
		tags = append(tags, map[string]string{"label": strings.TrimSpace(lbl), "tone": "cyan", "detail": "Geo / ASN"})
	}
	if !hasAlertTag(tags) && len(sources) > 0 {
		tags = append([]map[string]string{{"label": "✅ No Active Threat Hits", "tone": "ok", "detail": "Clean across queried threat intel feeds"}}, tags...)
	}

	return http.StatusOK, map[string]any{
		"query":         cleaned,
		"type":          indType,
		"hostname":      hostTarget,
		"rootDomain":    rootDomain,
		"tags":          tags,
		"sources":       sources,
		"degraded":      degraded,
		"sourceStatus":  sourceStatus,
		"externalLinks": extLinks,
		"virustotal":    nilIfEmpty(vtRes.data),
		"abuseipdb":     nilIfEmpty(abuseRes.data),
		"ipinfo":        nilIfEmpty(geoInfo),
		"urlscan":       nilIfEmpty(urlscanRes.data),
		"dns": map[string]any{
			"a":    resolvedIPs,
			"aaaa": sliceCap(dnsAAAA, 6),
			"mx":   sliceCap(dnsMX, 6),
			"ptr":  sliceCap(dnsPTR, 6),
		},
		"rdap":      nilIfEmpty(rdapInfo),
		"hostRdap":  nilIfEmpty(hostRdap),
		"otx":       nilIfEmpty(otxSummary),
		"threatfox": tfMatches,
		"urlhaus":   nilIfEmpty(uhSummary),
		"shodan":    nilIfEmpty(shodanSummary),
		"greynoise": nilIfEmpty(gnSummary),
	}
}

// ============================================================================
// Certificate Transparency, Security Headers & Lookalike Recon (/api/certs)
// ============================================================================

type lookalikeCandidate struct {
	domain string
	kind   string
}

func generateLookalikeCandidates(rootDomain string) []lookalikeCandidate {
	parts := strings.Split(strings.ToLower(rootDomain), ".")
	if len(parts) < 2 {
		return []lookalikeCandidate{}
	}
	label := parts[0]
	tld := strings.Join(parts[1:], ".")
	if len(label) < 3 || len(label) > 40 {
		return []lookalikeCandidate{}
	}
	seen := map[string]struct{}{}
	out := []lookalikeCandidate{}
	add := func(dom, kind string) {
		if len(out) >= 24 {
			return
		}
		clean := strings.ToLower(dom)
		if clean == rootDomain || !security.IsValidPublicDomain(clean) {
			return
		}
		key := clean + "|" + kind
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		out = append(out, lookalikeCandidate{domain: clean, kind: kind})
	}
	for _, kw := range []string{"login", "secure", "verify", "portal", "mail", "support", "auth", "account"} {
		add(label+"-"+kw+"."+tld, "Phish keyword")
		add(kw+"-"+label+"."+tld, "Phish keyword")
	}
	for _, alt := range []string{"com", "net", "org", "co", "io", "xyz", "top", "online", "co.nz", "com.au"} {
		if alt != tld {
			add(label+"."+alt, "Alt TLD")
		}
	}
	if len(label) >= 4 {
		mid := len(label) / 2
		add(label[:mid-1]+string(label[mid])+string(label[mid-1])+label[mid+1:]+"."+tld, "Typo (swap)")
		add(label[:mid]+label[mid+1:]+"."+tld, "Typo (omission)")
	}
	if strings.Contains(label, "o") {
		add(strings.Replace(label, "o", "0", 1)+"."+tld, "Lookalike (o→0)")
	}
	if strings.Contains(label, "l") {
		add(strings.Replace(label, "l", "1", 1)+"."+tld, "Lookalike (l→1)")
	}
	return out
}

// HandleCertRecon implements /api/certs?domain=<domain>.
func (h *Handler) HandleCertRecon(ctx context.Context, rawDomain string) (int, map[string]any) {
	cleaned := strings.TrimSpace(rawDomain)
	cleaned = hxxpsRe.ReplaceAllString(cleaned, "")
	cleaned = hxxpRe.ReplaceAllString(cleaned, "")
	cleaned = schemeRe.ReplaceAllString(cleaned, "")
	cleaned = strings.ReplaceAll(cleaned, "[.]", ".")
	cleaned = strings.Split(cleaned, "/")[0]
	cleaned = portSuffixRe.ReplaceAllString(cleaned, "")
	cleaned = strings.TrimSuffix(strings.ToLower(cleaned), ".")

	if !security.IsValidPublicDomain(cleaned) {
		return http.StatusBadRequest, map[string]any{
			"error": "Enter a valid public domain name (e.g. microsoft.com or ncsc.govt.nz).",
		}
	}

	rootDomain := getRegistrableDomain(cleaned)
	candidates := generateLookalikeCandidates(rootDomain)

	var (
		crtRows  []map[string]any
		crtOK    bool
		hdrRes   security.FetchResult
		liveLook []map[string]any
	)
	liveLook = []map[string]any{}

	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		r := h.client.FetchJSON(ctx, http.MethodGet, "https://crt.sh/?q=%25."+url.QueryEscape(rootDomain)+"&output=json", map[string]string{
			"Accept": "application/json", "User-Agent": "secnotes-cert-recon/2.0",
		}, nil, &crtRows, security.FetchConfig{Timeout: 7500 * time.Millisecond, MaxBytes: 4 * 1024 * 1024})
		crtOK = r.OK && len(crtRows) > 0
		if !crtOK {
			crtRows = nil
			fb := h.client.FetchJSON(ctx, http.MethodGet, "https://crt.sh/?q="+url.QueryEscape(rootDomain)+"&output=json", map[string]string{
				"Accept": "application/json", "User-Agent": "secnotes-cert-recon/2.0",
			}, nil, &crtRows, security.FetchConfig{Timeout: 6500 * time.Millisecond, MaxBytes: 4 * 1024 * 1024})
			crtOK = fb.OK
		}
	}()
	go func() {
		defer wg.Done()
		hdrRes = h.client.Fetch(ctx, http.MethodGet, "https://"+cleaned+"/", map[string]string{
			"User-Agent": "secnotes-cert-recon/2.0",
		}, nil, security.FetchConfig{
			Timeout:           5 * time.Second,
			Authenticated:     false,
			PublicDomainProbe: true,
			MaxBytes:          4096,
		})
	}()
	go func() {
		defer wg.Done()
		var mu sync.Mutex
		var lwg sync.WaitGroup
		sem := make(chan struct{}, 6)
		for _, c := range candidates {
			lwg.Add(1)
			go func(cand lookalikeCandidate) {
				defer lwg.Done()
				select {
				case sem <- struct{}{}:
					defer func() { <-sem }()
				case <-ctx.Done():
					return
				}
				a := h.dohQuery(ctx, cand.domain, "A")
				mx := h.dohQuery(ctx, cand.domain, "MX")
				if len(a) == 0 && len(mx) == 0 {
					return
				}
				mu.Lock()
				liveLook = append(liveLook, map[string]any{
					"domain": cand.domain,
					"kind":   cand.kind,
					"ips":    sliceCap(a, 4),
					"hasMx":  len(mx) > 0,
					"mx":     sliceCap(mx, 2),
				})
				mu.Unlock()
			}(c)
		}
		lwg.Wait()
	}()
	wg.Wait()

	sources := []string{}
	degraded := []string{}
	subdomains := map[string]struct{}{}
	issuers := map[string]struct{}{}
	recentCerts := []map[string]string{}
	totalCerts := 0

	if crtOK {
		sources = append(sources, "crt.sh (CT Logs)")
		totalCerts = len(crtRows)
		seenCert := map[string]struct{}{}
		for _, row := range crtRows {
			issuer := strFromMap(row, "issuer_name")
			if issuer != "" {
				if m := issuerOrgRe.FindStringSubmatch(issuer); len(m) > 1 {
					issuers[strings.TrimSpace(m[1])] = struct{}{}
				} else {
					issuers[truncateStr(issuer, 50)] = struct{}{}
				}
			}
			names := strings.FieldsFunc(strFromMap(row, "name_value"), func(r rune) bool { return r == '\r' || r == '\n' })
			for _, n := range names {
				cleanName := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(n)), "*.")
				if strings.HasSuffix(cleanName, rootDomain) && security.DomainRegex.MatchString(cleanName) {
					subdomains[cleanName] = struct{}{}
				}
			}
			cn := strFromMap(row, "common_name")
			if cn == "" && len(names) > 0 {
				cn = strings.TrimSpace(names[0])
			}
			nb := truncateStr(strFromMap(row, "not_before"), 10)
			na := truncateStr(strFromMap(row, "not_after"), 10)
			ck := cn + "|" + nb + "|" + na
			if len(recentCerts) < 15 {
				if _, dup := seenCert[ck]; !dup {
					seenCert[ck] = struct{}{}
					shortIss := truncateStr(issuer, 45)
					if m := issuerOrgRe.FindStringSubmatch(issuer); len(m) > 1 {
						shortIss = strings.TrimSpace(m[1])
					}
					recentCerts = append(recentCerts, map[string]string{
						"commonName": cn,
						"issuer":     shortIss,
						"notBefore":  nb,
						"notAfter":   na,
					})
				}
			}
		}
	} else {
		degraded = append(degraded, "crt.sh (rate-limited or slow)")
	}

	var secHeaders map[string]any
	if hdrRes.OK && hdrRes.Headers != nil {
		sources = append(sources, "HTTPS Security Headers")
		get := func(k string) string { return hdrRes.Headers.Get(k) }
		secHeaders = map[string]any{
			"ok":        true,
			"status":    hdrRes.Status,
			"finalUrl":  "https://" + cleaned + "/",
			"server":    get("Server"),
			"poweredBy": get("X-Powered-By"),
			"checks": []map[string]any{
				{"name": "Strict-Transport-Security (HSTS)", "value": get("Strict-Transport-Security"), "present": get("Strict-Transport-Security") != ""},
				{"name": "Content-Security-Policy (CSP)", "value": truncateStr(get("Content-Security-Policy"), 180), "present": get("Content-Security-Policy") != ""},
				{"name": "X-Frame-Options", "value": get("X-Frame-Options"), "present": get("X-Frame-Options") != ""},
				{"name": "X-Content-Type-Options", "value": get("X-Content-Type-Options"), "present": get("X-Content-Type-Options") != ""},
				{"name": "Referrer-Policy", "value": get("Referrer-Policy"), "present": get("Referrer-Policy") != ""},
				{"name": "Permissions-Policy", "value": truncateStr(get("Permissions-Policy"), 140), "present": get("Permissions-Policy") != ""},
			},
		}
	} else {
		degraded = append(degraded, "HTTPS Probe")
	}

	sources = append(sources, "Cloudflare DoH (Lookalikes)")

	return http.StatusOK, map[string]any{
		"domain":     cleaned,
		"rootDomain": rootDomain,
		"sources":    sources,
		"degraded":   degraded,
		"ct": map[string]any{
			"totalCerts":  totalCerts,
			"subdomains":  sortedCap(subdomains, 80),
			"issuers":     sortedCap(issuers, 10),
			"recentCerts": recentCerts,
		},
		"securityHeaders": nilIfEmpty(secHeaders),
		"lookalikes": map[string]any{
			"checkedCount": len(candidates),
			"live":         liveLook,
		},
	}
}

// ============================================================================
// Small Utility Helpers
// ============================================================================

func wgDummy() {}

func extractThreatFoxMatches(data map[string]any) []map[string]any {
	raw, _ := data["data"].([]any)
	out := make([]map[string]any, 0, 8)
	for i, item := range raw {
		if i >= 8 {
			break
		}
		row, ok := item.(map[string]any)
		if !ok {
			continue
		}
		out = append(out, map[string]any{
			"ioc":        strFromMap(row, "ioc"),
			"malware":    firstNonEmpty(strFromMap(row, "malware_printable"), strFromMap(row, "malware")),
			"threatType": strFromMap(row, "threat_type"),
			"confidence": row["confidence_level"],
			"firstSeen":  strFromMap(row, "first_seen"),
			"tags":       strSliceCap(row["tags"], 4),
		})
	}
	return out
}

func parseOTXSummary(data map[string]any) (map[string]any, bool) {
	pi, _ := data["pulse_info"].(map[string]any)
	pulseCount := intFromMap(pi, "count")
	pulses := []map[string]any{}
	if rawP, ok := pi["pulses"].([]any); ok {
		for i, rp := range rawP {
			if i >= 6 {
				break
			}
			if pm, ok := rp.(map[string]any); ok {
				pulses = append(pulses, map[string]any{
					"name":     strFromMap(pm, "name"),
					"tags":     strSliceCap(pm["tags"], 5),
					"modified": strFromMap(pm, "modified"),
				})
			}
		}
	}
	vals := []string{}
	popular := false
	if rawV, ok := data["validation"].([]any); ok {
		for _, rv := range rawV {
			vm, ok := rv.(map[string]any)
			if !ok {
				continue
			}
			combo := strFromMap(vm, "source") + " " + strFromMap(vm, "name") + " " + strFromMap(vm, "message")
			if popularValRe.MatchString(combo) {
				popular = true
			}
			if lbl := firstNonEmpty(strFromMap(vm, "name"), strFromMap(vm, "source")); lbl != "" && len(vals) < 4 {
				vals = append(vals, lbl)
			}
		}
	}
	return map[string]any{
		"pulseCount":  pulseCount,
		"country":     strFromMap(data, "country_code"),
		"countryName": strFromMap(data, "country_name"),
		"asn":         strFromMap(data, "asn"),
		"reputation":  data["reputation"],
		"validations": vals,
		"pulses":      pulses,
	}, popular
}

func mergeSet(dst, src map[string]struct{}) {
	for k := range src {
		dst[k] = struct{}{}
	}
}

func sortedCap(set map[string]struct{}, maxLen int) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	if len(out) > maxLen {
		out = out[:maxLen]
	}
	return out
}

func sliceCap(in []string, maxLen int) []string {
	if in == nil {
		return []string{}
	}
	if len(in) > maxLen {
		return in[:maxLen]
	}
	return in
}

func anySliceCap(v any, maxLen int) []any {
	raw, ok := v.([]any)
	if !ok {
		return []any{}
	}
	if len(raw) > maxLen {
		return raw[:maxLen]
	}
	return raw
}

func strSliceCap(v any, maxLen int) []string {
	raw, ok := v.([]any)
	if !ok {
		return []string{}
	}
	out := make([]string, 0, min(len(raw), maxLen))
	for _, item := range raw {
		if len(out) >= maxLen {
			break
		}
		if s, ok := item.(string); ok && s != "" {
			out = append(out, s)
		}
	}
	return out
}

func uniqueMapStringVals(v any, maxLen int) []string {
	m, ok := v.(map[string]any)
	if !ok {
		return []string{}
	}
	seen := map[string]struct{}{}
	for _, raw := range m {
		if s, ok := raw.(string); ok && s != "" {
			seen[s] = struct{}{}
		}
	}
	return sortedCap(seen, maxLen)
}

func strFromMap(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	if s, ok := m[key].(string); ok {
		return s
	}
	return ""
}

func intFromMap(m map[string]any, key string) int {
	if m == nil {
		return 0
	}
	switch v := m[key].(type) {
	case float64:
		return int(v)
	case int:
		return v
	default:
		return 0
	}
}

func int64FromMap(m map[string]any, key string) int64 {
	if m == nil {
		return 0
	}
	switch v := m[key].(type) {
	case float64:
		return int64(v)
	case int64:
		return v
	case int:
		return int64(v)
	default:
		return 0
	}
}

func boolFromMap(m map[string]any, key string) bool {
	if m == nil {
		return false
	}
	b, _ := m[key].(bool)
	return b
}

func anyName(v any, k1, k2 string) string {
	if s, ok := v.(string); ok {
		return strings.TrimSpace(s)
	}
	if m, ok := v.(map[string]any); ok {
		return strings.TrimSpace(firstNonEmpty(strFromMap(m, k1), strFromMap(m, k2)))
	}
	return ""
}

func hasAlertTag(tags []map[string]string) bool {
	for _, t := range tags {
		if t["tone"] == "danger" || t["tone"] == "warn" {
			return true
		}
	}
	return false
}

func nilIfEmpty(m map[string]any) any {
	if m == nil {
		return nil
	}
	return m
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func truncateStr(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}
