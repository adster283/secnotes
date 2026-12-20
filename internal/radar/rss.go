package radar

import (
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/adster283/secnotes-2.0/internal/cache"
	"github.com/adster283/secnotes-2.0/internal/classify"
	"github.com/adster283/secnotes-2.0/internal/security"
)

var rssSilencePackTerms = map[string][]string{
	"soho-routers":              {"tenda", "totolink", "toto-link", "d-link", "tp-link", "netgear", "linksys", "draytek", "wavlink", "trendnet", "lb-link", "cudy", "mercusys", "hikvision", "dahua", "asus router", "asuswrt", "belkin", "edimax", "reolink", "foscam", "ip camera", "smart home"},
	"soho-routers:tenda":        {"tenda"},
	"soho-routers:totolink":     {"totolink", "toto-link"},
	"soho-routers:dlink":        {"d-link"},
	"soho-routers:tplink":       {"tp-link", "mercusys"},
	"soho-routers:netgear":      {"netgear"},
	"soho-routers:linksys":      {"linksys", "belkin"},
	"soho-routers:draytek":      {"draytek"},
	"soho-routers:cameras":      {"hikvision", "dahua", "reolink", "foscam", "ip camera", "smart home"},
	"soho-routers:other-soho":   {"wavlink", "trendnet", "lb-link", "cudy", "edimax", "asus router", "asuswrt"},
	"cms-plugins":               {"wordpress", "elementor", "woocommerce", "drupal", "joomla", "magento", "prestashop", "typo3", "craft cms", "moodle", "phpbb", "mediawiki", "wp-content", "wordpress plugin", "opencart", "ghost cms", "concrete cms", "strapi"},
	"cms-plugins:wordpress":     {"wordpress", "elementor", "woocommerce", "wp-content", "wordpress plugin"},
	"cms-plugins:drupal":        {"drupal"},
	"cms-plugins:joomla":        {"joomla"},
	"cms-plugins:magento":       {"magento"},
	"cms-plugins:prestashop":    {"prestashop", "opencart"},
	"cms-plugins:typo3":         {"typo3"},
	"cms-plugins:moodle":        {"moodle"},
	"cms-plugins:other-cms":     {"craft cms", "strapi", "ghost cms", "concrete cms", "phpbb", "mediawiki"},
	"niche-php":                 {"code-projects", "sourcecodester", "phpgurukul", "campcodes", "kashipara", "1000 projects", "oretnom23", "itsourcecode", "phpmaker", "thinkphp", "jeecg", "ruoyi", "yonyou", "weaver e-cology", "seeyon", "school management", "hospital management", "dolibarr", "glpi", "osticket", "liferay", "matomo", "owncloud", "nextcloud"},
	"niche-php:student-php":     {"code-projects", "sourcecodester", "phpgurukul", "campcodes", "kashipara", "1000 projects", "oretnom23", "itsourcecode", "phpmaker", "school management", "hospital management"},
	"niche-php:cn-oa":           {"thinkphp", "jeecg", "ruoyi", "yonyou", "weaver e-cology", "seeyon"},
	"niche-php:dolibarr":        {"dolibarr"},
	"niche-php:glpi":            {"glpi"},
	"niche-php:osticket":        {"osticket"},
	"niche-php:nextcloud":       {"nextcloud", "owncloud"},
	"niche-php:liferay":         {"liferay", "matomo"},
	"browsers-mobile":           {"google chrome", "chromium", "mozilla firefox", "microsoft edge", "apple safari", "webkit", "android", "ipados", "macos", "xiaomi", "qualcomm", "mediatek", "samsung mobile", "huawei", "opera browser", "brave browser"},
	"browsers-mobile:chrome":    {"google chrome", "chromium"},
	"browsers-mobile:firefox":   {"mozilla firefox"},
	"browsers-mobile:edge":      {"microsoft edge"},
	"browsers-mobile:safari":    {"apple safari", "webkit"},
	"browsers-mobile:android":   {"android"},
	"browsers-mobile:apple-os":  {"ipados", "macos"},
	"browsers-mobile:mobile-hw": {"xiaomi", "qualcomm", "mediatek", "samsung mobile", "huawei", "opera browser", "brave browser"},
	"ot-industrial":             {"cisa ics", "icsa-", "icsma-", "scada", "siemens", "schneider electric", "rockwell automation", "allen-bradley", "honeywell", "mitsubishi electric", "yokogawa", "advantech", "moxa", "delta electronics", "hitachi energy", "omron", "emerson", "ge vernova", "beckhoff", "wago", "phoenix contact", "philips healthcare", "ge healthcare", "baxter", "medtronic"},
	"ot-industrial:siemens":     {"siemens"},
	"ot-industrial:schneider":   {"schneider electric"},
	"ot-industrial:rockwell":    {"rockwell automation", "allen-bradley"},
	"ot-industrial:honeywell":   {"honeywell"},
	"ot-industrial:mitsubishi":  {"mitsubishi electric", "yokogawa"},
	"ot-industrial:advantech":   {"advantech", "moxa"},
	"ot-industrial:healthcare":  {"icsma-", "philips healthcare", "ge healthcare", "baxter", "medtronic"},
	"ot-industrial:other-ics":   {"cisa ics", "icsa-", "scada", "delta electronics", "hitachi energy", "omron", "emerson", "ge vernova", "beckhoff", "wago", "phoenix contact"},
	"dev-packages":              {"pysec-", "rustsec-", "pypi", "rubygems", "packagist", "crates.io", "cargo", "nuget", "npm package", "python package", "rustsec"},
	"dev-packages:pypi":         {"pysec-", "pypi", "python package"},
	"dev-packages:npm":          {"npm package"},
	"dev-packages:rust":         {"rustsec-", "rustsec", "crates.io", "cargo"},
	"dev-packages:ruby":         {"rubygems"},
	"dev-packages:packagist":    {"packagist"},
	"dev-packages:nuget":        {"nuget"},
	"nas-printers":              {"qnap", "synology", "asustor", "terramaster", "wd my cloud", "western digital", "buffalo nas", "hp printer", "laserjet", "canon printer", "brother printer", "xerox", "ricoh", "lexmark", "kyocera", "konica minolta", "epson"},
	"nas-printers:qnap":         {"qnap"},
	"nas-printers:synology":     {"synology"},
	"nas-printers:other-nas":    {"asustor", "terramaster", "wd my cloud", "western digital", "buffalo nas"},
	"nas-printers:printers":     {"hp printer", "laserjet", "canon printer", "brother printer", "xerox", "ricoh", "lexmark", "kyocera", "konica minolta", "epson"},
	"linux-distros":             {"ubuntu usn", "usn-", "debian dsa", "dsa-", "red hat rhsa", "rhsa-", "canonical", "suse linux", "fedora", "alpine linux"},
	"linux-distros:ubuntu":      {"ubuntu usn", "usn-", "canonical"},
	"linux-distros:debian":      {"debian dsa", "dsa-"},
	"linux-distros:redhat":      {"red hat rhsa", "rhsa-"},
	"linux-distros:suse":        {"suse linux"},
	"linux-distros:fedora":      {"fedora"},
	"linux-distros:alpine":      {"alpine linux"},
}

type silenceConfig struct {
	P  []string `json:"p"`
	V  []string `json:"v"`
	PR []string `json:"pr"`
	C  []string `json:"c"`
}

func decodeSilenceParam(tok string) silenceConfig {
	if tok == "" || len(tok) > 4096 {
		return silenceConfig{}
	}
	raw, err := base64.RawURLEncoding.DecodeString(tok)
	if err != nil {
		// Fallback for padded base64url strings.
		raw, err = base64.URLEncoding.DecodeString(tok)
		if err != nil {
			return silenceConfig{}
		}
	}
	var cfg silenceConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return silenceConfig{}
	}
	return cfg
}

func escapeXML(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// HandleCuratedRSS renders the filtered RSS 2.0 feed for GET /api/rss.
func (m *Manager) HandleCuratedRSS(w http.ResponseWriter, r *http.Request, allowedOrigins map[string]struct{}, trustProxy bool) {
	origin := security.RequestOrigin(r, trustProxy)
	snap := m.GetSnapshot(r.Context())
	q := r.URL.Query()

	cfg := decodeSilenceParam(q.Get("silence"))
	minCvss := 9.5
	if raw := strings.TrimSpace(q.Get("minCvss")); raw != "" {
		if v, err := strconv.ParseFloat(raw, 64); err == nil {
			if v < 0 {
				v = 0
			} else if v > 10 {
				v = 10
			}
			minCvss = v
		}
	}

	includeRaw := strings.ToLower(q.Get("include"))
	if includeRaw == "" {
		includeRaw = "kev,vendor,cert,cve"
	}
	allowedKinds := make(map[string]struct{})
	for _, part := range strings.Split(includeRaw, ",") {
		p := strings.TrimSpace(part)
		if p != "" {
			allowedKinds[p] = struct{}{}
		}
	}
	if _, all := allowedKinds["all"]; all || len(allowedKinds) == 0 {
		allowedKinds = map[string]struct{}{"kev": {}, "vendor": {}, "cert": {}, "cve": {}}
	}

	hideUntagged := false
	var packTerms []string
	for _, pid := range cfg.P {
		key := strings.TrimSpace(pid)
		if key == "untagged" {
			hideUntagged = true
			continue
		}
		if terms, ok := rssSilencePackTerms[key]; ok {
			packTerms = append(packTerms, terms...)
		}
	}

	hiddenCVEs := make(map[string]struct{}, len(cfg.C))
	for _, c := range cfg.C {
		u := strings.ToUpper(strings.TrimSpace(c))
		if u != "" {
			hiddenCVEs[u] = struct{}{}
		}
	}

	type labelMatch struct {
		slug string
		low  string
	}
	hiddenVendors := make([]labelMatch, 0, len(cfg.V))
	for _, v := range cfg.V {
		tr := strings.TrimSpace(v)
		slug := classify.NormSlug(tr)
		if slug != "" {
			hiddenVendors = append(hiddenVendors, labelMatch{slug: slug, low: strings.ToLower(tr)})
		}
	}
	hiddenProducts := make([]labelMatch, 0, len(cfg.PR))
	for _, pr := range cfg.PR {
		tr := strings.TrimSpace(pr)
		slug := classify.NormSlug(tr)
		if slug != "" {
			hiddenProducts = append(hiddenProducts, labelMatch{slug: slug, low: strings.ToLower(tr)})
		}
	}

	filtered := make([]UnifiedItem, 0, 60)
	for _, it := range snap.Items {
		if it.ID == "" {
			continue
		}
		kind := it.Kind
		if kind == "" {
			kind = "cve"
		}
		if _, ok := allowedKinds[kind]; !ok {
			continue
		}
		if kind == "cve" && it.CVSSScore < minCvss {
			continue
		}
		if hideUntagged && strings.TrimSpace(it.Vendor) == "" && strings.TrimSpace(it.Product) == "" {
			continue
		}
		upperID := strings.ToUpper(it.ID)
		if _, hidden := hiddenCVEs[upperID]; hidden {
			continue
		}
		hay := strings.ToLower(strings.Join([]string{it.Vendor, it.Product, it.Source, it.Title, it.Summary, upperID}, " "))
		skip := false
		for _, term := range packTerms {
			if strings.Contains(hay, term) {
				skip = true
				break
			}
		}
		if skip {
			continue
		}
		ivk := classify.NormSlug(it.Vendor)
		for _, hv := range hiddenVendors {
			if ivk != "" && (ivk == hv.slug || strings.Contains(ivk, hv.slug) || strings.Contains(hv.slug, ivk)) {
				skip = true
				break
			}
			if len(hv.low) >= 3 && strings.Contains(hay, hv.low) {
				skip = true
				break
			}
		}
		if skip {
			continue
		}
		ipk := classify.NormSlug(it.Product)
		for _, hp := range hiddenProducts {
			if ipk != "" && (ipk == hp.slug || strings.Contains(ipk, hp.slug)) {
				skip = true
				break
			}
			if len(hp.low) >= 3 && strings.Contains(hay, hp.low) {
				skip = true
				break
			}
		}
		if skip {
			continue
		}
		filtered = append(filtered, it)
		if len(filtered) >= 60 {
			break
		}
	}

	var ruleBits []string
	if len(cfg.P) > 0 {
		ruleBits = append(ruleBits, pluralize(len(cfg.P), "silence pack"))
	}
	if len(cfg.V) > 0 {
		ruleBits = append(ruleBits, pluralize(len(cfg.V), "silenced vendor"))
	}
	if len(cfg.PR) > 0 {
		ruleBits = append(ruleBits, pluralize(len(cfg.PR), "product"))
	}
	feedDesc := fmt.Sprintf("Live secnotes Threat Radar RSS (KEV, Vendor PSIRTs, National CERTs & CVSS >= %.1f).", minCvss)
	if len(ruleBits) > 0 {
		feedDesc = fmt.Sprintf("Curated secnotes Threat Radar RSS (CVSS >= %.1f, applying %s).", minCvss, strings.Join(ruleBits, ", "))
	}

	lastBuild := time.Now().UTC()
	if snap.GeneratedAt != "" {
		if t, err := time.Parse(time.RFC3339Nano, snap.GeneratedAt); err == nil {
			lastBuild = t.UTC()
		}
	}
	lastBuildStr := lastBuild.Format(http.TimeFormat)

	var itemsBuf strings.Builder
	for _, it := range filtered {
		pubStr := lastBuildStr
		if t, err := time.Parse(time.RFC3339Nano, it.PublishedAt); err == nil {
			pubStr = t.UTC().Format(http.TimeFormat)
		}
		var meta []string
		if it.Source != "" {
			meta = append(meta, "Source: "+it.Source)
		}
		if it.Vendor != "" {
			v := "Vendor: " + it.Vendor
			if it.Product != "" {
				v += " / " + it.Product
			}
			meta = append(meta, v)
		}
		if it.CVSSScore > 0 {
			meta = append(meta, fmt.Sprintf("CVSS: %.1f", it.CVSSScore))
		}
		if it.InKEV {
			meta = append(meta, "Actively Exploited (KEV)")
		}
		desc := firstNonEmpty(it.Summary, it.Title)
		if len(meta) > 0 {
			desc = "[" + strings.Join(meta, " · ") + "] " + desc
		}
		link := firstNonEmpty(it.URL, origin+"/")
		datePart := it.PublishedAt
		if len(datePart) > 10 {
			datePart = datePart[:10]
		}
		guid := fmt.Sprintf("secnotes:%s:%s:%s", it.Kind, it.ID, datePart)

		var cats strings.Builder
		catCount := 0
		for _, c := range []string{it.Kind, it.Source, it.Vendor} {
			if c != "" && catCount < 3 {
				cats.WriteString("<category>")
				cats.WriteString(escapeXML(c))
				cats.WriteString("</category>")
				catCount++
			}
		}

		itemsBuf.WriteString("    <item>\n")
		itemsBuf.WriteString("      <title>" + escapeXML(firstNonEmpty(it.Title, it.ID)) + "</title>\n")
		itemsBuf.WriteString("      <link>" + escapeXML(link) + "</link>\n")
		itemsBuf.WriteString("      <guid isPermaLink=\"false\">" + escapeXML(guid) + "</guid>\n")
		itemsBuf.WriteString("      <pubDate>" + escapeXML(pubStr) + "</pubDate>\n")
		itemsBuf.WriteString("      " + cats.String() + "\n")
		itemsBuf.WriteString("      <description>" + escapeXML(desc) + "</description>\n")
		itemsBuf.WriteString("    </item>\n")
	}

	selfURL := origin + r.URL.RequestURI()
	rssXML := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom">
  <channel>
    <title>secnotes — Curated SOC Threat Radar</title>
    <link>%s</link>
    <atom:link href="%s" rel="self" type="application/rss+xml" />
    <description>%s</description>
    <language>en-us</language>
    <lastBuildDate>%s</lastBuildDate>
    <ttl>30</ttl>
%s  </channel>
</rss>`, escapeXML(origin+"/"), escapeXML(selfURL), escapeXML(feedDesc), escapeXML(lastBuildStr), itemsBuf.String())

	cc := fmt.Sprintf("public, max-age=%d", int(cache.TTLRSSXML/time.Second))
	security.WriteSecurityHeaders(w, r, cc, map[string]string{
		"Content-Type": "application/rss+xml; charset=utf-8",
	}, allowedOrigins, trustProxy)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(rssXML))
}

func pluralize(n int, singular string) string {
	if n == 1 {
		return fmt.Sprintf("1 %s", singular)
	}
	return fmt.Sprintf("%d %ss", n, singular)
}
