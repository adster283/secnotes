package radar

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/adster283/secnotes-2.0/internal/classify"
	"github.com/adster283/secnotes-2.0/internal/security"
)

const (
	maxFeedBytes   = 262144           // 256 KB cap matching worker/radar-cron.js
	maxKEVBytes    = 10 * 1024 * 1024 // 10 MB cap for CISA KEV catalog
	RefreshEvery   = 30 * time.Minute
	maxKEVItems    = 120
	maxCritItems   = 120
	maxAlertItems  = 80
	maxNewsItems   = 24
	maxBreachItems = 15
	maxUnified     = 150
)

// FeedDef defines a vendor PSIRT, CERT, or security news RSS/Atom feed.
type FeedDef struct {
	ID       string
	Source   string
	Kind     string // vendor | cert | news | breach | advisory
	URL      string
	Vendor   string
	Category string
}

// VendorCertFeeds matches worker/radar-cron.js VENDOR_CERT_FEEDS (26 feeds).
var VendorCertFeeds = []FeedDef{
	{ID: "cisco", Source: "Cisco", Kind: "vendor", URL: "https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml", Vendor: "Cisco"},
	{ID: "fortinet", Source: "Fortinet", Kind: "vendor", URL: "https://filestore.fortinet.com/fortiguard/rss/ir.xml", Vendor: "Fortinet"},
	{ID: "paloalto", Source: "Palo Alto", Kind: "vendor", URL: "https://security.paloaltonetworks.com/rss.xml", Vendor: "Palo Alto Networks"},
	{ID: "sonicwall", Source: "SonicWall", Kind: "vendor", URL: "https://psirtapi.global.sonicwall.com/api/v1/feed/rss.xml", Vendor: "SonicWall"},
	{ID: "juniper", Source: "Juniper", Kind: "vendor", URL: "https://supportportal.juniper.net/knowledgerss?type=Security", Vendor: "Juniper"},
	{ID: "citrix", Source: "Citrix", Kind: "vendor", URL: "https://support.citrix.com/feed/products/all/securitybulletins.rss", Vendor: "Citrix"},
	{ID: "ivanti", Source: "Ivanti", Kind: "vendor", URL: "https://www.ivanti.com/blog/topics/security-advisory/rss", Vendor: "Ivanti"},
	{ID: "msrc", Source: "MSRC", Kind: "vendor", URL: "https://api.msrc.microsoft.com/update-guide/rss", Vendor: "Microsoft"},
	{ID: "veeam", Source: "Veeam", Kind: "vendor", URL: "https://www.veeam.com/services/open/kb/security-feed", Vendor: "Veeam"},
	{ID: "cloudflare", Source: "Cloudflare", Kind: "vendor", URL: "https://blog.cloudflare.com/tag/security/rss/", Vendor: "Cloudflare"},
	{ID: "aws", Source: "AWS", Kind: "vendor", URL: "https://aws.amazon.com/security/security-bulletins/feed", Vendor: "AWS"},
	{ID: "gcp", Source: "Google Cloud", Kind: "vendor", URL: "https://cloud.google.com/feeds/google-cloud-security-bulletins.xml", Vendor: "Google Cloud"},
	{ID: "hpe", Source: "HPE", Kind: "vendor", URL: "https://support.hpe.com/hpesc/public/api/document/sec_bull_rss_feed", Vendor: "HPE"},
	{ID: "redhat", Source: "Red Hat", Kind: "vendor", URL: "https://access.redhat.com/security/data/metrics/rhsa.rss", Vendor: "Red Hat"},
	{ID: "oracle", Source: "Oracle", Kind: "vendor", URL: "https://www.oracle.com/docs/tech/security-alerts/oracle-cpu-csaf-rss.xml", Vendor: "Oracle"},
	{ID: "okta", Source: "Okta", Kind: "vendor", URL: "https://feeds.feedburner.com/OktaTrustRSS", Vendor: "Okta"},
	{ID: "ubuntu", Source: "Ubuntu", Kind: "vendor", URL: "https://ubuntu.com/security/notices/rss.xml", Vendor: "Ubuntu"},
	{ID: "debian", Source: "Debian", Kind: "vendor", URL: "https://www.debian.org/security/dsa-long", Vendor: "Debian"},
	{ID: "qnap", Source: "QNAP", Kind: "vendor", URL: "https://www.qnap.com/en/security-advisory/feed", Vendor: "QNAP"},
	{ID: "synology", Source: "Synology", Kind: "vendor", URL: "https://www.synology.com/api/rssfeed/security/en-global", Vendor: "Synology"},
	{ID: "cisa-adv", Source: "CISA ADV", Kind: "cert", URL: "https://www.cisa.gov/cybersecurity-advisories/all.xml", Vendor: ""},
	{ID: "zdi", Source: "ZDI", Kind: "cert", URL: "https://www.zerodayinitiative.com/rss/published/", Vendor: ""},
	{ID: "certeu", Source: "CERT-EU", Kind: "cert", URL: "https://cert.europa.eu/publications/security-advisories-rss", Vendor: ""},
	{ID: "certfr", Source: "CERT-FR", Kind: "cert", URL: "https://www.cert.ssi.gouv.fr/alerte/feed/", Vendor: ""},
	{ID: "certbund", Source: "CERT-Bund", Kind: "cert", URL: "https://vulnerability.circl.lu/recent/csaf_certbund.atom", Vendor: ""},
	{ID: "jvndb", Source: "JVNDB", Kind: "cert", URL: "https://vulnerability.circl.lu/recent/jvndb.atom", Vendor: ""},
}

// NewsFeeds matches worker/radar-cron.js NEWS_FEEDS (6 feeds).
var NewsFeeds = []FeedDef{
	{ID: "thn", Source: "The Hacker News", Category: "news", URL: "https://feeds.feedburner.com/TheHackersNews"},
	{ID: "bleeping", Source: "BleepingComputer", Category: "news", URL: "https://www.bleepingcomputer.com/feed/"},
	{ID: "therecord", Source: "The Record", Category: "news", URL: "https://therecord.media/feed"},
	{ID: "securityweek", Source: "SecurityWeek", Category: "news", URL: "https://feeds.feedburner.com/securityweek"},
	{ID: "databreaches", Source: "DataBreaches.net", Category: "breach", URL: "https://databreaches.net/feed/"},
	{ID: "msrc-blog", Source: "MSRC Blog", Category: "advisory", URL: "https://msrc.microsoft.com/blog/feed"},
}

var (
	cveExtractRe  = regexp.MustCompile(`(?i)CVE-\d{4}-\d{4,7}`)
	cvssExtractRe = regexp.MustCompile(`(?i)CVSS[:\s]*(?:v?[34]\.[01][:\s]*)?(\d{1,2}\.\d)`)
	icsAdvRe         = regexp.MustCompile(`(?i)icsa-|icsma-`)
	breachTitleRe    = regexp.MustCompile(`(?i)(breach|ransomware|hacked|data leak|compromis)`)
	htmlTagRe        = regexp.MustCompile(`<[^>]+>`)
	wsCollapseRe     = regexp.MustCompile(`\s+`)
	cisaRollupRe     = regexp.MustCompile(`(?i)^(?:CISA\s+Releases\s+(?:One|Two|Three|Four|Five|Six|Seven|Eight|Nine|Ten|Eleven|Twelve|Thirteen|Fourteen|Fifteen|Sixteen|Seventeen|Eighteen|Nineteen|Twenty|\d+|Multiple|Several)\s+(?:Industrial Control Systems|ICS|Cybersecurity|Medical)|CISA\s+Adds\s+(?:One|Two|Three|Four|Five|Six|Seven|Eight|Nine|Ten|\d+|Multiple|Several)\s+Known\s+Exploited\s+Vulnerabilit|CISA\s+Updates\s+Known\s+Exploited\s+Vulnerabilit|ICS\s+Advisory\s+Summary\b)`)
	cisaSpecificIDRe = regexp.MustCompile(`(?i)\b(?:CVE-\d{4}-\d{4,7}|ICSA-\d{2}-\d{3}-\d+|ICSMA-\d{2}-\d{3}-\d+|AA\d{2}-\d{3}[A-Z]?)\b`)
	advPrefixRe      = regexp.MustCompile(`(?i)^(?:ICSA|ICSMA|AA\d{2})-\d{2,3}-\d+(?:-\d+)?[A-Z]?\s*[:\-–]\s*`)
)

// IsCISAMetaRollup reports whether a CISA advisory title is a generic digest/summary rollup
// without a specific CVE/ICSA/ICSMA/AA advisory identifier.
func IsCISAMetaRollup(feedID, title string) bool {
	if feedID != "cisa-adv" {
		return false
	}
	t := strings.TrimSpace(title)
	if t == "" || cisaSpecificIDRe.MatchString(t) {
		return false
	}
	return cisaRollupRe.MatchString(t)
}

// Snapshot matches the canonical schemaVersion 2 /api/radar.json response.
type Snapshot struct {
	SchemaVersion int             `json:"schemaVersion"`
	GeneratedAt   string          `json:"generatedAt"`
	Batches       Batches         `json:"batches"`
	KEV           KEVSection      `json:"kev"`
	CriticalCVEs  CritCVESection  `json:"criticalCves"`
	Advisories    []AdvisoryEntry `json:"advisories"`
	SecNews       SecNewsSection  `json:"secnews"`
	Breaches      BreachesSection `json:"breaches"`
	Items         []UnifiedItem   `json:"items"`
}

type Batches struct {
	VulnsAt      string `json:"vulnsAt"`
	AdvisoriesAt string `json:"advisoriesAt"`
	NewsAt       string `json:"newsAt"`
}

type KEVSection struct {
	CatalogVersion  string     `json:"catalogVersion"`
	DateReleased    string     `json:"dateReleased"`
	TotalCount      int        `json:"totalCount"`
	Cutoff48h       string     `json:"cutoff48h"`
	FetchedAt       string     `json:"fetchedAt,omitempty"`
	Vulnerabilities []KEVEntry `json:"vulnerabilities"`
}

type KEVEntry struct {
	CVEID                      string   `json:"cveID"`
	VendorProject              string   `json:"vendorProject"`
	Product                    string   `json:"product"`
	VulnerabilityName          string   `json:"vulnerabilityName"`
	ShortDescription           string   `json:"shortDescription"`
	DateAdded                  string   `json:"dateAdded"`
	DueDate                    string   `json:"dueDate"`
	RequiredAction             string   `json:"requiredAction"`
	KnownRansomwareCampaignUse string   `json:"knownRansomwareCampaignUse"`
	PublishedAt                string   `json:"publishedAt"`
	ExactTs                    bool     `json:"exactTs"`
	IsFresh48h                 bool     `json:"isFresh48h"`
	KEVSources                 []string `json:"kevSources"`
	CWEs                       []string `json:"cwes"`
	EPSS                       *float64 `json:"epss"`
	EPSSPct                    string   `json:"epssPct"`
	URL                        string   `json:"url"`
	Vendor                     string   `json:"vendor"`
	VendorKey                  string   `json:"vendorKey"`
	IsCloud                    bool     `json:"isCloud"`
	IsBrowser                  bool     `json:"isBrowser"`
	InfraTier                  string   `json:"infraTier"`
	InfraLabel                 string   `json:"infraLabel"`
	InfraMatched               bool     `json:"infraMatched"`
	HuntURL                    string   `json:"huntUrl"`
	HuntLabel                  string   `json:"huntLabel"`
	HuntMatched                bool     `json:"huntMatched"`
}

type CritCVESection struct {
	Count     int            `json:"count"`
	FetchedAt string         `json:"fetchedAt,omitempty"`
	CVEs      []CritCVEEntry `json:"cves"`
}

type CritCVEEntry struct {
	CVEID        string   `json:"cveID"`
	CVSSScore    float64  `json:"cvssScore"`
	CVSSVector   string   `json:"cvssVector"`
	Summary      string   `json:"summary"`
	PublishedAt  string   `json:"publishedAt"`
	Date         string   `json:"date"`
	Source       string   `json:"source"`
	InKEV        bool     `json:"inKev"`
	CWEs         []string `json:"cwes"`
	EPSS         *float64 `json:"epss"`
	EPSSPct      string   `json:"epssPct"`
	URL          string   `json:"url"`
	AdvisoryURL  string   `json:"advisoryUrl"`
	Vendor       string   `json:"vendor"`
	VendorKey    string   `json:"vendorKey"`
	Product      string   `json:"product"`
	IsCloud      bool     `json:"isCloud"`
	IsBrowser    bool     `json:"isBrowser"`
	InfraTier    string   `json:"infraTier"`
	InfraLabel   string   `json:"infraLabel"`
	InfraMatched bool     `json:"infraMatched"`
	HuntURL      string   `json:"huntUrl"`
	HuntLabel    string   `json:"huntLabel"`
	HuntMatched  bool     `json:"huntMatched"`
}

type AdvisoryEntry struct {
	ID              string  `json:"id"`
	AdvisorySource  string  `json:"advisorySource"`
	AdvisoryKind    string  `json:"advisoryKind"`
	AdvisorySubType string  `json:"advisorySubType"`
	CVEID           string  `json:"cveID"`
	CVSSScore       float64 `json:"cvssScore"`
	Title           string  `json:"title"`
	Summary         string  `json:"summary"`
	URL             string  `json:"url"`
	PublishedAt     string  `json:"publishedAt"`
	Date            string  `json:"date"`
	IsFresh48h      bool    `json:"isFresh48h"`
	VendorProject   string  `json:"vendorProject"`
	Vendor          string  `json:"vendor"`
	VendorKey       string  `json:"vendorKey"`
	Product         string  `json:"product"`
	IsCloud         bool    `json:"isCloud"`
	IsBrowser       bool    `json:"isBrowser"`
	InfraTier       string  `json:"infraTier"`
	InfraLabel      string  `json:"infraLabel"`
	InfraMatched    bool    `json:"infraMatched"`
	HuntURL         string  `json:"huntUrl"`
	HuntLabel       string  `json:"huntLabel"`
	HuntMatched     bool    `json:"huntMatched"`
}

type NewsItem struct {
	Source      string `json:"source"`
	Category    string `json:"category"`
	Title       string `json:"title"`
	Link        string `json:"link"`
	PublishedAt string `json:"publishedAt"`
	Date        string `json:"date"`
}

type SecNewsSection struct {
	FetchedAt string     `json:"fetchedAt,omitempty"`
	Items     []NewsItem `json:"items"`
}

type VictimEntry struct {
	Victim     string `json:"victim"`
	Group      string `json:"group"`
	Country    string `json:"country"`
	Sector     string `json:"sector"`
	Discovered string `json:"discovered"`
	URL        string `json:"url"`
}

type BreachesSection struct {
	FetchedAt string        `json:"fetchedAt,omitempty"`
	Stories   []NewsItem    `json:"stories"`
	Victims   []VictimEntry `json:"victims"`
}

type UnifiedItem struct {
	Kind        string   `json:"kind"`
	ID          string   `json:"id"`
	Source      string   `json:"source"`
	Vendor      string   `json:"vendor"`
	Product     string   `json:"product"`
	Title       string   `json:"title"`
	Summary     string   `json:"summary"`
	CVSSScore   float64  `json:"cvssScore"`
	EPSS        *float64 `json:"epss"`
	EPSSPct     string   `json:"epssPct"`
	InKEV       bool     `json:"inKev"`
	PublishedAt string   `json:"publishedAt"`
	URL         string   `json:"url"`
	IsBrowser   bool     `json:"isBrowser"`
}

// FeedItem represents a parsed RSS/Atom entry.
type FeedItem struct {
	Title       string
	Link        string
	Summary     string
	PublishedAt string
	Date        string
}

type condEntry struct {
	etag         string
	lastModified string
	items        []FeedItem
	kevCatalog   *kevCatalog
}

type kevCatalog struct {
	CatalogVersion  string          `json:"catalogVersion"`
	DateReleased    string          `json:"dateReleased"`
	TotalCount      int             `json:"totalCount"`
	Vulnerabilities []cisaKEVRecord `json:"vulnerabilities"`
}

type cisaKEVRecord struct {
	CVEID                      string   `json:"cveID"`
	VendorProject              string   `json:"vendorProject"`
	Product                    string   `json:"product"`
	VulnerabilityName          string   `json:"vulnerabilityName"`
	ShortDescription           string   `json:"shortDescription"`
	DateAdded                  string   `json:"dateAdded"`
	DueDate                    string   `json:"dueDate"`
	RequiredAction             string   `json:"requiredAction"`
	KnownRansomwareCampaignUse string   `json:"knownRansomwareCampaignUse"`
	CWEs                       []string `json:"cwes"`
}

// Manager runs the in-process 30-minute feed fetcher with conditional GETs
// (zero background IOC enrichment).
type Manager struct {
	client       *security.SafeClient
	disableFetch bool

	mu         sync.RWMutex
	condCache  map[string]condEntry
	vulnsAt    string
	advAt      string
	newsAt     string
	kev        KEVSection
	crit       CritCVESection
	advisories []AdvisoryEntry
	secnews    SecNewsSection
	breaches   BreachesSection
	snapshot   *Snapshot
}

// NewManager initializes a radar Manager.
func NewManager(client *security.SafeClient, disableFetch bool) *Manager {
	if client == nil {
		client = security.NewSafeClient()
	}
	return &Manager{
		client:       client,
		disableFetch: disableFetch,
		condCache:    make(map[string]condEntry),
		kev:          KEVSection{Vulnerabilities: []KEVEntry{}},
		crit:         CritCVESection{CVEs: []CritCVEEntry{}},
		advisories:   []AdvisoryEntry{},
		secnews:      SecNewsSection{Items: []NewsItem{}},
		breaches:     BreachesSection{Stories: []NewsItem{}, Victims: []VictimEntry{}},
	}
}

// EmptySnapshot returns a valid empty schemaVersion 2 snapshot with non-nil slices.
func EmptySnapshot() Snapshot {
	return Snapshot{
		SchemaVersion: 2,
		GeneratedAt:   time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		KEV:           KEVSection{Vulnerabilities: []KEVEntry{}},
		CriticalCVEs:  CritCVESection{CVEs: []CritCVEEntry{}},
		Advisories:    []AdvisoryEntry{},
		SecNews:       SecNewsSection{Items: []NewsItem{}},
		Breaches:      BreachesSection{Stories: []NewsItem{}, Victims: []VictimEntry{}},
		Items:         []UnifiedItem{},
	}
}

// StartScheduler starts an initial non-blocking fetch and refreshes every 30 minutes.
// onUpdate is invoked whenever a new snapshot is rebuilt so caches can be invalidated.
func (m *Manager) StartScheduler(ctx context.Context, onUpdate func()) {
	if m.disableFetch {
		return
	}
	go func() {
		m.runAllBatches(ctx, onUpdate)
		ticker := time.NewTicker(RefreshEvery)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				m.runAllBatches(ctx, onUpdate)
			}
		}
	}()
}

func (m *Manager) runAllBatches(ctx context.Context, onUpdate func()) {
	m.RunBatchVulns(ctx, false)
	if ctx.Err() != nil {
		return
	}
	m.RunBatchAdvisories(ctx)
	if ctx.Err() != nil {
		return
	}
	m.RunBatchNews(ctx)
	if onUpdate != nil {
		onUpdate()
	}
}

// GetSnapshot returns the current snapshot, running a fast bootstrap if empty and enabled.
func (m *Manager) GetSnapshot(ctx context.Context) Snapshot {
	m.mu.RLock()
	snap := m.snapshot
	m.mu.RUnlock()
	if snap != nil && snap.SchemaVersion == 2 {
		return *snap
	}
	if !m.disableFetch {
		return m.RunBatchVulns(ctx, true)
	}
	return EmptySnapshot()
}

// FetchConditionalFeed performs a conditional GET using cached ETag / Last-Modified.
// Returns (status: "not_modified"|"updated"|"error", items).
func (m *Manager) FetchConditionalFeed(ctx context.Context, feedID, feedURL string, maxItems int, timeout time.Duration) (string, []FeedItem) {
	m.mu.RLock()
	prev := m.condCache[feedID]
	m.mu.RUnlock()

	headers := map[string]string{
		"Accept":     "application/rss+xml, application/atom+xml, application/xml, text/xml;q=0.9, */*;q=0.1",
		"User-Agent": "secnotes-radar/2.0",
	}
	if prev.etag != "" {
		headers["If-None-Match"] = prev.etag
	}
	if prev.lastModified != "" {
		headers["If-Modified-Since"] = prev.lastModified
	}

	res := m.client.FetchText(ctx, feedURL, headers, security.FetchConfig{
		Timeout:  timeout,
		MaxBytes: maxFeedBytes,
	})
	if res.NotModified && len(prev.items) > 0 {
		return "not_modified", prev.items
	}
	if !res.OK {
		if len(prev.items) > 0 {
			return "error", prev.items
		}
		return "error", []FeedItem{}
	}

	parsed := ParseRSSAtomItems(res.Body, maxItems)
	next := condEntry{
		etag:         firstNonEmpty(res.ETag, prev.etag),
		lastModified: firstNonEmpty(res.LastModified, prev.lastModified),
		items:        parsed,
	}
	m.mu.Lock()
	m.condCache[feedID] = next
	m.mu.Unlock()
	return "updated", parsed
}

// RunBatchVulns fetches CISA KEV (with GitHub mirror fallback), GHSA, NVD 2.0,
// ENISA EUVD, and FIRST EPSS batch scores. Zero IOC enrichment is performed.
func (m *Manager) RunBatchVulns(ctx context.Context, bootstrapOnly bool) Snapshot {
	now := time.Now().UTC()
	nowIso := now.Format("2006-01-02T15:04:05.000Z")
	cutoff48h := now.Add(-48 * time.Hour).Format("2006-01-02")

	m.mu.RLock()
	prevCisa := m.condCache["cisa-kev"]
	prevCrit := m.crit.CVEs
	prevKEV := m.kev.Vulnerabilities
	m.mu.RUnlock()

	cisaHeaders := map[string]string{
		"Accept":     "application/json",
		"User-Agent": "secnotes-radar/2.0",
	}
	if prevCisa.etag != "" {
		cisaHeaders["If-None-Match"] = prevCisa.etag
	}
	if prevCisa.lastModified != "" {
		cisaHeaders["If-Modified-Since"] = prevCisa.lastModified
	}

	type nvdPayload struct {
		Vulnerabilities []struct {
			CVE struct {
				ID               string `json:"id"`
				SourceIdentifier string `json:"sourceIdentifier"`
				Published        string `json:"published"`
				Descriptions     []struct {
					Lang  string `json:"lang"`
					Value string `json:"value"`
				} `json:"descriptions"`
				Configurations []struct {
					Nodes []struct {
						CPEMatch []struct {
							Vulnerable *bool  `json:"vulnerable"`
							Criteria   string `json:"criteria"`
						} `json:"cpeMatch"`
					} `json:"nodes"`
				} `json:"configurations"`
				References []struct {
					URL string `json:"url"`
				} `json:"references"`
				Metrics struct {
					V40 []struct {
						CVSSData struct {
							BaseScore    float64 `json:"baseScore"`
							VectorString string  `json:"vectorString"`
						} `json:"cvssData"`
					} `json:"cvssMetricV40"`
					V31 []struct {
						CVSSData struct {
							BaseScore    float64 `json:"baseScore"`
							VectorString string  `json:"vectorString"`
						} `json:"cvssData"`
					} `json:"cvssMetricV31"`
					V30 []struct {
						CVSSData struct {
							BaseScore    float64 `json:"baseScore"`
							VectorString string  `json:"vectorString"`
						} `json:"cvssData"`
					} `json:"cvssMetricV30"`
				} `json:"metrics"`
				Weaknesses []struct {
					Description []struct {
						Value string `json:"value"`
					} `json:"description"`
				} `json:"weaknesses"`
			} `json:"cve"`
		} `json:"vulnerabilities"`
	}
	type ghsaAdv struct {
		CVEID              string `json:"cve_id"`
		GHSAID             string `json:"ghsa_id"`
		Summary            string `json:"summary"`
		Description        string `json:"description"`
		PublishedAt        string `json:"published_at"`
		HTMLURL            string `json:"html_url"`
		SourceCodeLocation string `json:"source_code_location"`
		CVSS               struct {
			Score        float64 `json:"score"`
			VectorString string  `json:"vector_string"`
		} `json:"cvss"`
		CWEs []struct {
			CWEID string `json:"cwe_id"`
		} `json:"cwes"`
		Vulnerabilities []struct {
			Package struct {
				Ecosystem string `json:"ecosystem"`
				Name      string `json:"name"`
			} `json:"package"`
		} `json:"vulnerabilities"`
	}
	type euvdPayload struct {
		Items []struct {
			Aliases       string `json:"aliases"`
			Description   string `json:"description"`
			DatePublished string `json:"datePublished"`
			DateUpdated   string `json:"dateUpdated"`
		} `json:"items"`
	}

	var (
		wg       sync.WaitGroup
		cisaRes  security.FetchResult
		ghsaList []ghsaAdv
		ghsaOK   bool
		nvdData  nvdPayload
		nvdOK    bool
		euvdData euvdPayload
		euvdOK   bool
	)

	wg.Add(2)
	go func() {
		defer wg.Done()
		cisaRes = m.client.Fetch(ctx, http.MethodGet, "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", cisaHeaders, nil, security.FetchConfig{Timeout: 7 * time.Second, MaxBytes: maxKEVBytes})
	}()
	go func() {
		defer wg.Done()
		r := m.client.FetchJSON(ctx, http.MethodGet, "https://api.github.com/advisories?severity=critical&per_page=60", map[string]string{"Accept": "application/vnd.github+json", "User-Agent": "secnotes-radar/2.0"}, nil, &ghsaList, security.FetchConfig{Timeout: 7 * time.Second})
		ghsaOK = r.OK
	}()

	if !bootstrapOnly {
		startDate := now.Add(-7 * 24 * time.Hour).Format("2006-01-02T15:04:05.000")
		endDate := now.Format("2006-01-02T15:04:05.000")
		euvdFrom := now.Add(-21 * 24 * time.Hour).Format("2006-01-02")
		wg.Add(2)
		go func() {
			defer wg.Done()
			u := "https://services.nvd.nist.gov/rest/json/cves/2.0?pubStartDate=" + url.QueryEscape(startDate) + "&pubEndDate=" + url.QueryEscape(endDate) + "&cvssV3Severity=CRITICAL&resultsPerPage=100"
			r := m.client.FetchJSON(ctx, http.MethodGet, u, map[string]string{"Accept": "application/json", "User-Agent": "secnotes-radar/2.0"}, nil, &nvdData, security.FetchConfig{Timeout: 8 * time.Second, MaxBytes: 4 * 1024 * 1024})
			nvdOK = r.OK
		}()
		go func() {
			defer wg.Done()
			u := "https://euvdservices.enisa.europa.eu/api/search?exploited=true&fromDate=" + url.QueryEscape(euvdFrom) + "&size=30"
			r := m.client.FetchJSON(ctx, http.MethodGet, u, map[string]string{"Accept": "application/json", "User-Agent": "secnotes-radar/2.0"}, nil, &euvdData, security.FetchConfig{Timeout: 6 * time.Second})
			euvdOK = r.OK
		}()
	}
	wg.Wait()

	var catalog *kevCatalog
	if cisaRes.NotModified && prevCisa.kevCatalog != nil {
		catalog = prevCisa.kevCatalog
	} else if cisaRes.OK && len(cisaRes.Body) > 0 {
		var parsed kevCatalog
		if err := json.Unmarshal(cisaRes.Body, &parsed); err == nil && len(parsed.Vulnerabilities) > 0 {
			sort.Slice(parsed.Vulnerabilities, func(i, j int) bool {
				return parsed.Vulnerabilities[i].DateAdded > parsed.Vulnerabilities[j].DateAdded
			})
			parsed.TotalCount = len(parsed.Vulnerabilities)
			if len(parsed.Vulnerabilities) > maxKEVItems {
				parsed.Vulnerabilities = parsed.Vulnerabilities[:maxKEVItems]
			}
			catalog = &parsed
			m.mu.Lock()
			m.condCache["cisa-kev"] = condEntry{
				etag:         cisaRes.ETag,
				lastModified: cisaRes.LastModified,
				kevCatalog:   catalog,
			}
			m.mu.Unlock()
		}
	}
	if catalog == nil {
		catalog = prevCisa.kevCatalog
	}
	if catalog == nil {
		var mirror kevCatalog
		mr := m.client.FetchJSON(ctx, http.MethodGet, "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json", map[string]string{"Accept": "application/json", "User-Agent": "secnotes-radar/2.0"}, nil, &mirror, security.FetchConfig{Timeout: 7 * time.Second, MaxBytes: maxKEVBytes})
		if mr.OK && len(mirror.Vulnerabilities) > 0 {
			sort.Slice(mirror.Vulnerabilities, func(i, j int) bool {
				return mirror.Vulnerabilities[i].DateAdded > mirror.Vulnerabilities[j].DateAdded
			})
			mirror.TotalCount = len(mirror.Vulnerabilities)
			if len(mirror.Vulnerabilities) > maxKEVItems {
				mirror.Vulnerabilities = mirror.Vulnerabilities[:maxKEVItems]
			}
			catalog = &mirror
		}
	}

	kevMap := make(map[string]int)
	kevList := make([]KEVEntry, 0, maxKEVItems)
	kevRel := ""
	kevRelDate := ""
	if catalog != nil {
		kevRel = catalog.DateReleased
		if len(kevRel) >= 10 {
			kevRelDate = kevRel[:10]
		}
		for _, v := range catalog.Vulnerabilities {
			id := strings.ToUpper(strings.TrimSpace(v.CVEID))
			if id == "" {
				continue
			}
			if _, exists := kevMap[id]; exists {
				continue
			}
			ts := nowIso
			exact := false
			if kevRel != "" && v.DateAdded == kevRelDate {
				ts = kevRel
				exact = true
			} else if v.DateAdded != "" {
				ts = v.DateAdded + "T12:00:00Z"
			}
			meta := classify.ClassifyRadarItem(v.VendorProject, v.Product, v.VulnerabilityName, v.ShortDescription)
			cwes := v.CWEs
			if cwes == nil {
				cwes = []string{}
			} else if len(cwes) > 4 {
				cwes = cwes[:4]
			}
			entry := KEVEntry{
				CVEID:                      id,
				VendorProject:              firstNonEmpty(v.VendorProject, meta.Vendor),
				Product:                    firstNonEmpty(v.Product, meta.Product),
				VulnerabilityName:          firstNonEmpty(v.VulnerabilityName, id),
				ShortDescription:           v.ShortDescription,
				DateAdded:                  v.DateAdded,
				DueDate:                    v.DueDate,
				RequiredAction:             v.RequiredAction,
				KnownRansomwareCampaignUse: firstNonEmpty(v.KnownRansomwareCampaignUse, "Unknown"),
				PublishedAt:                ts,
				ExactTs:                    exact,
				IsFresh48h:                 v.DateAdded != "" && v.DateAdded >= cutoff48h,
				KEVSources:                 []string{"CISA KEV"},
				CWEs:                       cwes,
				URL:                        "https://nvd.nist.gov/vuln/detail/" + url.PathEscape(id),
				Vendor:                     meta.Vendor,
				VendorKey:                  meta.VendorKey,
				IsCloud:                    meta.IsCloud,
				IsBrowser:                  meta.IsBrowser,
				InfraTier:                  meta.InfraTier,
				InfraLabel:                 meta.InfraLabel,
				InfraMatched:               meta.InfraMatched,
				HuntURL:                    meta.HuntURL,
				HuntLabel:                  meta.HuntLabel,
				HuntMatched:                meta.HuntMatched,
			}
			kevMap[id] = len(kevList)
			kevList = append(kevList, entry)
		}
	} else {
		for _, old := range prevKEV {
			if _, exists := kevMap[old.CVEID]; exists {
				continue
			}
			kevMap[old.CVEID] = len(kevList)
			kevList = append(kevList, old)
		}
	}

	if euvdOK {
		for _, it := range euvdData.Items {
			id := strings.ToUpper(cveExtractRe.FindString(it.Aliases))
			if id == "" {
				continue
			}
			if idx, exists := kevMap[id]; exists {
				if !containsStr(kevList[idx].KEVSources, "ENISA EUVD") {
					kevList[idx].KEVSources = append(kevList[idx].KEVSources, "ENISA EUVD")
				}
				continue
			}
			desc := truncateStr(it.Description, 280)
			meta := classify.ClassifyRadarItem("", "", id, desc)
			pub := firstNonEmpty(toISODate(it.DatePublished), toISODate(it.DateUpdated), nowIso)
			entry := KEVEntry{
				CVEID:                      id,
				VendorProject:              firstNonEmpty(meta.Vendor, "Unknown"),
				Product:                    meta.Product,
				VulnerabilityName:          firstNonEmpty(truncateStr(desc, 90), id),
				ShortDescription:           desc,
				DateAdded:                  pub[:10],
				RequiredAction:             "Assess exposure and apply vendor remediation.",
				KnownRansomwareCampaignUse: "Unknown",
				PublishedAt:                pub,
				IsFresh48h:                 pub[:10] >= cutoff48h,
				KEVSources:                 []string{"ENISA EUVD"},
				CWEs:                       []string{},
				URL:                        "https://nvd.nist.gov/vuln/detail/" + url.PathEscape(id),
				Vendor:                     meta.Vendor,
				VendorKey:                  meta.VendorKey,
				IsCloud:                    meta.IsCloud,
				IsBrowser:                  meta.IsBrowser,
				InfraTier:                  meta.InfraTier,
				InfraLabel:                 meta.InfraLabel,
				InfraMatched:               meta.InfraMatched,
				HuntURL:                    meta.HuntURL,
				HuntLabel:                  meta.HuntLabel,
				HuntMatched:                meta.HuntMatched,
			}
			kevMap[id] = len(kevList)
			kevList = append(kevList, entry)
		}
	}

	sort.Slice(kevList, func(i, j int) bool {
		return kevList[i].PublishedAt > kevList[j].PublishedAt
	})

	critMap := make(map[string]CritCVEEntry)
	if nvdOK {
		for _, wrap := range nvdData.Vulnerabilities {
			c := wrap.CVE
			if c.ID == "" {
				continue
			}
			id := strings.ToUpper(c.ID)
			var score float64
			var vector string
			switch {
			case len(c.Metrics.V40) > 0:
				score, vector = c.Metrics.V40[0].CVSSData.BaseScore, c.Metrics.V40[0].CVSSData.VectorString
			case len(c.Metrics.V31) > 0:
				score, vector = c.Metrics.V31[0].CVSSData.BaseScore, c.Metrics.V31[0].CVSSData.VectorString
			case len(c.Metrics.V30) > 0:
				score, vector = c.Metrics.V30[0].CVSSData.BaseScore, c.Metrics.V30[0].CVSSData.VectorString
			}
			if score < 9.0 {
				continue
			}
			summary := ""
			for _, d := range c.Descriptions {
				if d.Lang == "en" {
					summary = d.Value
					break
				}
			}
			pub := firstNonEmpty(toISODate(c.Published), nowIso)
			cwes := make([]string, 0, 4)
			for _, w := range c.Weaknesses {
				for _, d := range w.Description {
					if strings.HasPrefix(strings.ToUpper(d.Value), "CWE-") && len(cwes) < 4 {
						cwes = append(cwes, d.Value)
					}
				}
			}
			hintVendor, hintProduct := "", ""
			for _, cfg := range c.Configurations {
				if hintVendor != "" || hintProduct != "" {
					break
				}
				for _, node := range cfg.Nodes {
					if hintVendor != "" || hintProduct != "" {
						break
					}
					for _, cm := range node.CPEMatch {
						if cm.Vulnerable != nil && !*cm.Vulnerable {
							continue
						}
						parts := strings.Split(cm.Criteria, ":")
						if len(parts) < 5 {
							continue
						}
						rawV, rawP := "", ""
						if parts[3] != "*" && parts[3] != "-" {
							rawV = parts[3]
						}
						if parts[4] != "*" && parts[4] != "-" {
							rawP = parts[4]
						}
						if rawV != "" || rawP != "" {
							hintVendor = classify.HumanizeVendorName(rawV)
							hintProduct = classify.HumanizeVendorName(rawP)
							break
						}
					}
				}
			}
			if hintVendor == "" {
				refs := make([]string, 0, len(c.References))
				for _, r := range c.References {
					if r.URL != "" {
						refs = append(refs, r.URL)
					}
				}
				rv, rp := classify.ExtractVendorFromRefs(refs)
				if rv != "" {
					hintVendor = rv
					if hintProduct == "" {
						hintProduct = rp
					}
				}
			}
			if hintVendor == "" {
				hintVendor = classify.ExtractVendorFromCNA(c.SourceIdentifier)
			}
			meta := classify.ClassifyRadarItem(hintVendor, hintProduct, id, summary)
			_, inKEV := kevMap[id]
			u := "https://nvd.nist.gov/vuln/detail/" + url.PathEscape(id)
			critMap[id] = CritCVEEntry{
				CVEID:        id,
				CVSSScore:    score,
				CVSSVector:   vector,
				Summary:      truncateStr(summary, 320),
				PublishedAt:  pub,
				Date:         pub[:10],
				Source:       "NVD",
				InKEV:        inKEV,
				CWEs:         cwes,
				URL:          u,
				AdvisoryURL:  u,
				Vendor:       meta.Vendor,
				VendorKey:    meta.VendorKey,
				Product:      meta.Product,
				IsCloud:      meta.IsCloud,
				IsBrowser:    meta.IsBrowser,
				InfraTier:    meta.InfraTier,
				InfraLabel:   meta.InfraLabel,
				InfraMatched: meta.InfraMatched,
				HuntURL:      meta.HuntURL,
				HuntLabel:    meta.HuntLabel,
				HuntMatched:  meta.HuntMatched,
			}
		}
	}

	if ghsaOK {
		for _, adv := range ghsaList {
			if adv.CVSS.Score < 9.0 {
				continue
			}
			id := strings.ToUpper(firstNonEmpty(adv.CVEID, adv.GHSAID))
			if id == "" {
				continue
			}
			if prev, exists := critMap[id]; exists && prev.CVSSScore >= adv.CVSS.Score {
				continue
			}
			summary := truncateStr(firstNonEmpty(adv.Summary, adv.Description), 320)
			pub := firstNonEmpty(toISODate(adv.PublishedAt), nowIso)
			cwes := make([]string, 0, 4)
			for _, cw := range adv.CWEs {
				if cw.CWEID != "" && len(cwes) < 4 {
					cwes = append(cwes, cw.CWEID)
				}
			}
			pkg, eco := "", ""
			if len(adv.Vulnerabilities) > 0 {
				pkg = adv.Vulnerabilities[0].Package.Name
				eco = adv.Vulnerabilities[0].Package.Ecosystem
			}
			fullText := truncateStr(strings.TrimSpace(adv.Summary+" "+adv.Description), 600)
			kevV, kevP := "", ""
			if idx, ok := kevMap[id]; ok {
				kevV = firstNonEmpty(kevList[idx].Vendor, kevList[idx].VendorProject)
				kevP = kevList[idx].Product
			}
			ghsaVendor, ghsaProduct := classify.DeriveGHSAVendorProduct(pkg, eco, adv.SourceCodeLocation)
			meta := classify.ClassifyRadarItem(kevV, firstNonEmpty(kevP, pkg), firstNonEmpty(adv.Summary, id), fullText)
			if meta.Vendor == "" && ghsaVendor != "" {
				meta = classify.ClassifyRadarItem(ghsaVendor, firstNonEmpty(ghsaProduct, pkg), firstNonEmpty(adv.Summary, id), fullText)
			} else if meta.Product == "" && ghsaProduct != "" {
				meta.Product = ghsaProduct
			}
			_, inKEV := kevMap[id]
			advURL := safeHTTPLink(adv.HTMLURL)
			mainURL := firstNonEmpty(advURL, "https://nvd.nist.gov/vuln/detail/"+url.PathEscape(id))
			critMap[id] = CritCVEEntry{
				CVEID:        id,
				CVSSScore:    adv.CVSS.Score,
				CVSSVector:   adv.CVSS.VectorString,
				Summary:      summary,
				PublishedAt:  pub,
				Date:         pub[:10],
				Source:       "GHSA",
				InKEV:        inKEV,
				CWEs:         cwes,
				URL:          mainURL,
				AdvisoryURL:  advURL,
				Vendor:       meta.Vendor,
				VendorKey:    meta.VendorKey,
				Product:      meta.Product,
				IsCloud:      meta.IsCloud,
				IsBrowser:    meta.IsBrowser,
				InfraTier:    meta.InfraTier,
				InfraLabel:   meta.InfraLabel,
				InfraMatched: meta.InfraMatched,
				HuntURL:      meta.HuntURL,
				HuntLabel:    meta.HuntLabel,
				HuntMatched:  meta.HuntMatched,
			}
		}
	}

	if len(critMap) < 20 {
		for _, old := range prevCrit {
			if _, exists := critMap[old.CVEID]; !exists {
				_, inKEV := kevMap[old.CVEID]
				old.InKEV = old.InKEV || inKEV
				critMap[old.CVEID] = old
			}
		}
	}

	critList := make([]CritCVEEntry, 0, len(critMap))
	for _, e := range critMap {
		critList = append(critList, e)
	}
	sort.Slice(critList, func(i, j int) bool {
		return critList[i].PublishedAt > critList[j].PublishedAt
	})
	if len(critList) > maxCritItems {
		critList = critList[:maxCritItems]
	}

	// FIRST EPSS batch enrichment for top CVEs
	epssSet := make(map[string]struct{})
	epssIDs := make([]string, 0, 60)
	addEPSS := func(id string) {
		if len(epssIDs) >= 60 || !security.CVERegex.MatchString(id) {
			return
		}
		if _, seen := epssSet[id]; seen {
			return
		}
		epssSet[id] = struct{}{}
		epssIDs = append(epssIDs, id)
	}
	for i := 0; i < len(kevList) && i < 35; i++ {
		addEPSS(kevList[i].CVEID)
	}
	for i := 0; i < len(critList) && i < 35; i++ {
		addEPSS(critList[i].CVEID)
	}
	if len(epssIDs) > 0 {
		var epssResp struct {
			Data []struct {
				CVE  string `json:"cve"`
				EPSS string `json:"epss"`
			} `json:"data"`
		}
		u := "https://api.first.org/data/v1/epss?cve=" + url.QueryEscape(strings.Join(epssIDs, ","))
		if r := m.client.FetchJSON(ctx, http.MethodGet, u, map[string]string{"Accept": "application/json"}, nil, &epssResp, security.FetchConfig{Timeout: 5 * time.Second}); r.OK {
			type epssPair struct {
				val float64
				pct string
			}
			em := make(map[string]epssPair, len(epssResp.Data))
			for _, row := range epssResp.Data {
				val, err := strconv.ParseFloat(row.EPSS, 64)
				if err != nil {
					continue
				}
				pct := ""
				if val >= 0.1 {
					pct = strconv.FormatFloat(val*100, 'f', 1, 64) + "%"
				} else {
					pct = strconv.FormatFloat(val*100, 'f', 2, 64) + "%"
				}
				em[strings.ToUpper(row.CVE)] = epssPair{val: val, pct: pct}
			}
			for i := range kevList {
				if e, ok := em[kevList[i].CVEID]; ok {
					v := e.val
					kevList[i].EPSS = &v
					kevList[i].EPSSPct = e.pct
				}
			}
			for i := range critList {
				if e, ok := em[critList[i].CVEID]; ok {
					v := e.val
					critList[i].EPSS = &v
					critList[i].EPSSPct = e.pct
				}
			}
		}
	}

	totalCount := len(kevList)
	catVer := ""
	if catalog != nil {
		totalCount = catalog.TotalCount
		catVer = catalog.CatalogVersion
	}
	if len(kevList) > maxKEVItems {
		kevList = kevList[:maxKEVItems]
	}

	m.mu.Lock()
	m.vulnsAt = nowIso
	m.kev = KEVSection{
		CatalogVersion:  catVer,
		DateReleased:    kevRel,
		TotalCount:      totalCount,
		Cutoff48h:       cutoff48h,
		FetchedAt:       nowIso,
		Vulnerabilities: kevList,
	}
	m.crit = CritCVESection{
		Count:     len(critList),
		FetchedAt: nowIso,
		CVEs:      critList,
	}
	snap := m.rebuildSnapshotLocked()
	m.mu.Unlock()
	return snap
}

// RunBatchAdvisories fetches Vendor PSIRTs & National CERTs using conditional GETs.
func (m *Manager) RunBatchAdvisories(ctx context.Context) Snapshot {
	nowIso := time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	type feedOut struct {
		feed  FeedDef
		items []FeedItem
	}
	outCh := make(chan feedOut, len(VendorCertFeeds))
	sem := make(chan struct{}, 6)
	var wg sync.WaitGroup
	for _, f := range VendorCertFeeds {
		wg.Add(1)
		go func(fd FeedDef) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			maxItems := 5
			if fd.ID == "cisa-adv" || fd.ID == "redhat" {
				maxItems = 12
			}
			_, items := m.FetchConditionalFeed(ctx, fd.ID, fd.URL, maxItems, 4500*time.Millisecond)
			outCh <- feedOut{feed: fd, items: items}
		}(f)
	}
	wg.Wait()
	close(outCh)

	alerts := make([]AdvisoryEntry, 0, maxAlertItems)
	for fo := range outCh {
		kept := 0
		capPerFeed := 5
		if fo.feed.ID == "redhat" {
			capPerFeed = 10
		} else if fo.feed.ID == "cisa-adv" {
			capPerFeed = 6
		}
		for _, item := range fo.items {
			if IsCISAMetaRollup(fo.feed.ID, item.Title) {
				continue
			}
			if kept >= capPerFeed {
				break
			}
			kept++
			cveID := strings.ToUpper(cveExtractRe.FindString(item.Title + " " + item.Summary))
			cvssScore := extractCVSSScore(item.Title + " " + item.Summary)
			cleanTitle := item.Title
			if fo.feed.ID == "cisa-adv" {
				cleanTitle = advPrefixRe.ReplaceAllString(cleanTitle, "")
			}
			meta := classify.ClassifyRadarItem(fo.feed.Vendor, "", cleanTitle, item.Summary)
			sub := ""
			if fo.feed.ID == "cisa-adv" && icsAdvRe.MatchString(item.Title) {
				sub = "ics"
			}
			linkTail := item.Link
			if len(linkTail) > 24 {
				linkTail = linkTail[len(linkTail)-24:]
			}
			alerts = append(alerts, AdvisoryEntry{
				ID:              fo.feed.ID + ":" + linkTail,
				AdvisorySource:  fo.feed.Source,
				AdvisoryKind:    fo.feed.Kind,
				AdvisorySubType: sub,
				CVEID:           cveID,
				CVSSScore:       cvssScore,
				Title:           item.Title,
				Summary:         item.Summary,
				URL:             item.Link,
				PublishedAt:     item.PublishedAt,
				Date:            item.Date,
				IsFresh48h:      isFreshHours(item.PublishedAt, 48),
				VendorProject:   firstNonEmpty(meta.Vendor, fo.feed.Vendor),
				Vendor:          meta.Vendor,
				VendorKey:       meta.VendorKey,
				Product:         meta.Product,
				IsCloud:         meta.IsCloud,
				IsBrowser:       meta.IsBrowser,
				InfraTier:       meta.InfraTier,
				InfraLabel:      meta.InfraLabel,
				InfraMatched:    meta.InfraMatched,
				HuntURL:         meta.HuntURL,
				HuntLabel:       meta.HuntLabel,
				HuntMatched:     meta.HuntMatched,
			})
		}
	}

	sort.Slice(alerts, func(i, j int) bool {
		return alerts[i].PublishedAt > alerts[j].PublishedAt
	})
	if len(alerts) > maxAlertItems {
		alerts = alerts[:maxAlertItems]
	}

	m.mu.Lock()
	m.advAt = nowIso
	m.advisories = alerts
	snap := m.rebuildSnapshotLocked()
	m.mu.Unlock()
	return snap
}

// RunBatchNews fetches security news RSS feeds and Ransomware.live recent victims.
func (m *Manager) RunBatchNews(ctx context.Context) Snapshot {
	nowIso := time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	type feedOut struct {
		feed  FeedDef
		items []FeedItem
	}
	outCh := make(chan feedOut, len(NewsFeeds))
	var victimsRaw []map[string]any
	var victimsOK bool

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		r := m.client.FetchJSON(ctx, http.MethodGet, "https://api.ransomware.live/v2/recentvictims", map[string]string{"Accept": "application/json", "User-Agent": "secnotes-radar/2.0"}, nil, &victimsRaw, security.FetchConfig{Timeout: 5 * time.Second})
		victimsOK = r.OK
	}()
	for _, f := range NewsFeeds {
		wg.Add(1)
		go func(fd FeedDef) {
			defer wg.Done()
			_, items := m.FetchConditionalFeed(ctx, "news-"+fd.ID, fd.URL, 6, 4500*time.Millisecond)
			outCh <- feedOut{feed: fd, items: items}
		}(f)
	}
	wg.Wait()
	close(outCh)

	newsItems := make([]NewsItem, 0, maxNewsItems)
	breachStories := make([]NewsItem, 0, maxBreachItems)
	for fo := range outCh {
		for _, item := range fo.items {
			cat := fo.feed.Category
			if cat == "breach" || breachTitleRe.MatchString(item.Title) {
				cat = "breach"
			}
			rec := NewsItem{
				Source:      fo.feed.Source,
				Category:    cat,
				Title:       item.Title,
				Link:        item.Link,
				PublishedAt: item.PublishedAt,
				Date:        item.Date,
			}
			newsItems = append(newsItems, rec)
			if cat == "breach" {
				breachStories = append(breachStories, rec)
			}
		}
	}

	sort.Slice(newsItems, func(i, j int) bool { return newsItems[i].PublishedAt > newsItems[j].PublishedAt })
	sort.Slice(breachStories, func(i, j int) bool { return breachStories[i].PublishedAt > breachStories[j].PublishedAt })
	if len(newsItems) > maxNewsItems {
		newsItems = newsItems[:maxNewsItems]
	}
	if len(breachStories) > maxBreachItems {
		breachStories = breachStories[:maxBreachItems]
	}

	m.mu.RLock()
	prevVictims := m.breaches.Victims
	m.mu.RUnlock()

	victims := make([]VictimEntry, 0, 15)
	if victimsOK {
		for _, v := range victimsRaw {
			if len(victims) >= 15 {
				break
			}
			name := strings.TrimSpace(firstNonEmpty(strField(v, "victim"), strField(v, "post_title")))
			if name == "" {
				continue
			}
			disc := firstNonEmpty(strField(v, "discovered"), strField(v, "published"))
			if len(disc) > 10 {
				disc = disc[:10]
			}
			victims = append(victims, VictimEntry{
				Victim:     truncateStr(name, 120),
				Group:      truncateStr(firstNonEmpty(strField(v, "group"), strField(v, "group_name"), "unknown"), 60),
				Country:    truncateStr(strField(v, "country"), 10),
				Sector:     truncateStr(firstNonEmpty(strField(v, "activity"), strField(v, "sector")), 60),
				Discovered: disc,
				URL:        firstNonEmpty(safeHTTPLink(strField(v, "permalink")), safeHTTPLink(strField(v, "post_url")), "https://www.ransomware.live/"),
			})
		}
	} else {
		victims = prevVictims
		if victims == nil {
			victims = []VictimEntry{}
		}
	}

	m.mu.Lock()
	m.newsAt = nowIso
	m.secnews = SecNewsSection{FetchedAt: nowIso, Items: newsItems}
	m.breaches = BreachesSection{FetchedAt: nowIso, Stories: breachStories, Victims: victims}
	snap := m.rebuildSnapshotLocked()
	m.mu.Unlock()
	return snap
}

func (m *Manager) rebuildSnapshotLocked() Snapshot {
	items := make([]UnifiedItem, 0, maxUnified)
	for i := 0; i < len(m.kev.Vulnerabilities) && i < 40; i++ {
		v := m.kev.Vulnerabilities[i]
		src := strings.Join(v.KEVSources, ", ")
		if src == "" {
			src = "CISA KEV"
		}
		items = append(items, UnifiedItem{
			Kind:        "kev",
			ID:          v.CVEID,
			Source:      src,
			Vendor:      firstNonEmpty(v.Vendor, v.VendorProject),
			Product:     v.Product,
			Title:       v.CVEID + " — " + v.VendorProject + " " + v.Product + ": " + v.VulnerabilityName,
			Summary:     v.ShortDescription,
			EPSS:        v.EPSS,
			EPSSPct:     v.EPSSPct,
			InKEV:       true,
			PublishedAt: v.PublishedAt,
			URL:         v.URL,
			IsBrowser:   v.IsBrowser,
		})
	}
	for i := 0; i < len(m.advisories) && i < 45; i++ {
		a := m.advisories[i]
		kind := "cert"
		if a.AdvisoryKind == "vendor" {
			kind = "vendor"
		}
		items = append(items, UnifiedItem{
			Kind:        kind,
			ID:          firstNonEmpty(a.CVEID, a.ID),
			Source:      a.AdvisorySource,
			Vendor:      firstNonEmpty(a.Vendor, a.VendorProject),
			Product:     a.Product,
			Title:       a.Title,
			Summary:     a.Summary,
			CVSSScore:   a.CVSSScore,
			PublishedAt: a.PublishedAt,
			URL:         a.URL,
			IsBrowser:   a.IsBrowser,
		})
	}
	for i := 0; i < len(m.crit.CVEs) && i < 60; i++ {
		c := m.crit.CVEs[i]
		items = append(items, UnifiedItem{
			Kind:        "cve",
			ID:          c.CVEID,
			Source:      firstNonEmpty(c.Source, "NVD"),
			Vendor:      c.Vendor,
			Product:     c.Product,
			Title:       c.CVEID + " (CVSS " + strconv.FormatFloat(c.CVSSScore, 'f', 1, 64) + ")",
			Summary:     c.Summary,
			CVSSScore:   c.CVSSScore,
			EPSS:        c.EPSS,
			EPSSPct:     c.EPSSPct,
			InKEV:       c.InKEV,
			PublishedAt: c.PublishedAt,
			URL:         firstNonEmpty(c.AdvisoryURL, c.URL),
			IsBrowser:   c.IsBrowser || classify.IsBrowserText(c.Summary),
		})
	}

	sort.Slice(items, func(i, j int) bool { return items[i].PublishedAt > items[j].PublishedAt })
	if len(items) > maxUnified {
		items = items[:maxUnified]
	}

	snap := Snapshot{
		SchemaVersion: 2,
		GeneratedAt:   time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		Batches: Batches{
			VulnsAt:      m.vulnsAt,
			AdvisoriesAt: m.advAt,
			NewsAt:       m.newsAt,
		},
		KEV:          m.kev,
		CriticalCVEs: m.crit,
		Advisories:   m.advisories,
		SecNews:      m.secnews,
		Breaches:     m.breaches,
		Items:        items,
	}
	m.snapshot = &snap
	return snap
}

// ParseRSSAtomItems parses bounded RSS 2.0 or Atom XML feeds using encoding/xml.
func ParseRSSAtomItems(xmlBytes []byte, maxItems int) []FeedItem {
	if maxItems <= 0 {
		maxItems = 10
	}
	if len(xmlBytes) > maxFeedBytes {
		xmlBytes = xmlBytes[:maxFeedBytes]
	}

	dec := xml.NewDecoder(bytes.NewReader(xmlBytes))
	dec.Strict = false
	dec.Entity = xml.HTMLEntity

	items := make([]FeedItem, 0, maxItems)
	nowIso := time.Now().UTC().Format("2006-01-02T15:04:05.000Z")

	var (
		inEntry bool
		curTag  string
		title   strings.Builder
		link    string
		summary strings.Builder
		pubRaw  strings.Builder
	)

	flush := func() {
		t := cleanText(title.String())
		l := safeHTTPLink(link)
		if t != "" && l != "" && len(items) < maxItems {
			pub := firstNonEmpty(toISODate(cleanText(pubRaw.String())), nowIso)
			items = append(items, FeedItem{
				Title:       truncateStr(t, 220),
				Link:        l,
				Summary:     truncateStr(cleanText(summary.String()), 320),
				PublishedAt: pub,
				Date:        pub[:10],
			})
		}
		inEntry = false
		curTag = ""
		title.Reset()
		link = ""
		summary.Reset()
		pubRaw.Reset()
	}

	for len(items) < maxItems {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			break
		}
		switch el := tok.(type) {
		case xml.StartElement:
			name := strings.ToLower(el.Name.Local)
			if name == "item" || name == "entry" {
				inEntry = true
				title.Reset()
				link = ""
				summary.Reset()
				pubRaw.Reset()
				curTag = ""
				continue
			}
			if !inEntry {
				continue
			}
			curTag = name
			if name == "link" {
				for _, attr := range el.Attr {
					if strings.EqualFold(attr.Name.Local, "href") && strings.TrimSpace(attr.Value) != "" {
						if link == "" {
							link = strings.TrimSpace(attr.Value)
						}
					}
				}
			}
		case xml.CharData:
			if !inEntry {
				continue
			}
			txt := string(el)
			switch curTag {
			case "title":
				title.WriteString(txt)
			case "link":
				if strings.TrimSpace(link) == "" {
					link = strings.TrimSpace(txt)
				}
			case "description", "summary", "content":
				if summary.Len() < 1024 {
					summary.WriteString(txt)
				}
			case "pubdate", "published", "updated", "date":
				if pubRaw.Len() == 0 {
					pubRaw.WriteString(txt)
				}
			}
		case xml.EndElement:
			name := strings.ToLower(el.Name.Local)
			if name == "item" || name == "entry" {
				flush()
			} else if name == curTag {
				curTag = ""
			}
		}
	}
	return items
}

func cleanText(s string) string {
	s = html.UnescapeString(s)
	s = htmlTagRe.ReplaceAllString(s, " ")
	s = wsCollapseRe.ReplaceAllString(s, " ")
	return strings.TrimSpace(s)
}

func safeHTTPLink(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	u, err := url.Parse(s)
	if err != nil {
		return ""
	}
	if u.Scheme == "https" || u.Scheme == "http" {
		return u.String()
	}
	return ""
}

func toISODate(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		time.RFC1123Z,
		time.RFC1123,
		time.RFC822Z,
		time.RFC822,
		"Mon, 2 Jan 2006 15:04:05 -0700",
		"Mon, 2 Jan 2006 15:04:05 MST",
		"2006-01-02T15:04:05",
		"2006-01-02",
	}
	for _, l := range layouts {
		if t, err := time.Parse(l, s); err == nil {
			return t.UTC().Format("2006-01-02T15:04:05.000Z")
		}
	}
	return ""
}

func isFreshHours(iso string, hours int) bool {
	if iso == "" {
		return false
	}
	t, err := time.Parse(time.RFC3339Nano, iso)
	if err != nil {
		return false
	}
	return time.Since(t) <= time.Duration(hours)*time.Hour
}

func extractCVSSScore(s string) float64 {
	m := cvssExtractRe.FindStringSubmatch(s)
	if len(m) < 2 {
		return 0
	}
	v, err := strconv.ParseFloat(m[1], 64)
	if err != nil || v < 0 || v > 10 {
		return 0
	}
	return v
}

func truncateStr(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func containsStr(slice []string, target string) bool {
	for _, s := range slice {
		if s == target {
			return true
		}
	}
	return false
}

func strField(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	if v, ok := m[key].(string); ok {
		return v
	}
	return ""
}
