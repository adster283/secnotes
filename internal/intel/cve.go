package intel

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/adster283/secnotes-2.0/internal/security"
)

var (
	tzSuffixRe  = regexp.MustCompile(`(?i)(Z|[+-]\d{2}:?\d{2})$`)
	cveMentionRe = regexp.MustCompile(`(?i)\bCVE-\d{4}-\d{4,7}\b`)
	cweIDRe     = regexp.MustCompile(`(?i)^CWE-\d+$`)
)

func normalizeISOUTC(ts string) string {
	raw := strings.TrimSpace(ts)
	if raw == "" {
		return ""
	}
	if len(raw) >= 16 && raw[10] == 'T' && !tzSuffixRe.MatchString(raw) {
		return raw + "Z"
	}
	return raw
}

func humanizeCPEToken(s string) string {
	s = strings.ReplaceAll(s, `\`, "")
	s = strings.ReplaceAll(s, "_", " ")
	return strings.TrimSpace(s)
}

type parsedCVEOrg struct {
	title, description, assigner, state, publishedAt, updatedAt string
	cvss                                                        map[string]any
	cvssAll                                                     []map[string]any
	ssvc, adpKEV                                                map[string]any
	affected, cwes, impacts, credits, timeline, references      []map[string]any
	solutions, exploits, configurations, tags                   []string
}

func parseCVEOrg(data map[string]any) *parsedCVEOrg {
	containers, _ := data["containers"].(map[string]any)
	cna, _ := containers["cna"].(map[string]any)
	if cna == nil {
		return nil
	}
	meta, _ := data["cveMetadata"].(map[string]any)
	adpList, _ := containers["adp"].([]any)

	desc := ""
	if descs, ok := cna["descriptions"].([]any); ok {
		for _, raw := range descs {
			if dm, ok := raw.(map[string]any); ok {
				if strings.HasPrefix(strings.ToLower(strFromMap(dm, "lang")), "en") {
					desc = strings.TrimSpace(strFromMap(dm, "value"))
					break
				}
				if desc == "" {
					desc = strings.TrimSpace(strFromMap(dm, "value"))
				}
			}
		}
	}

	allMetrics := []map[string]any{}
	if cm, ok := cna["metrics"].([]any); ok {
		for _, m := range cm {
			if mm, ok := m.(map[string]any); ok {
				allMetrics = append(allMetrics, mm)
			}
		}
	}
	for _, adp := range adpList {
		if am, ok := adp.(map[string]any); ok {
			if ms, ok := am["metrics"].([]any); ok {
				for _, m := range ms {
					if mm, ok := m.(map[string]any); ok {
						allMetrics = append(allMetrics, mm)
					}
				}
			}
		}
	}

	var cvss map[string]any
	cvssAll := []map[string]any{}
	for _, key := range []string{"cvssV4_0", "cvssV3_1", "cvssV3_0"} {
		for _, m := range allMetrics {
			sub, ok := m[key].(map[string]any)
			if !ok {
				continue
			}
			score, hasScore := sub["baseScore"].(float64)
			if !hasScore {
				continue
			}
			ver := strFromMap(sub, "version")
			if ver == "" {
				ver = strings.ReplaceAll(strings.TrimPrefix(key, "cvssV"), "_", ".")
			}
			obj := map[string]any{
				"version":  ver,
				"score":    score,
				"severity": strings.ToUpper(strFromMap(sub, "baseSeverity")),
				"vector":   strFromMap(sub, "vectorString"),
				"source":   "CVE.org CNA",
			}
			cvssAll = append(cvssAll, obj)
			if cvss == nil || key == "cvssV3_1" {
				cvss = obj
			}
			break
		}
	}

	var ssvc, adpKEV map[string]any
	for _, m := range allMetrics {
		other, _ := m["other"].(map[string]any)
		content, _ := other["content"].(map[string]any)
		if content == nil {
			continue
		}
		switch strings.ToLower(strFromMap(other, "type")) {
		case "ssvc":
			if opts, ok := content["options"].([]any); ok {
				ssvc = map[string]any{}
				for _, o := range opts {
					if om, ok := o.(map[string]any); ok {
						for k, v := range om {
							ssvc[k] = v
						}
					}
				}
			}
		case "kev":
			adpKEV = map[string]any{
				"inKev":     true,
				"dateAdded": strFromMap(content, "dateAdded"),
				"reference": strFromMap(content, "reference"),
			}
		}
	}

	affected := []map[string]any{}
	if affs, ok := cna["affected"].([]any); ok {
		for _, raw := range affs {
			am, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			vendor := strings.TrimSpace(strFromMap(am, "vendor"))
			product := strings.TrimSpace(strFromMap(am, "product"))
			if vendor == "" && product == "" {
				continue
			}
			defStatus := strings.ToLower(firstNonEmpty(strFromMap(am, "defaultStatus"), "affected"))
			versSet := map[string]struct{}{}
			fixedSet := map[string]struct{}{}
			if vs, ok := am["versions"].([]any); ok {
				for _, rv := range vs {
					vm, ok := rv.(map[string]any)
					if !ok {
						continue
					}
					st := strings.ToLower(firstNonEmpty(strFromMap(vm, "status"), defStatus))
					ver := strings.TrimSpace(strFromMap(vm, "version"))
					lt := strings.TrimSpace(strFromMap(vm, "lessThan"))
					lte := strings.TrimSpace(strFromMap(vm, "lessThanOrEqual"))
					if st == "affected" {
						if lt != "" && lt != "*" {
							if ver != "" && ver != "0" && ver != "*" {
								versSet[ver+" to < "+lt] = struct{}{}
							} else {
								versSet["< "+lt] = struct{}{}
							}
							fixedSet[lt] = struct{}{}
						} else if lte != "" && lte != "*" {
							if ver != "" && ver != "0" && ver != "*" {
								versSet[ver+" through "+lte] = struct{}{}
							} else {
								versSet["<= "+lte] = struct{}{}
							}
						} else if ver != "" {
							versSet[ver] = struct{}{}
						}
					} else if st == "unaffected" && ver != "" && ver != "0" && ver != "*" {
						fixedSet[ver] = struct{}{}
					}
				}
			}
			affected = append(affected, map[string]any{
				"vendor":    firstNonEmpty(vendor, "Unknown"),
				"product":   firstNonEmpty(product, "Unknown"),
				"versions":  sortedCap(versSet, 8),
				"fixed":     sortedCap(fixedSet, 8),
				"platforms": strSliceCap(am["platforms"], 4),
				"source":    "CVE.org CNA",
			})
		}
	}

	cwes := []map[string]any{}
	collectCWEs := func(ptList []any) {
		for _, raw := range ptList {
			pt, _ := raw.(map[string]any)
			descs, _ := pt["descriptions"].([]any)
			for _, rd := range descs {
				dm, _ := rd.(map[string]any)
				cid := strFromMap(dm, "cweId")
				if cweIDRe.MatchString(cid) {
					cwes = append(cwes, map[string]any{"id": strings.ToUpper(cid), "desc": strings.TrimSpace(strFromMap(dm, "description"))})
				}
			}
		}
	}
	if pts, ok := cna["problemTypes"].([]any); ok {
		collectCWEs(pts)
	}
	for _, adp := range adpList {
		if am, ok := adp.(map[string]any); ok {
			if pts, ok := am["problemTypes"].([]any); ok {
				collectCWEs(pts)
			}
		}
	}

	refs := []map[string]any{}
	collectRefs := func(rList []any) {
		for _, raw := range rList {
			rm, _ := raw.(map[string]any)
			u := strings.TrimSpace(strFromMap(rm, "url"))
			if u != "" {
				refs = append(refs, map[string]any{"url": u, "name": strings.TrimSpace(strFromMap(rm, "name")), "tags": strSliceCap(rm["tags"], 8)})
			}
		}
	}
	if rs, ok := cna["references"].([]any); ok {
		collectRefs(rs)
	}
	for _, adp := range adpList {
		if am, ok := adp.(map[string]any); ok {
			if rs, ok := am["references"].([]any); ok {
				collectRefs(rs)
			}
		}
	}

	extractValues := func(raw any) []string {
		arr, _ := raw.([]any)
		out := []string{}
		for _, item := range arr {
			if im, ok := item.(map[string]any); ok {
				if v := strings.TrimSpace(strFromMap(im, "value")); v != "" {
					out = append(out, v)
				}
			}
		}
		return out
	}

	solutions := append(extractValues(cna["solutions"]), extractValues(cna["workarounds"])...)
	impacts := []map[string]any{}
	if imps, ok := cna["impacts"].([]any); ok {
		for _, raw := range imps {
			im, _ := raw.(map[string]any)
			cid := strFromMap(im, "capecId")
			d := ""
			if ds, ok := im["descriptions"].([]any); ok && len(ds) > 0 {
				if dm, ok := ds[0].(map[string]any); ok {
					d = strFromMap(dm, "value")
				}
			}
			if cid != "" || d != "" {
				impacts = append(impacts, map[string]any{"capecId": cid, "desc": d})
			}
		}
	}
	credits := []map[string]any{}
	if crs, ok := cna["credits"].([]any); ok {
		for _, raw := range crs {
			cm, _ := raw.(map[string]any)
			if v := strings.TrimSpace(strFromMap(cm, "value")); v != "" {
				credits = append(credits, map[string]any{"value": v, "type": firstNonEmpty(strFromMap(cm, "type"), "finder")})
			}
		}
	}
	timeline := []map[string]any{}
	if tls, ok := cna["timeline"].([]any); ok {
		for _, raw := range tls {
			tm, _ := raw.(map[string]any)
			tv := strings.TrimSpace(strFromMap(tm, "value"))
			tt := normalizeISOUTC(strFromMap(tm, "time"))
			if tt != "" || tv != "" {
				timeline = append(timeline, map[string]any{"time": tt, "value": tv})
			}
		}
	}

	return &parsedCVEOrg{
		title:          strings.TrimSpace(strFromMap(cna, "title")),
		description:    desc,
		assigner:       strings.TrimSpace(strFromMap(meta, "assignerShortName")),
		state:          strings.TrimSpace(strFromMap(meta, "state")),
		publishedAt:    normalizeISOUTC(strFromMap(meta, "datePublished")),
		updatedAt:      normalizeISOUTC(strFromMap(meta, "dateUpdated")),
		cvss:           cvss,
		cvssAll:        cvssAll,
		ssvc:           ssvc,
		adpKEV:         adpKEV,
		affected:       affected,
		cwes:           cwes,
		solutions:      solutions,
		exploits:       extractValues(cna["exploits"]),
		configurations: extractValues(cna["configurations"]),
		impacts:        impacts,
		credits:        credits,
		timeline:       timeline,
		tags:           strSliceCap(cna["tags"], 8),
		references:     refs,
	}
}

type parsedNVD struct {
	description, vulnStatus, publishedAt, updatedAt string
	cvss                                            map[string]any
	cvssAll                                         []map[string]any
	kev                                             map[string]any
	affected, cwes, references                      []map[string]any
}

func parseNVD(data map[string]any) *parsedNVD {
	vulns, _ := data["vulnerabilities"].([]any)
	if len(vulns) == 0 {
		return nil
	}
	wrap, _ := vulns[0].(map[string]any)
	vuln, _ := wrap["cve"].(map[string]any)
	if vuln == nil {
		return nil
	}
	desc := ""
	if ds, ok := vuln["descriptions"].([]any); ok {
		for _, rd := range ds {
			dm, _ := rd.(map[string]any)
			if strFromMap(dm, "lang") == "en" {
				desc = strings.TrimSpace(strFromMap(dm, "value"))
				break
			}
			if desc == "" {
				desc = strings.TrimSpace(strFromMap(dm, "value"))
			}
		}
	}
	var cvss map[string]any
	cvssAll := []map[string]any{}
	metrics, _ := vuln["metrics"].(map[string]any)
	for _, key := range []string{"cvssMetricV40", "cvssMetricV31", "cvssMetricV30"} {
		arr, _ := metrics[key].([]any)
		if len(arr) == 0 {
			continue
		}
		var primary map[string]any
		for _, ra := range arr {
			am, _ := ra.(map[string]any)
			if primary == nil {
				primary = am
			}
			if strFromMap(am, "type") == "Primary" {
				primary = am
				break
			}
		}
		cd, _ := primary["cvssData"].(map[string]any)
		if cd == nil {
			continue
		}
		score, ok := cd["baseScore"].(float64)
		if !ok {
			continue
		}
		obj := map[string]any{
			"version":  strFromMap(cd, "version"),
			"score":    score,
			"severity": strings.ToUpper(strFromMap(cd, "baseSeverity")),
			"vector":   strFromMap(cd, "vectorString"),
			"source":   "NVD",
		}
		cvssAll = append(cvssAll, obj)
		if cvss == nil || key == "cvssMetricV31" {
			cvss = obj
		}
	}
	cwes := []map[string]any{}
	if ws, ok := vuln["weaknesses"].([]any); ok {
		for _, rw := range ws {
			wm, _ := rw.(map[string]any)
			if ds, ok := wm["description"].([]any); ok {
				for _, rd := range ds {
					dm, _ := rd.(map[string]any)
					val := strFromMap(dm, "value")
					if cweIDRe.MatchString(val) {
						cwes = append(cwes, map[string]any{"id": strings.ToUpper(val), "desc": ""})
					}
				}
			}
		}
	}
	type cpeEntry struct {
		vendor, product string
		vers, fixed     map[string]struct{}
	}
	cpeMap := map[string]*cpeEntry{}
	cpeOrder := []string{}
	if cfgs, ok := vuln["configurations"].([]any); ok {
		for _, rc := range cfgs {
			cm, _ := rc.(map[string]any)
			nodes, _ := cm["nodes"].([]any)
			for _, rn := range nodes {
				nm, _ := rn.(map[string]any)
				matches, _ := nm["cpeMatch"].([]any)
				for _, rm := range matches {
					mm, _ := rm.(map[string]any)
					if vulnFlag, ok := mm["vulnerable"].(bool); ok && !vulnFlag {
						continue
					}
					parts := strings.Split(strFromMap(mm, "criteria"), ":")
					if len(parts) < 6 {
						continue
					}
					vendor := humanizeCPEToken(parts[3])
					product := humanizeCPEToken(parts[4])
					key := strings.ToLower(vendor) + "::" + strings.ToLower(product)
					ent, exists := cpeMap[key]
					if !exists {
						ent = &cpeEntry{vendor: vendor, product: product, vers: map[string]struct{}{}, fixed: map[string]struct{}{}}
						cpeMap[key] = ent
						cpeOrder = append(cpeOrder, key)
					}
					vsi := strFromMap(mm, "versionStartIncluding")
					vse := strFromMap(mm, "versionStartExcluding")
					vee := strFromMap(mm, "versionEndExcluding")
					vei := strFromMap(mm, "versionEndIncluding")
					if vsi != "" || vee != "" || vei != "" {
						lo := ""
						if vsi != "" {
							lo = ">= " + vsi
						} else if vse != "" {
							lo = "> " + vse
						}
						hi := ""
						if vee != "" {
							hi = "< " + vee
							ent.fixed[vee] = struct{}{}
						} else if vei != "" {
							hi = "<= " + vei
						}
						ent.vers[strings.TrimSpace(strings.Join([]string{lo, hi}, " and "))] = struct{}{}
					} else if parts[5] != "" && parts[5] != "*" && parts[5] != "-" {
						ent.vers[humanizeCPEToken(parts[5])] = struct{}{}
					}
				}
			}
		}
	}
	affected := make([]map[string]any, 0, len(cpeOrder))
	for _, k := range cpeOrder {
		e := cpeMap[k]
		affected = append(affected, map[string]any{
			"vendor":    e.vendor,
			"product":   e.product,
			"versions":  sortedCap(e.vers, 8),
			"fixed":     sortedCap(e.fixed, 8),
			"platforms": []string{},
			"source":    "NVD CPE",
		})
	}
	var kev map[string]any
	if ea := strFromMap(vuln, "cisaExploitAdd"); ea != "" {
		kev = map[string]any{
			"inKev":          true,
			"dateAdded":      ea,
			"dueDate":        strFromMap(vuln, "cisaActionDue"),
			"requiredAction": strFromMap(vuln, "cisaRequiredAction"),
			"name":           strFromMap(vuln, "cisaVulnerabilityName"),
		}
	}
	refs := []map[string]any{}
	if rs, ok := vuln["references"].([]any); ok {
		for _, rr := range rs {
			rm, _ := rr.(map[string]any)
			if u := strings.TrimSpace(strFromMap(rm, "url")); u != "" {
				refs = append(refs, map[string]any{"url": u, "name": "", "tags": strSliceCap(rm["tags"], 8)})
			}
		}
	}
	return &parsedNVD{
		description: desc,
		vulnStatus:  strFromMap(vuln, "vulnStatus"),
		publishedAt: normalizeISOUTC(strFromMap(vuln, "published")),
		updatedAt:   normalizeISOUTC(strFromMap(vuln, "lastModified")),
		cvss:        cvss,
		cvssAll:     cvssAll,
		kev:         kev,
		affected:    affected,
		cwes:        cwes,
		references:  refs,
	}
}

type parsedShodanCVE struct {
	summary, proposeAction, publishedAt string
	cvss, epss                          map[string]any
	inKEV, ransomware                   bool
	affected, references                []map[string]any
}

func parseShodanCVEDB(data map[string]any) *parsedShodanCVE {
	if strFromMap(data, "cve_id") == "" {
		return nil
	}
	var cvss map[string]any
	if s, ok := data["cvss_v3"].(float64); ok {
		cvss = map[string]any{"version": "3.1", "score": s, "severity": scoreSeverity(s), "vector": "", "source": "Shodan CVEDB"}
	} else if s, ok := data["cvss"].(float64); ok {
		cvss = map[string]any{"version": "2.0", "score": s, "severity": scoreSeverity(s), "vector": "", "source": "Shodan CVEDB"}
	}
	var epss map[string]any
	if s, ok := data["epss"].(float64); ok {
		epss = map[string]any{"score": s, "percentile": data["ranking_epss"], "date": ""}
	}
	refs := []map[string]any{}
	if rs, ok := data["references"].([]any); ok {
		for _, rr := range rs {
			if u, ok := rr.(string); ok && strings.TrimSpace(u) != "" {
				refs = append(refs, map[string]any{"url": strings.TrimSpace(u), "name": "", "tags": []string{}})
			}
		}
	}
	type cpeEntry struct {
		vendor, product string
		vers            map[string]struct{}
	}
	cpeMap := map[string]*cpeEntry{}
	cpeOrder := []string{}
	if cpes, ok := data["cpes"].([]any); ok {
		for _, raw := range cpes {
			cs, ok := raw.(string)
			if !ok {
				continue
			}
			parts := strings.Split(cs, ":")
			if len(parts) < 5 {
				continue
			}
			vendor := humanizeCPEToken(parts[3])
			product := humanizeCPEToken(parts[4])
			ver := ""
			if len(parts) > 5 && parts[5] != "*" && parts[5] != "-" {
				ver = humanizeCPEToken(parts[5])
			}
			key := strings.ToLower(vendor) + "::" + strings.ToLower(product)
			ent, exists := cpeMap[key]
			if !exists {
				ent = &cpeEntry{vendor: vendor, product: product, vers: map[string]struct{}{}}
				cpeMap[key] = ent
				cpeOrder = append(cpeOrder, key)
			}
			if ver != "" {
				ent.vers[ver] = struct{}{}
			}
		}
	}
	affected := make([]map[string]any, 0, len(cpeOrder))
	for _, k := range cpeOrder {
		e := cpeMap[k]
		affected = append(affected, map[string]any{
			"vendor":    e.vendor,
			"product":   e.product,
			"versions":  sortedCap(e.vers, 8),
			"fixed":     []string{},
			"platforms": []string{},
			"source":    "Shodan CVEDB",
		})
	}
	return &parsedShodanCVE{
		summary:       strings.TrimSpace(strFromMap(data, "summary")),
		proposeAction: strings.TrimSpace(strFromMap(data, "propose_action")),
		publishedAt:   normalizeISOUTC(strFromMap(data, "published_time")),
		cvss:          cvss,
		epss:          epss,
		inKEV:         boolFromMap(data, "kev"),
		ransomware:    boolFromMap(data, "ransomware_campaign"),
		affected:      affected,
		references:    refs,
	}
}

func scoreSeverity(s float64) string {
	switch {
	case s >= 9:
		return "CRITICAL"
	case s >= 7:
		return "HIGH"
	case s >= 4:
		return "MEDIUM"
	default:
		return "LOW"
	}
}

// HandleCVEDetail implements /api/cve?id=CVE-YYYY-NNNN.
func (h *Handler) HandleCVEDetail(ctx context.Context, rawID string) (int, map[string]any) {
	cve := strings.ToUpper(strings.TrimSpace(rawID))
	if !security.CVERegex.MatchString(cve) {
		return http.StatusBadRequest, map[string]any{
			"error": "Enter a valid CVE identifier (e.g. CVE-2026-22719 or CVE-2024-1709).",
		}
	}

	var (
		cveOrgRes, nvdRes, shodanRes, ghsaRes, epssRes security.FetchResult
		cveOrgData, nvdData, shodanData, epssData      map[string]any
		ghsaList                                       []map[string]any
		otxRes, tfRes                                  cveIOCResult
	)
	var wg sync.WaitGroup
	wg.Add(7)
	go func() {
		defer wg.Done()
		cveOrgRes = h.client.FetchJSON(ctx, http.MethodGet, "https://cveawg.mitre.org/api/cve/"+url.PathEscape(cve), map[string]string{"Accept": "application/json", "User-Agent": "secnotes-cve-lookup/2.0"}, nil, &cveOrgData, security.FetchConfig{Timeout: security.DefaultUpstreamTimeout})
	}()
	go func() {
		defer wg.Done()
		nvdRes = h.client.FetchJSON(ctx, http.MethodGet, "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId="+url.QueryEscape(cve), map[string]string{"Accept": "application/json", "User-Agent": "secnotes-cve-lookup/2.0"}, nil, &nvdData, security.FetchConfig{Timeout: security.DefaultUpstreamTimeout})
	}()
	go func() {
		defer wg.Done()
		shodanRes = h.client.FetchJSON(ctx, http.MethodGet, "https://cvedb.shodan.io/cve/"+url.PathEscape(cve), map[string]string{"Accept": "application/json", "User-Agent": "secnotes-cve-lookup/2.0"}, nil, &shodanData, security.FetchConfig{Timeout: 5 * time.Second})
	}()
	go func() {
		defer wg.Done()
		ghsaRes = h.client.FetchJSON(ctx, http.MethodGet, "https://api.github.com/advisories?cve_id="+url.QueryEscape(cve), map[string]string{"Accept": "application/vnd.github+json", "User-Agent": "secnotes-cve-lookup/2.0"}, nil, &ghsaList, security.FetchConfig{Timeout: 5 * time.Second})
	}()
	go func() {
		defer wg.Done()
		epssRes = h.client.FetchJSON(ctx, http.MethodGet, "https://api.first.org/data/v1/epss?cve="+url.QueryEscape(cve), map[string]string{"Accept": "application/json"}, nil, &epssData, security.FetchConfig{Timeout: 5 * time.Second})
	}()
	go func() { defer wg.Done(); otxRes = h.queryOTXCVE(ctx, cve) }()
	go func() { defer wg.Done(); tfRes = h.queryThreatFoxCVE(ctx, cve) }()
	wg.Wait()

	sources := []string{}
	degraded := []string{}

	var cveOrg *parsedCVEOrg
	if cveOrgRes.OK && cveOrgData != nil {
		cveOrg = parseCVEOrg(cveOrgData)
	}
	if cveOrg != nil {
		sources = append(sources, "CVE.org CNA")
	} else if cveOrgRes.Status != 404 {
		degraded = append(degraded, "CVE.org")
	}

	var nvd *parsedNVD
	if nvdRes.OK && nvdData != nil {
		nvd = parseNVD(nvdData)
	}
	if nvd != nil {
		sources = append(sources, "NVD API 2.0")
	} else if nvdRes.Status != 404 {
		degraded = append(degraded, "NVD")
	}

	var shodan *parsedShodanCVE
	if shodanRes.OK && shodanData != nil {
		shodan = parseShodanCVEDB(shodanData)
	}
	if shodan != nil {
		sources = append(sources, "Shodan CVEDB")
	}

	var ghsaAdv map[string]any
	if ghsaRes.OK && len(ghsaList) > 0 {
		ghsaAdv = ghsaList[0]
		sources = append(sources, "GHSA")
	}

	var epss map[string]any
	if epssRes.OK && epssData != nil {
		if rows, ok := epssData["data"].([]any); ok && len(rows) > 0 {
			if row, ok := rows[0].(map[string]any); ok {
				score, _ := strconv.ParseFloat(strFromMap(row, "epss"), 64)
				var pct any
				if ps := strFromMap(row, "percentile"); ps != "" {
					if v, err := strconv.ParseFloat(ps, 64); err == nil {
						pct = v
					}
				}
				epss = map[string]any{"score": score, "percentile": pct, "date": strFromMap(row, "date")}
				sources = append(sources, "FIRST EPSS")
			}
		}
	}
	if epss == nil && shodan != nil {
		epss = shodan.epss
	}

	ips := map[string]struct{}{}
	domains := map[string]struct{}{}
	hashes := map[string]struct{}{}
	adversaries := map[string]struct{}{}
	malware := map[string]struct{}{}
	attackIDs := map[string]struct{}{}
	otxPulses := []map[string]string{}
	otxPulseCount := 0
	for _, r := range []cveIOCResult{otxRes, tfRes} {
		if r.status == "degraded" {
			degraded = append(degraded, r.source)
			continue
		}
		mergeSet(ips, r.ips)
		mergeSet(domains, r.domains)
		mergeSet(hashes, r.hashes)
		mergeSet(adversaries, r.adversaries)
		mergeSet(malware, r.malware)
		mergeSet(attackIDs, r.attackIDs)
		if len(r.pulseSummaries) > 0 {
			otxPulses = r.pulseSummaries
			otxPulseCount = r.pulseCount
		}
		if r.status == "ok" && (len(r.ips) > 0 || len(r.domains) > 0 || len(r.hashes) > 0 || r.pulseCount > 0) {
			sources = append(sources, r.source)
		}
	}

	affected := []map[string]any{}
	seenAff := map[string]struct{}{}
	pushAff := func(row map[string]any) {
		k := strings.ToLower(strFromMap(row, "vendor")) + "::" + strings.ToLower(strFromMap(row, "product"))
		if k == "::" {
			return
		}
		if _, dup := seenAff[k]; dup {
			return
		}
		seenAff[k] = struct{}{}
		affected = append(affected, row)
	}
	if cveOrg != nil {
		for _, r := range cveOrg.affected {
			pushAff(r)
		}
	}
	if nvd != nil {
		for _, r := range nvd.affected {
			pushAff(r)
		}
	}
	if shodan != nil {
		for _, r := range shodan.affected {
			pushAff(r)
		}
	}
	if ghsaAdv != nil {
		if vs, ok := ghsaAdv["vulnerabilities"].([]any); ok {
			for _, rv := range vs {
				vm, _ := rv.(map[string]any)
				pkg, _ := vm["package"].(map[string]any)
				name := strFromMap(pkg, "name")
				if name == "" {
					continue
				}
				vers := []string{}
				if vr := strFromMap(vm, "vulnerable_version_range"); vr != "" {
					vers = append(vers, vr)
				}
				fixed := []string{}
				if fp := strFromMap(vm, "first_patched_version"); fp != "" {
					fixed = append(fixed, fp)
				}
				pushAff(map[string]any{
					"vendor":    firstNonEmpty(strFromMap(pkg, "ecosystem"), "Open Source"),
					"product":   name,
					"versions":  vers,
					"fixed":     fixed,
					"platforms": []string{},
					"source":    "GHSA",
				})
			}
		}
	}

	cweList := []map[string]any{}
	cweSeen := map[string]struct{}{}
	addCWE := func(id, desc string) {
		if id == "" || len(cweList) >= 10 {
			return
		}
		if _, dup := cweSeen[id]; dup {
			return
		}
		cweSeen[id] = struct{}{}
		cweList = append(cweList, map[string]any{"id": id, "desc": desc})
	}
	if cveOrg != nil {
		for _, c := range cveOrg.cwes {
			addCWE(strFromMap(c, "id"), strFromMap(c, "desc"))
		}
	}
	if nvd != nil {
		for _, c := range nvd.cwes {
			addCWE(strFromMap(c, "id"), strFromMap(c, "desc"))
		}
	}
	if ghsaAdv != nil {
		if cs, ok := ghsaAdv["cwes"].([]any); ok {
			for _, rc := range cs {
				cm, _ := rc.(map[string]any)
				addCWE(strFromMap(cm, "cwe_id"), strFromMap(cm, "name"))
			}
		}
	}

	refs := []map[string]any{}
	refSeen := map[string]struct{}{}
	pushRef := func(u, name string, tags []string) {
		if u == "" || len(refs) >= 25 {
			return
		}
		key := strings.ToLower(strings.TrimRight(u, "/"))
		if _, dup := refSeen[key]; dup {
			return
		}
		refSeen[key] = struct{}{}
		if tags == nil {
			tags = []string{}
		}
		refs = append(refs, map[string]any{"url": u, "name": name, "tags": tags})
	}
	if cveOrg != nil {
		for _, r := range cveOrg.references {
			ts, _ := r["tags"].([]string)
			pushRef(strFromMap(r, "url"), strFromMap(r, "name"), ts)
		}
	}
	if nvd != nil {
		for _, r := range nvd.references {
			ts, _ := r["tags"].([]string)
			pushRef(strFromMap(r, "url"), strFromMap(r, "name"), ts)
		}
	}
	if shodan != nil {
		for _, r := range shodan.references {
			pushRef(strFromMap(r, "url"), "", []string{})
		}
	}
	if ghsaAdv != nil {
		pushRef(strFromMap(ghsaAdv, "html_url"), firstNonEmpty(strFromMap(ghsaAdv, "ghsa_id"), "GitHub Advisory"), []string{"Advisory"})
	}

	var cvss map[string]any
	cvssAll := []map[string]any{}
	var ghsaCVSS map[string]any
	if ghsaAdv != nil {
		cm, _ := ghsaAdv["cvss"].(map[string]any)
		if sc, ok := cm["score"].(float64); ok && sc > 0 {
			ghsaCVSS = map[string]any{
				"version":  "3.1",
				"score":    sc,
				"severity": strings.ToUpper(strFromMap(ghsaAdv, "severity")),
				"vector":   strFromMap(cm, "vector_string"),
				"source":   "GHSA",
			}
		}
	}
	switch {
	case nvd != nil && nvd.cvss != nil:
		cvss = nvd.cvss
	case cveOrg != nil && cveOrg.cvss != nil:
		cvss = cveOrg.cvss
	case ghsaCVSS != nil:
		cvss = ghsaCVSS
	case shodan != nil && shodan.cvss != nil:
		cvss = shodan.cvss
	}
	seenVer := map[string]struct{}{}
	addVer := func(obj map[string]any) {
		v := strFromMap(obj, "version")
		if v == "" {
			return
		}
		if _, dup := seenVer[v]; dup {
			return
		}
		seenVer[v] = struct{}{}
		cvssAll = append(cvssAll, obj)
	}
	if nvd != nil {
		for _, c := range nvd.cvssAll {
			addVer(c)
		}
	}
	if cveOrg != nil {
		for _, c := range cveOrg.cvssAll {
			addVer(c)
		}
	}
	if ghsaCVSS != nil {
		addVer(ghsaCVSS)
	}

	baseKEV := map[string]any{"inKev": false}
	if nvd != nil && nvd.kev != nil {
		baseKEV = nvd.kev
	} else if cveOrg != nil && cveOrg.adpKEV != nil {
		baseKEV = cveOrg.adpKEV
	}
	reqAction := strFromMap(baseKEV, "requiredAction")
	proposeAction := ""
	ransomware := false
	inKEV := boolFromMap(baseKEV, "inKev")
	if shodan != nil {
		proposeAction = shodan.proposeAction
		ransomware = shodan.ransomware
		if reqAction == "" {
			reqAction = shodan.proposeAction
		}
		inKEV = inKEV || shodan.inKEV
	}
	kev := map[string]any{
		"inKev":          inKEV,
		"dateAdded":      strFromMap(baseKEV, "dateAdded"),
		"dueDate":        strFromMap(baseKEV, "dueDate"),
		"requiredAction": reqAction,
		"name":           strFromMap(baseKEV, "name"),
	}

	found := cveOrg != nil || nvd != nil || shodan != nil || ghsaAdv != nil
	title := ""
	desc := ""
	pub := ""
	upd := ""
	nvdDesc := ""
	assigner := ""
	state := ""
	var ssvc any
	impacts, credits, timeline := []map[string]any{}, []map[string]any{}, []map[string]any{}
	solutions, exploits, configurations, tags := []string{}, []string{}, []string{}, []string{}
	if cveOrg != nil {
		title = cveOrg.title
		desc = cveOrg.description
		pub = cveOrg.publishedAt
		upd = cveOrg.updatedAt
		assigner = cveOrg.assigner
		state = cveOrg.state
		ssvc = nilIfEmpty(cveOrg.ssvc)
		impacts = cveOrg.impacts
		credits = cveOrg.credits
		timeline = cveOrg.timeline
		solutions = cveOrg.solutions
		exploits = cveOrg.exploits
		configurations = cveOrg.configurations
		tags = cveOrg.tags
	}
	if nvd != nil {
		if desc == "" {
			desc = nvd.description
		}
		if cveOrg == nil || nvd.description != cveOrg.description {
			if cveOrg != nil {
				nvdDesc = nvd.description
			}
		}
		if pub == "" {
			pub = nvd.publishedAt
		}
		if upd == "" {
			upd = nvd.updatedAt
		}
		if state == "" {
			state = nvd.vulnStatus
		}
	}
	if title == "" {
		title = firstNonEmpty(strFromMap(kev, "name"), strFromMap(ghsaAdv, "summary"))
	}
	if desc == "" && shodan != nil {
		desc = shodan.summary
	}
	if desc == "" {
		desc = strFromMap(ghsaAdv, "description")
	}
	if pub == "" && shodan != nil {
		pub = shodan.publishedAt
	}
	if pub == "" {
		pub = normalizeISOUTC(strFromMap(ghsaAdv, "published_at"))
	}
	if upd == "" {
		upd = normalizeISOUTC(strFromMap(ghsaAdv, "updated_at"))
	}

	related := []map[string]any{}
	relSeen := map[string]struct{}{}
	blob := title + " " + desc + " " + strings.Join(solutions, " ")
	for _, match := range cveMentionRe.FindAllString(blob, -1) {
		id := strings.ToUpper(match)
		if id == cve || len(related) >= 15 {
			continue
		}
		if _, dup := relSeen[id]; dup {
			continue
		}
		relSeen[id] = struct{}{}
		related = append(related, map[string]any{"cve": id, "summary": "", "cvssScore": nil, "publishedAt": "", "relation": "Mentioned in Record"})
	}

	if len(affected) > 40 {
		affected = affected[:40]
	}
	if len(impacts) > 6 {
		impacts = impacts[:6]
	}
	if len(credits) > 6 {
		credits = credits[:6]
	}
	if len(timeline) > 8 {
		timeline = timeline[:8]
	}
	if len(solutions) > 5 {
		solutions = solutions[:5]
	}
	if len(exploits) > 5 {
		exploits = exploits[:5]
	}
	if len(configurations) > 5 {
		configurations = configurations[:5]
	}
	if len(otxPulses) > 6 {
		otxPulses = otxPulses[:6]
	}

	return http.StatusOK, map[string]any{
		"cve":            cve,
		"found":          found,
		"title":          title,
		"description":    desc,
		"nvdDescription": nvdDesc,
		"assigner":       assigner,
		"state":          state,
		"publishedAt":    pub,
		"updatedAt":      upd,
		"cvss":           nilIfEmpty(cvss),
		"cvssAll":        cvssAll,
		"epss":           nilIfEmpty(epss),
		"kev":            kev,
		"ransomware":     ransomware,
		"proposeAction":  proposeAction,
		"ssvc":           ssvc,
		"cwes":           cweList,
		"impacts":        impacts,
		"affected":       affected,
		"relatedCves":    related,
		"relatedQuery":   "",
		"solutions":      solutions,
		"exploits":       exploits,
		"configurations": configurations,
		"credits":        credits,
		"timeline":       timeline,
		"tags":           tags,
		"references":     refs,
		"ips":            sortedCap(ips, 40),
		"domains":        sortedCap(domains, 40),
		"hashes":         sortedCap(hashes, 40),
		"threatContext": map[string]any{
			"pulseCount":  otxPulseCount,
			"pulses":      otxPulses,
			"adversaries": sortedCap(adversaries, 10),
			"malware":     sortedCap(malware, 12),
			"attackIds":   sortedCap(attackIDs, 12),
		},
		"sources":  dedupeStrings(sources),
		"degraded": dedupeStrings(degraded),
	}
}

func dedupeStrings(in []string) []string {
	out := make([]string, 0, len(in))
	seen := map[string]struct{}{}
	for _, s := range in {
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}
