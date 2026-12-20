package classify

import (
	"net/url"
	"regexp"
	"strings"
)

var (
	browserRe     = regexp.MustCompile(`(?i)(google chrome|chromium|microsoft edge|mozilla firefox|apple safari|opera browser|brave browser|vivaldi|webkit|blink in google|v8 in google|dawn in google)`)
	edgeBrowserRe = regexp.MustCompile(`(?i)(microsoft edge|edge \(chromium|edge browser|chromium-based edge)`)
	cloudRe       = regexp.MustCompile(`(?i)(amazon web services|\baws\b|amazon eks|amazon ec2|amazon s3|aws iam|aws lambda|cloudfront|azure\b|entra id|microsoft 365|office 365|google cloud|\bgcp\b|\bgke\b|kubernetes|\bk8s\b|openshift|3scale|rancher|argo cd|argocd|argo project|ingress-nginx|helm\b|\betcd\b|docker|containerd|podman|terraform|hashicorp|vault\b|consul\b|nomad\b|cloudflare|okta\b|snowflake|databricks|grafana|prometheus|gitlab|github actions|jenkins|cloud foundation|\bvcf\b|pgbouncer|postgresql|redis\b|mongodb|elasticsearch|opensearch|nginx|haproxy|traefik|envoy|keycloak|servicenow|salesforce)`)
	slugRe        = regexp.MustCompile(`[^a-z0-9]+`)
	bsEscapeRe    = regexp.MustCompile(`\\(.)`)
	spaceRe       = regexp.MustCompile(`\s+`)
	sepRe         = regexp.MustCompile(`[_\s-]+`)
	upperAcroRe   = regexp.MustCompile(`^[A-Z0-9]+$`)

	virtRe = regexp.MustCompile(`(vmware|broadcom.*(esxi|vcenter|vsphere|nsx|cloud foundation|aria|horizon|workstation)|esxi\b|vcenter|vsphere|hyper-v|hyperv|veeam|commvault|rubrik|cohesity|nutanix|proxmox)`)
	netRe           = regexp.MustCompile(`(\bcisco\b|asa\b.*cisco|cisco.*(asa|ftd|ios xe|ios xr|anyconnect|secure client|secure firewall|meraki|ise|nx-os|catalyst)|palo alto|pan-os|globalprotect|ubiquiti|\bunifi\b|edgeos|edgerouter|fortinet|fortios|fortigate|fortiweb|fortimanager|fortianalyzer|fortiproxy|forticlient|fortimail|fortisiem|zscaler|netskope|ivanti|pulse secure|connect secure|citrix|netscaler|\bf5\b.*big-i[pq]|big-ip|big-iq|juniper|junos|sonicwall|sonicos|check point|sophos|watchguard|barracuda|netapp|hpe networking|aruba|clearpass|comware|aos-cx)`)
	msftRe          = regexp.MustCompile(`(\bmicrosoft\b|windows server|windows \d+|windows vista|windows kernel|win32k|exchange server|sharepoint|internet information services|\biis\b|active directory|\badfs\b|entra id|azure\b|microsoft 365|office 365|sql server|\bsccm\b|configmgr|intune|winrm|kerberos.*microsoft)`)
	hpeNetRe        = regexp.MustCompile(`(?i)(aruba|arubaos|aos-cx|aos-s|clearpass|airwave|instant on|mobility conductor|mobility controller|mobility master|edgeconnect|silver peak|comware|procurve|officeconnect|flexnetwork|flexfabric|\bimc\b|intelligent management center|campus ap|access point|wireless lan|wlan|sd-wan|hpe network|network switch|\bswitch(?:es)?\b|\brouter\b|ap-\d{3}|cx \d{4})`)
	hpeServerStrong = regexp.MustCompile(`(?i)(proliant|\bilo\b|integrated lights-out|oneview|synergy|storeonce|alletra|nimble|simplivity)`)
	hpeNetStrong    = regexp.MustCompile(`(?i)(aruba|arubaos|aos-cx|aos-s|clearpass|airwave|edgeconnect|comware|procurve|\bimc\b|access point|wireless|wlan|sd-wan|network switch|\bswitch(?:es)?\b|\brouter\b|cx \d{4})`)

	rhsaPkgRe       = regexp.MustCompile(`(?i)RHSA-\d{4}:\d+:\s*(?:Critical|Important|Moderate|Low):\s*([A-Za-z0-9._:+/-]+)`)
	usnPkgRe        = regexp.MustCompile(`(?i)USN-\d+-\d+:\s*([A-Za-z0-9._+-]+)\s+vulnerabilit`)
	dsaPkgRe        = regexp.MustCompile(`(?i)DSA-\d+-\d+\s+([A-Za-z0-9._+-]+)`)
	versionTailRe   = regexp.MustCompile(`(?i)\s+v?\d+(?:\.\d+)+.*$`)
	versionTokenRe  = regexp.MustCompile(`(?i)^v?\d+(?:\.\d+)+`)
	productFillerRe = regexp.MustCompile(`(?i)^(security|advisory|advisories|vulnerability|vulnerabilities|multiple|critical|important|moderate|low|update|updates|bulletin|bulletins|patch|patches|release|issue|flaw|for|the|and|with|in|of|to|on|an|a|all|versions?|before|after|through|prior|affecting|allows?|remote|local)$`)
	phpModRe        = regexp.MustCompile(`^php(?::(\d+(?:\.\d+)*))?$`)
	pyModRe         = regexp.MustCompile(`^python(?::?(\d+\.\d+)|(\d)(\d+))$`)
	nodeModRe       = regexp.MustCompile(`^nodejs(?::(\d+(?:\.\d+)*))?$`)
	pgModRe         = regexp.MustCompile(`^postgresql(?::(\d+(?:\.\d+)*))?$`)
	rubyModRe       = regexp.MustCompile(`^ruby(?::(\d+(?:\.\d+)*))?$`)
	mariaModRe      = regexp.MustCompile(`^mariadb(?::(\d+(?:\.\d+)*))?$`)
	jdkModRe        = regexp.MustCompile(`^java-(\d+(?:\.\d+)*)-openjdk$`)

	wpPlugin1Re = regexp.MustCompile(`(?i)\bThe ([A-Z][A-Za-z0-9 ._-]{1,50}?) plugin for WordPress\b`)
	wpPlugin2Re = regexp.MustCompile(`(?i)\bWordPress ([A-Z][A-Za-z0-9 ._-]{1,50}?) plugin\b`)
	ghRefRe     = regexp.MustCompile(`^/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/security/advisories`)
	ghRepoRe    = regexp.MustCompile(`(?i)github\.com/([A-Za-z0-9_.-]+)(?:/([A-Za-z0-9_.-]+))?`)

	descFallbackRes = []*regexp.Regexp{
		regexp.MustCompile(`component of ([A-Z][A-Za-z0-9._-]+(?: [A-Z0-9][A-Za-z0-9._-]+){0,2})`),
		regexp.MustCompile(`microservice of ([A-Z][A-Za-z0-9._-]+(?: [A-Z0-9][A-Za-z0-9._-]+){0,2})`),
		regexp.MustCompile(`(?i)\bIn all versions of ([A-Z][A-Za-z0-9._-]+(?: [A-Z0-9][A-Za-z0-9._-]+){0,2})`),
		regexp.MustCompile(`A vulnerability (?:was |has been )?found in ([A-Z][A-Za-z0-9._-]+(?: [A-Za-z0-9._-]+){0,2}) (?:up to|before|through|version|builds?|\d)`),
		regexp.MustCompile(`^([A-Za-z][A-Za-z0-9._-]+(?: [A-Z0-9][A-Za-z0-9._-]+){0,2}) (?:from \d|(?:switch board )?(?:firmware )?(?:builds?|versions?|before|prior to|through|up to) (?:prior to )?[a-zA-Z]?\d)`),
		regexp.MustCompile(`\bin ([A-Z][A-Za-z0-9._-]+(?: [A-Z0-9][A-Za-z0-9._-]+){0,2}) (?:before|prior to|through|up to|allows|\d)`),
		regexp.MustCompile(`\bin ([A-Z][A-Za-z0-9._-]+(?: [A-Z0-9][A-Za-z0-9._-]+){0,2})`),
	}
	stopVendorRe = regexp.MustCompile(`(?i)^(The|This|An|A|Some|Multiple|Certain|Unspecified|Unknown|Remote|Local|Buffer|Memory|File|Function|Issue|Vulnerability|Flaw|Versions|All|When|Arbitrary|Improper|Cross|Use|Out|Null|Integer|Stack|Heap|Command|Code|Path|Server|Client|Web|User|Admin|Default)$`)
)

var vendorDisplayMap = map[string]string{
	"paloaltonetworks":    "Palo Alto Networks",
	"palo-alto-networks":  "Palo Alto Networks",
	"palo_alto_networks":  "Palo Alto Networks",
	"f5":                  "F5",
	"php":                 "PHP",
	"vmware":              "VMware / Broadcom",
	"broadcom":            "VMware / Broadcom",
	"redhat":              "Red Hat",
	"red_hat":             "Red Hat",
	"red-hat":             "Red Hat",
	"microsoft":           "Microsoft",
	"wordpress":           "WordPress",
	"apache":              "Apache",
	"cisco":               "Cisco",
	"fortinet":            "Fortinet",
	"nodejs":              "Node.js",
	"node.js":             "Node.js",
	"node_js":             "Node.js",
	"gitlab":              "GitLab",
	"github":              "GitHub",
	"ibm":                 "IBM",
	"sap":                 "SAP",
	"hp":                  "HPE",
	"hpe":                 "HPE",
	"qnap":                "QNAP",
	"aws":                 "AWS",
	"amazon":              "AWS",
	"google":              "Google",
	"siemens":             "Siemens",
	"schneider-electric":  "Schneider Electric",
	"schneider_electric":  "Schneider Electric",
	"rockwellautomation":  "Rockwell Automation",
	"rockwell_automation": "Rockwell Automation",
	"manageengine":        "ManageEngine / Zoho",
	"zohocorp":            "ManageEngine / Zoho",
	"progress":            "Progress",
	"connectwise":         "ConnectWise",
	"jetbrains":           "JetBrains",
	"hashicorp":           "HashiCorp",
	"elastic":             "Elastic",
	"canonical":           "Ubuntu",
	"ubuntu":              "Ubuntu",
	"debian":              "Debian",
	"suse":                "SUSE",
	"nvidia":              "NVIDIA",
	"amd":                 "AMD",
	"intel":               "Intel",
	"qualcomm":            "Qualcomm",
	"mediatek":            "MediaTek",
	"samsung":             "Samsung",
	"huawei":              "Huawei",
	"hikvision":           "Hikvision",
	"dahua":               "Dahua",
	"mikrotik":            "MikroTik",
	"zyxel":               "Zyxel",
	"checkpoint":          "Check Point",
	"check_point":         "Check Point",
	"sophos":              "Sophos",
	"watchguard":          "WatchGuard",
	"barracuda":           "Barracuda",
	"commvault":           "Commvault",
	"rubrik":              "Rubrik",
	"netapp":              "NetApp",
	"nutanix":             "Nutanix",
	"proxmox":             "Proxmox",
	"supermicro":          "Supermicro",
	"lenovo":              "Lenovo",
	"cyberark":            "CyberArk",
	"beyondtrust":         "BeyondTrust",
	"tenable":             "Tenable",
	"crowdstrike":         "CrowdStrike",
	"juniper":             "Juniper",
	"citrix":              "Citrix",
	"ivanti":              "Ivanti",
	"sonicwall":           "SonicWall",
	"ubiquiti":            "Ubiquiti",
	"veeam":               "Veeam",
	"okta":                "Okta",
	"oracle":              "Oracle",
	"adobe":               "Adobe",
	"apple":               "Apple",
	"atlassian":           "Atlassian",
	"servicenow":          "ServiceNow",
	"solarwinds":          "SolarWinds",
	"splunk":              "Splunk",
	"cloudflare":          "Cloudflare",
	"synology":            "Synology",
	"netgear":             "Netgear",
	"tp-link":             "TP-Link",
	"dlink":               "D-Link",
	"d-link":              "D-Link",
	"tenda":               "Tenda",
	"totolink":            "TOTOLINK",
	"draytek":             "DrayTek",
	"linksys":             "Linksys",
	"asus":                "ASUS",
	"xiaomi":              "Xiaomi",
	"zte":                 "ZTE",
	"ruijie":              "Ruijie",
	"openvpn":             "OpenVPN",
	"qualys":              "Qualys",
	"rapid7":              "Rapid7",
	"cohesity":            "Cohesity",
	"papercut":            "PaperCut",
	"crushftp":            "CrushFTP",
	"fortra":              "Fortra",
	"cleo":                "Cleo",
	"grafana":             "Grafana",
	"mongodb":             "MongoDB",
	"postgresql":          "PostgreSQL",
	"mysql":               "MySQL",
	"mariadb":             "MariaDB",
	"redis":               "Redis",
	"strapi":              "Strapi",
	"typo3":               "TYPO3",
	"magento":             "Magento",
	"prestashop":          "PrestaShop",
	"moodle":              "Moodle",
	"joomla":              "Joomla",
	"drupal":              "Drupal",
	"mediawiki":           "MediaWiki",
	"nextcloud":           "Nextcloud",
	"owncloud":            "ownCloud",
	"glpi":                "GLPI",
	"dolibarr":            "Dolibarr",
	"osticket":            "osTicket",
	"liferay":             "Liferay",
	"matomo":              "Matomo",
	"langchain":           "LangChain",
	"vllm":                "vLLM",
	"ollama":              "Ollama",
	"mlflow":              "MLflow",
	"sourcecodester":      "SourceCodester",
	"code-projects":       "Code-Projects",
	"code_projects":       "Code-Projects",
	"phpgurukul":          "PHPGurukul",
	"campcodes":           "Campcodes",
	"kashipara":           "Kashipara",
	"thinkphp":            "ThinkPHP",
	"ruoyi":               "RuoYi",
	"jeecgboot":           "JeecgBoot",
	"yonyou":              "Yonyou",
	"seeyon":              "Seeyon",
	"wordpress_project":   "WordPress",
	"linux":               "Linux",
	"openssl":             "OpenSSL",
	"openssh":             "OpenSSH",
	"docker":              "Docker",
	"kubernetes":          "Kubernetes",
	"nginx":               "NGINX",
	"dell":                "Dell",
	"zscaler":             "Zscaler",
	"netskope":            "Netskope",
}

var ecosystemLabels = map[string]string{
	"npm":      "npm",
	"pip":      "PyPI",
	"pypi":     "PyPI",
	"maven":    "Maven",
	"composer": "Composer / PHP",
	"go":       "Go Module",
	"rubygems": "RubyGems",
	"nuget":    "NuGet",
	"rust":     "Cargo / Rust",
	"actions":  "GitHub Actions",
	"erlang":   "Hex / Erlang",
	"swift":    "Swift",
	"pub":      "Dart / Pub",
}

var cnaVendorMap = map[string]string{
	"cisco.com":              "Cisco",
	"fortinet.com":           "Fortinet",
	"paloaltonetworks.com":   "Palo Alto Networks",
	"microsoft.com":          "Microsoft",
	"apple.com":              "Apple",
	"google.com":             "Google",
	"adobe.com":              "Adobe",
	"oracle.com":             "Oracle",
	"redhat.com":             "Red Hat",
	"canonical.com":          "Ubuntu",
	"debian.org":             "Debian",
	"suse.com":               "SUSE",
	"vmware.com":             "VMware / Broadcom",
	"broadcom.com":           "VMware / Broadcom",
	"juniper.net":            "Juniper",
	"citrix.com":             "Citrix",
	"cloud.com":              "Citrix",
	"ivanti.com":             "Ivanti",
	"f5.com":                 "F5",
	"sonicwall.com":          "SonicWall",
	"checkpoint.com":         "Check Point",
	"sophos.com":             "Sophos",
	"watchguard.com":         "WatchGuard",
	"barracuda.com":          "Barracuda",
	"zyxel.com":              "Zyxel",
	"netgear.com":            "Netgear",
	"dlink.com":              "D-Link",
	"tp-link.com":            "TP-Link",
	"mikrotik.com":           "MikroTik",
	"hikvision.com":          "Hikvision",
	"dahuatech.com":          "Dahua",
	"huawei.com":             "Huawei",
	"ibm.com":                "IBM",
	"sap.com":                "SAP",
	"hpe.com":                "HPE",
	"dell.com":               "Dell",
	"lenovo.com":             "Lenovo",
	"nvidia.com":             "NVIDIA",
	"intel.com":              "Intel",
	"amd.com":                "AMD",
	"qualcomm.com":           "Qualcomm",
	"samsung.com":            "Samsung",
	"qnap.com":               "QNAP",
	"synology.com":           "Synology",
	"veeam.com":              "Veeam",
	"atlassian.com":          "Atlassian",
	"gitlab.com":             "GitLab",
	"jetbrains.com":          "JetBrains",
	"hashicorp.com":          "HashiCorp",
	"elastic.co":             "Elastic",
	"mongodb.com":            "MongoDB",
	"grafana.com":            "Grafana",
	"mozilla.org":            "Mozilla",
	"siemens.com":            "Siemens",
	"schneider-electric.com": "Schneider Electric",
	"rockwellautomation.com": "Rockwell Automation",
	"honeywell.com":          "Honeywell",
	"zohocorp.com":           "ManageEngine / Zoho",
	"progress.com":           "Progress",
	"connectwise.com":        "ConnectWise",
	"solarwinds.com":         "SolarWinds",
	"servicenow.com":         "ServiceNow",
	"splunk.com":             "Splunk",
	"okta.com":               "Okta",
	"cloudflare.com":         "Cloudflare",
	"tenable.com":            "Tenable",
	"rapid7.com":             "Rapid7",
	"qualys.com":             "Qualys",
	"cyberark.com":           "CyberArk",
	"wordfence.com":          "WordPress",
	"patchstack.com":         "WordPress",
	"wpscan.com":             "WordPress",
	"automattic.com":         "WordPress",
	"apache.org":             "Apache",
	"php.net":                "PHP",
	"python.org":             "Python",
	"nodejs.org":             "Node.js",
	"kubernetes.io":          "Kubernetes",
	"docker.com":             "Docker",
	"drupal.org":             "Drupal",
	"joomla.org":             "Joomla",
	"typo3.org":              "TYPO3",
	"moodle.org":             "Moodle",
	"nextcloud.com":          "Nextcloud",
	"owncloud.com":           "ownCloud",
	"netapp.com":             "NetApp",
	"commvault.com":          "Commvault",
	"rubrik.com":             "Rubrik",
	"nutanix.com":            "Nutanix",
}

type huntRule struct {
	re    *regexp.Regexp
	url   string
	label string
}

var huntRules = []huntRule{
	{regexp.MustCompile(`(veeam|hyper-v|hyperv)`), "/hunting/templates/veeam-hyperv-backup-exposure-report/", "Veeam/Hyper-V KQL"},
	{regexp.MustCompile(`(palo alto|pan-os|globalprotect|panorama|expedition)`), "/hunting/templates/palo-alto-globalprotect-edge-exposure-report/", "Palo Alto KQL"},
	{regexp.MustCompile(`(zscaler|netskope|stagent)`), "/hunting/templates/zscaler-netskope-sase-exposure-report/", "SASE Agent KQL"},
	{regexp.MustCompile(`(ubiquiti|\bunifi\b|edgeos|edgerouter|sonicwall|sonicos|netextender|\bf5\b.*big-i[pq]|big-ip|big-iq|juniper|junos)`), "/hunting/templates/unifi-f5-sonicwall-edge-exposure-report/", "UniFi/Edge KQL"},
	{regexp.MustCompile(`(fortinet|fortigate|fortiweb|forticlient|fortios|fortimanager|fortianalyzer|fortiproxy|fortimail|fortisiem)`), "/hunting/templates/fortinet-forticlient-edge-exposure-report/", "Fortinet KQL"},
	{regexp.MustCompile(`(\bcisco\b|anyconnect|secure client|secure firewall|ios xe|ios xr|catalyst|meraki|nx-os)`), "/hunting/templates/cisco-secure-client-edge-exposure-report/", "Cisco KQL"},
	{regexp.MustCompile(`(ivanti|pulse secure|connect secure|mobileiron|landesk|epmm)`), "/hunting/templates/ivanti-epm-vpn-exposure-report/", "Ivanti KQL"},
	{regexp.MustCompile(`(citrix|netscaler|xenapp|xendesktop|session recording)`), "/hunting/templates/citrix-workspace-netscaler-exposure-report/", "Citrix KQL"},
	{regexp.MustCompile(`(vmware|esxi|vcenter|vsphere|vmtools|broadcom.*(esxi|vcenter|nsx))`), "/hunting/templates/vmware-broadcom-exposure-report/", "VMware KQL"},
	{regexp.MustCompile(`(internet information services|\biis\b|exchange server|sharepoint)`), "/hunting/templates/microsoft-iis-exchange-sharepoint-exposure-report/", "IIS/Exchange KQL"},
	{regexp.MustCompile(`(crushftp|moveit|goanywhere|cleo|vltrader|lexicom|serv-u)`), "/hunting/templates/mft-file-transfer-exposure-report/", "MFT KQL"},
	{regexp.MustCompile(`(nginx|haproxy|traefik|envoy|caddy)`), "/hunting/templates/nginx-reverse-proxy-exposure-report/", "NGINX/Proxy KQL"},
	{regexp.MustCompile(`(confluence|jira|bitbucket|atlassian|gitlab|jenkins|teamcity|docker)`), "/hunting/templates/devops-atlassian-gitlab-jenkins-exposure-report/", "DevOps KQL"},
	{regexp.MustCompile(`(sql server|mssql|postgresql|postgres|mysql|mariadb|redis|mongodb)`), "/hunting/templates/database-servers-exposure-report/", "Database KQL"},
	{regexp.MustCompile(`(node\.js|nodejs|next\.js|nextjs|\bpython\b|django|fastapi|asp\.net)`), "/hunting/templates/nodejs-python-dotnet-runtime-exposure-report/", "Runtime KQL"},
	{regexp.MustCompile(`(\bphp\b|php-cgi|php-fpm|xampp|wampserver|wordpress|drupal|laravel)`), "/hunting/templates/php-web-runtime-exposure-report/", "PHP KQL"},
	{regexp.MustCompile(`(apache|tomcat|httpd|activemq|ofbiz)`), "/hunting/templates/apache-httpd-tomcat-exposure-report/", "Apache KQL"},
	{regexp.MustCompile(`(adobe|acrobat|coldfusion)`), "/hunting/templates/adobe-acrobat-reader-exposure-report/", "Adobe KQL"},
	{regexp.MustCompile(`(openssl|libssl|libcrypto|boringssl)`), "/hunting/templates/openssl-exposure-and-activity-report/", "OpenSSL KQL"},
	{regexp.MustCompile(`(\bjava\b|\bjdk\b|\bjre\b|log4j|openjdk)`), "/hunting/templates/java-log4j-exposure-and-activity-report/", "Java/JVM KQL"},
	{regexp.MustCompile(`(7-zip|7zip)`), "/hunting/templates/7zip-archive-exposure-and-activity-report/", "7-Zip KQL"},
	{regexp.MustCompile(`(\bcurl\b|libcurl)`), "/hunting/templates/curl-libcurl-exposure-and-activity-report/", "cURL KQL"},
	{regexp.MustCompile(`(screenconnect|connectwise|n-able|n-central|simplehelp|anydesk|teamviewer|openssh)`), "/hunting/templates/rmm-and-remote-access-exposure-report/", "RMM/SSH KQL"},
	{regexp.MustCompile(`(microsoft|windows|adfs|sccm|\.net framework)`), "/hunting/templates/windows-server-core-services-exposure-report/", "Windows KQL"},
}

type vendorRule struct {
	re     *regexp.Regexp
	vendor string
	prodFn func(t string) string
}

var vendorRules = []vendorRule{
	{regexp.MustCompile(`(3scale|openshift|red hat|\brhel\b|keycloak|wildfly|jboss)`), "Red Hat", func(t string) string {
		if strings.Contains(t, "3scale") {
			return "3scale Operator"
		}
		if strings.Contains(t, "openshift") {
			return "OpenShift"
		}
		if strings.Contains(t, "keycloak") {
			return "Keycloak"
		}
		return "Enterprise Linux"
	}},
	{regexp.MustCompile(`(amazon web services|\baws\b|amazon eks|amazon ec2|amazon s3|aws iam|aws lambda|cloudfront)`), "AWS", func(t string) string {
		if regexp.MustCompile(`\beks\b`).MatchString(t) {
			return "EKS"
		}
		if regexp.MustCompile(`\bec2\b`).MatchString(t) {
			return "EC2"
		}
		return "Cloud Services"
	}},
	{regexp.MustCompile(`(google cloud|\bgcp\b|\bgke\b|bigquery|cloud run)`), "Google Cloud", func(t string) string {
		if regexp.MustCompile(`\bgke\b`).MatchString(t) {
			return "GKE"
		}
		return "GCP"
	}},
	{regexp.MustCompile(`(google chrome|chromium)`), "Google", func(string) string { return "Chrome" }},
	{regexp.MustCompile(`(mozilla firefox|thunderbird)`), "Mozilla", func(t string) string {
		if strings.Contains(t, "thunderbird") {
			return "Thunderbird"
		}
		return "Firefox"
	}},
	{regexp.MustCompile(`(microsoft|windows|azure|entra id|office 365|microsoft 365|sharepoint|exchange server|internet information services|\biis\b|hyper-v|sql server|\.net)`), "Microsoft", func(t string) string {
		switch {
		case strings.Contains(t, "azure") || strings.Contains(t, "entra id"):
			return "Azure / Entra ID"
		case strings.Contains(t, "exchange"):
			return "Exchange Server"
		case strings.Contains(t, "sharepoint"):
			return "SharePoint"
		case regexp.MustCompile(`\biis\b`).MatchString(t):
			return "IIS"
		case strings.Contains(t, "hyper-v"):
			return "Hyper-V"
		case strings.Contains(t, "sql server"):
			return "SQL Server"
		case strings.Contains(t, "edge"):
			return "Edge"
		default:
			return "Windows"
		}
	}},
	{regexp.MustCompile(`(vmware|broadcom.*(esxi|vcenter|vsphere|nsx|cloud foundation|aria|horizon)|esxi\b|vcenter|vsphere)`), "VMware / Broadcom", func(t string) string {
		switch {
		case strings.Contains(t, "vcenter"):
			return "vCenter Server"
		case strings.Contains(t, "esxi"):
			return "ESXi"
		case strings.Contains(t, "nsx"):
			return "NSX"
		default:
			return "vSphere / VMware"
		}
	}},
	{regexp.MustCompile(`(\bcisco\b|secure firewall|ios xe|ios xr|catalyst|meraki|anyconnect|sd-wan)`), "Cisco", func(t string) string {
		if strings.Contains(t, "asa") || strings.Contains(t, "ftd") || strings.Contains(t, "secure firewall") {
			return "Secure Firewall ASA / FTD"
		}
		if strings.Contains(t, "ios xe") {
			return "IOS XE"
		}
		return "Network Infrastructure"
	}},
	{regexp.MustCompile(`(palo alto|pan-os|globalprotect|panorama)`), "Palo Alto Networks", func(t string) string {
		if strings.Contains(t, "globalprotect") {
			return "GlobalProtect / PAN-OS"
		}
		return "PAN-OS"
	}},
	{regexp.MustCompile(`(fortinet|fortigate|fortios|fortiweb|forticlient|fortimanager|fortianalyzer|fortiproxy)`), "Fortinet", func(t string) string {
		switch {
		case strings.Contains(t, "fortiweb"):
			return "FortiWeb"
		case strings.Contains(t, "forticlient"):
			return "FortiClient"
		case strings.Contains(t, "fortimanager"):
			return "FortiManager"
		default:
			return "FortiGate / FortiOS"
		}
	}},
	{regexp.MustCompile(`(check point|checkpoint|gaia os|quantum gateway)`), "Check Point", func(string) string { return "Quantum / VPN" }},
	{regexp.MustCompile(`(sophos|sfos)`), "Sophos", func(string) string { return "Firewall / Endpoint" }},
	{regexp.MustCompile(`(watchguard|firebox)`), "WatchGuard", func(string) string { return "Firebox" }},
	{regexp.MustCompile(`barracuda`), "Barracuda", func(string) string { return "Security Appliance" }},
	{regexp.MustCompile(`veeam`), "Veeam", func(t string) string {
		if strings.Contains(t, "backup") {
			return "Backup & Replication"
		}
		return "Veeam Platform"
	}},
	{regexp.MustCompile(`commvault`), "Commvault", func(string) string { return "Backup Platform" }},
	{regexp.MustCompile(`rubrik`), "Rubrik", func(string) string { return "Data Security" }},
	{regexp.MustCompile(`cohesity`), "Cohesity", func(string) string { return "DataProtect" }},
	{regexp.MustCompile(`netapp`), "NetApp", func(string) string { return "ONTAP / Storage" }},
	{regexp.MustCompile(`nutanix`), "Nutanix", func(string) string { return "Cloud Platform" }},
	{regexp.MustCompile(`proxmox`), "Proxmox", func(string) string { return "Proxmox VE" }},
	{regexp.MustCompile(`supermicro`), "Supermicro", func(string) string { return "BMC / Firmware" }},
	{regexp.MustCompile(`lenovo`), "Lenovo", func(string) string { return "System / Firmware" }},
	{regexp.MustCompile(`(ivanti|pulse secure|connect secure|epmm)`), "Ivanti", func(string) string { return "Connect Secure / EPM" }},
	{regexp.MustCompile(`(citrix|netscaler)`), "Citrix", func(string) string { return "NetScaler ADC / Gateway" }},
	{regexp.MustCompile(`(\bf5\b|big-ip|big-iq)`), "F5", func(string) string { return "BIG-IP" }},
	{regexp.MustCompile(`(juniper|junos)`), "Juniper", func(string) string { return "Junos OS" }},
	{regexp.MustCompile(`(sonicwall|sonicos)`), "SonicWall", func(string) string { return "SonicOS / Firewall" }},
	{regexp.MustCompile(`(ubiquiti|\bunifi\b|edgeos)`), "Ubiquiti", func(string) string { return "UniFi" }},
	{regexp.MustCompile(`zscaler`), "Zscaler", func(string) string { return "Zero Trust / Client" }},
	{regexp.MustCompile(`netskope`), "Netskope", func(string) string { return "SASE Client" }},
	{regexp.MustCompile(`openvpn`), "OpenVPN", func(string) string { return "Access Server" }},
	{regexp.MustCompile(`crowdstrike`), "CrowdStrike", func(string) string { return "Falcon" }},
	{regexp.MustCompile(`(tenable|nessus)`), "Tenable", func(string) string { return "Nessus / Platform" }},
	{regexp.MustCompile(`qualys`), "Qualys", func(string) string { return "Cloud Platform" }},
	{regexp.MustCompile(`rapid7`), "Rapid7", func(string) string { return "Insight / Platform" }},
	{regexp.MustCompile(`cyberark`), "CyberArk", func(string) string { return "Identity / PAM" }},
	{regexp.MustCompile(`beyondtrust`), "BeyondTrust", func(string) string { return "PAM / Remote Support" }},
	{regexp.MustCompile(`(kubernetes|\bk8s\b|ingress-nginx|kubectl|kubelet|\betcd\b|helm\b|rancher)`), "Kubernetes", func(t string) string {
		if strings.Contains(t, "ingress-nginx") {
			return "Ingress-NGINX"
		}
		if strings.Contains(t, "rancher") {
			return "Rancher"
		}
		return "Kubernetes Cluster"
	}},
	{regexp.MustCompile(`(docker|containerd|podman|moby)`), "Docker", func(t string) string {
		if strings.Contains(t, "containerd") {
			return "containerd"
		}
		return "Docker Engine"
	}},
	{regexp.MustCompile(`cloudflare`), "Cloudflare", func(string) string { return "Cloudflare Platform" }},
	{regexp.MustCompile(`okta\b`), "Okta", func(string) string { return "Identity Cloud" }},
	{regexp.MustCompile(`(oracle\b|weblogic|peoplesoft|e-business suite)`), "Oracle", func(t string) string {
		if strings.Contains(t, "weblogic") {
			return "WebLogic Server"
		}
		return "Oracle Enterprise"
	}},
	{regexp.MustCompile(`(\bsap\b|netweaver|s/4hana|sapgui)`), "SAP", func(t string) string {
		if strings.Contains(t, "netweaver") {
			return "NetWeaver"
		}
		return "SAP Enterprise"
	}},
	{regexp.MustCompile(`(\bibm\b|websphere|qradar|db2|maximo|aix\b)`), "IBM", func(t string) string {
		if strings.Contains(t, "websphere") {
			return "WebSphere"
		}
		if strings.Contains(t, "qradar") {
			return "QRadar"
		}
		return "IBM Enterprise"
	}},
	{regexp.MustCompile(`(manageengine|zohocorp)`), "ManageEngine / Zoho", func(string) string { return "IT Management" }},
	{regexp.MustCompile(`(progress software|moveit|whatsup gold|flowmon|loadmaster|\bkemp\b)`), "Progress", func(t string) string {
		if strings.Contains(t, "moveit") {
			return "MOVEit"
		}
		if strings.Contains(t, "whatsup") {
			return "WhatsUp Gold"
		}
		if strings.Contains(t, "flowmon") {
			return "Flowmon"
		}
		return "LoadMaster"
	}},
	{regexp.MustCompile(`(connectwise|screenconnect)`), "ConnectWise", func(string) string { return "ScreenConnect" }},
	{regexp.MustCompile(`crushftp`), "CrushFTP", func(string) string { return "MFT Server" }},
	{regexp.MustCompile(`(goanywhere|fortra)`), "Fortra", func(string) string { return "GoAnywhere MFT" }},
	{regexp.MustCompile(`(cleo\b|vltrader|lexicom)`), "Cleo", func(string) string { return "MFT / Integration" }},
	{regexp.MustCompile(`papercut`), "PaperCut", func(string) string { return "MF / NG" }},
	{regexp.MustCompile(`(jetbrains|teamcity|intellij)`), "JetBrains", func(t string) string {
		if strings.Contains(t, "teamcity") {
			return "TeamCity"
		}
		return "Developer Tools"
	}},
	{regexp.MustCompile(`(hashicorp|terraform|consul\b|nomad\b)`), "HashiCorp", func(t string) string {
		if strings.Contains(t, "terraform") {
			return "Terraform"
		}
		if strings.Contains(t, "vault") {
			return "Vault"
		}
		return "Infrastructure"
	}},
	{regexp.MustCompile(`grafana`), "Grafana", func(string) string { return "Observability" }},
	{regexp.MustCompile(`prometheus`), "Prometheus", func(string) string { return "Monitoring" }},
	{regexp.MustCompile(`(elasticsearch|kibana|logstash|opensearch)`), "Elastic", func(t string) string {
		if strings.Contains(t, "kibana") {
			return "Kibana"
		}
		if strings.Contains(t, "opensearch") {
			return "OpenSearch"
		}
		return "Elasticsearch"
	}},
	{regexp.MustCompile(`mongodb`), "MongoDB", func(string) string { return "Database" }},
	{regexp.MustCompile(`(postgresql|pgbouncer)`), "PostgreSQL", func(string) string { return "Database" }},
	{regexp.MustCompile(`mysql`), "MySQL", func(string) string { return "Database" }},
	{regexp.MustCompile(`mariadb`), "MariaDB", func(string) string { return "Database" }},
	{regexp.MustCompile(`redis\b`), "Redis", func(string) string { return "In-Memory Store" }},
	{regexp.MustCompile(`gitlab`), "GitLab", func(string) string { return "GitLab CE / EE" }},
	{regexp.MustCompile(`jenkins`), "Jenkins", func(string) string { return "Jenkins CI" }},
	{regexp.MustCompile(`(atlassian|confluence|jira|bitbucket)`), "Atlassian", func(t string) string {
		if strings.Contains(t, "confluence") {
			return "Confluence"
		}
		if strings.Contains(t, "jira") {
			return "Jira"
		}
		return "Atlassian Server"
	}},
	{regexp.MustCompile(`(apache|tomcat|activemq|ofbiz|struts)`), "Apache", func(t string) string {
		if strings.Contains(t, "tomcat") {
			return "Tomcat"
		}
		return "HTTP Server"
	}},
	{regexp.MustCompile(`(nginx|haproxy|traefik|envoy)`), "NGINX / Proxy", func(t string) string {
		if strings.Contains(t, "nginx") {
			return "NGINX"
		}
		return "Reverse Proxy"
	}},
	{regexp.MustCompile(`(spring framework|spring boot|spring security)`), "Spring", func(string) string { return "Framework" }},
	{regexp.MustCompile(`strapi`), "Strapi", func(string) string { return "Headless CMS" }},
	{regexp.MustCompile(`ghost cms`), "Ghost", func(string) string { return "CMS" }},
	{regexp.MustCompile(`craft cms`), "Craft CMS", func(string) string { return "CMS" }},
	{regexp.MustCompile(`typo3`), "TYPO3", func(string) string { return "CMS" }},
	{regexp.MustCompile(`magento`), "Magento", func(string) string { return "E-Commerce" }},
	{regexp.MustCompile(`prestashop`), "PrestaShop", func(string) string { return "E-Commerce" }},
	{regexp.MustCompile(`moodle`), "Moodle", func(string) string { return "LMS" }},
	{regexp.MustCompile(`joomla`), "Joomla", func(string) string { return "CMS" }},
	{regexp.MustCompile(`drupal`), "Drupal", func(string) string { return "CMS" }},
	{regexp.MustCompile(`mediawiki`), "MediaWiki", func(string) string { return "Wiki" }},
	{regexp.MustCompile(`nextcloud`), "Nextcloud", func(string) string { return "Collaboration" }},
	{regexp.MustCompile(`owncloud`), "ownCloud", func(string) string { return "File Sync" }},
	{regexp.MustCompile(`glpi`), "GLPI", func(string) string { return "ITSM" }},
	{regexp.MustCompile(`dolibarr`), "Dolibarr", func(string) string { return "ERP / CRM" }},
	{regexp.MustCompile(`osticket`), "osTicket", func(string) string { return "Ticketing" }},
	{regexp.MustCompile(`liferay`), "Liferay", func(string) string { return "DXP" }},
	{regexp.MustCompile(`matomo`), "Matomo", func(string) string { return "Analytics" }},
	{regexp.MustCompile(`sourcecodester`), "SourceCodester", func(string) string { return "PHP App" }},
	{regexp.MustCompile(`code-projects`), "Code-Projects", func(string) string { return "PHP App" }},
	{regexp.MustCompile(`phpgurukul`), "PHPGurukul", func(string) string { return "PHP App" }},
	{regexp.MustCompile(`campcodes`), "Campcodes", func(string) string { return "PHP App" }},
	{regexp.MustCompile(`kashipara`), "Kashipara", func(string) string { return "PHP App" }},
	{regexp.MustCompile(`thinkphp`), "ThinkPHP", func(string) string { return "PHP Framework" }},
	{regexp.MustCompile(`ruoyi`), "RuoYi", func(string) string { return "Admin Framework" }},
	{regexp.MustCompile(`jeecg`), "JeecgBoot", func(string) string { return "Low-Code Platform" }},
	{regexp.MustCompile(`yonyou`), "Yonyou", func(string) string { return "ERP" }},
	{regexp.MustCompile(`weaver e-cology`), "Weaver", func(string) string { return "E-Cology" }},
	{regexp.MustCompile(`seeyon`), "Seeyon", func(string) string { return "OA" }},
	{regexp.MustCompile(`langchain`), "LangChain", func(string) string { return "AI Framework" }},
	{regexp.MustCompile(`vllm`), "vLLM", func(string) string { return "LLM Serving" }},
	{regexp.MustCompile(`ollama`), "Ollama", func(string) string { return "LLM Runtime" }},
	{regexp.MustCompile(`comfyui`), "ComfyUI", func(string) string { return "AI Workflow" }},
	{regexp.MustCompile(`mlflow`), "MLflow", func(string) string { return "MLOps" }},
	{regexp.MustCompile(`(ray\b.*anyscale|anyscale)`), "Anyscale Ray", func(string) string { return "AI Compute" }},
	{regexp.MustCompile(`ruby on rails`), "Ruby on Rails", func(string) string { return "Web Framework" }},
	{regexp.MustCompile(`linkpi`), "LinkPi", func(string) string { return "ENC Encoder" }},
	{regexp.MustCompile(`(django|flask|fastapi|\bpython\b)`), "Python", func(t string) string {
		if strings.Contains(t, "django") {
			return "Django"
		}
		if strings.Contains(t, "fastapi") {
			return "FastAPI"
		}
		if strings.Contains(t, "flask") {
			return "Flask"
		}
		return "Runtime"
	}},
	{regexp.MustCompile(`(\bphp\b|laravel|symfony)`), "PHP", func(t string) string {
		if strings.Contains(t, "laravel") {
			return "Laravel"
		}
		if strings.Contains(t, "symfony") {
			return "Symfony"
		}
		return "PHP Runtime"
	}},
	{regexp.MustCompile(`(wordpress|elementor|woocommerce)`), "WordPress", func(string) string { return "WordPress Plugin" }},
	{regexp.MustCompile(`(node\.js|nodejs|next\.js|nextjs)`), "Node.js", func(t string) string {
		if regexp.MustCompile(`next\.?js`).MatchString(t) {
			return "Next.js"
		}
		return "Node.js Runtime"
	}},
	{regexp.MustCompile(`openssh`), "OpenSSH", func(string) string { return "OpenSSH Server" }},
	{regexp.MustCompile(`openssl`), "OpenSSL", func(string) string { return "OpenSSL" }},
	{regexp.MustCompile(`qnap`), "QNAP", func(string) string { return "NAS / QTS" }},
	{regexp.MustCompile(`synology`), "Synology", func(string) string { return "NAS / DSM" }},
	{regexp.MustCompile(`d-link`), "D-Link", func(string) string { return "Router / Device" }},
	{regexp.MustCompile(`totolink`), "TOTOLINK", func(string) string { return "Router / Extender" }},
	{regexp.MustCompile(`tenda\b`), "Tenda", func(string) string { return "Router" }},
	{regexp.MustCompile(`tp-link`), "TP-Link", func(string) string { return "Router / Omada" }},
	{regexp.MustCompile(`zyxel`), "Zyxel", func(string) string { return "Router / Firewall" }},
	{regexp.MustCompile(`(mikrotik|routeros)`), "MikroTik", func(string) string { return "RouterOS" }},
	{regexp.MustCompile(`(draytek|vigor)`), "DrayTek", func(string) string { return "Router" }},
	{regexp.MustCompile(`netgear`), "Netgear", func(string) string { return "Router / Switch" }},
	{regexp.MustCompile(`linksys`), "Linksys", func(string) string { return "Router" }},
	{regexp.MustCompile(`hikvision`), "Hikvision", func(string) string { return "IP Camera / NVR" }},
	{regexp.MustCompile(`dahua`), "Dahua", func(string) string { return "IP Camera / NVR" }},
	{regexp.MustCompile(`huawei`), "Huawei", func(string) string { return "Network / Device" }},
	{regexp.MustCompile(`zte\b`), "ZTE", func(string) string { return "Network / Device" }},
	{regexp.MustCompile(`ruijie`), "Ruijie", func(string) string { return "Network / Device" }},
	{regexp.MustCompile(`(asuswrt|asus router)`), "ASUS", func(string) string { return "Router" }},
	{regexp.MustCompile(`nvidia`), "NVIDIA", func(string) string { return "GPU / Driver" }},
	{regexp.MustCompile(`intel\b`), "Intel", func(string) string { return "CPU / Driver" }},
	{regexp.MustCompile(`\bamd\b`), "AMD", func(string) string { return "CPU / Firmware" }},
	{regexp.MustCompile(`qualcomm`), "Qualcomm", func(string) string { return "Chipset" }},
	{regexp.MustCompile(`mediatek`), "MediaTek", func(string) string { return "Chipset" }},
	{regexp.MustCompile(`samsung`), "Samsung", func(string) string { return "Device / Mobile" }},
	{regexp.MustCompile(`xiaomi`), "Xiaomi", func(string) string { return "Device / Mobile" }},
	{regexp.MustCompile(`(ubuntu|canonical)`), "Ubuntu", func(string) string { return "Ubuntu Linux" }},
	{regexp.MustCompile(`debian`), "Debian", func(string) string { return "Debian Linux" }},
	{regexp.MustCompile(`(suse\b|opensuse)`), "SUSE", func(string) string { return "SUSE Linux" }},
	{regexp.MustCompile(`linux kernel`), "Linux", func(string) string { return "Linux Kernel" }},
	{regexp.MustCompile(`(adobe|acrobat|coldfusion|experience manager)`), "Adobe", func(t string) string {
		if strings.Contains(t, "coldfusion") {
			return "ColdFusion"
		}
		return "Acrobat / AEM"
	}},
	{regexp.MustCompile(`(apple|\bios\b|macos|safari|ipados)`), "Apple", func(t string) string {
		if strings.Contains(t, "macos") {
			return "macOS"
		}
		return "iOS / Safari"
	}},
	{regexp.MustCompile(`(mitel|micollab|mivoice|nupoint)`), "Mitel", func(t string) string {
		if strings.Contains(t, "micollab") {
			return "MiCollab"
		}
		if strings.Contains(t, "mivoice") {
			return "MiVoice"
		}
		if strings.Contains(t, "nupoint") {
			return "NuPoint"
		}
		return "Communications"
	}},
	{regexp.MustCompile(`acronis`), "Acronis", func(t string) string {
		if strings.Contains(t, "backup") || strings.Contains(t, "cyber protect") {
			return "Cyber Protect / Backup"
		}
		return "Acronis Platform"
	}},
	{regexp.MustCompile(`(llama\.cpp|ggml)`), "llama.cpp", func(string) string { return "LLM Runtime" }},
	{regexp.MustCompile(`trustlynx`), "TrustLynx", func(string) string { return "SignBox" }},
	{regexp.MustCompile(`siemens`), "Siemens", func(string) string { return "ICS / SCADA" }},
	{regexp.MustCompile(`schneider electric`), "Schneider Electric", func(string) string { return "ICS / SCADA" }},
	{regexp.MustCompile(`(rockwell automation|allen-bradley)`), "Rockwell Automation", func(string) string { return "ICS / SCADA" }},
	{regexp.MustCompile(`honeywell`), "Honeywell", func(string) string { return "ICS / SCADA" }},
	{regexp.MustCompile(`mitsubishi electric`), "Mitsubishi Electric", func(string) string { return "ICS / SCADA" }},
	{regexp.MustCompile(`servicenow`), "ServiceNow", func(string) string { return "Now Platform" }},
	{regexp.MustCompile(`solarwinds`), "SolarWinds", func(string) string { return "Orion / Web Help Desk" }},
	{regexp.MustCompile(`splunk`), "Splunk", func(string) string { return "Splunk Enterprise" }},
	{regexp.MustCompile(`(dell\b|poweredge|idrac|openmanage|vxrail)`), "Dell", func(t string) string {
		if strings.Contains(t, "idrac") {
			return "iDRAC"
		}
		return "Enterprise Infra"
	}},
	{regexp.MustCompile(`(\bhpe\b|hewlett packard|proliant|\bilo\b|aruba)`), "HPE", func(t string) string {
		_, p := ClassifyHPE(t)
		return p
	}},
}

// Meta holds classification metadata attached to radar entries.
type Meta struct {
	Vendor       string
	VendorKey    string
	Product      string
	IsCloud      bool
	IsBrowser    bool
	InfraTier    string
	InfraLabel   string
	InfraMatched bool
	HuntURL      string
	HuntLabel    string
	HuntMatched  bool
}

// NormSlug normalizes a label into a lowercase hyphenated slug.
func NormSlug(s string) string {
	low := strings.ToLower(s)
	return strings.Trim(slugRe.ReplaceAllString(low, "-"), "-")
}

// HumanizeVendorName normalizes raw CPE/GitHub/ecosystem vendor tokens for display.
func HumanizeVendorName(raw string) string {
	s := strings.TrimSpace(bsEscapeRe.ReplaceAllString(raw, "$1"))
	if s == "" {
		return ""
	}
	low := strings.ToLower(s)
	if d, ok := vendorDisplayMap[low]; ok {
		return d
	}
	compact := sepRe.ReplaceAllString(low, "")
	if d, ok := vendorDisplayMap[compact]; ok {
		return d
	}
	s = strings.ReplaceAll(s, "_", " ")
	s = strings.TrimSpace(spaceRe.ReplaceAllString(s, " "))
	words := strings.Split(s, " ")
	for i, w := range words {
		if w == "" {
			continue
		}
		if len(w) <= 3 && w == strings.ToUpper(w) && upperAcroRe.MatchString(w) {
			continue
		}
		if d, ok := vendorDisplayMap[strings.ToLower(w)]; ok {
			words[i] = d
		} else {
			words[i] = strings.ToUpper(w[:1]) + w[1:]
		}
	}
	return strings.Join(words, " ")
}

// ExtractVendorFromCNA maps a CNA sourceIdentifier email domain to a vendor name.
func ExtractVendorFromCNA(sourceIdentifier string) string {
	raw := strings.ToLower(strings.TrimSpace(sourceIdentifier))
	idx := strings.LastIndex(raw, "@")
	if idx < 0 || idx == len(raw)-1 {
		return ""
	}
	dom := strings.TrimSpace(raw[idx+1:])
	if dom == "" || dom == "mitre.org" || dom == "nist.gov" || dom == "vuldb.com" || dom == "github.com" {
		return ""
	}
	if v, ok := cnaVendorMap[dom]; ok {
		return v
	}
	parts := strings.Split(dom, ".")
	if len(parts) >= 2 {
		last2 := strings.Join(parts[len(parts)-2:], ".")
		if v, ok := cnaVendorMap[last2]; ok {
			return v
		}
	}
	return ""
}

// ExtractVendorFromRefs derives vendor/product hints from advisory reference URLs.
func ExtractVendorFromRefs(refs []string) (string, string) {
	for _, raw := range refs {
		u, err := url.Parse(strings.TrimSpace(raw))
		if err != nil {
			continue
		}
		host := strings.ToLower(u.Hostname())
		switch {
		case strings.Contains(host, "wordfence.com") || strings.Contains(host, "wpscan.com") || strings.Contains(host, "patchstack.com"):
			return "WordPress", ""
		case host == "msrc.microsoft.com" || host == "portal.msrc.microsoft.com":
			return "Microsoft", ""
		case host == "sec.cloudapps.cisco.com" || host == "tools.cisco.com":
			return "Cisco", ""
		case host == "fortiguard.com" || host == "www.fortiguard.com":
			return "Fortinet", ""
		case host == "security.paloaltonetworks.com":
			return "Palo Alto Networks", ""
		case host == "access.redhat.com" || host == "bugzilla.redhat.com":
			return "Red Hat", ""
		case host == "ubuntu.com" || host == "usn.ubuntu.com":
			return "Ubuntu", ""
		case host == "www.debian.org" || host == "security-tracker.debian.org":
			return "Debian", ""
		case host == "github.com":
			if m := ghRefRe.FindStringSubmatch(u.Path); len(m) == 3 {
				return HumanizeVendorName(m[1]), m[2]
			}
		}
	}
	return "", ""
}

// DeriveGHSAVendorProduct infers vendor/product from a GHSA package name, ecosystem, and repo URL.
func DeriveGHSAVendorProduct(pkgName, ecosystem, sourceCodeLocation string) (string, string) {
	pkg := strings.TrimSpace(pkgName)
	ecoLow := strings.ToLower(strings.TrimSpace(ecosystem))
	ecoLabel := ecosystemLabels[ecoLow]
	if ecoLabel == "" {
		ecoLabel = strings.TrimSpace(ecosystem)
	}
	vendor := ""
	product := pkg

	if loc := strings.TrimSpace(sourceCodeLocation); loc != "" {
		if m := ghRepoRe.FindStringSubmatch(loc); len(m) >= 2 && m[1] != "" {
			vendor = HumanizeVendorName(m[1])
			if product == "" && len(m) >= 3 && m[2] != "" {
				product = strings.TrimSuffix(m[2], ".git")
			}
		}
	}
	if vendor == "" && pkg != "" {
		switch {
		case strings.HasPrefix(pkg, "@") && strings.Contains(pkg, "/"):
			parts := strings.SplitN(pkg[1:], "/", 2)
			vendor = HumanizeVendorName(parts[0])
			if len(parts) == 2 && parts[1] != "" {
				product = parts[1]
			}
		case strings.Contains(pkg, "/"):
			parts := strings.Split(pkg, "/")
			if parts[0] == "github.com" && len(parts) >= 3 {
				vendor = HumanizeVendorName(parts[1])
				product = parts[2]
			} else if len(parts) >= 2 && parts[0] != "" {
				vendor = HumanizeVendorName(parts[0])
				product = strings.Join(parts[1:], "/")
			}
		case strings.Contains(pkg, ":"):
			parts := strings.SplitN(pkg, ":", 2)
			segs := strings.Split(parts[0], ".")
			pick := segs[0]
			if len(segs) >= 2 && segs[1] != "" {
				pick = segs[1]
			}
			vendor = HumanizeVendorName(pick)
			if len(parts) == 2 && parts[1] != "" {
				product = parts[1]
			}
		}
	}
	if vendor == "" {
		vendor = ecoLabel
	}
	return vendor, product
}

// IsBrowserText reports whether text mentions a consumer browser engine/product.
func IsBrowserText(text string) bool {
	return browserRe.MatchString(text)
}

// MatchPriorityInfra classifies priority infrastructure tiers.
func MatchPriorityInfra(text string) (tier, label string, matched bool) {
	t := strings.ToLower(text)
	isEdge := edgeBrowserRe.MatchString(t)
	if virtRe.MatchString(t) {
		return "virt", "VIRT / BACKUP", true
	}
	if netRe.MatchString(t) {
		return "net", "NET / EDGE", true
	}
	if !isEdge && msftRe.MatchString(t) {
		return "msft", "MICROSOFT", true
	}
	return "", "", false
}

// MatchHuntQuery maps advisory/CVE text to a KQL hunting template URL.
func MatchHuntQuery(text string) (url, label string, matched bool) {
	t := strings.ToLower(text)
	for _, r := range huntRules {
		if r.re.MatchString(t) {
			return r.url, r.label, true
		}
	}
	return "/hunting/templates/master-software-cve-exposure-template/", "Hunt Template", false
}

// ClassifyHPE distinguishes HPE Networking (Aruba, Comware, switches, WLAN, IMC) from HPE Servers & Storage.
func ClassifyHPE(text string) (vendor, product string) {
	t := strings.ToLower(text)
	isNet := hpeNetRe.MatchString(t) && (!hpeServerStrong.MatchString(t) || hpeNetStrong.MatchString(t))
	if isNet {
		switch {
		case strings.Contains(t, "clearpass"):
			return "HPE Networking", "Aruba ClearPass"
		case strings.Contains(t, "aos-cx") || regexp.MustCompile(`cx \d{4}`).MatchString(t):
			return "HPE Networking", "Aruba AOS-CX"
		case strings.Contains(t, "arubaos") || strings.Contains(t, "mobility conductor") || strings.Contains(t, "mobility controller") || strings.Contains(t, "mobility master"):
			return "HPE Networking", "ArubaOS"
		case strings.Contains(t, "instant on"):
			return "HPE Networking", "Aruba Instant On"
		case strings.Contains(t, "edgeconnect") || strings.Contains(t, "silver peak"):
			return "HPE Networking", "Aruba EdgeConnect"
		case strings.Contains(t, "airwave"):
			return "HPE Networking", "Aruba AirWave"
		case strings.Contains(t, "comware"):
			return "HPE Networking", "HPE Comware"
		case regexp.MustCompile(`\bimc\b`).MatchString(t) || strings.Contains(t, "intelligent management center"):
			return "HPE Networking", "HPE IMC"
		default:
			return "HPE Networking", "Aruba / Networking"
		}
	}
	switch {
	case strings.Contains(t, "proliant") || regexp.MustCompile(`\bilo\b`).MatchString(t) || strings.Contains(t, "integrated lights-out"):
		return "HPE Servers", "ProLiant / iLO"
	case strings.Contains(t, "oneview"):
		return "HPE Servers", "OneView"
	case strings.Contains(t, "synergy"):
		return "HPE Servers", "Synergy"
	case strings.Contains(t, "alletra") || strings.Contains(t, "nimble"):
		return "HPE Servers", "Alletra / Nimble"
	case strings.Contains(t, "storeonce"):
		return "HPE Servers", "StoreOnce"
	case strings.Contains(t, "simplivity"):
		return "HPE Servers", "SimpliVity"
	case strings.Contains(t, "superdome"):
		return "HPE Servers", "Superdome"
	case strings.Contains(t, "greenlake"):
		return "HPE Servers", "GreenLake"
	default:
		return "HPE Servers", "Servers & Storage"
	}
}

func mapRHSAProduct(rawPkg string) string {
	tok := strings.TrimRight(strings.TrimSpace(rawPkg), ".,;:")
	if tok == "" {
		return ""
	}
	low := strings.ToLower(tok)
	if m := phpModRe.FindStringSubmatch(low); m != nil {
		if m[1] != "" {
			return "PHP " + m[1]
		}
		return "PHP"
	}
	if m := pyModRe.FindStringSubmatch(low); m != nil {
		ver := m[1]
		if ver == "" {
			ver = m[2] + "." + m[3]
		}
		return "Python " + ver
	}
	if low == "python" || low == "python3" {
		return "Python"
	}
	if m := nodeModRe.FindStringSubmatch(low); m != nil {
		if m[1] != "" {
			return "Node.js " + m[1]
		}
		return "Node.js"
	}
	if m := pgModRe.FindStringSubmatch(low); m != nil {
		if m[1] != "" {
			return "PostgreSQL " + m[1]
		}
		return "PostgreSQL"
	}
	if m := rubyModRe.FindStringSubmatch(low); m != nil {
		if m[1] != "" {
			return "Ruby " + m[1]
		}
		return "Ruby"
	}
	if m := mariaModRe.FindStringSubmatch(low); m != nil {
		if m[1] != "" {
			return "MariaDB " + m[1]
		}
		return "MariaDB"
	}
	if m := jdkModRe.FindStringSubmatch(low); m != nil {
		return "OpenJDK " + m[1]
	}
	switch low {
	case "kernel", "kernel-rt":
		return "RHEL Kernel"
	case "httpd":
		return "Apache HTTP Server"
	case "openssl":
		return "OpenSSL"
	case "openssh":
		return "OpenSSH"
	case "firefox":
		return "Firefox"
	case "thunderbird":
		return "Thunderbird"
	case "chromium":
		return "Chromium"
	}
	if strings.Contains(low, "openshift") || strings.HasPrefix(low, "rhocp") {
		return "OpenShift"
	}
	if strings.Contains(tok, ":") {
		parts := strings.SplitN(tok, ":", 2)
		return strings.TrimSpace(HumanizeVendorName(parts[0]) + " " + parts[1])
	}
	return HumanizeVendorName(tok)
}

func extractVendorNamedProduct(vendor, text string) string {
	v := strings.TrimSpace(vendor)
	if len(v) < 3 || text == "" {
		return ""
	}
	re, err := regexp.Compile(`\b` + regexp.QuoteMeta(v) + `\s+([A-Z][A-Za-z0-9._-]+(?:\s+[A-Z0-9][A-Za-z0-9._-]*){0,2})`)
	if err != nil {
		return ""
	}
	m := re.FindStringSubmatch(text)
	if len(m) < 2 {
		return ""
	}
	var kept []string
	for _, w := range strings.Fields(m[1]) {
		cleanW := strings.TrimRight(w, ",:;.()")
		if cleanW == "" || productFillerRe.MatchString(cleanW) || versionTokenRe.MatchString(cleanW) {
			break
		}
		kept = append(kept, cleanW)
	}
	cand := strings.TrimSpace(strings.Join(kept, " "))
	if len(cand) < 2 || len(cand) > 44 || strings.EqualFold(cand, v) {
		return ""
	}
	return cand
}

func cleanCandidate(raw string) string {
	s := strings.TrimRight(strings.TrimSpace(raw), ",:;.")
	s = strings.TrimSpace(versionTailRe.ReplaceAllString(s, ""))
	if len(s) < 3 || len(s) > 60 {
		return ""
	}
	first := strings.Fields(s)[0]
	if stopVendorRe.MatchString(first) || stopVendorRe.MatchString(s) {
		return ""
	}
	return s
}

// ClassifyRadarItem computes full vendor, product, infra, and hunt-template metadata.
func ClassifyRadarItem(vendor, product, title, summary string) Meta {
	combinedParts := make([]string, 0, 2)
	if strings.TrimSpace(title) != "" {
		combinedParts = append(combinedParts, strings.TrimSpace(title))
	}
	if strings.TrimSpace(summary) != "" {
		combinedParts = append(combinedParts, strings.TrimSpace(summary))
	}
	combinedText := strings.Join(combinedParts, " ")

	text := strings.TrimSpace(strings.Join([]string{vendor, product, combinedText}, " "))
	tier, label, infraMatched := MatchPriorityInfra(text)
	huntURL, huntLabel, huntMatched := MatchHuntQuery(text)

	v := HumanizeVendorName(vendor)
	p := strings.TrimSpace(product)
	t := strings.ToLower(strings.Join([]string{v, p, combinedText}, " "))

	// Extract WordPress plugin/theme name even when vendor is already set by CNA
	if (v == "" || v == "WordPress") && p == "" {
		if m := wpPlugin1Re.FindStringSubmatch(combinedText); len(m) > 1 {
			v = "WordPress"
			p = strings.TrimSpace(m[1])
		} else if m := wpPlugin2Re.FindStringSubmatch(combinedText); len(m) > 1 {
			v = "WordPress"
			p = strings.TrimSpace(m[1])
		}
	}

	// Dedicated advisory package extractors (Red Hat RHSA, Ubuntu USN, Debian DSA)
	if p == "" && (v == "Red Hat" || strings.Contains(strings.ToLower(combinedText), "rhsa-")) {
		if m := rhsaPkgRe.FindStringSubmatch(combinedText); len(m) > 1 {
			if v == "" {
				v = "Red Hat"
			}
			p = mapRHSAProduct(m[1])
		}
	}
	if p == "" && (v == "Ubuntu" || strings.Contains(strings.ToLower(combinedText), "usn-")) {
		if m := usnPkgRe.FindStringSubmatch(combinedText); len(m) > 1 {
			if v == "" {
				v = "Ubuntu"
			}
			p = HumanizeVendorName(m[1])
		}
	}
	if p == "" && (v == "Debian" || strings.Contains(strings.ToLower(combinedText), "dsa-")) {
		if m := dsaPkgRe.FindStringSubmatch(combinedText); len(m) > 1 {
			if v == "" {
				v = "Debian"
			}
			p = HumanizeVendorName(m[1])
		}
	}

	if v == "" {
		for _, r := range vendorRules {
			if r.re.MatchString(t) {
				v = r.vendor
				if p == "" {
					p = r.prodFn(t)
				}
				break
			}
		}
	}

	// Normalize HPE into HPE Networking vs HPE Servers
	if v == "HPE" || v == "HPE Networking" || v == "HPE Servers" {
		hv, hp := ClassifyHPE(t)
		v = hv
		if p == "" {
			p = hp
		}
	}

	// When vendor is already known (e.g. CNA / feed / ref), still fill missing product consistently
	if v != "" && p == "" {
		if named := extractVendorNamedProduct(v, combinedText); named != "" {
			p = named
		} else {
			for _, r := range vendorRules {
				if strings.EqualFold(r.vendor, v) {
					p = r.prodFn(t)
					break
				}
			}
		}
	}

	if v == "" {
		for _, pat := range descFallbackRes {
			if m := pat.FindStringSubmatch(combinedText); len(m) > 1 {
				if cand := cleanCandidate(m[1]); cand != "" {
					v = cand
					break
				}
			}
		}
	}

	if p != "" && v != "" && strings.EqualFold(p, v) {
		p = ""
	}

	isCloud := cloudRe.MatchString(t)
	infraTier := ""
	infraLabel := ""
	if infraMatched {
		infraTier = tier
		infraLabel = label
	} else if isCloud {
		infraTier = "cloud"
		infraLabel = "CLOUD / K8S"
	}

	return Meta{
		Vendor:       v,
		VendorKey:    NormSlug(v),
		Product:      p,
		IsCloud:      isCloud,
		IsBrowser:    IsBrowserText(text),
		InfraTier:    infraTier,
		InfraLabel:   infraLabel,
		InfraMatched: infraMatched,
		HuntURL:      huntURL,
		HuntLabel:    huntLabel,
		HuntMatched:  huntMatched,
	}
}
