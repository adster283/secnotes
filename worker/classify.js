/**
 * Canonical Vendor / Product / Priority-Infra / Hunt-Template Classifier
 * Shared parity with internal/classify/classify.go so /api/radar.json classifies
 * KEV, NVD 2.0, GHSA, vendor PSIRTs, and CERT advisories consistently.
 */

const BROWSER_RE = /(google chrome|chromium|microsoft edge|mozilla firefox|apple safari|opera browser|brave browser|vivaldi|webkit|blink in google|v8 in google|dawn in google)/i;
const EDGE_BROWSER_RE = /(microsoft edge|edge \(chromium|edge browser|chromium-based edge)/i;

const CLOUD_RE = /(amazon web services|\baws\b|amazon eks|amazon ec2|amazon s3|aws iam|aws lambda|cloudfront|azure\b|entra id|microsoft 365|office 365|google cloud|\bgcp\b|\bgke\b|kubernetes|\bk8s\b|openshift|3scale|rancher|argo cd|argocd|argo project|ingress-nginx|helm\b|\betcd\b|docker|containerd|podman|terraform|hashicorp|vault\b|consul\b|nomad\b|cloudflare|okta\b|snowflake|databricks|grafana|prometheus|gitlab|github actions|jenkins|cloud foundation|\bvcf\b|pgbouncer|postgresql|redis\b|mongodb|elasticsearch|opensearch|nginx|haproxy|traefik|envoy|keycloak|servicenow|salesforce)/i;

const HPE_NET_RE = /(aruba|arubaos|aos-cx|aos-s|clearpass|airwave|instant on|mobility conductor|mobility controller|mobility master|edgeconnect|silver peak|comware|procurve|officeconnect|flexnetwork|flexfabric|\bimc\b|intelligent management center|campus ap|access point|wireless lan|wlan|sd-wan|hpe network|network switch|\bswitch(?:es)?\b|\brouter\b|ap-\d{3}|cx \d{4})/i;
const HPE_SERVER_STRONG_RE = /(proliant|\bilo\b|integrated lights-out|oneview|synergy|storeonce|alletra|nimble|simplivity)/i;
const HPE_NET_STRONG_RE = /(aruba|arubaos|aos-cx|aos-s|clearpass|airwave|edgeconnect|comware|procurve|\bimc\b|access point|wireless|wlan|sd-wan|network switch|\bswitch(?:es)?\b|\brouter\b|cx \d{4})/i;

const RHSA_PKG_RE = /RHSA-\d{4}:\d+:\s*(?:Critical|Important|Moderate|Low):\s*([A-Za-z0-9._:+/-]+)/i;
const USN_PKG_RE = /USN-\d+-\d+:\s*([A-Za-z0-9._+-]+)\s+vulnerabilit/i;
const DSA_PKG_RE = /DSA-\d+-\d+\s+([A-Za-z0-9._+-]+)/i;
const PRODUCT_FILLER_RE = /^(security|advisory|advisories|vulnerability|vulnerabilities|multiple|critical|important|moderate|low|update|updates|bulletin|bulletins|patch|patches|release|issue|flaw|for|the|and|with|in|of|to|on|an|a|all|versions?|before|after|through|prior|affecting|allows?|remote|local)$/i;

export function classifyHpe(text) {
  const t = String(text || "").toLowerCase();
  const isNet = HPE_NET_RE.test(t) && (!HPE_SERVER_STRONG_RE.test(t) || HPE_NET_STRONG_RE.test(t));
  if (isNet) {
    let product = "Aruba / Networking";
    if (/clearpass/.test(t)) product = "Aruba ClearPass";
    else if (/aos-cx|cx \d{4}/.test(t)) product = "Aruba AOS-CX";
    else if (/arubaos|mobility conductor|mobility controller|mobility master/.test(t)) product = "ArubaOS";
    else if (/instant on/.test(t)) product = "Aruba Instant On";
    else if (/edgeconnect|silver peak/.test(t)) product = "Aruba EdgeConnect";
    else if (/airwave/.test(t)) product = "Aruba AirWave";
    else if (/comware/.test(t)) product = "HPE Comware";
    else if (/\bimc\b|intelligent management center/.test(t)) product = "HPE IMC";
    return { vendor: "HPE Networking", product };
  }
  let product = "Servers & Storage";
  if (/proliant|\bilo\b|integrated lights-out/.test(t)) product = "ProLiant / iLO";
  else if (/oneview/.test(t)) product = "OneView";
  else if (/synergy/.test(t)) product = "Synergy";
  else if (/alletra|nimble/.test(t)) product = "Alletra / Nimble";
  else if (/storeonce/.test(t)) product = "StoreOnce";
  else if (/simplivity/.test(t)) product = "SimpliVity";
  else if (/superdome/.test(t)) product = "Superdome";
  else if (/greenlake/.test(t)) product = "GreenLake";
  return { vendor: "HPE Servers", product };
}

function mapRhsaProduct(rawPkg) {
  const tok = String(rawPkg || "").trim().replace(/[.,;:]+$/, "");
  if (!tok) return "";
  const low = tok.toLowerCase();
  if (/^php(?::(\d+(?:\.\d+)*))?$/.test(low)) {
    const m = low.match(/^php(?::(\d+(?:\.\d+)*))?$/);
    return m && m[1] ? `PHP ${m[1]}` : "PHP";
  }
  const pyMod = low.match(/^python(?::?(\d+\.\d+)|(\d)(\d+))$/);
  if (pyMod) {
    const ver = pyMod[1] || `${pyMod[2]}.${pyMod[3]}`;
    return `Python ${ver}`;
  }
  if (low === "python" || low === "python3") return "Python";
  const nodeMod = low.match(/^nodejs(?::(\d+(?:\.\d+)*))?$/);
  if (nodeMod) return nodeMod[1] ? `Node.js ${nodeMod[1]}` : "Node.js";
  const pgMod = low.match(/^postgresql(?::(\d+(?:\.\d+)*))?$/);
  if (pgMod) return pgMod[1] ? `PostgreSQL ${pgMod[1]}` : "PostgreSQL";
  const rubyMod = low.match(/^ruby(?::(\d+(?:\.\d+)*))?$/);
  if (rubyMod) return rubyMod[1] ? `Ruby ${rubyMod[1]}` : "Ruby";
  const mariaMod = low.match(/^mariadb(?::(\d+(?:\.\d+)*))?$/);
  if (mariaMod) return mariaMod[1] ? `MariaDB ${mariaMod[1]}` : "MariaDB";
  const jdkMod = low.match(/^java-(\d+(?:\.\d+)*)-openjdk$/);
  if (jdkMod) return `OpenJDK ${jdkMod[1]}`;
  if (low === "kernel" || low === "kernel-rt") return "RHEL Kernel";
  if (low === "httpd") return "Apache HTTP Server";
  if (low === "openssl") return "OpenSSL";
  if (low === "openssh") return "OpenSSH";
  if (low === "firefox") return "Firefox";
  if (low === "thunderbird") return "Thunderbird";
  if (low === "chromium") return "Chromium";
  if (low.includes("openshift") || low.startsWith("rhocp")) return "OpenShift";
  if (tok.includes(":")) {
    const [base, stream] = tok.split(":", 2);
    return `${humanizeVendorName(base)} ${stream}`.trim();
  }
  return humanizeVendorName(tok);
}

function escapeRegexLiteral(s) {
  return String(s || "").replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function extractVendorNamedProduct(vendor, text) {
  const v = String(vendor || "").trim();
  if (!v || v.length < 3 || !text) return "";
  const re = new RegExp(`\\b${escapeRegexLiteral(v)}\\s+([A-Z][A-Za-z0-9._-]+(?:\\s+[A-Z0-9][A-Za-z0-9._-]*){0,2})`);
  const m = String(text).match(re);
  if (!m || !m[1]) return "";
  const words = m[1].trim().split(/\s+/);
  const kept = [];
  for (const w of words) {
    const cleanW = w.replace(/[,:;.()]+$/, "");
    if (!cleanW || PRODUCT_FILLER_RE.test(cleanW) || /^v?\d+(?:\.\d+)+/.test(cleanW)) break;
    kept.push(cleanW);
  }
  const cand = kept.join(" ").trim();
  if (cand.length < 2 || cand.length > 44 || cand.toLowerCase() === v.toLowerCase()) return "";
  return cand;
}

const VENDOR_DISPLAY_MAP = {
  "paloaltonetworks": "Palo Alto Networks",
  "palo-alto-networks": "Palo Alto Networks",
  "palo_alto_networks": "Palo Alto Networks",
  "f5": "F5",
  "php": "PHP",
  "vmware": "VMware / Broadcom",
  "broadcom": "VMware / Broadcom",
  "redhat": "Red Hat",
  "red_hat": "Red Hat",
  "red-hat": "Red Hat",
  "microsoft": "Microsoft",
  "wordpress": "WordPress",
  "apache": "Apache",
  "cisco": "Cisco",
  "fortinet": "Fortinet",
  "nodejs": "Node.js",
  "node.js": "Node.js",
  "node_js": "Node.js",
  "gitlab": "GitLab",
  "github": "GitHub",
  "ibm": "IBM",
  "sap": "SAP",
  "hp": "HPE",
  "hpe": "HPE",
  "qnap": "QNAP",
  "aws": "AWS",
  "amazon": "AWS",
  "google": "Google",
  "siemens": "Siemens",
  "schneider-electric": "Schneider Electric",
  "schneider_electric": "Schneider Electric",
  "rockwellautomation": "Rockwell Automation",
  "rockwell_automation": "Rockwell Automation",
  "manageengine": "ManageEngine / Zoho",
  "zohocorp": "ManageEngine / Zoho",
  "progress": "Progress",
  "connectwise": "ConnectWise",
  "jetbrains": "JetBrains",
  "hashicorp": "HashiCorp",
  "elastic": "Elastic",
  "canonical": "Ubuntu",
  "ubuntu": "Ubuntu",
  "debian": "Debian",
  "suse": "SUSE",
  "nvidia": "NVIDIA",
  "amd": "AMD",
  "intel": "Intel",
  "qualcomm": "Qualcomm",
  "mediatek": "MediaTek",
  "samsung": "Samsung",
  "huawei": "Huawei",
  "hikvision": "Hikvision",
  "dahua": "Dahua",
  "mikrotik": "MikroTik",
  "zyxel": "Zyxel",
  "checkpoint": "Check Point",
  "check_point": "Check Point",
  "sophos": "Sophos",
  "watchguard": "WatchGuard",
  "barracuda": "Barracuda",
  "commvault": "Commvault",
  "rubrik": "Rubrik",
  "netapp": "NetApp",
  "nutanix": "Nutanix",
  "proxmox": "Proxmox",
  "supermicro": "Supermicro",
  "lenovo": "Lenovo",
  "cyberark": "CyberArk",
  "beyondtrust": "BeyondTrust",
  "tenable": "Tenable",
  "crowdstrike": "CrowdStrike",
  "juniper": "Juniper",
  "citrix": "Citrix",
  "ivanti": "Ivanti",
  "sonicwall": "SonicWall",
  "ubiquiti": "Ubiquiti",
  "veeam": "Veeam",
  "okta": "Okta",
  "oracle": "Oracle",
  "adobe": "Adobe",
  "apple": "Apple",
  "atlassian": "Atlassian",
  "servicenow": "ServiceNow",
  "solarwinds": "SolarWinds",
  "splunk": "Splunk",
  "cloudflare": "Cloudflare",
  "synology": "Synology",
  "netgear": "Netgear",
  "tp-link": "TP-Link",
  "dlink": "D-Link",
  "d-link": "D-Link",
  "tenda": "Tenda",
  "totolink": "TOTOLINK",
  "draytek": "DrayTek",
  "linksys": "Linksys",
  "asus": "ASUS",
  "xiaomi": "Xiaomi",
  "zte": "ZTE",
  "ruijie": "Ruijie",
  "openvpn": "OpenVPN",
  "qualys": "Qualys",
  "rapid7": "Rapid7",
  "cohesity": "Cohesity",
  "papercut": "PaperCut",
  "crushftp": "CrushFTP",
  "fortra": "Fortra",
  "cleo": "Cleo",
  "grafana": "Grafana",
  "mongodb": "MongoDB",
  "postgresql": "PostgreSQL",
  "mysql": "MySQL",
  "mariadb": "MariaDB",
  "redis": "Redis",
  "strapi": "Strapi",
  "typo3": "TYPO3",
  "magento": "Magento",
  "prestashop": "PrestaShop",
  "moodle": "Moodle",
  "joomla": "Joomla",
  "drupal": "Drupal",
  "mediawiki": "MediaWiki",
  "nextcloud": "Nextcloud",
  "owncloud": "ownCloud",
  "glpi": "GLPI",
  "dolibarr": "Dolibarr",
  "osticket": "osTicket",
  "liferay": "Liferay",
  "matomo": "Matomo",
  "langchain": "LangChain",
  "vllm": "vLLM",
  "ollama": "Ollama",
  "mlflow": "MLflow",
  "sourcecodester": "SourceCodester",
  "code-projects": "Code-Projects",
  "code_projects": "Code-Projects",
  "phpgurukul": "PHPGurukul",
  "campcodes": "Campcodes",
  "kashipara": "Kashipara",
  "thinkphp": "ThinkPHP",
  "ruoyi": "RuoYi",
  "jeecgboot": "JeecgBoot",
  "yonyou": "Yonyou",
  "seeyon": "Seeyon",
  "wordpress_project": "WordPress",
  "linux": "Linux",
  "openssl": "OpenSSL",
  "openssh": "OpenSSH",
  "docker": "Docker",
  "kubernetes": "Kubernetes",
  "nginx": "NGINX",
  "dell": "Dell",
  "zscaler": "Zscaler",
  "netskope": "Netskope"
};

const ECOSYSTEM_LABELS = {
  npm: "npm",
  pip: "PyPI",
  pypi: "PyPI",
  maven: "Maven",
  composer: "Composer / PHP",
  go: "Go Module",
  rubygems: "RubyGems",
  nuget: "NuGet",
  rust: "Cargo / Rust",
  actions: "GitHub Actions",
  erlang: "Hex / Erlang",
  swift: "Swift",
  pub: "Dart / Pub"
};

const CNA_VENDOR_MAP = {
  "cisco.com": "Cisco",
  "fortinet.com": "Fortinet",
  "paloaltonetworks.com": "Palo Alto Networks",
  "microsoft.com": "Microsoft",
  "apple.com": "Apple",
  "google.com": "Google",
  "adobe.com": "Adobe",
  "oracle.com": "Oracle",
  "redhat.com": "Red Hat",
  "canonical.com": "Ubuntu",
  "debian.org": "Debian",
  "suse.com": "SUSE",
  "vmware.com": "VMware / Broadcom",
  "broadcom.com": "VMware / Broadcom",
  "juniper.net": "Juniper",
  "citrix.com": "Citrix",
  "cloud.com": "Citrix",
  "ivanti.com": "Ivanti",
  "f5.com": "F5",
  "sonicwall.com": "SonicWall",
  "checkpoint.com": "Check Point",
  "sophos.com": "Sophos",
  "watchguard.com": "WatchGuard",
  "barracuda.com": "Barracuda",
  "zyxel.com": "Zyxel",
  "netgear.com": "Netgear",
  "dlink.com": "D-Link",
  "tp-link.com": "TP-Link",
  "mikrotik.com": "MikroTik",
  "hikvision.com": "Hikvision",
  "dahuatech.com": "Dahua",
  "huawei.com": "Huawei",
  "ibm.com": "IBM",
  "sap.com": "SAP",
  "hpe.com": "HPE",
  "dell.com": "Dell",
  "lenovo.com": "Lenovo",
  "nvidia.com": "NVIDIA",
  "intel.com": "Intel",
  "amd.com": "AMD",
  "qualcomm.com": "Qualcomm",
  "samsung.com": "Samsung",
  "qnap.com": "QNAP",
  "synology.com": "Synology",
  "veeam.com": "Veeam",
  "atlassian.com": "Atlassian",
  "gitlab.com": "GitLab",
  "jetbrains.com": "JetBrains",
  "hashicorp.com": "HashiCorp",
  "elastic.co": "Elastic",
  "mongodb.com": "MongoDB",
  "grafana.com": "Grafana",
  "mozilla.org": "Mozilla",
  "siemens.com": "Siemens",
  "schneider-electric.com": "Schneider Electric",
  "rockwellautomation.com": "Rockwell Automation",
  "honeywell.com": "Honeywell",
  "zohocorp.com": "ManageEngine / Zoho",
  "progress.com": "Progress",
  "connectwise.com": "ConnectWise",
  "solarwinds.com": "SolarWinds",
  "servicenow.com": "ServiceNow",
  "splunk.com": "Splunk",
  "okta.com": "Okta",
  "cloudflare.com": "Cloudflare",
  "tenable.com": "Tenable",
  "rapid7.com": "Rapid7",
  "qualys.com": "Qualys",
  "cyberark.com": "CyberArk",
  "wordfence.com": "WordPress",
  "patchstack.com": "WordPress",
  "wpscan.com": "WordPress",
  "automattic.com": "WordPress",
  "apache.org": "Apache",
  "php.net": "PHP",
  "python.org": "Python",
  "nodejs.org": "Node.js",
  "kubernetes.io": "Kubernetes",
  "docker.com": "Docker",
  "drupal.org": "Drupal",
  "joomla.org": "Joomla",
  "typo3.org": "TYPO3",
  "moodle.org": "Moodle",
  "nextcloud.com": "Nextcloud",
  "owncloud.com": "ownCloud",
  "netapp.com": "NetApp",
  "commvault.com": "Commvault",
  "rubrik.com": "Rubrik",
  "nutanix.com": "Nutanix"
};

const STOP_WORDS_RE = /^(The|This|An|A|Some|Multiple|Certain|Unspecified|Unknown|Remote|Local|Buffer|Memory|File|Function|Issue|Vulnerability|Flaw|Versions|All|When|Arbitrary|Improper|Cross|Use|Out|Null|Integer|Stack|Heap|Command|Code|Path|Server|Client|Web|User|Admin|Default)$/i;

export function normSlug(s) {
  return String(s || "").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "");
}

export function humanizeVendorName(raw) {
  const s = String(raw || "").trim().replace(/\\(.)/g, "$1");
  if (!s) return "";
  const low = s.toLowerCase();
  if (VENDOR_DISPLAY_MAP[low]) return VENDOR_DISPLAY_MAP[low];
  const compact = low.replace(/[_\s-]+/g, "");
  if (VENDOR_DISPLAY_MAP[compact]) return VENDOR_DISPLAY_MAP[compact];
  return s
    .replace(/[_]+/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .split(" ")
    .map((w) => {
      if (!w) return "";
      if (w.length <= 3 && w === w.toUpperCase() && /^[A-Z0-9]+$/.test(w)) return w;
      if (VENDOR_DISPLAY_MAP[w.toLowerCase()]) return VENDOR_DISPLAY_MAP[w.toLowerCase()];
      return w.charAt(0).toUpperCase() + w.slice(1);
    })
    .filter(Boolean)
    .join(" ");
}

export function extractVendorFromCna(sourceIdentifier) {
  const raw = String(sourceIdentifier || "").trim().toLowerCase();
  if (!raw || !raw.includes("@")) return "";
  const dom = raw.split("@").pop().trim();
  if (!dom || dom === "mitre.org" || dom === "nvd@nist.gov" || dom === "nist.gov" || dom === "vuldb.com" || dom === "github.com") {
    return "";
  }
  if (CNA_VENDOR_MAP[dom]) return CNA_VENDOR_MAP[dom];
  const parts = dom.split(".");
  if (parts.length >= 2) {
    const last2 = parts.slice(-2).join(".");
    if (CNA_VENDOR_MAP[last2]) return CNA_VENDOR_MAP[last2];
  }
  return "";
}

export function extractVendorFromRefs(refs) {
  if (!Array.isArray(refs)) return { vendor: "", product: "" };
  for (const r of refs) {
    const urlStr = String(typeof r === "string" ? r : r?.url || "").trim();
    if (!urlStr) continue;
    let u;
    try { u = new URL(urlStr); } catch { continue; }
    const host = u.hostname.toLowerCase();
    const path = u.pathname;
    if (host.includes("wordfence.com") || host.includes("wpscan.com") || host.includes("patchstack.com")) {
      return { vendor: "WordPress", product: "" };
    }
    if (host === "msrc.microsoft.com" || host === "portal.msrc.microsoft.com") return { vendor: "Microsoft", product: "" };
    if (host === "sec.cloudapps.cisco.com" || host === "tools.cisco.com") return { vendor: "Cisco", product: "" };
    if (host === "fortiguard.com" || host === "www.fortiguard.com") return { vendor: "Fortinet", product: "" };
    if (host === "security.paloaltonetworks.com") return { vendor: "Palo Alto Networks", product: "" };
    if (host === "access.redhat.com" || host === "bugzilla.redhat.com") return { vendor: "Red Hat", product: "" };
    if (host === "ubuntu.com" || host === "usn.ubuntu.com") return { vendor: "Ubuntu", product: "" };
    if (host === "www.debian.org" || host === "security-tracker.debian.org") return { vendor: "Debian", product: "" };
    if (host === "github.com") {
      const m = path.match(/^\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)\/security\/advisories/);
      if (m && m[1] && m[2]) {
        return { vendor: humanizeVendorName(m[1]), product: m[2] };
      }
    }
  }
  return { vendor: "", product: "" };
}

export function deriveGhsaVendorProduct(pkgName, ecosystem, sourceCodeLocation) {
  const pkg = String(pkgName || "").trim();
  const ecoLow = String(ecosystem || "").trim().toLowerCase();
  const ecoLabel = ECOSYSTEM_LABELS[ecoLow] || (ecosystem ? String(ecosystem).trim() : "");
  let vendor = "";
  let product = pkg;

  const loc = String(sourceCodeLocation || "").trim();
  if (loc) {
    const gh = loc.match(/github\.com\/([A-Za-z0-9_.-]+)(?:\/([A-Za-z0-9_.-]+))?/i);
    if (gh && gh[1]) {
      vendor = humanizeVendorName(gh[1]);
      if (!product && gh[2]) product = gh[2].replace(/\.git$/i, "");
    }
  }
  if (!vendor && pkg) {
    if (pkg.startsWith("@") && pkg.includes("/")) {
      const [scope, name] = pkg.slice(1).split("/", 2);
      vendor = humanizeVendorName(scope);
      product = name || pkg;
    } else if (pkg.includes("/")) {
      const parts = pkg.split("/").filter(Boolean);
      if (parts[0] === "github.com" && parts.length >= 3) {
        vendor = humanizeVendorName(parts[1]);
        product = parts[2];
      } else if (parts.length >= 2) {
        vendor = humanizeVendorName(parts[0]);
        product = parts.slice(1).join("/");
      }
    } else if (pkg.includes(":")) {
      const [group, artifact] = pkg.split(":", 2);
      const segs = group.split(".").filter(Boolean);
      const pick = segs.length >= 2 ? segs[1] : segs[0];
      vendor = humanizeVendorName(pick);
      product = artifact || pkg;
    }
  }
  if (!vendor) vendor = ecoLabel;
  return { vendor, product };
}

export function isBrowserText(text) {
  return BROWSER_RE.test(String(text || ""));
}

export function matchPriorityInfra(text) {
  const t = String(text || "").toLowerCase();
  const isEdge = EDGE_BROWSER_RE.test(t);

  if (/(vmware|broadcom.*(esxi|vcenter|vsphere|nsx|cloud foundation|aria|horizon|workstation)|esxi\b|vcenter|vsphere|hyper-v|hyperv|veeam|commvault|rubrik|cohesity|nutanix|proxmox)/.test(t)) {
    return { tier: "virt", label: "VIRT / BACKUP", matched: true };
  }
  if (/(\bcisco\b|asa\b.*cisco|cisco.*(asa|ftd|ios xe|ios xr|anyconnect|secure client|secure firewall|meraki|ise|nx-os|catalyst)|palo alto|pan-os|globalprotect|ubiquiti|\bunifi\b|edgeos|edgerouter|fortinet|fortios|fortigate|fortiweb|fortimanager|fortianalyzer|fortiproxy|forticlient|fortimail|fortisiem|zscaler|netskope|ivanti|pulse secure|connect secure|citrix|netscaler|\bf5\b.*big-i[pq]|big-ip|big-iq|juniper|junos|sonicwall|sonicos|check point|sophos|watchguard|barracuda|netapp|hpe networking|aruba|clearpass|comware|aos-cx)/.test(t)) {
    return { tier: "net", label: "NET / EDGE", matched: true };
  }
  if (!isEdge && /(\bmicrosoft\b|windows server|windows \d+|windows vista|windows kernel|win32k|exchange server|sharepoint|internet information services|\biis\b|active directory|\badfs\b|entra id|azure\b|microsoft 365|office 365|sql server|\bsccm\b|configmgr|intune|winrm|kerberos.*microsoft)/.test(t)) {
    return { tier: "msft", label: "MICROSOFT", matched: true };
  }
  return { tier: "", label: "", matched: false };
}

export function matchHuntQuery(text) {
  const t = String(text || "").toLowerCase();
  const rules = [
    [/(veeam|hyper-v|hyperv)/, "/hunting/templates/veeam-hyperv-backup-exposure-report/", "Veeam/Hyper-V KQL"],
    [/(palo alto|pan-os|globalprotect|panorama|expedition)/, "/hunting/templates/palo-alto-globalprotect-edge-exposure-report/", "Palo Alto KQL"],
    [/(zscaler|netskope|stagent)/, "/hunting/templates/zscaler-netskope-sase-exposure-report/", "SASE Agent KQL"],
    [/(ubiquiti|\bunifi\b|edgeos|edgerouter|sonicwall|sonicos|netextender|\bf5\b.*big-i[pq]|big-ip|big-iq|juniper|junos)/, "/hunting/templates/unifi-f5-sonicwall-edge-exposure-report/", "UniFi/Edge KQL"],
    [/(fortinet|fortigate|fortiweb|forticlient|fortios|fortimanager|fortianalyzer|fortiproxy|fortimail|fortisiem)/, "/hunting/templates/fortinet-forticlient-edge-exposure-report/", "Fortinet KQL"],
    [/(\bcisco\b|anyconnect|secure client|secure firewall|ios xe|ios xr|catalyst|meraki|nx-os)/, "/hunting/templates/cisco-secure-client-edge-exposure-report/", "Cisco KQL"],
    [/(ivanti|pulse secure|connect secure|mobileiron|landesk|epmm)/, "/hunting/templates/ivanti-epm-vpn-exposure-report/", "Ivanti KQL"],
    [/(citrix|netscaler|xenapp|xendesktop|session recording)/, "/hunting/templates/citrix-workspace-netscaler-exposure-report/", "Citrix KQL"],
    [/(vmware|esxi|vcenter|vsphere|vmtools|broadcom.*(esxi|vcenter|nsx))/, "/hunting/templates/vmware-broadcom-exposure-report/", "VMware KQL"],
    [/(internet information services|\biis\b|exchange server|sharepoint)/, "/hunting/templates/microsoft-iis-exchange-sharepoint-exposure-report/", "IIS/Exchange KQL"],
    [/(crushftp|moveit|goanywhere|cleo|vltrader|lexicom|serv-u)/, "/hunting/templates/mft-file-transfer-exposure-report/", "MFT KQL"],
    [/(nginx|haproxy|traefik|envoy|caddy)/, "/hunting/templates/nginx-reverse-proxy-exposure-report/", "NGINX/Proxy KQL"],
    [/(confluence|jira|bitbucket|atlassian|gitlab|jenkins|teamcity|docker)/, "/hunting/templates/devops-atlassian-gitlab-jenkins-exposure-report/", "DevOps KQL"],
    [/(sql server|mssql|postgresql|postgres|mysql|mariadb|redis|mongodb)/, "/hunting/templates/database-servers-exposure-report/", "Database KQL"],
    [/(node\.js|nodejs|next\.js|nextjs|\bpython\b|django|fastapi|asp\.net)/, "/hunting/templates/nodejs-python-dotnet-runtime-exposure-report/", "Runtime KQL"],
    [/(\bphp\b|php-cgi|php-fpm|xampp|wampserver|wordpress|drupal|laravel)/, "/hunting/templates/php-web-runtime-exposure-report/", "PHP KQL"],
    [/(apache|tomcat|httpd|activemq|ofbiz)/, "/hunting/templates/apache-httpd-tomcat-exposure-report/", "Apache KQL"],
    [/(adobe|acrobat|coldfusion)/, "/hunting/templates/adobe-acrobat-reader-exposure-report/", "Adobe KQL"],
    [/(openssl|libssl|libcrypto|boringssl)/, "/hunting/templates/openssl-exposure-and-activity-report/", "OpenSSL KQL"],
    [/(\bjava\b|\bjdk\b|\bjre\b|log4j|openjdk)/, "/hunting/templates/java-log4j-exposure-and-activity-report/", "Java/JVM KQL"],
    [/(7-zip|7zip)/, "/hunting/templates/7zip-archive-exposure-and-activity-report/", "7-Zip KQL"],
    [/(\bcurl\b|libcurl)/, "/hunting/templates/curl-libcurl-exposure-and-activity-report/", "cURL KQL"],
    [/(screenconnect|connectwise|n-able|n-central|simplehelp|anydesk|teamviewer|openssh)/, "/hunting/templates/rmm-and-remote-access-exposure-report/", "RMM/SSH KQL"],
    [/(microsoft|windows|adfs|sccm|\.net framework)/, "/hunting/templates/windows-server-core-services-exposure-report/", "Windows KQL"]
  ];

  for (const [re, url, label] of rules) {
    if (re.test(t)) return { url, label, matched: true };
  }
  return { url: "/hunting/templates/master-software-cve-exposure-template/", label: "Hunt Template", matched: false };
}

function cleanCandidate(raw) {
  let s = String(raw || "").trim().replace(/[,:;.]+$/, "");
  s = s.replace(/\s+v?\d+(?:\.\d+)+.*$/i, "").trim();
  if (s.length < 3 || s.length > 60) return "";
  const firstWord = s.split(/\s+/)[0];
  if (STOP_WORDS_RE.test(firstWord) || STOP_WORDS_RE.test(s)) return "";
  return s;
}

export function extractVendorProduct({ vendor = "", product = "", text = "" }) {
  let v = humanizeVendorName(vendor);
  let p = String(product || "").trim();
  const desc = String(text || "");
  const raw = `${v} ${p} ${desc}`;
  const t = raw.toLowerCase();

  // Extract WordPress plugin/theme name even when vendor is already set by CNA (e.g. Wordfence/Patchstack)
  if ((!v || v === "WordPress") && !p) {
    const wp1 = desc.match(/\bThe ([A-Z][A-Za-z0-9 ._-]{1,50}?) plugin for WordPress\b/i);
    if (wp1 && wp1[1]) {
      v = "WordPress";
      p = wp1[1].trim();
    } else {
      const wp2 = desc.match(/\bWordPress ([A-Z][A-Za-z0-9 ._-]{1,50}?) plugin\b/i);
      if (wp2 && wp2[1]) {
        v = "WordPress";
        p = wp2[1].trim();
      }
    }
  }

  // Dedicated advisory package extractors (Red Hat RHSA, Ubuntu USN, Debian DSA)
  if (!p && (v === "Red Hat" || /rhsa-\d{4}:\d+/i.test(desc))) {
    const rm = desc.match(RHSA_PKG_RE);
    if (rm && rm[1]) {
      if (!v) v = "Red Hat";
      p = mapRhsaProduct(rm[1]);
    }
  }
  if (!p && (v === "Ubuntu" || /usn-\d+-\d+/i.test(desc))) {
    const um = desc.match(USN_PKG_RE);
    if (um && um[1]) {
      if (!v) v = "Ubuntu";
      p = humanizeVendorName(um[1]);
    }
  }
  if (!p && (v === "Debian" || /dsa-\d+-\d+/i.test(desc))) {
    const dm = desc.match(DSA_PKG_RE);
    if (dm && dm[1]) {
      if (!v) v = "Debian";
      p = humanizeVendorName(dm[1]);
    }
  }

  const pick = [
    [/(3scale|openshift|red hat|\brhel\b|keycloak|wildfly|jboss)/, "Red Hat", () => /3scale/.test(t) ? "3scale Operator" : /openshift/.test(t) ? "OpenShift" : /keycloak/.test(t) ? "Keycloak" : "Enterprise Linux"],
    [/(amazon web services|\baws\b|amazon eks|amazon ec2|amazon s3|aws iam|aws lambda|cloudfront)/, "AWS", () => /\beks\b/.test(t) ? "EKS" : /\bec2\b/.test(t) ? "EC2" : "Cloud Services"],
    [/(google cloud|\bgcp\b|\bgke\b|bigquery|cloud run)/, "Google Cloud", () => /\bgke\b/.test(t) ? "GKE" : "GCP"],
    [/(google chrome|chromium)/, "Google", () => "Chrome"],
    [/(mozilla firefox|thunderbird)/, "Mozilla", () => /thunderbird/.test(t) ? "Thunderbird" : "Firefox"],
    [/(microsoft|windows|azure|entra id|office 365|microsoft 365|sharepoint|exchange server|internet information services|\biis\b|hyper-v|sql server|\.net)/, "Microsoft", () => /azure|entra id/.test(t) ? "Azure / Entra ID" : /exchange/.test(t) ? "Exchange Server" : /sharepoint/.test(t) ? "SharePoint" : /\biis\b/.test(t) ? "IIS" : /hyper-v/.test(t) ? "Hyper-V" : /sql server/.test(t) ? "SQL Server" : /edge/.test(t) ? "Edge" : "Windows"],
    [/(vmware|broadcom.*(esxi|vcenter|vsphere|nsx|cloud foundation|aria|horizon)|esxi\b|vcenter|vsphere)/, "VMware / Broadcom", () => /vcenter/.test(t) ? "vCenter Server" : /esxi/.test(t) ? "ESXi" : /nsx/.test(t) ? "NSX" : "vSphere / VMware"],
    [/(\bcisco\b|secure firewall|ios xe|ios xr|catalyst|meraki|anyconnect|sd-wan)/, "Cisco", () => /asa|ftd|secure firewall/.test(t) ? "Secure Firewall ASA / FTD" : /ios xe/.test(t) ? "IOS XE" : "Network Infrastructure"],
    [/(palo alto|pan-os|globalprotect|panorama)/, "Palo Alto Networks", () => /globalprotect/.test(t) ? "GlobalProtect / PAN-OS" : "PAN-OS"],
    [/(fortinet|fortigate|fortios|fortiweb|forticlient|fortimanager|fortianalyzer|fortiproxy)/, "Fortinet", () => /fortiweb/.test(t) ? "FortiWeb" : /forticlient/.test(t) ? "FortiClient" : /fortimanager/.test(t) ? "FortiManager" : "FortiGate / FortiOS"],
    [/(check point|checkpoint|gaia os|quantum gateway)/, "Check Point", () => "Quantum / VPN"],
    [/(sophos|sfos)/, "Sophos", () => "Firewall / Endpoint"],
    [/(watchguard|firebox)/, "WatchGuard", () => "Firebox"],
    [/(barracuda)/, "Barracuda", () => "Security Appliance"],
    [/(veeam)/, "Veeam", () => /backup/.test(t) ? "Backup & Replication" : "Veeam Platform"],
    [/(commvault)/, "Commvault", () => "Backup Platform"],
    [/(rubrik)/, "Rubrik", () => "Data Security"],
    [/(cohesity)/, "Cohesity", () => "DataProtect"],
    [/(netapp)/, "NetApp", () => "ONTAP / Storage"],
    [/(nutanix)/, "Nutanix", () => "Cloud Platform"],
    [/(proxmox)/, "Proxmox", () => "Proxmox VE"],
    [/(supermicro)/, "Supermicro", () => "BMC / Firmware"],
    [/(lenovo)/, "Lenovo", () => "System / Firmware"],
    [/(ivanti|pulse secure|connect secure|epmm)/, "Ivanti", () => "Connect Secure / EPM"],
    [/(citrix|netscaler)/, "Citrix", () => "NetScaler ADC / Gateway"],
    [/(\bf5\b|big-ip|big-iq)/, "F5", () => "BIG-IP"],
    [/(juniper|junos)/, "Juniper", () => "Junos OS"],
    [/(sonicwall|sonicos)/, "SonicWall", () => "SonicOS / Firewall"],
    [/(ubiquiti|\bunifi\b|edgeos)/, "Ubiquiti", () => "UniFi"],
    [/(zscaler)/, "Zscaler", () => "Zero Trust / Client"],
    [/(netskope)/, "Netskope", () => "SASE Client"],
    [/(openvpn)/, "OpenVPN", () => "Access Server"],
    [/(crowdstrike)/, "CrowdStrike", () => "Falcon"],
    [/(tenable|nessus)/, "Tenable", () => "Nessus / Platform"],
    [/(qualys)/, "Qualys", () => "Cloud Platform"],
    [/(rapid7)/, "Rapid7", () => "Insight / Platform"],
    [/(cyberark)/, "CyberArk", () => "Identity / PAM"],
    [/(beyondtrust)/, "BeyondTrust", () => "PAM / Remote Support"],
    [/(kubernetes|\bk8s\b|ingress-nginx|kubectl|kubelet|\betcd\b|helm\b|rancher)/, "Kubernetes", () => /ingress-nginx/.test(t) ? "Ingress-NGINX" : /rancher/.test(t) ? "Rancher" : "Kubernetes Cluster"],
    [/(docker|containerd|podman|moby)/, "Docker", () => /containerd/.test(t) ? "containerd" : "Docker Engine"],
    [/(cloudflare)/, "Cloudflare", () => "Cloudflare Platform"],
    [/(okta\b)/, "Okta", () => "Identity Cloud"],
    [/(oracle\b|weblogic|peoplesoft|e-business suite)/, "Oracle", () => /weblogic/.test(t) ? "WebLogic Server" : "Oracle Enterprise"],
    [/(\bsap\b|netweaver|s\/4hana|sapgui)/, "SAP", () => /netweaver/.test(t) ? "NetWeaver" : "SAP Enterprise"],
    [/(\bibm\b|websphere|qradar|db2|maximo|aix\b)/, "IBM", () => /websphere/.test(t) ? "WebSphere" : /qradar/.test(t) ? "QRadar" : "IBM Enterprise"],
    [/(manageengine|zohocorp)/, "ManageEngine / Zoho", () => "IT Management"],
    [/(progress software|moveit|whatsup gold|flowmon|loadmaster|\bkemp\b)/, "Progress", () => /moveit/.test(t) ? "MOVEit" : /whatsup/.test(t) ? "WhatsUp Gold" : /flowmon/.test(t) ? "Flowmon" : "LoadMaster"],
    [/(connectwise|screenconnect)/, "ConnectWise", () => "ScreenConnect"],
    [/(crushftp)/, "CrushFTP", () => "MFT Server"],
    [/(goanywhere|fortra)/, "Fortra", () => "GoAnywhere MFT"],
    [/(cleo\b|vltrader|lexicom)/, "Cleo", () => "MFT / Integration"],
    [/(papercut)/, "PaperCut", () => "MF / NG"],
    [/(jetbrains|teamcity|intellij)/, "JetBrains", () => /teamcity/.test(t) ? "TeamCity" : "Developer Tools"],
    [/(hashicorp|terraform|consul\b|nomad\b)/, "HashiCorp", () => /terraform/.test(t) ? "Terraform" : /vault/.test(t) ? "Vault" : "Infrastructure"],
    [/(grafana)/, "Grafana", () => "Observability"],
    [/(prometheus)/, "Prometheus", () => "Monitoring"],
    [/(elasticsearch|kibana|logstash|opensearch)/, "Elastic", () => /kibana/.test(t) ? "Kibana" : /opensearch/.test(t) ? "OpenSearch" : "Elasticsearch"],
    [/(mongodb)/, "MongoDB", () => "Database"],
    [/(postgresql|pgbouncer)/, "PostgreSQL", () => "Database"],
    [/(mysql)/, "MySQL", () => "Database"],
    [/(mariadb)/, "MariaDB", () => "Database"],
    [/(redis\b)/, "Redis", () => "In-Memory Store"],
    [/(gitlab)/, "GitLab", () => "GitLab CE / EE"],
    [/(jenkins)/, "Jenkins", () => "Jenkins CI"],
    [/(atlassian|confluence|jira|bitbucket)/, "Atlassian", () => /confluence/.test(t) ? "Confluence" : /jira/.test(t) ? "Jira" : "Atlassian Server"],
    [/(apache|tomcat|activemq|ofbiz|struts)/, "Apache", () => /tomcat/.test(t) ? "Tomcat" : "HTTP Server"],
    [/(nginx|haproxy|traefik|envoy)/, "NGINX / Proxy", () => /nginx/.test(t) ? "NGINX" : "Reverse Proxy"],
    [/(spring framework|spring boot|spring security)/, "Spring", () => "Framework"],
    [/(strapi)/, "Strapi", () => "Headless CMS"],
    [/(ghost cms)/, "Ghost", () => "CMS"],
    [/(craft cms)/, "Craft CMS", () => "CMS"],
    [/(typo3)/, "TYPO3", () => "CMS"],
    [/(magento)/, "Magento", () => "E-Commerce"],
    [/(prestashop)/, "PrestaShop", () => "E-Commerce"],
    [/(moodle)/, "Moodle", () => "LMS"],
    [/(joomla)/, "Joomla", () => "CMS"],
    [/(drupal)/, "Drupal", () => "CMS"],
    [/(mediawiki)/, "MediaWiki", () => "Wiki"],
    [/(nextcloud)/, "Nextcloud", () => "Collaboration"],
    [/(owncloud)/, "ownCloud", () => "File Sync"],
    [/(glpi)/, "GLPI", () => "ITSM"],
    [/(dolibarr)/, "Dolibarr", () => "ERP / CRM"],
    [/(osticket)/, "osTicket", () => "Ticketing"],
    [/(liferay)/, "Liferay", () => "DXP"],
    [/(matomo)/, "Matomo", () => "Analytics"],
    [/(sourcecodester)/, "SourceCodester", () => "PHP App"],
    [/(code-projects)/, "Code-Projects", () => "PHP App"],
    [/(phpgurukul)/, "PHPGurukul", () => "PHP App"],
    [/(campcodes)/, "Campcodes", () => "PHP App"],
    [/(kashipara)/, "Kashipara", () => "PHP App"],
    [/(thinkphp)/, "ThinkPHP", () => "PHP Framework"],
    [/(ruoyi)/, "RuoYi", () => "Admin Framework"],
    [/(jeecg)/, "JeecgBoot", () => "Low-Code Platform"],
    [/(yonyou)/, "Yonyou", () => "ERP"],
    [/(weaver e-cology)/, "Weaver", () => "E-Cology"],
    [/(seeyon)/, "Seeyon", () => "OA"],
    [/(langchain)/, "LangChain", () => "AI Framework"],
    [/(vllm)/, "vLLM", () => "LLM Serving"],
    [/(ollama)/, "Ollama", () => "LLM Runtime"],
    [/(comfyui)/, "ComfyUI", () => "AI Workflow"],
    [/(mlflow)/, "MLflow", () => "MLOps"],
    [/(ray\b.*anyscale|anyscale)/, "Anyscale Ray", () => "AI Compute"],
    [/(ruby on rails)/, "Ruby on Rails", () => "Web Framework"],
    [/(linkpi)/, "LinkPi", () => "ENC Encoder"],
    [/(django|flask|fastapi|\bpython\b)/, "Python", () => /django/.test(t) ? "Django" : /fastapi/.test(t) ? "FastAPI" : /flask/.test(t) ? "Flask" : "Runtime"],
    [/(\bphp\b|laravel|symfony)/, "PHP", () => /laravel/.test(t) ? "Laravel" : /symfony/.test(t) ? "Symfony" : "PHP Runtime"],
    [/(wordpress|elementor|woocommerce)/, "WordPress", () => "WordPress Plugin"],
    [/(node\.js|nodejs|next\.js|nextjs)/, "Node.js", () => /next\.?js/.test(t) ? "Next.js" : "Node.js Runtime"],
    [/(openssh)/, "OpenSSH", () => "OpenSSH Server"],
    [/(openssl)/, "OpenSSL", () => "OpenSSL"],
    [/(qnap)/, "QNAP", () => "NAS / QTS"],
    [/(synology)/, "Synology", () => "NAS / DSM"],
    [/(d-link)/, "D-Link", () => "Router / Device"],
    [/(totolink)/, "TOTOLINK", () => "Router / Extender"],
    [/(tenda\b)/, "Tenda", () => "Router"],
    [/(tp-link)/, "TP-Link", () => "Router / Omada"],
    [/(zyxel)/, "Zyxel", () => "Router / Firewall"],
    [/(mikrotik|routeros)/, "MikroTik", () => "RouterOS"],
    [/(draytek|vigor)/, "DrayTek", () => "Router"],
    [/(netgear)/, "Netgear", () => "Router / Switch"],
    [/(linksys)/, "Linksys", () => "Router"],
    [/(hikvision)/, "Hikvision", () => "IP Camera / NVR"],
    [/(dahua)/, "Dahua", () => "IP Camera / NVR"],
    [/(huawei)/, "Huawei", () => "Network / Device"],
    [/(zte\b)/, "ZTE", () => "Network / Device"],
    [/(ruijie)/, "Ruijie", () => "Network / Device"],
    [/(asuswrt|asus router)/, "ASUS", () => "Router"],
    [/(nvidia)/, "NVIDIA", () => "GPU / Driver"],
    [/(intel\b)/, "Intel", () => "CPU / Driver"],
    [/(\bamd\b)/, "AMD", () => "CPU / Firmware"],
    [/(qualcomm)/, "Qualcomm", () => "Chipset"],
    [/(mediatek)/, "MediaTek", () => "Chipset"],
    [/(samsung)/, "Samsung", () => "Device / Mobile"],
    [/(xiaomi)/, "Xiaomi", () => "Device / Mobile"],
    [/(ubuntu|canonical)/, "Ubuntu", () => "Ubuntu Linux"],
    [/(debian)/, "Debian", () => "Debian Linux"],
    [/(suse\b|opensuse)/, "SUSE", () => "SUSE Linux"],
    [/(linux kernel)/, "Linux", () => "Linux Kernel"],
    [/(adobe|acrobat|coldfusion|experience manager)/, "Adobe", () => /coldfusion/.test(t) ? "ColdFusion" : "Acrobat / AEM"],
    [/(apple|\bios\b|macos|safari|ipados)/, "Apple", () => /macos/.test(t) ? "macOS" : "iOS / Safari"],
    [/(mitel|micollab|mivoice|nupoint)/, "Mitel", () => /micollab/.test(t) ? "MiCollab" : /mivoice/.test(t) ? "MiVoice" : /nupoint/.test(t) ? "NuPoint" : "Communications"],
    [/(acronis)/, "Acronis", () => /backup|cyber protect/.test(t) ? "Cyber Protect / Backup" : "Acronis Platform"],
    [/(llama\.cpp|ggml)/, "llama.cpp", () => "LLM Runtime"],
    [/(trustlynx)/, "TrustLynx", () => "SignBox"],
    [/(siemens)/, "Siemens", () => "ICS / SCADA"],
    [/(schneider electric)/, "Schneider Electric", () => "ICS / SCADA"],
    [/(rockwell automation|allen-bradley)/, "Rockwell Automation", () => "ICS / SCADA"],
    [/(honeywell)/, "Honeywell", () => "ICS / SCADA"],
    [/(mitsubishi electric)/, "Mitsubishi Electric", () => "ICS / SCADA"],
    [/(servicenow)/, "ServiceNow", () => "Now Platform"],
    [/(solarwinds)/, "SolarWinds", () => "Orion / Web Help Desk"],
    [/(splunk)/, "Splunk", () => "Splunk Enterprise"],
    [/(dell\b|poweredge|idrac|openmanage|vxrail)/, "Dell", () => /idrac/.test(t) ? "iDRAC" : "Enterprise Infra"],
    [/(\bhpe\b|hewlett packard|proliant|\bilo\b|aruba)/, "HPE", () => classifyHpe(t).product]
  ];

  if (!v) {
    for (const [re, vend, prodFn] of pick) {
      if (re.test(t)) {
        v = vend;
        p = p || prodFn();
        break;
      }
    }
  }

  // Normalize HPE into HPE Networking vs HPE Servers
  if (v === "HPE" || v === "HPE Networking" || v === "HPE Servers") {
    const hpe = classifyHpe(t);
    v = hpe.vendor;
    if (!p) p = hpe.product;
  }

  // When vendor is already known (e.g. CNA / feed / ref), still fill missing product consistently
  if (v && !p) {
    const named = extractVendorNamedProduct(v, desc);
    if (named) {
      p = named;
    } else {
      const vLow = v.toLowerCase();
      for (const [, vend, prodFn] of pick) {
        if (vend.toLowerCase() === vLow) {
          p = prodFn();
          break;
        }
      }
    }
  }

  if (!v) {
    const patterns = [
      /component of ([A-Z][A-Za-z0-9._-]+(?: [A-Z0-9][A-Za-z0-9._-]+){0,2})/,
      /microservice of ([A-Z][A-Za-z0-9._-]+(?: [A-Z0-9][A-Za-z0-9._-]+){0,2})/,
      /\bIn all versions of ([A-Z][A-Za-z0-9._-]+(?: [A-Z0-9][A-Za-z0-9._-]+){0,2})/i,
      /A vulnerability (?:was |has been )?found in ([A-Z][A-Za-z0-9._-]+(?: [A-Za-z0-9._-]+){0,2}) (?:up to|before|through|version|builds?|\d)/,
      /^([A-Za-z][A-Za-z0-9._-]+(?: [A-Z0-9][A-Za-z0-9._-]+){0,2}) (?:from \d|(?:switch board )?(?:firmware )?(?:builds?|versions?|before|prior to|through|up to) (?:prior to )?[a-zA-Z]?\d)/,
      /\bin ([A-Z][A-Za-z0-9._-]+(?: [A-Z0-9][A-Za-z0-9._-]+){0,2}) (?:before|prior to|through|up to|allows|\d)/,
      /\bin ([A-Z][A-Za-z0-9._-]+(?: [A-Z0-9][A-Za-z0-9._-]+){0,2})/
    ];
    for (const pat of patterns) {
      const m = desc.match(pat);
      if (m && m[1]) {
        const cand = cleanCandidate(m[1]);
        if (cand) {
          v = cand;
          break;
        }
      }
    }
  }

  if (p && v && p.toLowerCase() === v.toLowerCase()) {
    p = "";
  }

  const isCloud = CLOUD_RE.test(t);
  return {
    vendor: v,
    product: p,
    vendorKey: normSlug(v),
    isCloud,
    cloudLabel: isCloud ? "CLOUD / K8S" : ""
  };
}

export function classifyRadarItem(raw) {
  const combinedText = [raw.title || "", raw.summary || ""].filter(Boolean).join(" ").trim();
  const text = `${raw.vendor || ""} ${raw.product || ""} ${combinedText}`;
  const infra = matchPriorityInfra(text);
  const hunt = matchHuntQuery(text);
  const vp = extractVendorProduct({ vendor: raw.vendor, product: raw.product, text: combinedText });
  const browser = isBrowserText(text);
  return {
    vendor: vp.vendor,
    vendorKey: vp.vendorKey,
    product: vp.product,
    isCloud: vp.isCloud,
    isBrowser: browser,
    infraTier: infra.matched ? infra.tier : (vp.isCloud ? "cloud" : ""),
    infraLabel: infra.matched ? infra.label : (vp.isCloud ? "CLOUD / K8S" : ""),
    infraMatched: infra.matched,
    huntUrl: hunt.url,
    huntLabel: hunt.label,
    huntMatched: hunt.matched
  };
}
