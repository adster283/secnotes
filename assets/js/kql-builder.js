(() => {
  const $ = (id) => document.getElementById(id);
  const shell = $("cve-hunter");
  const codeEl = $("kb-code-preview");
  if (!shell || !codeEl) return;

  const IOC_PROXY_URL = "/api";
  const IOC_DB_URL = "";
  const MAX_BULK_CVES = 15;

  // Built-in grouped & dedicated software/tech presets
  const TECH_PRESETS = {
    "web-hosting-all": {
      label: "All-Web-Hosting",
      software: ["iis", "internet_information_services", "apache", "httpd", "tomcat", "nginx", "haproxy", "caddy", "traefik", "openresty"],
      binaries: ["w3wp.exe", "httpd.exe", "httpd", "apache2", "nginx.exe", "nginx", "tomcat9.exe", "tomcat10.exe", "haproxy", "caddy", "traefik"],
      alerts: ["IIS", "Apache", "Tomcat", "Nginx", "Webshell", "w3wp"]
    },
    "web-runtimes-all": {
      label: "All-Web-Runtimes",
      software: ["python", "node.js", "nodejs", "next.js", "nextjs", ".net", "dotnet", "asp.net", "php"],
      binaries: ["python.exe", "python3.exe", "python", "python3", "node.exe", "node", "dotnet.exe", "dotnet", "php.exe", "php-cgi.exe", "php-fpm"],
      alerts: ["Python", "Node.js", "Next.js", ".NET", "ASP.NET", "PHP", "Webshell"]
    },
    "vpn-all": {
      label: "All-VPN-Remote-Access",
      software: ["forticlient", "globalprotect", "anyconnect", "cisco_secure_client", "ivanti", "pulse_secure", "citrix_workspace", "netscaler", "screenconnect", "connectwise", "anydesk", "teamviewer", "splashtop"],
      binaries: ["forticlient.exe", "pangpa.exe", "vpnui.exe", "csc_ui.exe", "pulse.exe", "receiver.exe", "screenconnect.clientservice.exe", "anydesk.exe", "teamviewer.exe"],
      alerts: ["VPN", "Forti", "GlobalProtect", "AnyConnect", "Ivanti", "Citrix", "ScreenConnect", "AnyDesk", "Remote Monitoring"]
    },
    iis: {
      label: "Microsoft-IIS",
      software: ["iis", "internet_information_services", "iis_express", "url_rewrite"],
      binaries: ["w3wp.exe", "inetinfo.exe", "iisexpress.exe"],
      alerts: ["IIS", "w3wp", "Webshell", "ASP.NET"]
    },
    apache: {
      label: "Apache-HTTPD-Tomcat",
      software: ["apache", "httpd", "http_server", "tomcat"],
      binaries: ["httpd.exe", "httpd", "apache2", "tomcat9.exe", "tomcat10.exe"],
      alerts: ["Apache", "Tomcat", "Webshell"]
    },
    nginx: {
      label: "Nginx-Reverse-Proxy",
      software: ["nginx", "openresty"],
      binaries: ["nginx.exe", "nginx"],
      alerts: ["Nginx", "Webshell"]
    },
    python: {
      label: "Python-Runtime",
      software: ["python", "cpython", "anaconda", "django", "flask"],
      binaries: ["python.exe", "python3.exe", "python", "python3", "uvicorn", "gunicorn"],
      alerts: ["Python", "Django", "Flask", "Webshell"]
    },
    nodejs: {
      label: "NodeJS-Runtime",
      software: ["node.js", "nodejs", "node_js", "npm"],
      binaries: ["node.exe", "node", "nodejs"],
      alerts: ["Node.js", "NodeJS", "npm", "Webshell"]
    },
    nextjs: {
      label: "NextJS-Framework",
      software: ["next.js", "nextjs", "vercel_next", "node.js"],
      binaries: ["node.exe", "node"],
      alerts: ["Next.js", "CVE-2025-29927", "Webshell"]
    },
    dotnet: {
      label: "DotNet-ASPNET-Runtime",
      software: [".net", "dotnet", "asp.net", "aspnet", "net_core", "net_runtime"],
      binaries: ["dotnet.exe", "dotnet"],
      alerts: [".NET", "ASP.NET", "dotnet", "Webshell"]
    },
    php: {
      label: "PHP-Runtime",
      software: ["php", "php-fpm", "xampp", "wamp"],
      binaries: ["php.exe", "php-cgi.exe", "php", "php-fpm"],
      alerts: ["PHP", "Webshell"]
    },
    fortinet: {
      label: "Fortinet-FortiClient",
      software: ["forticlient", "fortinet", "fortisslvpn"],
      binaries: ["forticlient.exe", "fortisslvpnclient.exe", "fortitray.exe"],
      alerts: ["Fortinet", "FortiClient", "FortiOS"]
    },
    cisco: {
      label: "Cisco-Secure-Client",
      software: ["anyconnect", "cisco_secure_client", "cisco_vpn"],
      binaries: ["vpnui.exe", "vpnagent.exe", "csc_ui.exe"],
      alerts: ["Cisco", "AnyConnect"]
    },
    paloalto: {
      label: "PaloAlto-GlobalProtect",
      software: ["globalprotect", "palo_alto"],
      binaries: ["pangpa.exe", "pangps.exe"],
      alerts: ["GlobalProtect", "Palo Alto", "PAN-OS"]
    },
    ivanti: {
      label: "Ivanti-Pulse-VPN",
      software: ["ivanti", "pulse_secure", "landesk"],
      binaries: ["pulse.exe", "dsaccessservice.exe"],
      alerts: ["Ivanti", "Pulse"]
    },
    citrix: {
      label: "Citrix-Workspace-NetScaler",
      software: ["citrix", "netscaler", "workspace_app"],
      binaries: ["receiver.exe", "wfcrun32.exe", "selfservice.exe"],
      alerts: ["Citrix", "NetScaler"]
    },
    adobe: {
      label: "Adobe-Acrobat-ColdFusion",
      software: ["acrobat", "adobe_reader", "coldfusion", "adobe_experience"],
      binaries: ["acrobat.exe", "acrord32.exe", "coldfusion.exe"],
      alerts: ["Adobe", "Acrobat", "ColdFusion"]
    },
    vmware: {
      label: "VMware-Broadcom",
      software: ["vmware", "vsphere", "workstation", "horizon", "vmware_tools"],
      binaries: ["vmtoolsd.exe", "vmware-vmx.exe", "vmware-view.exe"],
      alerts: ["VMware", "ESXi", "vCenter"]
    },
    veeam: {
      label: "Veeam-Backup",
      software: ["veeam", "backup_and_replication"],
      binaries: ["veeam.backup.service.exe", "veeam.backup.manager.exe", "veeamagent.exe"],
      alerts: ["Veeam", "Backup"]
    },
    rmm: {
      label: "RMM-Remote-Access",
      software: ["screenconnect", "connectwise", "anydesk", "teamviewer", "splashtop", "rustdesk", "atera", "ninjaone", "syncro"],
      binaries: ["screenconnect.clientservice.exe", "anydesk.exe", "teamviewer.exe", "rustdesk.exe", "strwinclt.exe"],
      alerts: ["ScreenConnect", "AnyDesk", "TeamViewer", "Remote Monitoring"]
    },
    openssl: {
      label: "OpenSSL",
      software: ["openssl"],
      binaries: ["openssl.exe", "openssl"],
      alerts: ["OpenSSL"]
    },
    java: {
      label: "Java-Log4j",
      software: ["java", "jdk", "jre", "openjdk", "log4j"],
      binaries: ["java.exe", "javaw.exe", "java"],
      alerts: ["Java", "Log4j", "Log4Shell"]
    }
  };

  const state = {
    target: "cve",        // "cve" | "tech" | "ioc" | "device-export"
    cves: [],
    techPreset: "web-hosting-all",
    techSoftware: [],
    techBinaries: [],
    techAlerts: [],
    techLabel: "Web-Hosting",
    devName: "WKSTN-001",
    devStart: "",
    devEnd: "",
    devExact: false,
    devFormat: "unified", // "unified" | "split"
    devTables: ["DeviceProcessEvents", "DeviceFileEvents", "DeviceNetworkEvents", "DeviceLogonEvents", "DeviceRegistryEvents", "DeviceImageLoadEvents", "AlertInfo"],
    platform: "xdr",      // "xdr" | "sentinel"
    tenant: "single",     // "single" | "multi"
    detail: "summary",    // "quick" | "summary" | "full"
    lookback: "30d",      // "7d" | "30d" | "90d"
    includeVersions: true,
    includeTopCves: true,
    includeIocs: true,
    includeNetwork: false,
    intel: null,
    extraIocs: { ips: [], domains: [], hashes: [], keywords: [] }
  };

  let cachedIocDb = null;
  let lastKql = "";
  let lastFilename = "SecNotes-KQL-Hunt.kql";
  let activeRequestId = 0;

  const escHtml = (s) =>
    String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const escKql = (s) => String(s || "").replace(/\\/g, "\\\\").replace(/"/g, '\\"');
  const uniq = (arr) => Array.from(new Set((arr || []).map((x) => String(x || "").trim()).filter(Boolean)));
  const extractCves = (raw) => uniq(String(raw || "").toUpperCase().match(/CVE-\d{4}-\d{4,7}/g) || []);

  const fetchWithTimeout = async (url, timeoutMs = 6000) => {
    const controller = typeof AbortController !== "undefined" ? new AbortController() : null;
    const timer = controller ? setTimeout(() => controller.abort(), timeoutMs) : null;
    try {
      return await fetch(url, controller ? { signal: controller.signal } : undefined);
    } finally {
      if (timer) clearTimeout(timer);
    }
  };

  const fetchJsonSafe = async (url, fallback, timeoutMs = 6000) => {
    try {
      const res = await fetchWithTimeout(url, timeoutMs);
      if (!res.ok) return { ok: false, data: fallback };
      return { ok: true, data: await res.json() };
    } catch (_) {
      return { ok: false, data: fallback };
    }
  };

  const fetchTextSafe = async (url, fallback = "", timeoutMs = 5000) => {
    try {
      const res = await fetchWithTimeout(url, timeoutMs);
      if (!res.ok) return { ok: false, data: fallback };
      return { ok: true, data: await res.text() };
    } catch (_) {
      return { ok: false, data: fallback };
    }
  };

  const fmtDynamic = (arr) => {
    const clean = uniq(arr);
    if (clean.length === 0) return "dynamic([])";
    const q = clean.map((s) => `"${escKql(s)}"`);
    if (q.join(", ").length <= 68) return `dynamic([${q.join(", ")}])`;
    const rows = [];
    for (let i = 0; i < q.length; i += 3) rows.push(`    ${q.slice(i, i + 3).join(", ")}`);
    return `dynamic([\n${rows.join(",\n")}\n])`;
  };

  const loadIocDb = async () => {
    if (!IOC_DB_URL) return { cves: {} };
    if (cachedIocDb) return cachedIocDb;
    const res = await fetchJsonSafe(IOC_DB_URL, null, 4000);
    if (res.ok && res.data && typeof res.data === "object" && res.data.cves) {
      cachedIocDb = res.data;
      return cachedIocDb;
    }
    return { cves: {} };
  };

  const parseNucleiYaml = (yamlText) => {
    if (!yamlText) return [];
    const found = [];
    (yamlText.match(/\{\{(?:BaseURL|RootURL)\}\}(\/[^\s"'`{}]+)/gi) || []).forEach((m) => {
      const p = m.replace(/\{\{(?:BaseURL|RootURL)\}\}/i, "").split("?")[0].trim();
      if (p.length >= 4 && p !== "/" && !/^\/(index|login|robots\.txt|favicon\.ico)/i.test(p)) found.push(p);
    });
    (yamlText.match(/\b(?:GET|POST|PUT|DELETE|PATCH)\s+(\/[^\s"'`{}]+)/g) || []).forEach((m) => {
      const p = m.replace(/^[A-Z]+\s+/, "").split("?")[0].trim();
      if (p.length >= 4 && p !== "/" && !/^\/(index|login|robots\.txt|favicon\.ico)/i.test(p)) found.push(p);
    });
    return uniq(found).slice(0, 12);
  };

  const extractIocsFromText = (raw) => {
    const clean = String(raw || "")
      .replace(/hxxps?/gi, (m) => (m.toLowerCase().startsWith("hxxps") ? "https" : "http"))
      .replace(/\[\.\]/g, ".")
      .replace(/\(\.\)/g, ".")
      .replace(/\[:\]/g, ":");

    const ips = uniq(clean.match(/\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g) || [])
      .filter((ip) => !/^(10\.|127\.|0\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip));
    const hashes = uniq([
      ...(clean.match(/\b[a-f0-9]{64}\b/gi) || []),
      ...(clean.match(/\b[a-f0-9]{40}\b/gi) || []),
      ...(clean.match(/\b[a-f0-9]{32}\b/gi) || [])
    ].map((h) => h.toLowerCase()));
    const urls = uniq(clean.match(/\bhttps?:\/\/[^\s"'<>)\]]+/gi) || []);
    const domains = uniq((clean.match(/\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|co|gov|edu|ru|cn|xyz|top|info|biz|me|cc|tv|uk|nz|au|de|fr|nl|tk|pw|online|site|club|vip|live|shop|cloud|dev|app)\b/gi) || [])
      .map((d) => d.toLowerCase())
      .filter((d) => !/^(github\.com|nvd\.nist\.gov|cve\.org|microsoft\.com|cisa\.gov)$/.test(d)));
    return { ips, domains, hashes, urls };
  };

  // Derive clean Defender TVM software search terms & binaries from CVE affected[] metadata
  const deriveTechFromAffected = (affectedArr, summaryText) => {
    const sw = new Set();
    const bins = new Set();
    const fixedSummary = [];
    const stopWords = new Set(["n/a", "unknown", "unspecified", "software", "server", "client", "system", "product", "application", "service", "the", "and", "for"]);

    (affectedArr || []).forEach((a) => {
      const prod = String(a.product || "").trim();
      const vend = String(a.vendor || "").trim();
      const cleanProd = prod.toLowerCase().replace(/[^a-z0-9._ -]/g, " ").trim();
      if (cleanProd && cleanProd.length >= 2 && !stopWords.has(cleanProd)) {
        sw.add(cleanProd.replace(/\s+/g, "_"));
        const firstTok = cleanProd.split(/\s+/)[0];
        if (firstTok.length >= 3 && !stopWords.has(firstTok)) sw.add(firstTok);
      }
      if (vend && vend.length >= 3 && !stopWords.has(vend.toLowerCase()) && sw.size < 4) {
        sw.add(vend.toLowerCase().replace(/\s+/g, "_"));
      }
      const fixedList = Array.isArray(a.fixed) ? a.fixed.filter(Boolean) : [];
      const vulnList = Array.isArray(a.vulnerable) ? a.vulnerable.filter(Boolean) : [];
      if (prod || vend) {
        const label = [vend, prod].filter(Boolean).join(" ");
        if (fixedList.length) fixedSummary.push(`${label} -> Fix: ${fixedList.slice(0, 2).join(" / ")}`);
        else if (vulnList.length) fixedSummary.push(`${label} (${vulnList.slice(0, 2).join(", ")})`);
      }
    });

    // Match against known runtime/tech presets for rich binary + process coverage!
    const hay = `${Array.from(sw).join(" ")} ${String(summaryText || "")}`.toLowerCase();
    Object.values(TECH_PRESETS).forEach((p) => {
      if (p.software.some((s) => s.length >= 3 && hay.includes(s))) {
        p.software.slice(0, 3).forEach((s) => sw.add(s));
        p.binaries.slice(0, 4).forEach((b) => bins.add(b));
      }
    });

    return {
      software: Array.from(sw).slice(0, 12),
      binaries: Array.from(bins).slice(0, 12),
      fixedSummary: uniq(fixedSummary).slice(0, 8)
    };
  };

  const syncShareUrl = () => {
    try {
      const u = new URL(window.location.href);
      ["cve", "cves", "tech", "mode", "platform", "tenant", "detail", "lookback"].forEach((k) => u.searchParams.delete(k));
      if (state.target === "cve" && state.cves.length) {
        if (state.cves.length === 1) u.searchParams.set("cve", state.cves[0]);
        else u.searchParams.set("cves", state.cves.join(","));
      } else if (state.target === "tech") {
        u.searchParams.set("tech", state.techPreset || "custom");
      } else if (state.target === "ioc") {
        u.searchParams.set("mode", "ioc");
      } else if (state.target === "device-export") {
        u.searchParams.set("mode", "device-export");
      }
      u.searchParams.set("platform", state.platform);
      u.searchParams.set("tenant", state.tenant);
      u.searchParams.set("detail", state.detail);
      u.searchParams.set("lookback", state.lookback);
      window.history.replaceState({}, "", u.toString());
    } catch (_) {}
  };

  // ============================================================================
  // Modular KQL Generator (CVE / Tech / IOC × Platform × Tenancy × Detail Level)
  // ============================================================================
  const buildKql = () => {
    const isSentinel = state.platform === "sentinel";
    const tsCol = isSentinel ? "TimeGenerated" : "Timestamp";
    const isMulti = state.tenant === "multi";
    const tenantExpr = isMulti
      ? (isSentinel ? "TenantId" : 'column_ifexists("TenantName", column_ifexists("TenantId", ""))')
      : "";
    const platLabel = `${isSentinel ? "Microsoft Sentinel (TimeGenerated)" : "Defender XDR Advanced Hunting (Timestamp)"} | ${isMulti ? "Multi-Tenant" : "Single-Tenant"} | Detail: ${state.detail}`;

    // --------------------------------------------------------------------------
    // TARGET D: BULK DEVICE TIMELINE EXPORT (AI / COPILOT READY)
    // --------------------------------------------------------------------------
    if (state.target === "device-export") {
      const dev = String(state.devName || "").trim() || "WKSTN-001";
      const op = state.devExact ? "=~" : "has";
      const safeDev = escKql(dev);
      const startExpr = state.devStart.trim() ? `datetime(${state.devStart.trim()})` : `ago(${state.lookback})`;
      const endExpr = state.devEnd.trim() ? `datetime(${state.devEnd.trim()})` : `now()`;
      const tCol = isMulti ? `Tenancy = ${tenantExpr}, ` : "";
      const selected = state.devTables.length ? state.devTables : ["DeviceProcessEvents", "DeviceFileEvents", "DeviceNetworkEvents"];
      const slug = dev.replace(/[^a-zA-Z0-9_-]/g, "_").slice(0, 32);
      lastFilename = `${slug}-Bulk-Timeline-${state.devFormat}.kql`;

      const splitDefs = {
        DeviceProcessEvents: {
          title: "1. DeviceProcessEvents (Processes & Command Lines)",
          kql: [
            `// Bulk Export: DeviceProcessEvents for ${dev}`,
            `let TargetDevice = "${safeDev}";`,
            `let StartTime = ${startExpr};`,
            `let EndTime = ${endExpr};`,
            `DeviceProcessEvents`,
            `| where ${tsCol} between (StartTime .. EndTime) and DeviceName ${op} TargetDevice`,
            `| project EventTime = ${tsCol}, ${tCol}DeviceName, ActionType, AccountDomain, AccountName, FileName, FolderPath, ProcessCommandLine, SHA256, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName`,
            `| order by EventTime asc`
          ].join("\n"),
          unifiedLeg: [
            `    DeviceProcessEvents`,
            `    | where ${tsCol} between (StartTime .. EndTime) and DeviceName ${op} TargetDevice`,
            `    | project EventTime = ${tsCol}, ${tCol}Table = "DeviceProcessEvents", ActionType,`,
            `              Actor = AccountName, Target = strcat(InitiatingProcessFileName, " -> ", FileName),`,
            `              Detail = substring(ProcessCommandLine, 0, 350), RemoteOrHash = SHA256`
          ].join("\n")
        },
        DeviceFileEvents: {
          title: "2. DeviceFileEvents (File Drops, Renames, Deletes & Hashes)",
          kql: [
            `// Bulk Export: DeviceFileEvents for ${dev}`,
            `let TargetDevice = "${safeDev}";`,
            `let StartTime = ${startExpr};`,
            `let EndTime = ${endExpr};`,
            `DeviceFileEvents`,
            `| where ${tsCol} between (StartTime .. EndTime) and DeviceName ${op} TargetDevice`,
            `| project EventTime = ${tsCol}, ${tCol}DeviceName, ActionType, FileName, FolderPath, FileSize, SHA256, FileOriginUrl, FileOriginReferrerUrl, InitiatingProcessFileName, InitiatingProcessAccountName, InitiatingProcessCommandLine`,
            `| order by EventTime asc`
          ].join("\n"),
          unifiedLeg: [
            `    DeviceFileEvents`,
            `    | where ${tsCol} between (StartTime .. EndTime) and DeviceName ${op} TargetDevice`,
            `    | project EventTime = ${tsCol}, ${tCol}Table = "DeviceFileEvents", ActionType,`,
            `              Actor = InitiatingProcessAccountName, Target = strcat(FolderPath, "\\\\", FileName),`,
            `              Detail = strcat("Proc: ", InitiatingProcessFileName, " | Size: ", tostring(FileSize), iff(isnotempty(FileOriginUrl), strcat(" | Origin: ", FileOriginUrl), "")), RemoteOrHash = SHA256`
          ].join("\n")
        },
        DeviceNetworkEvents: {
          title: "3. DeviceNetworkEvents (Inbound/Outbound IPs, URLs & Ports)",
          kql: [
            `// Bulk Export: DeviceNetworkEvents for ${dev}`,
            `let TargetDevice = "${safeDev}";`,
            `let StartTime = ${startExpr};`,
            `let EndTime = ${endExpr};`,
            `DeviceNetworkEvents`,
            `| where ${tsCol} between (StartTime .. EndTime) and DeviceName ${op} TargetDevice`,
            `| project EventTime = ${tsCol}, ${tCol}DeviceName, ActionType, RemoteIP, RemoteIPType, RemotePort, RemoteUrl, LocalIP, LocalPort, Protocol, InitiatingProcessFileName, InitiatingProcessAccountName, InitiatingProcessCommandLine`,
            `| order by EventTime asc`
          ].join("\n"),
          unifiedLeg: [
            `    DeviceNetworkEvents`,
            `    | where ${tsCol} between (StartTime .. EndTime) and DeviceName ${op} TargetDevice`,
            `    | project EventTime = ${tsCol}, ${tCol}Table = "DeviceNetworkEvents", ActionType,`,
            `              Actor = InitiatingProcessAccountName, Target = strcat(InitiatingProcessFileName, " -> ", RemoteIP, ":", tostring(RemotePort)),`,
            `              Detail = strcat("Type: ", RemoteIPType, iff(isnotempty(RemoteUrl), strcat(" | Url: ", RemoteUrl), ""), " | LocalPort: ", tostring(LocalPort)), RemoteOrHash = RemoteIP`
          ].join("\n")
        },
        DeviceLogonEvents: {
          title: "4. DeviceLogonEvents (Interactive, RDP, Network & Failed Logons)",
          kql: [
            `// Bulk Export: DeviceLogonEvents for ${dev}`,
            `let TargetDevice = "${safeDev}";`,
            `let StartTime = ${startExpr};`,
            `let EndTime = ${endExpr};`,
            `DeviceLogonEvents`,
            `| where ${tsCol} between (StartTime .. EndTime) and DeviceName ${op} TargetDevice`,
            `| project EventTime = ${tsCol}, ${tCol}DeviceName, ActionType, LogonType, AccountDomain, AccountName, RemoteIP, RemoteDeviceName, Protocol, FailureReason, InitiatingProcessFileName`,
            `| order by EventTime asc`
          ].join("\n"),
          unifiedLeg: [
            `    DeviceLogonEvents`,
            `    | where ${tsCol} between (StartTime .. EndTime) and DeviceName ${op} TargetDevice`,
            `    | project EventTime = ${tsCol}, ${tCol}Table = "DeviceLogonEvents", ActionType = strcat(ActionType, "/", LogonType),`,
            `              Actor = strcat(AccountDomain, "\\\\", AccountName), Target = coalesce(RemoteDeviceName, DeviceName),`,
            `              Detail = strcat("Protocol: ", Protocol, " | Failure: ", FailureReason, " | Proc: ", InitiatingProcessFileName), RemoteOrHash = RemoteIP`
          ].join("\n")
        },
        DeviceRegistryEvents: {
          title: "5. DeviceRegistryEvents (Persistence, Services & Config Changes)",
          kql: [
            `// Bulk Export: DeviceRegistryEvents for ${dev}`,
            `let TargetDevice = "${safeDev}";`,
            `let StartTime = ${startExpr};`,
            `let EndTime = ${endExpr};`,
            `DeviceRegistryEvents`,
            `| where ${tsCol} between (StartTime .. EndTime) and DeviceName ${op} TargetDevice`,
            `| project EventTime = ${tsCol}, ${tCol}DeviceName, ActionType, RegistryKey, RegistryValueName, RegistryValueData, PreviousRegistryValueData, InitiatingProcessFileName, InitiatingProcessAccountName`,
            `| order by EventTime asc`
          ].join("\n"),
          unifiedLeg: [
            `    DeviceRegistryEvents`,
            `    | where ${tsCol} between (StartTime .. EndTime) and DeviceName ${op} TargetDevice`,
            `    | project EventTime = ${tsCol}, ${tCol}Table = "DeviceRegistryEvents", ActionType,`,
            `              Actor = InitiatingProcessAccountName, Target = strcat(RegistryKey, "\\\\", RegistryValueName),`,
            `              Detail = strcat("Data: ", substring(RegistryValueData, 0, 220), " | Proc: ", InitiatingProcessFileName), RemoteOrHash = ""`
          ].join("\n")
        },
        DeviceImageLoadEvents: {
          title: "6. DeviceImageLoadEvents (Non-System32 DLL & Driver Loads)",
          kql: [
            `// Bulk Export: DeviceImageLoadEvents (Non-System32 DLL Sideloads) for ${dev}`,
            `let TargetDevice = "${safeDev}";`,
            `let StartTime = ${startExpr};`,
            `let EndTime = ${endExpr};`,
            `DeviceImageLoadEvents`,
            `| where ${tsCol} between (StartTime .. EndTime) and DeviceName ${op} TargetDevice`,
            `| where not(FolderPath has_any ("\\\\Windows\\\\System32", "\\\\Windows\\\\SysWOW64", "\\\\Windows\\\\WinSxS"))`,
            `| project EventTime = ${tsCol}, ${tCol}DeviceName, ActionType, FileName, FolderPath, SHA256, InitiatingProcessFileName, InitiatingProcessAccountName`,
            `| order by EventTime asc`
          ].join("\n"),
          unifiedLeg: [
            `    DeviceImageLoadEvents`,
            `    | where ${tsCol} between (StartTime .. EndTime) and DeviceName ${op} TargetDevice`,
            `    | where not(FolderPath has_any ("\\\\Windows\\\\System32", "\\\\Windows\\\\SysWOW64", "\\\\Windows\\\\WinSxS"))`,
            `    | project EventTime = ${tsCol}, ${tCol}Table = "DeviceImageLoadEvents", ActionType,`,
            `              Actor = InitiatingProcessAccountName, Target = strcat(InitiatingProcessFileName, " loaded ", FileName),`,
            `              Detail = FolderPath, RemoteOrHash = SHA256`
          ].join("\n")
        },
        AlertInfo: {
          title: "7. AlertInfo + AlertEvidence (Defender Alerts on Host)",
          kql: [
            `// Bulk Export: Defender Alerts for ${dev}`,
            `let TargetDevice = "${safeDev}";`,
            `let StartTime = ${startExpr};`,
            `let EndTime = ${endExpr};`,
            `AlertEvidence`,
            `| where ${tsCol} between (StartTime .. EndTime) and DeviceName ${op} TargetDevice`,
            `| join kind=inner (AlertInfo | where ${tsCol} between (StartTime .. EndTime) | project AlertId, Title, Severity, Category, AttackTechniques) on AlertId`,
            `| project EventTime = ${tsCol}, ${tCol}DeviceName, AlertId, Severity, Category, Title, AttackTechniques, EntityType, FileName, RemoteIP, SHA256, AccountName`,
            `| order by EventTime asc`
          ].join("\n"),
          unifiedLeg: [
            `    AlertEvidence`,
            `    | where ${tsCol} between (StartTime .. EndTime) and DeviceName ${op} TargetDevice`,
            `    | join kind=inner (AlertInfo | where ${tsCol} between (StartTime .. EndTime) | project AlertId, Title, Severity, Category) on AlertId`,
            `    | project EventTime = ${tsCol}, ${tCol}Table = "AlertInfo", ActionType = Severity,`,
            `              Actor = AccountName, Target = Title,`,
            `              Detail = strcat("Category: ", Category, " | AlertId: ", AlertId), RemoteOrHash = coalesce(RemoteIP, SHA256, "")`
          ].join("\n")
        }
      };

      const splitWrap = $("kb-dev-split-wrap");
      if (splitWrap) {
        const { el, clear, replace, highlightKqlNodes } = window.SecDOM;
        if (state.devFormat === "split") {
          splitWrap.classList.remove("is-hidden");
          const cards = selected.map((tbl) => {
            const def = splitDefs[tbl];
            if (!def) return null;
            const copyBtn = el("button", {
              type: "button",
              class: "btn-solid",
              style: "padding:0.22rem 0.6rem; font-size:0.74rem;",
              onClick: async () => {
                try {
                  await navigator.clipboard.writeText(def.kql);
                  const orig = copyBtn.textContent;
                  copyBtn.textContent = "✓ Copied!";
                  setTimeout(() => { copyBtn.textContent = orig; }, 1400);
                } catch (_) {}
              }
            }, "⎘ Copy KQL");
            const dlBtn = el("button", {
              type: "button",
              class: "btn-outline",
              style: "padding:0.22rem 0.6rem; font-size:0.74rem;",
              onClick: () => {
                const blob = new Blob([def.kql], { type: "text/plain;charset=utf-8" });
                const a = document.createElement("a");
                a.href = URL.createObjectURL(blob);
                a.download = `${slug}-${tbl}.kql`;
                a.click();
                setTimeout(() => URL.revokeObjectURL(a.href), 1000);
              }
            }, "↓ .kql");
            return el("div", { class: "tool-section-card dev-split-card" },
              el("div", { class: "tool-section-head" },
                el("h4", { style: "margin:0;" }, def.title),
                el("div", { style: "display:flex; gap:0.35rem;" }, copyBtn, dlBtn)
              ),
              el("pre", { class: "builder-code tool-code-box", style: "margin-top:0.5rem;" },
                el("code", null, highlightKqlNodes(def.kql))
              )
            );
          }).filter(Boolean);
          replace(splitWrap, ...cards);
        } else {
          splitWrap.classList.add("is-hidden");
          clear(splitWrap);
        }
      }

      if (state.devFormat === "split") {
        return selected.map((tbl) => splitDefs[tbl] ? splitDefs[tbl].kql : "").filter(Boolean).join("\n\n// ==========================================================================\n\n");
      }

      const legs = selected.map((tbl) => splitDefs[tbl]?.unifiedLeg).filter(Boolean);
      return [
        `// Name: Bulk-Device-Timeline-Export-AI-Ready (${dev})`,
        `// Purpose: Chronological multi-table telemetry export ready to save as CSV and feed into Copilot / AI.`,
        `// Platform: ${platLabel} | Tables: ${selected.join(", ")}`,
        `// *************************************************************************`,
        `let TargetDevice = "${safeDev}";`,
        `let StartTime = ${startExpr};`,
        `let EndTime = ${endExpr};`,
        legs.length > 1 ? `union\n${legs.map((l) => `(\n${l}\n)`).join(",\n")}` : (legs[0] || "").replace(/^    /gm, ""),
        `| order by EventTime asc`
      ].join("\n");
    }

    // --------------------------------------------------------------------------
    // TARGET C: PURE IOC HUNT ONLY
    // --------------------------------------------------------------------------
    if (state.target === "ioc") {
      const ips = uniq(state.extraIocs.ips);
      const domains = uniq(state.extraIocs.domains);
      const hashes = uniq(state.extraIocs.hashes);
      const keywords = uniq(state.extraIocs.keywords);
      lastFilename = `IOC-Sweep-${state.detail}.kql`;

      if (!ips.length && !domains.length && !hashes.length && !keywords.length) {
        return "// Paste one or more IPs, domains, URLs, or file hashes above and click Generate IOC Sweep KQL.";
      }

      const tProj = isMulti ? `Tenancy = ${tenantExpr}, ` : "";
      const lines = [
        `// Name: Post-Exploitation-IOC-Sweep`,
        `// Platform: ${platLabel} | Lookback: ${state.lookback}`,
        `// *************************************************************************`,
        `let Lookback = ${state.lookback};`
      ];
      if (ips.length) lines.push(`let KnownIocIPs = ${fmtDynamic(ips.slice(0, 60))};`);
      if (domains.length) lines.push(`let KnownIocDomains = ${fmtDynamic(domains.slice(0, 60))};`);
      if (hashes.length) lines.push(`let KnownIocHashes = ${fmtDynamic(hashes.slice(0, 60))};`);
      if (keywords.length) lines.push(`let ExploitUrls = ${fmtDynamic(keywords.slice(0, 30))};`);

      const legs = [];
      if (ips.length || domains.length || keywords.length) {
        const conds = [];
        if (ips.length) conds.push("RemoteIP in (KnownIocIPs)");
        if (domains.length) conds.push("RemoteUrl has_any (KnownIocDomains)");
        if (keywords.length) conds.push("RemoteUrl has_any (ExploitUrls)");
        legs.push([
          `    DeviceNetworkEvents`,
          `    | where ${tsCol} > ago(Lookback)`,
          `    | where ${conds.join(" or ")}`,
          `    | project EventTime = ${tsCol}, ${tProj}DeviceId, DeviceName, Signal = "Network IOC Hit", Indicator = strcat(RemoteIP, ":", tostring(RemotePort), " ", RemoteUrl), Detail = strcat(InitiatingProcessFileName, " | ", substring(InitiatingProcessCommandLine, 0, 180))`
        ].join("\n"));
      }
      if (hashes.length) {
        legs.push([
          `    DeviceProcessEvents`,
          `    | where ${tsCol} > ago(Lookback)`,
          `    | where SHA256 in~ (KnownIocHashes) or SHA1 in~ (KnownIocHashes) or MD5 in~ (KnownIocHashes)`,
          `    | project EventTime = ${tsCol}, ${tProj}DeviceId, DeviceName, Signal = "Process Hash IOC Hit", Indicator = coalesce(SHA256, SHA1, MD5), Detail = strcat(FileName, " | ", substring(ProcessCommandLine, 0, 180))`
        ].join("\n"));
        legs.push([
          `    DeviceFileEvents`,
          `    | where ${tsCol} > ago(Lookback)`,
          `    | where SHA256 in~ (KnownIocHashes) or SHA1 in~ (KnownIocHashes) or MD5 in~ (KnownIocHashes)`,
          `    | project EventTime = ${tsCol}, ${tProj}DeviceId, DeviceName, Signal = "File Hash IOC Hit", Indicator = coalesce(SHA256, SHA1, MD5), Detail = strcat(ActionType, " | ", FolderPath, "\\\\", FileName)`
        ].join("\n"));
      }
      if (domains.length || keywords.length) {
        const uConds = [];
        if (domains.length) uConds.push("Url has_any (KnownIocDomains)");
        if (keywords.length) uConds.push("Url has_any (ExploitUrls)");
        legs.push([
          `    UrlClickEvents`,
          `    | where ${tsCol} > ago(Lookback) and (${uConds.join(" or ")})`,
          `    | project EventTime = ${tsCol}, ${tProj}DeviceId = "", DeviceName = AccountUpn, Signal = "User Clicked IOC URL", Indicator = Url, Detail = ActionType`
        ].join("\n"));
      }

      lines.push(legs.length > 1 ? `union\n${legs.map((l) => `(\n${l}\n)`).join(",\n")}` : legs[0].replace(/^    /gm, ""));
      if (state.detail === "quick") {
        lines.push(`| summarize Signals = make_set(Signal, 10), MatchedIndicators = make_set(Indicator, 15), LastHit = max(EventTime) by DeviceName${isMulti ? ", Tenancy" : ""}`);
        lines.push(`| order by LastHit desc`);
      } else {
        lines.push(`| order by EventTime desc`);
      }
      return lines.join("\n");
    }

    // --------------------------------------------------------------------------
    // TARGET A (CVE) & TARGET B (SOFTWARE / TECH) — UNIFIED DEVICE + SUMMARY + IOC ENGINE
    // --------------------------------------------------------------------------
    const isCveTarget = state.target === "cve";
    const intel = state.intel || {
      cves: state.cves, ips: [], domains: [], hashes: [], nucleiPaths: [],
      software: [], binaries: [], fixedSummary: [], keywords: [], sources: [], epssMax: null
    };
    const cves = isCveTarget ? (state.cves.length ? state.cves : intel.cves || []) : [];
    const isBulk = cves.length > 1;

    const software = uniq(isCveTarget ? (intel.software || []) : state.techSoftware);
    const binaries = uniq(isCveTarget ? (intel.binaries || []) : state.techBinaries);
    const alertTerms = uniq(isCveTarget ? cves : (state.techAlerts.length ? state.techAlerts : software.slice(0, 6)));
    const ips = uniq([...(isCveTarget ? intel.ips || [] : []), ...state.extraIocs.ips]);
    const domains = uniq([...(isCveTarget ? intel.domains || [] : []), ...state.extraIocs.domains]);
    const hashes = uniq([...(isCveTarget ? intel.hashes || [] : []), ...state.extraIocs.hashes]);
    const keywords = uniq([...(isCveTarget ? intel.nucleiPaths || [] : []), ...state.extraIocs.keywords]);
    const fixedSummary = isCveTarget ? (intel.fixedSummary || []) : [];

    if (isCveTarget && !cves.length) {
      return "// Enter a CVE ID (e.g. CVE-2025-29927) or paste an advisory above to generate your KQL query.";
    }
    if (!isCveTarget && !software.length && !binaries.length) {
      return "// Choose a software/tech preset or enter at least one software keyword above.";
    }

    const baseLabel = isCveTarget
      ? (isBulk ? `Bulk-${cves.length}-CVEs` : cves[0])
      : (state.techLabel || "Custom-Software");
    lastFilename = `${baseLabel}-${state.detail}.kql`;

    const lines = [];
    lines.push(`// Name: ${baseLabel}-${state.detail === "quick" ? "Quick-List" : state.detail === "full" ? "Full-Investigation" : "Triage-Summary"}`);
    if (isCveTarget) {
      lines.push(`// Target CVEs (${cves.length}): ${cves.join(", ")}`);
      if (fixedSummary.length) lines.push(`// Resolved Affected Tech & Fixed Versions: ${fixedSummary.slice(0, 4).join(" | ")}`);
      if (intel.sources && intel.sources.length) lines.push(`// Live Intel Sources: ${intel.sources.join(", ")}`);
    } else {
      lines.push(`// Target Software / Tech: ${software.join(", ") || binaries.join(", ")}`);
    }
    lines.push(`// Platform: ${platLabel} | Lookback: ${state.lookback}`);
    lines.push(`// *************************************************************************`);
    lines.push(`let Lookback = ${state.lookback};`);
    if (isCveTarget) {
      lines.push(isBulk ? `let TargetCves = ${fmtDynamic(cves)};` : `let TargetCve = "${escKql(cves[0])}";`);
    }
    if (software.length && (state.includeVersions || !isCveTarget)) {
      lines.push(`let TargetSoftware = ${fmtDynamic(software)};`);
    }
    if (binaries.length && (state.includeIocs || !isCveTarget)) {
      lines.push(`let TargetBinaries = ${fmtDynamic(binaries)};`);
    }
    if (fixedSummary.length) {
      lines.push(`let KnownFixedGuidance = "${escKql(fixedSummary.slice(0, 3).join(" | "))}";`);
    }
    if (state.includeIocs && ips.length) lines.push(`let KnownIocIPs = ${fmtDynamic(ips.slice(0, 50))};`);
    if (state.includeIocs && domains.length) lines.push(`let KnownIocDomains = ${fmtDynamic(domains.slice(0, 50))};`);
    if (state.includeIocs && hashes.length) lines.push(`let KnownIocHashes = ${fmtDynamic(hashes.slice(0, 50))};`);
    if (state.includeIocs && keywords.length) lines.push(`let ExploitPaths = ${fmtDynamic(keywords.slice(0, 20))};`);
    if (state.includeIocs) {
      lines.push(`let SuspiciousChildren = dynamic(["cmd.exe", "powershell.exe", "pwsh.exe", "whoami.exe", "certutil.exe", "mshta.exe", "sh", "bash", "curl", "wget", "nc", "ncat"]);`);
    }

    const legs = [];

    // Leg 1: TVM Vulnerability Confirmation (CVE ID match or Tech software match)
    if (isCveTarget) {
      legs.push([
        `    DeviceTvmSoftwareVulnerabilities`,
        `    | where ${isBulk ? "CveId in~ (TargetCves)" : "CveId =~ TargetCve"}`,
        `    | project EventTime = datetime(null), DeviceId, DeviceName,`,
        `              Kind = "TVM Confirmed CVE",`,
        `              Value = strcat(CveId, " (", SoftwareName, " ", SoftwareVersion, ")"),`,
        `              Severity = VulnerabilitySeverityLevel,`,
        `              Detail = strcat(VulnerabilitySeverityLevel, " | Fix: ", RecommendedSecurityUpdate)`
      ].join("\n"));
    } else if (software.length) {
      legs.push([
        `    DeviceTvmSoftwareVulnerabilities`,
        `    | where SoftwareName has_any (TargetSoftware)`,
        `    | project EventTime = datetime(null), DeviceId, DeviceName,`,
        `              Kind = "TVM Confirmed CVE",`,
        `              Value = strcat(CveId, " (", SoftwareName, " ", SoftwareVersion, ")"),`,
        `              Severity = VulnerabilitySeverityLevel,`,
        `              Detail = strcat(VulnerabilitySeverityLevel, " | Fix: ", RecommendedSecurityUpdate)`
      ].join("\n"));
    }

    // Leg 2: Installed Software & Version Inventory (catches hosts even before TVM flags the CVE!)
    if (software.length && (state.includeVersions || !isCveTarget)) {
      legs.push([
        `    DeviceTvmSoftwareInventory`,
        `    | where SoftwareName has_any (TargetSoftware)`,
        `    | project EventTime = datetime(null), DeviceId, DeviceName,`,
        `              Kind = "Installed Software Version",`,
        `              Value = strcat(SoftwareName, " ", SoftwareVersion),`,
        `              Severity = "",`,
        `              Detail = strcat("Vendor: ", SoftwareVendor, " | OS: ", OSPlatform)`
      ].join("\n"));
    }

    // Leg 3: Active Processes & Suspicious Child Shells
    if (binaries.length && (state.includeIocs || !isCveTarget)) {
      legs.push([
        `    DeviceProcessEvents`,
        `    | where ${tsCol} > ago(Lookback)`,
        `    | extend IsTargetProc = FileName in~ (TargetBinaries)`,
        state.includeIocs ? `    | extend IsSuspiciousChild = InitiatingProcessFileName in~ (TargetBinaries) and FileName in~ (SuspiciousChildren)` : `    | extend IsSuspiciousChild = false`,
        `    | where IsTargetProc or IsSuspiciousChild`,
        `    | project EventTime = ${tsCol}, DeviceId, DeviceName,`,
        `              Kind = iff(IsSuspiciousChild, "Suspicious Child Shell", "Active Process"),`,
        `              Value = FileName,`,
        `              Severity = iff(IsSuspiciousChild, "Critical", ""),`,
        `              Detail = strcat("Parent: ", InitiatingProcessFileName, " | Cmd: ", substring(ProcessCommandLine, 0, 180))`
      ].join("\n"));
    }

    // Leg 4: Post-Exploitation Network / Hash IOCs
    if (state.includeIocs && (ips.length || domains.length || keywords.length)) {
      const nConds = [];
      if (ips.length) nConds.push("RemoteIP in (KnownIocIPs)");
      if (domains.length) nConds.push("RemoteUrl has_any (KnownIocDomains)");
      if (keywords.length) nConds.push("RemoteUrl has_any (ExploitPaths)");
      legs.push([
        `    DeviceNetworkEvents`,
        `    | where ${tsCol} > ago(Lookback) and (${nConds.join(" or ")})`,
        `    | project EventTime = ${tsCol}, DeviceId, DeviceName,`,
        `              Kind = "Post-Exploit IOC Hit",`,
        `              Value = strcat(RemoteIP, ":", tostring(RemotePort), " ", RemoteUrl),`,
        `              Severity = "Critical",`,
        `              Detail = strcat("Proc: ", InitiatingProcessFileName, " | ", substring(InitiatingProcessCommandLine, 0, 160))`
      ].join("\n"));
    }
    if (state.includeIocs && hashes.length) {
      legs.push([
        `    DeviceProcessEvents`,
        `    | where ${tsCol} > ago(Lookback) and (SHA256 in~ (KnownIocHashes) or SHA1 in~ (KnownIocHashes) or MD5 in~ (KnownIocHashes))`,
        `    | project EventTime = ${tsCol}, DeviceId, DeviceName,`,
        `              Kind = "Post-Exploit IOC Hit",`,
        `              Value = strcat(FileName, " [", coalesce(SHA256, SHA1, MD5), "]"),`,
        `              Severity = "Critical",`,
        `              Detail = substring(ProcessCommandLine, 0, 180)`
      ].join("\n"));
    }

    // Leg 5: Related Defender Alerts
    if (state.includeIocs && alertTerms.length) {
      legs.push([
        `    AlertInfo`,
        `    | where ${tsCol} > ago(Lookback) and Title has_any (${fmtDynamic(alertTerms.slice(0, 10))})`,
        `    | project AlertId, AlertTime = ${tsCol}, Title, Severity`,
        `    | join kind=inner (AlertEvidence | where ${tsCol} > ago(Lookback) and isnotempty(DeviceId) | summarize by AlertId, DeviceId) on AlertId`,
        `    | project EventTime = AlertTime, DeviceId, DeviceName = "",`,
        `              Kind = "Active Defender Alert", Value = Title, Severity, Detail = strcat("Alert: ", AlertId, " | ", Severity)`
      ].join("\n"));
    }

    lines.push(`let RawHits = ${legs.length > 1 ? `union\n${legs.map((l) => `(\n${l}\n)`).join(",\n")}` : legs[0].replace(/^    /gm, "")}`);
    lines.push(`| where isnotempty(DeviceId);`);

    // Materialize matched devices once so optional joins stay fast!
    if (state.includeTopCves || state.includeNetwork) {
      lines.push(`let CandidateDevices = materialize(RawHits | distinct DeviceId);`);
    }

    // Top 15 Defender CVEs per matched device
    if (state.includeTopCves && state.detail !== "quick") {
      lines.push(`let TopDeviceCves = DeviceTvmSoftwareVulnerabilities`);
      lines.push(`    | where DeviceId in (CandidateDevices)`);
      lines.push(`    | extend SevRank = case(VulnerabilitySeverityLevel =~ "Critical", 1, VulnerabilitySeverityLevel =~ "High", 2, VulnerabilitySeverityLevel =~ "Medium", 3, 4)`);
      lines.push(`    | order by DeviceId asc, SevRank asc, CvssScore desc`);
      lines.push(`    | summarize`);
      lines.push(`        TopCves = make_set(strcat(CveId, " [", VulnerabilitySeverityLevel, " ", SoftwareName, "]"), 15),`);
      lines.push(`        TotalCritHighCves = countif(VulnerabilitySeverityLevel in~ ("Critical", "High"))`);
      lines.push(`      by DeviceId;`);
    }

    // Optional 7-day DeviceNetworkEvents Inbound / NAT Exposure & Notable Open Ports
    if (state.includeNetwork && state.detail !== "quick") {
      lines.push(`let NetworkExposure = DeviceNetworkEvents`);
      lines.push(`    | where ${tsCol} > ago(7d) and DeviceId in (CandidateDevices)`);
      lines.push(`    | where ActionType in ("InboundConnectionAccepted", "ListeningConnectionCreated")`);
      lines.push(`    | extend IsPublicInbound = (ActionType == "InboundConnectionAccepted" and RemoteIPType == "Public")`);
      lines.push(`    | extend IsNotablePort = LocalPort in (21, 22, 23, 25, 53, 135, 139, 445, 1433, 1521, 2375, 3306, 3389, 5432, 5900, 5985, 5986, 6379, 8000, 8080, 8443, 9200) or (LocalPort > 1024 and LocalPort < 49152)`);
      lines.push(`    | summarize`);
      lines.push(`        PublicInboundHits = countif(IsPublicInbound),`);
      lines.push(`        PublicInboundIPs = make_set_if(RemoteIP, IsPublicInbound, 10),`);
      lines.push(`        NotableOpenPorts = make_set_if(tostring(LocalPort), IsNotablePort, 15)`);
      lines.push(`      by DeviceId;`);
    }

    lines.push(`RawHits`);
    lines.push(`| summarize`);
    lines.push(`    ObservedName = take_any(DeviceName),`);
    lines.push(`    ConfirmedCveHits = countif(Kind == "TVM Confirmed CVE"),`);
    lines.push(`    MatchedCves = make_set_if(Value, Kind == "TVM Confirmed CVE", 15),`);
    lines.push(`    InstalledVersions = make_set_if(Value, Kind == "Installed Software Version", 15),`);
    lines.push(`    IocHits = countif(Kind in ("Post-Exploit IOC Hit", "Suspicious Child Shell")),`);
    lines.push(`    AlertHits = countif(Kind == "Active Defender Alert"),`);
    lines.push(`    ActiveAlerts = make_set_if(Value, Kind == "Active Defender Alert", 10),`);
    lines.push(`    LastActivity = max(EventTime),`);
    lines.push(`    ActivityExamples = make_set_if(strcat(tostring(EventTime), " | ", Kind, " | ", Value, " | ", Detail), Kind != "Active Process", 15)`);
    lines.push(`  by DeviceId`);

    if (state.includeTopCves && state.detail !== "quick") {
      lines.push(`| join kind=leftouter TopDeviceCves on DeviceId`);
    }
    if (state.includeNetwork && state.detail !== "quick") {
      lines.push(`| join kind=leftouter NetworkExposure on DeviceId`);
    }

    // DeviceInfo join (also carries Tenancy when multi-tenant is enabled)
    lines.push(`| join kind=leftouter (`);
    lines.push(`    DeviceInfo`);
    lines.push(`    | where ${tsCol} > ago(Lookback)`);
    lines.push(`    | summarize arg_max(${tsCol}, *) by DeviceId`);
    lines.push(`    | project DeviceId, InventoryName = DeviceName${isMulti ? `, Tenancy = ${tenantExpr}` : ""}, OSPlatform, OSVersionInfo, DeviceCategory, IsInternetFacing, ExposureLevel, PublicIP`);
    lines.push(`) on DeviceId`);
    lines.push(`| extend DeviceName = coalesce(InventoryName, ObservedName, DeviceId)`);

    // --------------------------------------------------------------------------
    // OUTPUT LEVEL 1: QUICK LIST (Minimal DeviceName + Tenancy + Matched Version/CVE)
    // --------------------------------------------------------------------------
    if (state.detail === "quick") {
      lines.push(`| project DeviceName${isMulti ? ", Tenancy" : ""}, ConfirmedCveHits, MatchedCves, InstalledVersions${fixedSummary.length ? ", KnownFixedGuidance" : ""}`);
      lines.push(`| order by ConfirmedCveHits desc, DeviceName asc`);
      return lines.join("\n");
    }

    // Compute PriorityTier + Dynamic Plain-English TriageSummary Sentence
    lines.push(`| extend LegacyOS = OSPlatform in~ ("WindowsServer2012", "WindowsServer2012R2", "WindowsServer2008", "WindowsServer2008R2", "Windows7", "Windows8", "Windows81"),`);
    lines.push(`         IsVulnerable = ConfirmedCveHits > 0,`);
    if (state.includeTopCves) lines.push(`         TotalCritHighCves = coalesce(TotalCritHighCves, 0),`);
    if (state.includeNetwork) {
      lines.push(`         PublicInboundHits = coalesce(PublicInboundHits, 0),`);
      lines.push(`         IsExposed = (IsInternetFacing == true or coalesce(PublicInboundHits, 0) > 0),`);
      lines.push(`         InternetExposure = case(coalesce(PublicInboundHits, 0) > 0, strcat("Yes (NAT/Inbound public traffic: ", PublicInboundHits, ")"), IsInternetFacing == true, "Yes (Defender)", isnull(IsInternetFacing), "Unknown", "No")`);
    } else {
      lines.push(`         IsExposed = (IsInternetFacing == true),`);
      lines.push(`         InternetExposure = case(IsInternetFacing == true, "Yes", isnull(IsInternetFacing), "Unknown", "No")`);
    }

    lines.push(`| extend TriagePriority = case(`);
    lines.push(`    IocHits > 0 or AlertHits > 0, "1 - CRITICAL: Active IOC hit, suspicious shell, or Defender alert",`);
    lines.push(`    IsVulnerable and IsExposed, "2 - URGENT PATCH: Internet-exposed confirmed vulnerable device",`);
    lines.push(`    IsVulnerable and (LegacyOS or ExposureLevel =~ "High"), "3 - ELEVATED: High-exposure or outdated OS vulnerable device",`);
    lines.push(`    IsVulnerable, "4 - PATCH: Confirmed vulnerable internal device",`);
    lines.push(`    IsExposed, "5 - AUDIT: Internet-exposed host with target software (verify version)",`);
    lines.push(`    "6 - INFO: Target software present (verify version)"`);
    lines.push(`)`);

    // Plain-English TriageSummary sentence built dynamically ONLY from checks that hit!
    const reasonParts = [
      `iff(IsExposed, dynamic([${state.includeNetwork ? 'iff(PublicInboundHits > 0, "internet exposed (NAT/inbound traffic)", "internet exposed")' : '"internet exposed"'}]), dynamic([]))`,
      `iff(LegacyOS, dynamic([strcat("outdated OS (", OSPlatform, ")")]), dynamic([]))`,
      `iff(ConfirmedCveHits > 0, dynamic([strcat(tostring(ConfirmedCveHits), " confirmed target CVE(s)")]), dynamic([]))`,
      state.includeTopCves ? `iff(TotalCritHighCves > 0, dynamic([strcat(tostring(TotalCritHighCves), " known critical/high device CVEs")]), dynamic([]))` : "",
      `iff(IocHits > 0, dynamic([strcat(tostring(IocHits), " post-exploit IOC/shell hit(s)")]), dynamic([]))`,
      `iff(AlertHits > 0, dynamic([strcat(tostring(AlertHits), " active Defender alert(s)")]), dynamic([]))`,
      state.includeNetwork ? `iff(array_length(NotableOpenPorts) > 0, dynamic([strcat("notable ports: ", strcat_array(NotableOpenPorts, ","))]), dynamic([]))` : ""
    ].filter(Boolean);

    lines.push(`| extend TriageSummary = strcat(`);
    lines.push(`    case(IocHits > 0 or AlertHits > 0, "Critical investigate", IsVulnerable and IsExposed, "Urgent patch", IsVulnerable, "Patch required", "Audit"),`);
    lines.push(`    ": ",`);
    lines.push(`    iff(array_length(array_concat(${reasonParts.join(", ")})) > 0, strcat_array(array_concat(${reasonParts.join(", ")}), ", "), "target software detected — verify version")`);
    lines.push(`)`);

    // --------------------------------------------------------------------------
    // OUTPUT LEVEL 2: TRIAGE SUMMARY (Concise Priority + TriageSummary + Top 15 CVEs)
    // --------------------------------------------------------------------------
    if (state.detail === "summary") {
      const cols = [
        "TriagePriority",
        "TriageSummary",
        "DeviceName",
        isMulti ? "Tenancy" : "",
        "InternetExposure",
        "OSPlatform",
        "LegacyOS",
        "InstalledVersions",
        fixedSummary.length ? "KnownFixedGuidance" : "",
        "MatchedCves",
        state.includeTopCves ? "TopCves" : "",
        state.includeNetwork ? "NotableOpenPorts" : "",
        "ActiveAlerts"
      ].filter(Boolean);
      lines.push(`| project ${cols.join(", ")}`);
      lines.push(`| order by TriagePriority asc, ConfirmedCveHits desc`);
      return lines.join("\n");
    }

    // --------------------------------------------------------------------------
    // OUTPUT LEVEL 3: FULL INVESTIGATION DUMP
    // --------------------------------------------------------------------------
    const fullCols = [
      "TriagePriority",
      "TriageSummary",
      "DeviceName",
      isMulti ? "Tenancy" : "",
      "DeviceId",
      "OSPlatform",
      "OSVersionInfo",
      "DeviceCategory",
      "InternetExposure",
      "PublicIP",
      "ExposureLevel",
      "LegacyOS",
      "InstalledVersions",
      fixedSummary.length ? "KnownFixedGuidance" : "",
      "MatchedCves",
      state.includeTopCves ? "TopCves" : "",
      state.includeNetwork ? "NotableOpenPorts" : "",
      state.includeNetwork ? "PublicInboundIPs" : "",
      "ActiveAlerts",
      "IocHits",
      "LastActivity",
      "ActivityExamples"
    ].filter(Boolean);
    lines.push(`| project ${fullCols.join(", ")}`);
    lines.push(`| order by TriagePriority asc, IocHits desc, ConfirmedCveHits desc`);
    return lines.join("\n");
  };

  // Syntax highlighter
  const highlightKql = (code) =>
    code.split("\n").map((line) => {
      const trimmed = line.trimStart();
      if (trimmed.startsWith("//")) return `<span class="kql-cmt">${escHtml(line)}</span>`;
      let out = escHtml(line);
      out = out.replace(/(&quot;(?:[^&]|&(?!quot;))*?&quot;)/g, '<span class="kql-str">$1</span>');
      out = out.replace(/\b(let|union|where|project|summarize|extend|join|order by|distinct|coalesce|strcat|strcat_array|array_concat|make_set|make_set_if|countif|take_any|arg_max|iff|case|ago|dynamic|materialize|column_ifexists|tostring|isnull|isnotempty|has_any|in~|in|and|or|by|on|asc|desc|kind=leftouter|kind=inner)\b/g, '<span class="kql-kw">$1</span>');
      out = out.replace(/\b(DeviceTvmSoftwareVulnerabilities|DeviceTvmSoftwareInventory|DeviceNetworkEvents|DeviceProcessEvents|DeviceFileEvents|DeviceInfo|AlertInfo|AlertEvidence|UrlClickEvents)\b/g, '<span class="kql-tbl">$1</span>');
      return out;
    }).join("\n");

  const renderOutput = () => {
    lastKql = buildKql();
    window.SecDOM.replace(codeEl, window.SecDOM.highlightKqlNodes(lastKql));
    $("kb-filename").textContent = lastFilename;
    $("kb-stat-lines").textContent = `${lastKql.split("\n").length} lines`;
    const platStr = state.platform === "sentinel" ? "Sentinel" : "Defender XDR";
    const tenStr = state.tenant === "multi" ? "Multi-Tenant" : "Single-Tenant";
    const detStr = state.detail === "quick" ? "Quick List" : state.detail === "full" ? "Full Dump" : "Triage Summary";
    $("kb-stat-platform").textContent = `${platStr} · ${tenStr} · ${detStr} · ${state.lookback}`;
    syncShareUrl();
  };

  const renderIntelCard = () => {
    const { el, clear, replace } = window.SecDOM;
    const card = $("kb-intel-card");
    const pivots = $("kb-pivots");
    if (state.target !== "cve" || !state.intel || !state.cves.length) {
      card.classList.add("is-hidden");
      if (pivots) clear(pivots);
      return;
    }
    const i = state.intel;
    const isBulk = state.cves.length > 1;
    const ips = uniq([...(i.ips || []), ...state.extraIocs.ips]);
    const domains = uniq([...(i.domains || []), ...state.extraIocs.domains]);
    const hashes = uniq([...(i.hashes || []), ...state.extraIocs.hashes]);
    const totalIocs = ips.length + domains.length + hashes.length;

    const badgeNodes = [
      el("span", { class: "badge badge-danger" }, isBulk ? `${state.cves.length} CVEs` : state.cves[0]),
      i.epssMax != null ? el("span", { class: "badge badge-warn" }, `Max EPSS ${(i.epssMax * 100).toFixed(1)}%`) : null,
      (i.software || []).length ? el("span", { class: "badge badge-cyan" }, `Auto-Resolved Tech: ${i.software.slice(0, 4).join(", ")}`) : null,
      totalIocs ? el("span", { class: "badge badge-accent" }, `${totalIocs} Live IOCs`) : el("span", { class: "badge badge-muted" }, "0 Public IOCs Yet"),
      (i.nucleiPaths || []).length ? el("span", { class: "badge badge-cyan" }, `${i.nucleiPaths.length} Nuclei Paths`) : null
    ].filter(Boolean);

    const fixedNode = (i.fixedSummary || []).length
      ? el("div", { class: "metric-dim mono", style: "font-size:0.76rem; margin-top:0.45rem;" },
          el("strong", null, "Affected / Fixed Versions: "),
          i.fixedSummary.slice(0, 4).join(" · ")
        )
      : null;

    const missingRelated = (i.relatedCves || []).filter((r) => r && r.cve && !state.cves.includes(r.cve)).slice(0, 12);
    const sameWaveCount = missingRelated.filter((r) => r.relation === "Same Advisory" || r.relation === "Mentioned in Record" || r.relation === "Same Release Wave").length;
    const relatedNode = missingRelated.length > 0
      ? el("div", { class: "kb-related-bar" },
          el("div", { style: "display:flex; justify-content:space-between; align-items:center; gap:0.5rem; flex-wrap:wrap;" },
            el("span", { class: "mono", style: "font-size:0.76rem;" },
              el("strong", null, `🔗 ${missingRelated.length} Related / Grouped CVE${missingRelated.length === 1 ? "" : "s"} detected`),
              sameWaveCount > 0 ? ` (${sameWaveCount} from same advisory/release wave):` : ":"
            ),
            el("button", {
              type: "button",
              id: "kb-add-all-related",
              class: "btn-solid",
              style: "padding:0.24rem 0.65rem; font-size:0.74rem;",
              onClick: () => {
                const mergedList = uniq([...state.cves, ...missingRelated.map((r) => r.cve)]).slice(0, MAX_BULK_CVES);
                generateForCveInput(mergedList.join(", "));
              }
            }, `⚡ Add All ${Math.min(missingRelated.length, Math.max(0, MAX_BULK_CVES - state.cves.length))} Related CVEs to Query`)
          ),
          el("div", { class: "cve-quick-chips", style: "margin-top:0.4rem;" },
            ...missingRelated.map((r) => el("button", {
              type: "button",
              class: "mini-tab",
              title: `${r.relation}${r.cvssScore != null ? ` · CVSS ${r.cvssScore.toFixed(1)}` : ""}${r.summary ? ` — ${r.summary}` : ""}`,
              onClick: () => {
                const mergedList = uniq([...state.cves, r.cve]).slice(0, MAX_BULK_CVES);
                generateForCveInput(mergedList.join(", "));
              }
            },
              `+ ${r.cve} `,
              el("span", { class: "metric-dim", style: "font-size:0.68rem;" }, r.relation === "Same Advisory" ? "Advisory" : r.relation === "Same Release Wave" ? "Wave" : r.relation === "Mentioned in Record" ? "Ref" : "Product")
            ))
          )
        )
      : null;

    replace(card,
      el("div", { class: "cve-intel-top" },
        el("div", { class: "cve-intel-badges" }, badgeNodes),
        el("div", { class: "metric-dim mono", style: "font-size:0.74rem;" }, `Sources: ${(i.sources || []).join(", ") || "Local"}`)
      ),
      fixedNode,
      relatedNode
    );
    card.classList.remove("is-hidden");

    if (pivots && state.cves.length === 1) {
      const c = encodeURIComponent(state.cves[0]);
      replace(pivots,
        el("a", { class: "mini-tab", href: `/cve/?id=${c}` }, "🔎 CVE Deep-Dive ↗"),
        el("a", { class: "mini-tab", href: `https://nvd.nist.gov/vuln/detail/${c}`, target: "_blank", rel: "noopener noreferrer" }, "NVD ↗")
      );
    } else if (pivots) {
      clear(pivots);
    }
  };

  // ============================================================================
  // Live CVE Enrichment (Worker /cve + Worker /?cve + Baked DB + GHSA + EPSS + Nuclei)
  // ============================================================================
  const fetchSingleCveIntel = async (cve, iocDb) => {
    const out = {
      cve, ips: [], domains: [], hashes: [], nucleiPaths: [],
      software: [], binaries: [], fixedSummary: [], relatedCves: [], sources: [], epss: null
    };
    const baked = iocDb && iocDb.cves ? iocDb.cves[cve] : null;
    if (baked) {
      out.ips.push(...(baked.ips || []));
      out.domains.push(...(baked.domains || []));
      out.hashes.push(...(baked.hashes || []));
      out.nucleiPaths.push(...(baked.nucleiPaths || []));
      out.sources.push("Pre-Cached DB");
    }

    const year = (cve.match(/^CVE-(\d{4})-/) || [])[1] || "2025";
    const [detailRes, ghsaRes, epssRes, nucleiRes] = await Promise.allSettled([
      IOC_PROXY_URL ? fetchJsonSafe(`${IOC_PROXY_URL}/cve?id=${encodeURIComponent(cve)}`, null, 12000) : Promise.resolve({ ok: false }),
      fetchJsonSafe(`https://api.github.com/advisories?cve_id=${encodeURIComponent(cve)}&per_page=1`, [], 4500),
      fetchJsonSafe(`https://api.first.org/data/v1/epss?cve=${encodeURIComponent(cve)}`, null, 4000),
      fetchTextSafe(`https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/http/cves/${year}/${cve}.yaml`, "", 4000)
    ]);

    let detailOk = false;
    if (detailRes.status === "fulfilled" && detailRes.value?.ok && detailRes.value.data && !detailRes.value.data.error) {
      const d = detailRes.value.data;
      detailOk = Boolean(d.found);
      out.ips.push(...(d.ips || []));
      out.domains.push(...(d.domains || []));
      out.hashes.push(...(d.hashes || []));
      if (d.epss && typeof d.epss.score === "number") out.epss = d.epss.score;
      const derived = deriveTechFromAffected(d.affected || [], `${d.title || ""} ${d.description || ""}`);
      out.software.push(...derived.software);
      out.binaries.push(...derived.binaries);
      out.fixedSummary.push(...derived.fixedSummary);
      if (Array.isArray(d.relatedCves)) out.relatedCves.push(...d.relatedCves);
      if (Array.isArray(d.sources) && d.sources.length) out.sources.push(...d.sources);
    }

    // Fail-safe direct browser fallback to CVE.org CNA if /api/cve failed or returned found:false
    if (!detailOk) {
      const orgRes = await fetchJsonSafe(`https://cveawg.mitre.org/api/cve/${encodeURIComponent(cve)}`, null, 6500);
      const cna = orgRes.ok && orgRes.data?.containers?.cna ? orgRes.data.containers.cna : null;
      if (cna) {
        const desc = (cna.descriptions || []).find((x) => /^en/i.test(x?.lang || ""))?.value || cna.descriptions?.[0]?.value || "";
        const affected = (cna.affected || []).map((a) => ({
          vendor: a?.vendor || "",
          product: a?.product || "",
          versions: (a?.versions || []).map((v) => v?.version).filter(Boolean),
          fixed: (a?.versions || []).map((v) => v?.lessThan && v.lessThan !== "*" ? v.lessThan : "").filter(Boolean)
        }));
        const derived = deriveTechFromAffected(affected, `${cna.title || ""} ${desc}`);
        out.software.push(...derived.software);
        out.binaries.push(...derived.binaries);
        out.fixedSummary.push(...derived.fixedSummary);
        out.sources.push("CVE.org CNA (Direct)");
      }
    }

    if (ghsaRes.status === "fulfilled" && ghsaRes.value?.ok && Array.isArray(ghsaRes.value.data) && ghsaRes.value.data[0]) {
      const g = ghsaRes.value.data[0];
      out.sources.push("GHSA");
      (g.vulnerabilities || []).forEach((v) => {
        if (v?.package?.name) out.software.push(v.package.name.toLowerCase());
        if (v?.first_patched_version) out.fixedSummary.push(`${v.package?.name || "pkg"} -> Fix: ${v.first_patched_version}`);
      });
    }

    if (epssRes.status === "fulfilled" && epssRes.value?.ok && Array.isArray(epssRes.value.data?.data) && epssRes.value.data.data[0]) {
      const s = parseFloat(epssRes.value.data.data[0].epss);
      if (!Number.isNaN(s)) out.epss = s;
    }

    if (nucleiRes.status === "fulfilled" && nucleiRes.value?.ok && nucleiRes.value.data) {
      const paths = parseNucleiYaml(nucleiRes.value.data);
      if (paths.length) {
        out.nucleiPaths.push(...paths);
        out.sources.push("Nuclei");
      }
    }

    return out;
  };

  const generateForCveInput = async (rawInput) => {
    const cves = extractCves(rawInput).slice(0, MAX_BULK_CVES);
    if (!cves.length) {
      $("kb-filename").textContent = "No valid CVE ID found (expected CVE-YYYY-NNNN)";
      return;
    }
    const reqId = ++activeRequestId;
    state.cves = cves;
    $("kb-cve-input").value = cves.join(", ");
    $("kb-go-btn").textContent = "⏳ Fetching...";
    $("kb-intel-card").classList.remove("is-hidden");
    window.SecDOM.replace($("kb-intel-card"), window.SecDOM.el("div", { class: "metric-dim mono" }, `⏳ Resolving affected software, fixed versions, EPSS & live IOCs for ${cves.join(", ")}...`));

    try {
      const iocDb = await loadIocDb();
      const results = await Promise.all(cves.map((c) => fetchSingleCveIntel(c, iocDb)));
      if (reqId !== activeRequestId) return;

      const relById = new Map();
      results.flatMap((r) => r.relatedCves || []).forEach((rel) => {
        if (rel && rel.cve && !relById.has(rel.cve)) relById.set(rel.cve, rel);
      });
      const merged = {
        cves,
        ips: uniq(results.flatMap((r) => r.ips)),
        domains: uniq(results.flatMap((r) => r.domains)),
        hashes: uniq(results.flatMap((r) => r.hashes)),
        nucleiPaths: uniq(results.flatMap((r) => r.nucleiPaths)),
        software: uniq(results.flatMap((r) => r.software)).slice(0, 14),
        binaries: uniq(results.flatMap((r) => r.binaries)).slice(0, 14),
        fixedSummary: uniq(results.flatMap((r) => r.fixedSummary)).slice(0, 8),
        relatedCves: Array.from(relById.values()).slice(0, 15),
        sources: uniq(results.flatMap((r) => r.sources)),
        epssMax: results.reduce((mx, r) => (r.epss != null && (mx == null || r.epss > mx) ? r.epss : mx), null)
      };
      state.intel = merged;
      renderIntelCard();
      renderOutput();
    } catch (_) {
      if (reqId === activeRequestId) {
        window.SecDOM.replace($("kb-intel-card"), window.SecDOM.el("div", { class: "metric-dim mono" }, `⚠ Could not complete live enrichment for ${cves.join(", ")}. Generated baseline KQL below.`));
        renderOutput();
      }
    } finally {
      if (reqId === activeRequestId) $("kb-go-btn").textContent = "⚡ Build KQL";
    }
  };

  // ============================================================================
  // Target Switching & Controls Wiring
  // ============================================================================
  const applyTechPreset = (presetKey) => {
    state.techPreset = presetKey;
    const p = TECH_PRESETS[presetKey];
    if (p) {
      $("kb-tech-preset").value = presetKey;
      $("kb-tech-names").value = p.software.join(", ");
      $("kb-tech-bins").value = p.binaries.join(", ");
      state.techSoftware = [...p.software];
      state.techBinaries = [...p.binaries];
      state.techAlerts = [...p.alerts];
      state.techLabel = p.label;
    }
  };

  const setTarget = (target) => {
    state.target = target;
    document.querySelectorAll("[data-target]").forEach((b) => b.classList.toggle("active", b.dataset.target === target));
    $("kb-panel-cve").classList.toggle("is-hidden", target !== "cve");
    $("kb-panel-tech").classList.toggle("is-hidden", target !== "tech");
    $("kb-panel-ioc").classList.toggle("is-hidden", target !== "ioc");
    const devPanel = $("kb-panel-device-export");
    if (devPanel) devPanel.classList.toggle("is-hidden", target !== "device-export");
    const splitWrap = $("kb-dev-split-wrap");
    if (splitWrap && target !== "device-export") splitWrap.classList.add("is-hidden");
    $("kb-enhancements").classList.toggle("is-hidden", target === "ioc" || target === "device-export");
    $("kb-extra-drawer").classList.toggle("is-hidden", target === "ioc" || target === "device-export");
    renderIntelCard();
    renderOutput();
  };

  document.querySelectorAll("[data-target]").forEach((b) => {
    b.addEventListener("click", () => setTarget(b.dataset.target));
  });

  $("kb-go-btn").addEventListener("click", () => generateForCveInput($("kb-cve-input").value));
  $("kb-cve-input").addEventListener("keydown", (e) => { if (e.key === "Enter") generateForCveInput($("kb-cve-input").value); });
  document.querySelectorAll("[data-quick-cve]").forEach((b) => {
    b.addEventListener("click", () => { setTarget("cve"); generateForCveInput(b.dataset.quickCve); });
  });

  $("kb-bulk-run").addEventListener("click", () => {
    const found = extractCves($("kb-bulk-raw").value);
    if (!found.length) { $("kb-bulk-status").textContent = "No CVE IDs detected in pasted text."; return; }
    $("kb-bulk-status").textContent = `Extracted ${Math.min(found.length, MAX_BULK_CVES)} unique CVE(s).`;
    $("kb-bulk-drawer").open = false;
    setTarget("cve");
    generateForCveInput(found.slice(0, MAX_BULK_CVES).join(", "));
  });
  $("kb-bulk-clear").addEventListener("click", () => { $("kb-bulk-raw").value = ""; $("kb-bulk-status").textContent = ""; });

  $("kb-tech-preset").addEventListener("change", (e) => {
    const key = e.target.value;
    if (key !== "custom") {
      applyTechPreset(key);
      renderOutput();
    } else {
      state.techPreset = "custom";
      state.techLabel = "Custom-Software";
    }
  });
  $("kb-tech-build").addEventListener("click", () => {
    const names = $("kb-tech-names").value.split(",").map((s) => s.trim()).filter(Boolean);
    const bins = $("kb-tech-bins").value.split(",").map((s) => s.trim()).filter(Boolean);
    state.techSoftware = names;
    state.techBinaries = bins;
    if (state.techPreset === "custom") {
      state.techLabel = (names[0] || bins[0] || "Custom").replace(/[^a-zA-Z0-9_-]/g, "-");
      state.techAlerts = names.slice(0, 6);
    }
    renderOutput();
  });

  $("kb-ioc-only-build").addEventListener("click", () => {
    const parsed = extractIocsFromText($("kb-ioc-only-raw").value);
    state.extraIocs = { ips: parsed.ips, domains: parsed.domains, hashes: parsed.hashes, keywords: parsed.urls };
    const total = parsed.ips.length + parsed.domains.length + parsed.hashes.length + parsed.urls.length;
    $("kb-ioc-only-status").textContent = `Extracted ${parsed.ips.length} IP(s), ${parsed.domains.length} domain(s), ${parsed.hashes.length} hash(es), ${parsed.urls.length} URL(s) locally.`;
    if (total === 0) $("kb-ioc-only-status").textContent = "No public IPs, domains, URLs, or hashes detected.";
    renderOutput();
  });

  // Bulk Device Export (AI / Copilot Timeline) Controls
  const syncDevInputs = () => {
    state.devName = ($("kb-dev-name")?.value || "").trim() || "WKSTN-001";
    state.devStart = ($("kb-dev-start")?.value || "").trim();
    state.devEnd = ($("kb-dev-end")?.value || "").trim();
    state.devExact = Boolean($("kb-dev-exact")?.checked);
    state.devTables = Array.from(document.querySelectorAll("[data-dev-tbl]:checked")).map((c) => c.dataset.devTbl);
  };
  if ($("kb-dev-build")) {
    $("kb-dev-build").addEventListener("click", () => { syncDevInputs(); renderOutput(); });
  }
  ["kb-dev-name", "kb-dev-start", "kb-dev-end"].forEach((id) => {
    const el = $(id);
    if (el) el.addEventListener("keydown", (e) => { if (e.key === "Enter") { syncDevInputs(); renderOutput(); } });
  });
  if ($("kb-dev-exact")) {
    $("kb-dev-exact").addEventListener("change", () => { syncDevInputs(); renderOutput(); });
  }
  document.querySelectorAll("[data-dev-tbl]").forEach((cb) => {
    cb.addEventListener("change", () => { syncDevInputs(); renderOutput(); });
  });
  document.querySelectorAll("[data-dev-format]").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll("[data-dev-format]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      state.devFormat = btn.dataset.devFormat || "unified";
      syncDevInputs();
      renderOutput();
    });
  });
  if ($("kb-dev-copy-ai-prompt")) {
    $("kb-dev-copy-ai-prompt").addEventListener("click", async () => {
      syncDevInputs();
      const windowDesc = state.devStart ? `${state.devStart} to ${state.devEnd || "now"}` : `last ${state.lookback}`;
      const promptText = [
        `You are a Senior SOC / DFIR Incident Responder analyzing exported Microsoft Defender XDR telemetry CSV(s) for potentially compromised host "${state.devName}" (timeframe: ${windowDesc}).`,
        ``,
        `Please analyze the attached CSV log(s) and produce:`,
        `1. **Executive Summary** — Is this host likely compromised? What happened in 3-5 sentences?`,
        `2. **Chronological Attack Timeline (UTC)** — Step-by-step table (Timestamp | Table/Source | Actor/Process | Action | Significance) linking initial access, execution, persistence, credential access, lateral movement, and C2/exfiltration.`,
        `3. **Root Cause & Initial Access Vector** — Earliest suspicious event, parent process tree, and originating URL/file/logon.`,
        `4. **Extracted IOCs** — Deduplicated list of suspicious IPs, domains/URLs, file paths, SHA-256 hashes, registry keys, and compromised accounts.`,
        `5. **MITRE ATT&CK Mapping & Recommended Containment / Eradication Steps** — Concrete next actions for the SOC team.`,
        ``,
        `Call out any gaps in telemetry or follow-up KQL queries needed.`
      ].join("\n");
      try {
        await navigator.clipboard.writeText(promptText);
        const b = $("kb-dev-copy-ai-prompt");
        const orig = b.textContent;
        b.textContent = "✓ AI Prompt Copied!";
        setTimeout(() => { b.textContent = orig; }, 1800);
      } catch (_) {}
    });
  }

  // Output detail, platform, tenancy, lookback & enhancement toggles
  document.querySelectorAll("[data-detail]").forEach((b) => {
    b.addEventListener("click", () => {
      document.querySelectorAll("[data-detail]").forEach((x) => x.classList.remove("active"));
      b.classList.add("active");
      state.detail = b.dataset.detail;
      renderOutput();
    });
  });
  document.querySelectorAll("[data-platform]").forEach((b) => {
    b.addEventListener("click", () => {
      document.querySelectorAll("[data-platform]").forEach((x) => x.classList.remove("active"));
      b.classList.add("active");
      state.platform = b.dataset.platform;
      renderOutput();
    });
  });
  document.querySelectorAll("[data-tenant]").forEach((b) => {
    b.addEventListener("click", () => {
      document.querySelectorAll("[data-tenant]").forEach((x) => x.classList.remove("active"));
      b.classList.add("active");
      state.tenant = b.dataset.tenant;
      renderOutput();
    });
  });
  document.querySelectorAll("[data-lookback]").forEach((b) => {
    b.addEventListener("click", () => {
      document.querySelectorAll("[data-lookback]").forEach((x) => x.classList.remove("active"));
      b.classList.add("active");
      state.lookback = b.dataset.lookback;
      renderOutput();
    });
  });

  $("kb-opt-versions").addEventListener("change", (e) => { state.includeVersions = e.target.checked; renderOutput(); });
  $("kb-opt-topcves").addEventListener("change", (e) => { state.includeTopCves = e.target.checked; renderOutput(); });
  $("kb-opt-iocs").addEventListener("change", (e) => { state.includeIocs = e.target.checked; renderOutput(); });
  $("kb-opt-net").addEventListener("change", (e) => { state.includeNetwork = e.target.checked; renderOutput(); });

  $("kb-extra-add").addEventListener("click", () => {
    const parsed = extractIocsFromText($("kb-extra-raw").value);
    state.extraIocs.ips = uniq([...state.extraIocs.ips, ...parsed.ips]);
    state.extraIocs.domains = uniq([...state.extraIocs.domains, ...parsed.domains]);
    state.extraIocs.hashes = uniq([...state.extraIocs.hashes, ...parsed.hashes]);
    state.extraIocs.keywords = uniq([...state.extraIocs.keywords, ...parsed.urls]);
    $("kb-extra-status").textContent = `Merged ${parsed.ips.length} IP(s), ${parsed.domains.length} domain(s), ${parsed.hashes.length} hash(es).`;
    renderIntelCard();
    renderOutput();
  });
  $("kb-extra-clear").addEventListener("click", () => {
    state.extraIocs = { ips: [], domains: [], hashes: [], keywords: [] };
    $("kb-extra-raw").value = "";
    $("kb-extra-status").textContent = "Cleared extra IOCs.";
    renderIntelCard();
    renderOutput();
  });

  $("kb-copy").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(lastKql);
      const b = $("kb-copy");
      const orig = b.textContent;
      b.textContent = "✓ Copied KQL!";
      setTimeout(() => { b.textContent = orig; }, 1600);
    } catch (_) {}
  });
  $("kb-download").addEventListener("click", () => {
    const blob = new Blob([lastKql], { type: "text/plain;charset=utf-8" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = lastFilename;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  });
  $("kb-share").addEventListener("click", async () => {
    syncShareUrl();
    try {
      await navigator.clipboard.writeText(window.location.href);
      const b = $("kb-share");
      const orig = b.textContent;
      b.textContent = "✓ Share Link Copied!";
      setTimeout(() => { b.textContent = orig; }, 1600);
    } catch (_) {}
  });

  // ============================================================================
  // Initial Load from URL Params (100% Backwards Compatible)
  // ============================================================================
  applyTechPreset("web-hosting-all");

  const params = new URLSearchParams(window.location.search);
  const pPlat = (params.get("platform") || "").toLowerCase();
  if (pPlat === "sentinel" || pPlat === "xdr") {
    state.platform = pPlat;
    document.querySelectorAll("[data-platform]").forEach((b) => b.classList.toggle("active", b.dataset.platform === pPlat));
  }
  const pTenant = (params.get("tenant") || "").toLowerCase();
  if (pTenant === "multi" || pTenant === "single") {
    state.tenant = pTenant;
    document.querySelectorAll("[data-tenant]").forEach((b) => b.classList.toggle("active", b.dataset.tenant === pTenant));
  }
  const pDetail = (params.get("detail") || "").toLowerCase();
  if (["quick", "summary", "full"].includes(pDetail)) {
    state.detail = pDetail;
    document.querySelectorAll("[data-detail]").forEach((b) => b.classList.toggle("active", b.dataset.detail === pDetail));
  }
  const pLook = (params.get("lookback") || "").toLowerCase();
  if (["7d", "30d", "90d"].includes(pLook)) {
    state.lookback = pLook;
    document.querySelectorAll("[data-lookback]").forEach((b) => b.classList.toggle("active", b.dataset.lookback === pLook));
  }

  const pMode = (params.get("mode") || "").toLowerCase();
  if (pMode === "device") {
    state.includeIocs = false;
    $("kb-opt-iocs").checked = false;
  }

  const pTech = (params.get("tech") || "").toLowerCase();
  if (pTech) {
    if (TECH_PRESETS[pTech]) applyTechPreset(pTech);
    setTarget("tech");
    return;
  }
  if (pMode === "device-export") {
    setTarget("device-export");
    return;
  }
  if (pMode === "ioc" && !params.get("cve") && !params.get("cves")) {
    setTarget("ioc");
    return;
  }

  const firstHotChip = document.querySelector("[data-quick-cve]");
  const defaultCve = firstHotChip ? firstHotChip.dataset.quickCve : "CVE-2024-1709";
  const initialCve = params.get("cves") || params.get("cve") || defaultCve;
  setTarget("cve");
  generateForCveInput(initialCve);
})();
