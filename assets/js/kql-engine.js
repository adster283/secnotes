/**
 * secnotes-2.0 Shared KQL Building-Blocks Engine (window.SecKqlEngine)
 *
 * Single source of truth for KQL exposure & triage queries used by:
 *   - Interactive KQL Builder (assets/js/kql-builder.js)
 *   - Live CVE Deep-Dive Workbench (assets/js/cve-lookup.js)
 *   - Template Inline Customizer (assets/js/template-customizer.js)
 *
 * Strict KQL correctness rules enforced here:
 *   - NEVER emit dynamic([strcat(...)]) or dynamic([<runtime expr>]) — always use pack_array(...).
 *   - ALWAYS project every column referenced in | order by (including ConfirmedCveHits).
 *   - ALWAYS normalize OS names with RawOS fallback so Defender Linux/macOS/Windows names stay readable.
 *   - ALWAYS include Defender onboarding, sensor health, and AV status in triage/full outputs
 *     (plus LastCheckIn and LastAvScan in full dumps).
 *
 * Zero DOM sinks — works in both browser window and Node VM tests.
 */
(function (root) {
  "use strict";

  function escKql(s) {
    return String(s || "").replace(/\\/g, "\\\\").replace(/"/g, '\\"');
  }

  function uniq(arr) {
    return Array.from(new Set((arr || []).map((x) => String(x || "").trim()).filter(Boolean)));
  }

  function fmtDynamic(arr) {
    const clean = uniq(arr);
    if (!clean.length) return "dynamic([])";
    return `dynamic([${clean.map((x) => `"${escKql(x)}"`).join(", ")}])`;
  }

  function buildDeviceInfoJoin({ tsCol = "Timestamp", isMulti = false, tenantExpr = "" } = {}) {
    const tenancyProj = isMulti && tenantExpr ? `, Tenancy = ${tenantExpr}` : "";
    return [
      `| join kind=leftouter (`,
      `    DeviceInfo`,
      `    | where ${tsCol} > ago(Lookback)`,
      `    | summarize arg_max(${tsCol}, *) by DeviceId`,
      `    | project DeviceId, LastCheckIn = ${tsCol}, InventoryName = DeviceName${tenancyProj}, OSPlatform, OSDistribution = column_ifexists("OSDistribution", ""), OSVersionInfo = column_ifexists("OSVersionInfo", ""), OSVersion = column_ifexists("OSVersion", ""), DeviceType = column_ifexists("DeviceType", ""), DeviceCategory, OnboardingStatus = column_ifexists("OnboardingStatus", ""), SensorHealthState = column_ifexists("SensorHealthState", ""), IsInternetFacing, ExposureLevel, PublicIP, LoggedOnUsers = column_ifexists("LoggedOnUsers", "")`,
      `) on DeviceId`
    ];
  }

  function buildDefenderAvStatusCte(candidateExpr = "CandidateDevices") {
    return [
      `let DefenderAvStatus = DeviceTvmSecureConfigurationAssessment`,
      `    | where DeviceId in (${candidateExpr})`,
      `    | where ConfigurationId == "scid-2010"`,
      `    | extend _AvCtx = parse_json(Context)`,
      `    | extend AvStatus = case(tostring(_AvCtx[0][0]) == "0", "Active", tostring(_AvCtx[0][0]) == "1", "Passive", tostring(_AvCtx[0][0]) == "2", "Disabled", tostring(_AvCtx[0][0]) == "4", "EDR Block Mode", tostring(IsCompliant) in~ ("1", "true"), "Active", "Not Active / Passive")`,
      `    | summarize AvStatus = take_any(AvStatus) by DeviceId;`
    ];
  }

  function buildDefenderLastScanCte({ tsCol = "Timestamp", candidateExpr = "CandidateDevices" } = {}) {
    return [
      `let DefenderLastScan = DeviceEvents`,
      `    | where ${tsCol} > ago(Lookback) and DeviceId in (${candidateExpr})`,
      `    | where ActionType == "AntivirusScanCompleted"`,
      `    | extend _ScanIdx = tostring(parse_json(AdditionalFields).ScanTypeIndex)`,
      `    | extend _ScanKind = case(_ScanIdx == "1", "Quick", _ScanIdx == "2", "Full", _ScanIdx == "3", "Custom", "Scan")`,
      `    | summarize arg_max(${tsCol}, _ScanKind) by DeviceId`,
      `    | project DeviceId, LastAvScan = ${tsCol}, LastAvScanType = _ScanKind;`
    ];
  }

  function buildOsNormalizationLines() {
    return [
      `| extend RawOS = case(isnotempty(OSVersionInfo), OSVersionInfo, isnotempty(OSPlatform), OSPlatform, isnotempty(OSDistribution), OSDistribution, isnotempty(OSVersion), OSVersion, "Unknown"),`,
      `         _OSCheck = strcat(OSPlatform, " ", OSDistribution, " ", OSVersionInfo)`,
      `| extend OSDisplay = case(`,
      `    _OSCheck has_any ("WindowsServer2025", "Server 2025"), "Windows Server 2025",`,
      `    _OSCheck has_any ("WindowsServer2022", "Server 2022"), "Windows Server 2022",`,
      `    _OSCheck has_any ("WindowsServer2019", "Server 2019"), "Windows Server 2019",`,
      `    _OSCheck has_any ("WindowsServer2016", "Server 2016"), "Windows Server 2016",`,
      `    _OSCheck has_any ("WindowsServer2012R2", "Server 2012 R2"), "Windows Server 2012 R2",`,
      `    _OSCheck has_any ("WindowsServer2012", "Server 2012"), "Windows Server 2012",`,
      `    _OSCheck has_any ("WindowsServer2008R2", "Server 2008 R2"), "Windows Server 2008 R2",`,
      `    _OSCheck has_any ("WindowsServer2008", "Server 2008"), "Windows Server 2008",`,
      `    _OSCheck has_any ("Windows11", "Windows 11"), "Windows 11",`,
      `    _OSCheck has_any ("Windows10", "Windows 10"), "Windows 10",`,
      `    _OSCheck has_any ("Windows81", "Windows 8.1"), "Windows 8.1",`,
      `    _OSCheck has_any ("Windows8", "Windows 8"), "Windows 8",`,
      `    _OSCheck has_any ("Windows7", "Windows 7"), "Windows 7",`,
      `    RawOS`,
      `)`,
      `| extend LegacyOS = (_OSCheck has_any ("WindowsServer2012", "WindowsServer2012R2", "Server 2012", "WindowsServer2008", "WindowsServer2008R2", "Server 2008", "Windows7", "Windows 7", "Windows8", "Windows81", "Windows 8"))`
    ];
  }

  function buildDeviceScopeFilterLines(scope) {
    if (scope === "win-servers") {
      return [`| where _OSCheck contains "WindowsServer" or _OSCheck contains "Windows Server" or (DeviceType =~ "Server" and _OSCheck contains "Windows")`];
    }
    if (scope === "all-servers") {
      return [`| where DeviceType =~ "Server" or _OSCheck contains "WindowsServer" or _OSCheck contains "Windows Server" or _OSCheck contains "Linux" or _OSCheck contains "Ubuntu" or _OSCheck contains "RedHat" or _OSCheck contains "Red Hat" or _OSCheck contains "Debian" or _OSCheck contains "CentOS" or _OSCheck contains "SUSE" or _OSCheck contains "Rocky" or _OSCheck contains "Alma"`];
    }
    return [];
  }

  function buildDefenderStatusExtends() {
    return [
      `| extend DefenderEnrolled = iff(isnotempty(OnboardingStatus), OnboardingStatus, "Unknown"),`,
      `         SensorStatus = iff(isnotempty(SensorHealthState), SensorHealthState, "Unknown"),`,
      `         AvStatus = iff(isnotempty(AvStatus), AvStatus, "Unknown")`,
      `| extend DefenderStatus = strcat("Enrolled: ", DefenderEnrolled, " | Sensor: ", SensorStatus, " | AV: ", AvStatus)`
    ];
  }

  function buildTriageSummaryLines({ includeNetwork = false, includeTopCves = false, includeDefenderWarn = true } = {}) {
    const emptyArr = "dynamic([])";
    const reasonParts = [
      `iff(IsExposed, pack_array(${includeNetwork ? 'iff(PublicInboundHits > 0, "internet exposed (NAT/inbound traffic)", "internet exposed")' : '"internet exposed"'}), ${emptyArr})`,
      `iff(LegacyOS, pack_array(strcat("outdated OS (", OSDisplay, ")")), ${emptyArr})`,
      `iff(ConfirmedCveHits > 0, pack_array(strcat(tostring(ConfirmedCveHits), " confirmed target CVE(s)")), ${emptyArr})`,
      includeTopCves ? `iff(TotalCritHighCves > 0, pack_array(strcat(tostring(TotalCritHighCves), " known critical/high device CVEs")), ${emptyArr})` : "",
      `iff(IocHits > 0, pack_array(strcat(tostring(IocHits), " post-exploit IOC/shell hit(s)")), ${emptyArr})`,
      `iff(AlertHits > 0, pack_array(strcat(tostring(AlertHits), " active Defender alert(s)")), ${emptyArr})`,
      includeDefenderWarn
        ? `iff((SensorStatus != "Unknown" and SensorStatus !~ "Active") or (AvStatus != "Unknown" and AvStatus !~ "Active") or (DefenderEnrolled != "Unknown" and DefenderEnrolled !~ "Onboarded"), pack_array(strcat("Defender health issue (", DefenderStatus, ")")), ${emptyArr})`
        : "",
      includeNetwork ? `iff(array_length(NotableOpenPorts) > 0, pack_array(strcat("notable ports: ", strcat_array(NotableOpenPorts, ","))), ${emptyArr})` : ""
    ].filter(Boolean);

    return [
      `| extend _Reasons = array_concat(${reasonParts.join(", ")})`,
      `| extend TriageSummary = strcat(`,
      `    case(IocHits > 0 or AlertHits > 0, "Critical investigate", IsVulnerable and IsExposed, "Urgent patch", IsVulnerable, "Patch required", "Audit"),`,
      `    ": ",`,
      `    iff(array_length(_Reasons) > 0, strcat_array(_Reasons, ", "), "target software detected — verify version")`,
      `)`
    ];
  }

  function buildUnifiedExposureQuery(opts = {}) {
    const target = opts.target === "tech" ? "tech" : "cve";
    const isCveTarget = target === "cve";
    const detail = opts.detail === "quick" || opts.detail === "full" ? opts.detail : "summary";
    const platform = opts.platform === "sentinel" ? "sentinel" : "xdr";
    const isSentinel = platform === "sentinel";
    const tsCol = isSentinel ? "TimeGenerated" : "Timestamp";
    const isMulti = opts.tenant === "multi";
    const tenantExpr = isSentinel ? "TenantId" : 'column_ifexists("TenantName", column_ifexists("TenantId", ""))';
    const platLabel = `${isSentinel ? "Microsoft Sentinel (TimeGenerated)" : "Defender XDR Advanced Hunting (Timestamp)"}${isMulti ? " | Multi-Tenant" : ""}`;
    const lookback = opts.lookback || "30d";
    const deviceScope = opts.deviceScope === "win-servers" || opts.deviceScope === "all-servers" ? opts.deviceScope : "all";
    const scopeLabel = deviceScope === "win-servers" ? "Windows Servers Only" : deviceScope === "all-servers" ? "All Servers" : "All Devices";

    const includeVersions = Boolean(opts.includeVersions);
    const includeTopCves = Boolean(opts.includeTopCves);
    const includeIocs = Boolean(opts.includeIocs);
    const includeNetwork = Boolean(opts.includeNetwork);

    const cves = isCveTarget ? uniq(opts.cves) : [];
    const isBulk = cves.length > 1;
    const software = uniq(opts.software);
    const binaries = uniq(opts.binaries);
    const alertTerms = uniq(opts.alertTerms && opts.alertTerms.length ? opts.alertTerms : (isCveTarget ? cves : software.slice(0, 6)));
    const ips = uniq(opts.ips);
    const domains = uniq(opts.domains);
    const hashes = uniq(opts.hashes);
    const keywords = uniq(opts.keywords);
    const fixedSummary = uniq(opts.fixedSummary);
    const sources = uniq(opts.sources);

    if (isCveTarget && !cves.length) {
      return "// Enter a CVE ID (e.g. CVE-2025-29927) or paste an advisory above to generate your KQL query.";
    }
    if (!isCveTarget && !software.length && !binaries.length) {
      return "// Choose a software/tech preset or enter at least one software keyword above.";
    }

    const baseLabel = opts.label || (isCveTarget ? (isBulk ? `Bulk-${cves.length}-CVEs` : cves[0]) : "Custom-Software");
    const lines = [];
    lines.push(`// Name: ${baseLabel}-${detail === "quick" ? "Quick-List" : detail === "full" ? "Full-Investigation" : "Triage-Summary"}`);
    if (isCveTarget) {
      lines.push(`// Target CVEs (${cves.length}): ${cves.join(", ")}`);
      if (fixedSummary.length) lines.push(`// Resolved Affected Tech & Fixed Versions: ${fixedSummary.slice(0, 4).join(" | ")}`);
      if (sources.length) lines.push(`// Live Intel Sources: ${sources.join(", ")}`);
    } else {
      lines.push(`// Target Software / Tech: ${software.join(", ") || binaries.join(", ")}`);
    }
    lines.push(`// Platform: ${platLabel} | Scope: ${scopeLabel} | Lookback: ${lookback}`);
    lines.push(`// *************************************************************************`);
    lines.push(`let Lookback = ${lookback};`);
    if (isCveTarget) {
      lines.push(isBulk ? `let TargetCves = ${fmtDynamic(cves)};` : `let TargetCve = "${escKql(cves[0])}";`);
    }
    if (software.length && (includeVersions || !isCveTarget)) {
      lines.push(`let TargetSoftware = ${fmtDynamic(software)};`);
    }
    if (binaries.length && (includeIocs || !isCveTarget)) {
      lines.push(`let TargetBinaries = ${fmtDynamic(binaries)};`);
    }
    if (fixedSummary.length) {
      lines.push(`let KnownFixedGuidance = "${escKql(fixedSummary.slice(0, 3).join(" | "))}";`);
    }
    if (includeIocs && ips.length) lines.push(`let KnownIocIPs = ${fmtDynamic(ips.slice(0, 50))};`);
    if (includeIocs && domains.length) lines.push(`let KnownIocDomains = ${fmtDynamic(domains.slice(0, 50))};`);
    if (includeIocs && hashes.length) lines.push(`let KnownIocHashes = ${fmtDynamic(hashes.slice(0, 50))};`);
    if (includeIocs && keywords.length) lines.push(`let ExploitPaths = ${fmtDynamic(keywords.slice(0, 20))};`);
    if (includeIocs) {
      lines.push(`let SuspiciousChildren = dynamic(["cmd.exe", "powershell.exe", "pwsh.exe", "whoami.exe", "certutil.exe", "mshta.exe", "sh", "bash", "curl", "wget", "nc", "ncat"]);`);
    }

    const legs = [];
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

    if (software.length && (includeVersions || !isCveTarget)) {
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

    if (binaries.length && (includeIocs || !isCveTarget)) {
      legs.push([
        `    DeviceProcessEvents`,
        `    | where ${tsCol} > ago(Lookback)`,
        `    | extend IsTargetProc = FileName in~ (TargetBinaries)`,
        includeIocs
          ? `    | extend IsSuspiciousChild = InitiatingProcessFileName in~ (TargetBinaries) and FileName in~ (SuspiciousChildren)`
          : `    | extend IsSuspiciousChild = false`,
        `    | where IsTargetProc or IsSuspiciousChild`,
        `    | project EventTime = ${tsCol}, DeviceId, DeviceName,`,
        `              Kind = iff(IsSuspiciousChild, "Suspicious Child Shell", "Active Process"),`,
        `              Value = FileName,`,
        `              Severity = iff(IsSuspiciousChild, "Critical", ""),`,
        `              Detail = strcat("Parent: ", InitiatingProcessFileName, " | Cmd: ", substring(ProcessCommandLine, 0, 180))`
      ].join("\n"));
    }

    if (includeIocs && (ips.length || domains.length || keywords.length)) {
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
    if (includeIocs && hashes.length) {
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

    if (includeIocs && alertTerms.length) {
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

    // Always materialize CandidateDevices for summary/full (needed by DefenderAvStatus & DefenderLastScan).
    if (detail !== "quick") {
      lines.push(`let CandidateDevices = materialize(RawHits | distinct DeviceId);`);
      lines.push(...buildDefenderAvStatusCte("CandidateDevices"));
      if (detail === "full") {
        lines.push(...buildDefenderLastScanCte({ tsCol, candidateExpr: "CandidateDevices" }));
      }
    }

    if (includeTopCves && detail !== "quick") {
      lines.push(`let TopDeviceCves = DeviceTvmSoftwareVulnerabilities`);
      lines.push(`    | where DeviceId in (CandidateDevices)`);
      lines.push(`    | extend SevRank = case(VulnerabilitySeverityLevel =~ "Critical", 1, VulnerabilitySeverityLevel =~ "High", 2, VulnerabilitySeverityLevel =~ "Medium", 3, 4)`);
      lines.push(`    | order by DeviceId asc, SevRank asc, CveId desc`);
      lines.push(`    | summarize`);
      lines.push(`        TopCves = make_set(strcat(CveId, " [", VulnerabilitySeverityLevel, " ", SoftwareName, "]"), 15),`);
      lines.push(`        TotalCritHighCves = countif(VulnerabilitySeverityLevel in~ ("Critical", "High"))`);
      lines.push(`      by DeviceId;`);
    }

    if (includeNetwork && detail !== "quick") {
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

    if (detail !== "quick") {
      lines.push(`| join kind=leftouter DefenderAvStatus on DeviceId`);
      if (detail === "full") {
        lines.push(`| join kind=leftouter DefenderLastScan on DeviceId`);
      }
    }
    if (includeTopCves && detail !== "quick") {
      lines.push(`| join kind=leftouter TopDeviceCves on DeviceId`);
    }
    if (includeNetwork && detail !== "quick") {
      lines.push(`| join kind=leftouter NetworkExposure on DeviceId`);
    }

    lines.push(...buildDeviceInfoJoin({ tsCol, isMulti, tenantExpr }));
    lines.push(`| extend DeviceName = coalesce(InventoryName, ObservedName, DeviceId)`);
    lines.push(...buildOsNormalizationLines());
    lines.push(...buildDeviceScopeFilterLines(deviceScope));

    if (detail === "quick") {
      lines.push(`| project DeviceName${isMulti ? ", Tenancy" : ""}, OSDisplay, ConfirmedCveHits, MatchedCves, InstalledVersions${fixedSummary.length ? ", KnownFixedGuidance" : ""}`);
      lines.push(`| order by ConfirmedCveHits desc, DeviceName asc`);
      return lines.join("\n");
    }

    lines.push(...buildDefenderStatusExtends());
    lines.push(`| extend IsVulnerable = ConfirmedCveHits > 0`);
    if (includeTopCves) lines.push(`| extend TotalCritHighCves = coalesce(TotalCritHighCves, 0)`);
    if (includeNetwork) {
      lines.push(`| extend PublicInboundHits = coalesce(PublicInboundHits, 0),`);
      lines.push(`         IsExposed = (coalesce(IsInternetFacing, false) == true or coalesce(PublicInboundHits, 0) > 0),`);
      lines.push(`         InternetExposure = case(coalesce(PublicInboundHits, 0) > 0, strcat("Yes (NAT/Inbound public traffic: ", PublicInboundHits, ")"), coalesce(IsInternetFacing, false) == true, "Yes (Defender)", isnull(IsInternetFacing), "Unknown", "No")`);
    } else {
      lines.push(`| extend IsExposed = (coalesce(IsInternetFacing, false) == true),`);
      lines.push(`         InternetExposure = case(coalesce(IsInternetFacing, false) == true, "Yes", isnull(IsInternetFacing), "Unknown", "No")`);
    }

    lines.push(`| extend TriagePriority = case(`);
    lines.push(`    IocHits > 0 or AlertHits > 0, "1 - CRITICAL: Active IOC hit, suspicious shell, or Defender alert",`);
    lines.push(`    IsVulnerable and IsExposed, "2 - URGENT PATCH: Internet-exposed confirmed vulnerable device",`);
    lines.push(`    IsVulnerable and (LegacyOS or ExposureLevel =~ "High"), "3 - ELEVATED: High-exposure or outdated OS vulnerable device",`);
    lines.push(`    IsVulnerable, "4 - PATCH: Confirmed vulnerable internal device",`);
    lines.push(`    IsExposed, "5 - AUDIT: Internet-exposed host with target software (verify version)",`);
    lines.push(`    "6 - INFO: Target software present (verify version)"`);
    lines.push(`)`);

    lines.push(...buildTriageSummaryLines({ includeNetwork, includeTopCves, includeDefenderWarn: true }));

    if (detail === "summary") {
      const cols = [
        "TriagePriority",
        "TriageSummary",
        "DeviceName",
        isMulti ? "Tenancy" : "",
        "ConfirmedCveHits",
        "DefenderStatus",
        "InternetExposure",
        "OSDisplay",
        "LegacyOS",
        "InstalledVersions",
        fixedSummary.length ? "KnownFixedGuidance" : "",
        "MatchedCves",
        includeTopCves ? "TopCves" : "",
        includeNetwork ? "NotableOpenPorts" : "",
        "ActiveAlerts"
      ].filter(Boolean);
      lines.push(`| project ${cols.join(", ")}`);
      lines.push(`| order by TriagePriority asc, ConfirmedCveHits desc`);
      return lines.join("\n");
    }

    const fullCols = [
      "TriagePriority",
      "TriageSummary",
      "DeviceName",
      isMulti ? "Tenancy" : "",
      "DeviceId",
      "ConfirmedCveHits",
      "DefenderEnrolled",
      "SensorStatus",
      "AvStatus",
      "LastCheckIn",
      "LastAvScan",
      "LastAvScanType",
      "OSDisplay",
      "RawOS",
      "DeviceType",
      "DeviceCategory",
      "InternetExposure",
      "PublicIP",
      "ExposureLevel",
      "LegacyOS",
      "InstalledVersions",
      fixedSummary.length ? "KnownFixedGuidance" : "",
      "MatchedCves",
      includeTopCves ? "TopCves" : "",
      includeNetwork ? "NotableOpenPorts" : "",
      includeNetwork ? "PublicInboundIPs" : "",
      "ActiveAlerts",
      "IocHits",
      "LastActivity",
      "ActivityExamples"
    ].filter(Boolean);
    lines.push(`| project ${fullCols.join(", ")}`);
    lines.push(`| order by TriagePriority asc, IocHits desc, ConfirmedCveHits desc`);
    return lines.join("\n");
  }

  root.SecKqlEngine = {
    escKql,
    uniq,
    fmtDynamic,
    buildDeviceInfoJoin,
    buildDefenderAvStatusCte,
    buildDefenderLastScanCte,
    buildOsNormalizationLines,
    buildDeviceScopeFilterLines,
    buildDefenderStatusExtends,
    buildTriageSummaryLines,
    buildUnifiedExposureQuery
  };
})(typeof globalThis !== "undefined" ? globalThis : window);
