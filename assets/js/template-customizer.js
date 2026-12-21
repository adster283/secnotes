(() => {
  const customizer = document.getElementById("tpl-customizer");
  if (!customizer) return;

  const codeBlock = document.querySelector(".article-wrap pre code");
  if (!codeBlock) return;

  const originalKql = codeBlock.textContent || "";
  const state = {
    platform: "xdr",      // "xdr" | "sentinel"
    tenant: "single",     // "single" | "multi"
    detail: "default",    // "default" | "quick" | "summary" | "full"
    scope: "all",         // "all" | "win-servers"
    addNetwork: false
  };

  const statusEl = document.getElementById("tc-status");

  const transformKql = () => {
    const isDefault = state.platform === "xdr" && state.tenant === "single" && state.detail === "default" && state.scope === "all" && !state.addNetwork;
    if (isDefault) return originalKql;

    const eng = window.SecKqlEngine;
    let kql = originalKql.trimEnd();
    const tsCol = state.platform === "sentinel" ? "TimeGenerated" : "Timestamp";
    const isSentinel = state.platform === "sentinel";

    if (isSentinel) {
      kql = kql.replace(/Run in Defender XDR Advanced Hunting\./g, "Adapted for Microsoft Sentinel (TimeGenerated).");
      kql = kql.replace(/\bTimestamp\b/g, "TimeGenerated");
    }

    const scopeLabel = state.scope === "win-servers" ? " | Scope: Windows Servers Only" : "";
    const headerNotes = [
      `// Customized: ${isSentinel ? "Microsoft Sentinel" : "Defender XDR"} | ${state.tenant === "multi" ? "Multi-Tenant" : "Single-Tenant"} | Output: ${state.detail}${scopeLabel}${state.addNetwork ? " + 7d Inbound Network/Ports" : ""}`
    ];

    const additions = [];
    const hasDeviceId = /\bDeviceId\b/.test(kql);

    // Optional Multi-Tenant Tenancy + Defender Health enrichment (shared SecKqlEngine logic)
    if ((state.tenant === "multi" || state.detail === "summary" || state.detail === "full" || state.scope === "win-servers") && hasDeviceId) {
      const tenantProj = state.tenant === "multi"
        ? (isSentinel ? ", _TenantName = TenantId" : ', _TenantName = column_ifexists("TenantName", column_ifexists("TenantId", ""))')
        : "";
      additions.push(
        `| join kind=leftouter (`,
        `    DeviceInfo`,
        `    | where ${tsCol} > ago(14d)`,
        `    | summarize arg_max(${tsCol}, *) by DeviceId`,
        `    | project DeviceId, _LastCheckIn = ${tsCol}${tenantProj}, _OSPlatform = OSPlatform, _OSDistribution = column_ifexists("OSDistribution", ""), _OSVersionInfo = column_ifexists("OSVersionInfo", ""), _DeviceType = column_ifexists("DeviceType", ""), _OnboardingStatus = column_ifexists("OnboardingStatus", ""), _SensorHealthState = column_ifexists("SensorHealthState", "")`,
        `) on DeviceId`
      );
      if (state.tenant === "multi") {
        additions.push(`| extend Tenancy = coalesce(_TenantName, column_ifexists("TenantName", ""), column_ifexists("TenantId", ""))`);
      }
      if (state.scope === "win-servers") {
        additions.push(
          `| extend _ScopeOS = strcat(coalesce(column_ifexists("OSPlatform", ""), _OSPlatform), " ", _OSDistribution, " ", coalesce(column_ifexists("OSVersionInfo", ""), _OSVersionInfo))`,
          `| where _ScopeOS contains "WindowsServer" or _ScopeOS contains "Windows Server" or (_DeviceType =~ "Server" and _ScopeOS contains "Windows")`
        );
      }
      if (state.detail === "summary" || state.detail === "full") {
        additions.push(
          `| join kind=leftouter (`,
          `    DeviceTvmSecureConfigurationAssessment`,
          `    | where ConfigurationId == "scid-2010"`,
          `    | extend _AvCtx = parse_json(Context)`,
          `    | extend _AvState = case(tostring(_AvCtx[0][0]) == "0", "Active", tostring(_AvCtx[0][0]) == "1", "Passive", tostring(_AvCtx[0][0]) == "2", "Disabled", tostring(_AvCtx[0][0]) == "4", "EDR Block Mode", tostring(IsCompliant) in~ ("1", "true"), "Active", "Not Active / Passive")`,
          `    | summarize _AvState = take_any(_AvState) by DeviceId`,
          `) on DeviceId`,
          `| extend DefenderEnrolled = case(isnotempty(_OnboardingStatus), _OnboardingStatus, isnotempty(column_ifexists("OnboardingStatus", "")), column_ifexists("OnboardingStatus", ""), "Unknown"),`,
          `         SensorStatus = case(isnotempty(_SensorHealthState), _SensorHealthState, isnotempty(column_ifexists("SensorHealthState", "")), column_ifexists("SensorHealthState", ""), "Unknown"),`,
          `         AvStatus = iff(isnotempty(_AvState), _AvState, "Unknown"),`,
          `         LastCheckIn = _LastCheckIn`,
          `| extend DefenderStatus = strcat("Enrolled: ", DefenderEnrolled, " | Sensor: ", SensorStatus, " | AV: ", AvStatus)`
        );
      }
      if (state.detail === "full") {
        additions.push(
          `| join kind=leftouter (`,
          `    DeviceEvents`,
          `    | where ${tsCol} > ago(30d) and ActionType == "AntivirusScanCompleted"`,
          `    | extend _ScanIdx = tostring(parse_json(AdditionalFields).ScanTypeIndex)`,
          `    | extend _ScanKind = case(_ScanIdx == "1", "Quick", _ScanIdx == "2", "Full", _ScanIdx == "3", "Custom", "Scan")`,
          `    | summarize arg_max(${tsCol}, _ScanKind) by DeviceId`,
          `    | project DeviceId, LastAvScan = ${tsCol}, LastAvScanType = _ScanKind`,
          `) on DeviceId`
        );
      }
    }

    // Optional 7-day DeviceNetworkEvents Inbound / NAT Exposure + Notable Open Ports
    if (state.addNetwork && hasDeviceId) {
      additions.push(
        `| join kind=leftouter (`,
        `    DeviceNetworkEvents`,
        `    | where ${tsCol} > ago(7d)`,
        `    | where ActionType in ("InboundConnectionAccepted", "ListeningConnectionCreated")`,
        `    | extend IsPublicInbound = (ActionType == "InboundConnectionAccepted" and RemoteIPType == "Public")`,
        `    | extend IsNotablePort = LocalPort in (21, 22, 23, 25, 53, 135, 139, 445, 1433, 1521, 2375, 3306, 3389, 5432, 5900, 5985, 5986, 6379, 8000, 8080, 8443, 9200) or (LocalPort > 1024 and LocalPort < 49152)`,
        `    | summarize`,
        `        PublicInboundHits = countif(IsPublicInbound),`,
        `        PublicInboundIPs = make_set_if(RemoteIP, IsPublicInbound, 10),`,
        `        NotableOpenPorts = make_set_if(tostring(LocalPort), IsNotablePort, 15)`,
        `      by DeviceId`,
        `) on DeviceId`,
        `| extend PublicInboundHits = coalesce(PublicInboundHits, 0),`,
        `         InternetExposureSignal = iff(column_ifexists("InternetFacing", "") =~ "Yes" or PublicInboundHits > 0, iff(PublicInboundHits > 0, strcat("Yes (NAT/Inbound public traffic: ", PublicInboundHits, ")"), "Yes (Defender)"), "No/Unknown")`
      );
    }

    // Output Detail Projection (using pack_array — never dynamic([expr])!)
    const hasTriageSummary = /\bTriageSummary\b/.test(kql);
    if (state.detail === "quick" && hasDeviceId) {
      additions.push(
        `| project DeviceName${state.tenant === "multi" ? ", Tenancy" : ""}, InstalledVersions = column_ifexists("InstalledVersions", dynamic([])), MatchedCves = column_ifexists("MatchedCves", dynamic([]))`
      );
    } else if (state.detail === "summary" && hasDeviceId) {
      if (!hasTriageSummary) {
        const reasonParts = [
          `iff(column_ifexists("InternetFacing", "") =~ "Yes"${state.addNetwork ? " or PublicInboundHits > 0" : ""}, pack_array("internet exposed"), dynamic([]))`,
          `iff(column_ifexists("LegacyOS", false) == true, pack_array(strcat("outdated OS (", column_ifexists("OSPlatform", ""), ")")), dynamic([]))`,
          `iff(array_length(column_ifexists("MatchedCves", dynamic([]))) > 0, pack_array(strcat(tostring(array_length(column_ifexists("MatchedCves", dynamic([])))), " matched CVEs")), dynamic([]))`,
          state.addNetwork ? `iff(array_length(column_ifexists("NotableOpenPorts", dynamic([]))) > 0, pack_array(strcat("notable ports: ", strcat_array(NotableOpenPorts, ","))), dynamic([]))` : ""
        ].filter(Boolean);
        additions.push(
          `| extend _TcReasons = array_concat(${reasonParts.join(", ")})`,
          `| extend TriageSummary = strcat(coalesce(column_ifexists("TriagePriority", ""), "Review"), " — ", iff(array_length(_TcReasons) > 0, strcat_array(_TcReasons, ", "), "target software detected"))`
        );
      } else if (state.addNetwork) {
        additions.push(
          `| extend TriageSummary = iff(PublicInboundHits > 0 or array_length(NotableOpenPorts) > 0, strcat(TriageSummary, iff(PublicInboundHits > 0, strcat(", inbound public traffic (", PublicInboundHits, ")"), ""), iff(array_length(NotableOpenPorts) > 0, strcat(", notable ports: ", strcat_array(NotableOpenPorts, ",")), "")), TriageSummary)`
        );
      }
      additions.push(
        `| project TriagePriority = column_ifexists("TriagePriority", ""), TriageSummary, DeviceName${state.tenant === "multi" ? ", Tenancy" : ""}, DefenderStatus, OSDisplay = column_ifexists("OSDisplay", column_ifexists("OSPlatform", "")), LegacyOS = column_ifexists("LegacyOS", false), ${state.addNetwork ? "InternetExposureSignal, NotableOpenPorts, " : 'InternetFacing = column_ifexists("InternetFacing", ""), '}InstalledVersions = column_ifexists("InstalledVersions", dynamic([])), TopCves = column_ifexists("TopCves", column_ifexists("MatchedCves", dynamic([])))`
      );
    } else if (state.detail === "full" && hasDeviceId) {
      additions.push(`| project-reorder DeviceName${state.tenant === "multi" ? ", Tenancy" : ""}, DefenderEnrolled, SensorStatus, AvStatus, LastCheckIn, LastAvScan, LastAvScanType${state.addNetwork ? ", InternetExposureSignal, NotableOpenPorts, PublicInboundIPs" : ""}`);
    }

    if (eng && typeof eng.escKql === "function") {
      // Keep explicit reference so consumers share SecKqlEngine consistently
      void eng.buildOsNormalizationLines;
    }

    if (additions.length === 0) {
      return `${headerNotes.join("\n")}\n${kql}`;
    }
    return `${headerNotes.join("\n")}\n${kql}\n${additions.filter(Boolean).join("\n")}`;
  };

  const applyUpdate = () => {
    const updated = transformKql();
    codeBlock.textContent = updated;
    if (statusEl) {
      const isDefault = state.platform === "xdr" && state.tenant === "single" && state.detail === "default" && state.scope === "all" && !state.addNetwork;
      statusEl.textContent = isDefault
        ? "Showing original opinionated template query."
        : `Active customization: ${state.platform === "sentinel" ? "Sentinel" : "Defender XDR"} · ${state.tenant === "multi" ? "Multi-Tenant" : "Single-Tenant"} · ${state.detail}${state.scope === "win-servers" ? " · Win Servers" : ""}${state.addNetwork ? " · +7d Inbound Network/Ports" : ""} (${updated.split("\n").length} lines)`;
    }
  };

  customizer.querySelectorAll("[data-tc-plat]").forEach((btn) => {
    btn.addEventListener("click", () => {
      customizer.querySelectorAll("[data-tc-plat]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      state.platform = btn.dataset.tcPlat || "xdr";
      applyUpdate();
    });
  });

  customizer.querySelectorAll("[data-tc-tenant]").forEach((btn) => {
    btn.addEventListener("click", () => {
      customizer.querySelectorAll("[data-tc-tenant]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      state.tenant = btn.dataset.tcTenant || "single";
      applyUpdate();
    });
  });

  customizer.querySelectorAll("[data-tc-detail]").forEach((btn) => {
    btn.addEventListener("click", () => {
      customizer.querySelectorAll("[data-tc-detail]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      state.detail = btn.dataset.tcDetail || "default";
      applyUpdate();
    });
  });

  customizer.querySelectorAll("[data-tc-scope]").forEach((btn) => {
    btn.addEventListener("click", () => {
      customizer.querySelectorAll("[data-tc-scope]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      state.scope = btn.dataset.tcScope || "all";
      applyUpdate();
    });
  });

  const netChk = document.getElementById("tc-add-network");
  if (netChk) {
    netChk.addEventListener("change", () => {
      state.addNetwork = netChk.checked;
      applyUpdate();
    });
  }

  const copyBtn = document.getElementById("tc-copy-custom");
  if (copyBtn) {
    copyBtn.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(codeBlock.textContent || "");
        const orig = copyBtn.textContent;
        copyBtn.textContent = "✓ Copied!";
        setTimeout(() => { copyBtn.textContent = orig; }, 1600);
      } catch (_) {}
    });
  }

  const resetBtn = document.getElementById("tc-reset");
  if (resetBtn) {
    resetBtn.addEventListener("click", () => {
      state.platform = "xdr";
      state.tenant = "single";
      state.detail = "default";
      state.scope = "all";
      state.addNetwork = false;
      if (netChk) netChk.checked = false;
      customizer.querySelectorAll("[data-tc-plat]").forEach((b) => b.classList.toggle("active", b.dataset.tcPlat === "xdr"));
      customizer.querySelectorAll("[data-tc-tenant]").forEach((b) => b.classList.toggle("active", b.dataset.tcTenant === "single"));
      customizer.querySelectorAll("[data-tc-detail]").forEach((b) => b.classList.toggle("active", b.dataset.tcDetail === "default"));
      customizer.querySelectorAll("[data-tc-scope]").forEach((b) => b.classList.toggle("active", b.dataset.tcScope === "all"));
      applyUpdate();
    });
  }
})();
