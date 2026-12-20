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
    addNetwork: false
  };

  const statusEl = document.getElementById("tc-status");

  const transformKql = () => {
    const isDefault = state.platform === "xdr" && state.tenant === "single" && state.detail === "default" && !state.addNetwork;
    if (isDefault) return originalKql;

    let kql = originalKql.trimEnd();
    const tsCol = state.platform === "sentinel" ? "TimeGenerated" : "Timestamp";
    const isSentinel = state.platform === "sentinel";

    if (isSentinel) {
      kql = kql.replace(/Run in Defender XDR Advanced Hunting\./g, "Adapted for Microsoft Sentinel (TimeGenerated).");
      // Replace Timestamp field references carefully without breaking variable aliases
      kql = kql.replace(/\bTimestamp\b/g, "TimeGenerated");
    }

    const headerNotes = [];
    headerNotes.push(`// Customized: ${isSentinel ? "Microsoft Sentinel" : "Defender XDR"} | ${state.tenant === "multi" ? "Multi-Tenant" : "Single-Tenant"} | Output: ${state.detail}${state.addNetwork ? " + 7d Inbound Network/Ports" : ""}`);

    const additions = [];
    const hasDeviceId = /\bDeviceId\b/.test(kql);

    // Optional Multi-Tenant Tenancy enrichment (safe column_ifexists works across Defender MTO & Sentinel)
    if (state.tenant === "multi" && hasDeviceId) {
      if (isSentinel) {
        additions.push(
          `| join kind=leftouter (DeviceInfo | where TimeGenerated > ago(14d) | summarize arg_max(TimeGenerated, TenantId) by DeviceId) on DeviceId`,
          `| extend Tenancy = coalesce(column_ifexists("TenantId", ""), column_ifexists("TenantId1", ""))`
        );
      } else {
        additions.push(
          `| join kind=leftouter (DeviceInfo | where Timestamp > ago(14d) | summarize arg_max(Timestamp, *) by DeviceId | project DeviceId, _TenantName = column_ifexists("TenantName", column_ifexists("TenantId", ""))) on DeviceId`,
          `| extend Tenancy = coalesce(_TenantName, column_ifexists("TenantName", ""), column_ifexists("TenantId", ""))`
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

    // Output Detail Projection
    const hasTriageSummary = /\bTriageSummary\b/.test(kql);
    if (state.detail === "quick" && hasDeviceId) {
      additions.push(
        `| project DeviceName${state.tenant === "multi" ? ", Tenancy" : ""}, InstalledVersions = column_ifexists("InstalledVersions", dynamic([])), MatchedCves = column_ifexists("MatchedCves", dynamic([]))`
      );
    } else if (state.detail === "summary" && hasDeviceId) {
      if (!hasTriageSummary) {
        additions.push(
          `| extend TriageSummary = strcat(`,
          `    coalesce(column_ifexists("TriagePriority", ""), "Review"), " — ",`,
          `    strcat_array(array_concat(`,
          `        iff(column_ifexists("InternetFacing", "") =~ "Yes"${state.addNetwork ? " or PublicInboundHits > 0" : ""}, dynamic(["internet exposed"]), dynamic([])),`,
          `        iff(column_ifexists("LegacyOS", false) == true, dynamic([strcat("outdated OS (", column_ifexists("OSPlatform", ""), ")")]), dynamic([])),`,
          `        iff(array_length(column_ifexists("MatchedCves", dynamic([]))) > 0, dynamic([strcat(tostring(array_length(column_ifexists("MatchedCves", dynamic([])))), " matched CVEs")]), dynamic([]))`,
          state.addNetwork ? `        , iff(array_length(column_ifexists("NotableOpenPorts", dynamic([]))) > 0, dynamic([strcat("notable ports: ", strcat_array(NotableOpenPorts, ","))]), dynamic([]))` : ``,
          `    ), ", ")`,
          `)`
        );
      } else if (state.addNetwork) {
        additions.push(
          `| extend TriageSummary = iff(PublicInboundHits > 0 or array_length(NotableOpenPorts) > 0, strcat(TriageSummary, iff(PublicInboundHits > 0, strcat(", inbound public traffic (", PublicInboundHits, ")"), ""), iff(array_length(NotableOpenPorts) > 0, strcat(", notable ports: ", strcat_array(NotableOpenPorts, ",")), "")), TriageSummary)`
        );
      }
      additions.push(
        `| project TriagePriority = column_ifexists("TriagePriority", ""), TriageSummary, DeviceName${state.tenant === "multi" ? ", Tenancy" : ""}, OSPlatform = column_ifexists("OSPlatform", ""), LegacyOS = column_ifexists("LegacyOS", false), ${state.addNetwork ? "InternetExposureSignal, NotableOpenPorts, " : 'InternetFacing = column_ifexists("InternetFacing", ""), '}InstalledVersions = column_ifexists("InstalledVersions", dynamic([])), TopCves = column_ifexists("TopCves", column_ifexists("MatchedCves", dynamic([])))`
      );
    } else if (state.detail === "full" && hasDeviceId && (state.tenant === "multi" || state.addNetwork)) {
      additions.push(`| project-reorder DeviceName${state.tenant === "multi" ? ", Tenancy" : ""}${state.addNetwork ? ", InternetExposureSignal, NotableOpenPorts, PublicInboundIPs" : ""}`);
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
      const isDefault = state.platform === "xdr" && state.tenant === "single" && state.detail === "default" && !state.addNetwork;
      statusEl.textContent = isDefault
        ? "Showing original opinionated template query."
        : `Active customization: ${state.platform === "sentinel" ? "Sentinel" : "Defender XDR"} · ${state.tenant === "multi" ? "Multi-Tenant" : "Single-Tenant"} · ${state.detail}${state.addNetwork ? " · +7d Inbound Network/Ports" : ""} (${updated.split("\n").length} lines)`;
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
      state.addNetwork = false;
      if (netChk) netChk.checked = false;
      customizer.querySelectorAll("[data-tc-plat]").forEach((b) => b.classList.toggle("active", b.dataset.tcPlat === "xdr"));
      customizer.querySelectorAll("[data-tc-tenant]").forEach((b) => b.classList.toggle("active", b.dataset.tcTenant === "single"));
      customizer.querySelectorAll("[data-tc-detail]").forEach((b) => b.classList.toggle("active", b.dataset.tcDetail === "default"));
      applyUpdate();
    });
  }
})();
